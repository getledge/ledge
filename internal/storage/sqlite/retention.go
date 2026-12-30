package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"
)

var (
	// ErrStoragePressure is returned to ingest callers when retention cleanup
	// lag exceeds the configured threshold and ingest must be throttled.
	ErrStoragePressure = errors.New("storage pressure")

	// ErrDiskGuard is returned to ingest callers when WAL exceeds the hard cap
	// or free disk headroom falls below the configured reserve.
	ErrDiskGuard = errors.New("disk guard triggered")
)

const (
	defaultRetentionInterval    = time.Minute
	defaultRetentionChunkSize   = 1000
	maxRetentionChunkSize       = 1000
	defaultRetentionChunkBudget = 100 * time.Millisecond
	defaultRetentionLagAlarm    = 10 * time.Minute
	defaultRetentionYield       = 50 * time.Millisecond
	defaultRetentionMaxChunks   = 20
	minReceiptRetention         = 48 * time.Hour
)

// RetentionConfig controls bounded background retention and lag alarms.
type RetentionConfig struct {
	Interval          time.Duration
	ChunkSize         int
	ChunkBudget       time.Duration
	LagAlarmThreshold time.Duration
	YieldInterval     time.Duration
	MaxChunksPerTick  int
}

// DefaultRetentionConfig returns the documented low-volume MVP retention defaults.
func DefaultRetentionConfig() RetentionConfig {
	return RetentionConfig{
		Interval:          defaultRetentionInterval,
		ChunkSize:         defaultRetentionChunkSize,
		ChunkBudget:       defaultRetentionChunkBudget,
		LagAlarmThreshold: defaultRetentionLagAlarm,
		YieldInterval:     defaultRetentionYield,
		MaxChunksPerTick:  defaultRetentionMaxChunks,
	}
}

// RetentionResult reports the bounded work done by one RetainOnce pass.
type RetentionResult struct {
	DeletedLogs            int
	DeletedReceipts        int
	DeletedErrorIssues     int
	DeletedAlertDeliveries int
	HasMoreLogs            bool
	HasMoreReceipts        bool
	HasMoreErrorIssues     bool
	HasMoreAlertDeliveries bool
	LagSeconds             int64
	AlarmActive            bool
	Duration               time.Duration
	ReceiptsRetained       int64
}

type retentionState struct {
	mu                   sync.Mutex
	cfg                  RetentionConfig
	lagSeconds           int64
	alarmActive          bool
	lastRunAt            time.Time
	totalDeletedLogs     int64
	totalDeletedReceipts int64

	loopMu   sync.Mutex
	stopCh   chan struct{}
	doneCh   chan struct{}
	running  bool
	runMutex sync.Mutex
}

func newRetentionState() *retentionState {
	return &retentionState{
		cfg: DefaultRetentionConfig(),
	}
}

// SetRetentionConfig updates retention worker parameters safely.
func (s *Store) SetRetentionConfig(cfg RetentionConfig) {
	if cfg.Interval <= 0 {
		cfg.Interval = defaultRetentionInterval
	}
	if cfg.ChunkSize <= 0 || cfg.ChunkSize > maxRetentionChunkSize {
		cfg.ChunkSize = defaultRetentionChunkSize
	}
	if cfg.ChunkBudget <= 0 {
		cfg.ChunkBudget = defaultRetentionChunkBudget
	}
	if cfg.LagAlarmThreshold <= 0 {
		cfg.LagAlarmThreshold = defaultRetentionLagAlarm
	}
	if cfg.YieldInterval < 0 {
		cfg.YieldInterval = defaultRetentionYield
	}
	if cfg.MaxChunksPerTick <= 0 {
		cfg.MaxChunksPerTick = defaultRetentionMaxChunks
	}
	s.retention.mu.Lock()
	s.retention.cfg = cfg
	s.retention.mu.Unlock()
}

func (s *Store) retentionConfig() RetentionConfig {
	s.retention.mu.Lock()
	defer s.retention.mu.Unlock()
	return s.retention.cfg
}

// RetainOnce runs one bounded retention pass:
//   - deletes at most ChunkSize (<=1,000) expired log rows by idx_logs_retention
//     inside a single writer transaction (FTS rows are removed transactionally by
//     the logs_ad trigger);
//   - separately deletes at most ChunkSize expired receipts where replay_until <= now
//     and receipt age >= 48h;
//   - never resets metadata.watermark or metadata.receipt_hi;
//   - updates retention_lag_seconds and the ingest pressure alarm.
func (s *Store) RetainOnce(ctx context.Context) (RetentionResult, error) {
	s.retention.runMutex.Lock()
	defer s.retention.runMutex.Unlock()

	start := time.Now()
	cfg := s.retentionConfig()
	now := s.now().UTC()
	cutoff := retentionCutoff(now)
	nowMicros := now.UnixMicro()
	minReceiptCutoff := now.Add(-minReceiptRetention).UnixMicro()

	var res RetentionResult

	// 1. Delete <=1,000 expired logs via idx_logs_retention in one bounded writer tx.
	if err := s.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		r, err := tx.ExecContext(ctx,
			`DELETE FROM logs WHERE ingest_id IN (
				SELECT ingest_id FROM logs INDEXED BY `+IndexLogsRetention+`
				WHERE received_at < ?
				ORDER BY received_at ASC, ingest_id ASC
				LIMIT ?
			)`,
			cutoff, cfg.ChunkSize,
		)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		n, err := r.RowsAffected()
		if err != nil {
			return err
		}
		res.DeletedLogs = int(n)
		return tx.Commit()
	}); err != nil {
		s.refreshRetentionLagBestEffort(ctx, &res)
		res.Duration = time.Since(start)
		return res, err
	}
	if res.DeletedLogs > 0 {
		s.noteWriteCommit()
		s.retention.mu.Lock()
		s.retention.totalDeletedLogs += int64(res.DeletedLogs)
		s.retention.mu.Unlock()
	}

	// 2. Separately delete <=1,000 expired receipts (replay_until <= now AND >=48h old).
	if err := s.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		r, err := tx.ExecContext(ctx,
			`DELETE FROM receipts WHERE rowid IN (
				SELECT rowid FROM receipts
				WHERE replay_until <= ? AND received_at <= ?
				LIMIT ?
			)`,
			nowMicros, minReceiptCutoff, cfg.ChunkSize,
		)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		n, err := r.RowsAffected()
		if err != nil {
			return err
		}
		res.DeletedReceipts = int(n)
		return tx.Commit()
	}); err != nil {
		s.refreshRetentionLagBestEffort(ctx, &res)
		res.Duration = time.Since(start)
		return res, err
	}
	if res.DeletedReceipts > 0 {
		s.noteWriteCommit()
		s.retention.mu.Lock()
		s.retention.totalDeletedReceipts += int64(res.DeletedReceipts)
		s.retention.mu.Unlock()
	}

	// 2b. Separately prune <=1,000 expired error_issues where last_seen < cutoff.
	if err := s.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		r, err := tx.ExecContext(ctx,
			`DELETE FROM error_issues WHERE rowid IN (
				SELECT rowid FROM error_issues
				WHERE last_seen < ?
				LIMIT ?
			)`,
			cutoff, cfg.ChunkSize,
		)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		n, err := r.RowsAffected()
		if err != nil {
			return err
		}
		res.DeletedErrorIssues = int(n)
		return tx.Commit()
	}); err != nil {
		s.refreshRetentionLagBestEffort(ctx, &res)
		res.Duration = time.Since(start)
		return res, err
	}
	if res.DeletedErrorIssues > 0 {
		s.noteWriteCommit()
	}

	// 2c. Separately prune <=1,000 expired alert_deliveries where created_at < cutoff.
	if err := s.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		r, err := tx.ExecContext(ctx,
			`DELETE FROM alert_deliveries WHERE rowid IN (
				SELECT rowid FROM alert_deliveries
				WHERE created_at < ?
				LIMIT ?
			)`,
			cutoff, cfg.ChunkSize,
		)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		n, err := r.RowsAffected()
		if err != nil {
			return err
		}
		res.DeletedAlertDeliveries = int(n)
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM alert_cooldowns WHERE rowid IN (
				SELECT rowid FROM alert_cooldowns
				WHERE last_sent_at < ?
				LIMIT ?
			)`,
			cutoff, cfg.ChunkSize,
		); err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		return tx.Commit()
	}); err != nil {
		s.refreshRetentionLagBestEffort(ctx, &res)
		res.Duration = time.Since(start)
		return res, err
	}
	if res.DeletedAlertDeliveries > 0 {
		s.noteWriteCommit()
	}

	// 3. Measure remaining retention lag using idx_logs_retention and count retained receipts.
	lagSec, alarm, hasMoreLogs, receiptsRetained, err := s.measureRetentionState(ctx, cutoff, cfg.LagAlarmThreshold)
	if err != nil {
		if ctx.Err() != nil {
			s.refreshRetentionLagBestEffort(ctx, &res)
		}
		res.HasMoreReceipts = res.DeletedReceipts >= cfg.ChunkSize
		res.HasMoreErrorIssues = res.DeletedErrorIssues >= cfg.ChunkSize
		res.HasMoreAlertDeliveries = res.DeletedAlertDeliveries >= cfg.ChunkSize
		res.Duration = time.Since(start)
		return res, err
	}
	res.LagSeconds = lagSec
	res.AlarmActive = alarm
	res.HasMoreLogs = hasMoreLogs
	res.HasMoreReceipts = res.DeletedReceipts >= cfg.ChunkSize
	res.HasMoreErrorIssues = res.DeletedErrorIssues >= cfg.ChunkSize
	res.HasMoreAlertDeliveries = res.DeletedAlertDeliveries >= cfg.ChunkSize
	res.ReceiptsRetained = receiptsRetained
	res.Duration = time.Since(start)

	s.retention.mu.Lock()
	s.retention.lagSeconds = lagSec
	s.retention.alarmActive = alarm
	s.retention.lastRunAt = now
	s.retention.mu.Unlock()

	return res, nil
}

func (s *Store) refreshRetentionLagBestEffort(ctx context.Context, res *RetentionResult) {
	lagCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	lagSec, alarm, err := s.RefreshRetentionLag(lagCtx)
	if err == nil && res != nil {
		res.LagSeconds = lagSec
		res.AlarmActive = alarm
	}
}

// RefreshRetentionLag recalculates retention_lag_seconds and updates the alarm
// state without mutating the database.
func (s *Store) RefreshRetentionLag(ctx context.Context) (int64, bool, error) {
	cfg := s.retentionConfig()
	cutoff := retentionCutoff(s.now().UTC())
	lagSec, alarm, _, err := s.measureRetentionLag(ctx, cutoff, cfg.LagAlarmThreshold)
	if err != nil {
		return 0, false, err
	}
	s.retention.mu.Lock()
	s.retention.lagSeconds = lagSec
	s.retention.alarmActive = alarm
	s.retention.mu.Unlock()
	return lagSec, alarm, nil
}

func (s *Store) measureRetentionLag(ctx context.Context, cutoff int64, alarmThreshold time.Duration) (lagSeconds int64, alarm bool, hasExpired bool, err error) {
	var oldest int64
	var found bool
	err = s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		qErr := conn.QueryRowContext(ctx,
			`SELECT received_at FROM logs INDEXED BY `+IndexLogsRetention+`
			 WHERE received_at < ?
			 ORDER BY received_at ASC, ingest_id ASC
			 LIMIT 1`,
			cutoff,
		).Scan(&oldest)
		if errors.Is(qErr, sql.ErrNoRows) {
			return nil
		}
		if qErr != nil {
			return qErr
		}
		found = true
		return nil
	})
	if err != nil {
		return 0, false, false, err
	}
	if !found {
		return 0, false, false, nil
	}
	lagMicros := cutoff - oldest
	if lagMicros < 0 {
		lagMicros = 0
	}
	lagDur := time.Duration(lagMicros) * time.Microsecond
	lagSeconds = int64(lagDur / time.Second)
	alarm = lagDur > alarmThreshold
	return lagSeconds, alarm, true, nil
}

func (s *Store) measureRetentionState(ctx context.Context, cutoff int64, alarmThreshold time.Duration) (lagSeconds int64, alarm bool, hasExpired bool, receiptsRetained int64, err error) {
	var oldest int64
	var found bool
	err = s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		qErr := conn.QueryRowContext(ctx,
			`SELECT received_at FROM logs INDEXED BY `+IndexLogsRetention+`
			 WHERE received_at < ?
			 ORDER BY received_at ASC, ingest_id ASC
			 LIMIT 1`,
			cutoff,
		).Scan(&oldest)
		if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
			return qErr
		}
		if qErr == nil {
			found = true
		}
		return conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM receipts`).Scan(&receiptsRetained)
	})
	if err != nil {
		return 0, false, false, 0, err
	}
	if !found {
		return 0, false, false, receiptsRetained, nil
	}
	lagMicros := cutoff - oldest
	if lagMicros < 0 {
		lagMicros = 0
	}
	lagDur := time.Duration(lagMicros) * time.Microsecond
	lagSeconds = int64(lagDur / time.Second)
	alarm = lagDur > alarmThreshold
	return lagSeconds, alarm, true, receiptsRetained, nil
}

// RetentionAlarmActive reports whether retention cleanup lag currently exceeds
// the configured threshold.
func (s *Store) RetentionAlarmActive() bool {
	if s.retention == nil {
		return false
	}
	s.retention.mu.Lock()
	defer s.retention.mu.Unlock()
	return s.retention.alarmActive
}

// StartRetentionLoop launches the bounded background retention worker.
// Calling it when already running is a no-op. Stop it via StopRetentionLoop or Store.Close.
func (s *Store) StartRetentionLoop(interval time.Duration) {
	if interval > 0 {
		cfg := s.retentionConfig()
		cfg.Interval = interval
		s.SetRetentionConfig(cfg)
	}
	s.retention.loopMu.Lock()
	defer s.retention.loopMu.Unlock()
	if s.retention.running {
		return
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	s.retention.stopCh = stopCh
	s.retention.doneCh = doneCh
	s.retention.running = true
	go s.retentionLoop(stopCh, doneCh)
}

// StopRetentionLoop stops the background retention worker and waits for exit.
func (s *Store) StopRetentionLoop() {
	s.retention.loopMu.Lock()
	if !s.retention.running {
		s.retention.loopMu.Unlock()
		return
	}
	stopCh := s.retention.stopCh
	doneCh := s.retention.doneCh
	s.retention.running = false
	s.retention.loopMu.Unlock()

	close(stopCh)
	<-doneCh
}

func (s *Store) retentionLoop(stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	// Refresh lag immediately on startup so alarmActive and ErrStoragePressure
	// throttling cannot be bypassed during the first retention interval.
	select {
	case <-stopCh:
		return
	default:
		initCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _, _ = s.RefreshRetentionLag(initCtx)
		cancel()
	}
	for {
		cfg := s.retentionConfig()
		timer := time.NewTimer(cfg.Interval)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
		s.runRetentionTick(stopCh, cfg)
	}
}

func (s *Store) runRetentionTick(stopCh <-chan struct{}, cfg RetentionConfig) {
	var elapsedWork time.Duration
	for i := 0; i < cfg.MaxChunksPerTick; i++ {
		select {
		case <-stopCh:
			return
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		res, err := s.RetainOnce(ctx)
		cancel()
		if err != nil {
			return
		}
		elapsedWork += res.Duration
		if !res.HasMoreLogs && !res.HasMoreReceipts && !res.HasMoreErrorIssues && !res.HasMoreAlertDeliveries {
			return
		}
		if cfg.ChunkBudget > 0 && elapsedWork >= cfg.ChunkBudget {
			return
		}
		if cfg.YieldInterval > 0 {
			yt := time.NewTimer(cfg.YieldInterval)
			select {
			case <-stopCh:
				yt.Stop()
				return
			case <-yt.C:
			}
		}
	}
}
