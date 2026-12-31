package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/getledge/ledge/internal/model"
)

var (
	ErrBusy              = errors.New("busy")
	ErrReplayUnsupported = errors.New("replay not supported")
	ErrConflict          = errors.New("batch conflict")
	ErrStorage           = errors.New("storage error")
)

func (s *Store) Commit(ctx context.Context, scope model.Scope, b model.Batch) (model.Receipt, error) {
	return s.CommitWithToken(ctx, scope, "", b, 1)
}

// CommitWithToken admits one legacy skeleton batch with scheduler byte
// accounting, workspace/source fairness key, and in-writer-tx token revocation
// recheck when tokenHash is non-empty.
func (s *Store) CommitWithToken(ctx context.Context, scope model.Scope, tokenHash string, b model.Batch, payloadBytes int) (model.Receipt, error) {
	var receipt model.Receipt
	if scope.WorkspaceID == "" || scope.SourceID == "" {
		return receipt, ErrStorage
	}
	if b.Version != model.SkeletonVersion || len(b.Events) != 1 {
		return receipt, ErrStorage
	}
	if payloadBytes < 1 {
		payloadBytes = 1
	}
	if err := s.checkIngestAllowed(); err != nil {
		return receipt, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var transitions []ErrorTransition
	err := s.submit(ctx, scope.WorkspaceID+"/"+scope.SourceID, payloadBytes, classIngest, func(ctx context.Context) error {
		var err error
		receipt, transitions, err = s.commitSkeleton(ctx, scope, tokenHash, b)
		return err
	})
	if err != nil {
		return model.Receipt{}, err
	}
	s.noteWriteCommit()
	s.emitErrorTransitions(transitions)
	return receipt, nil
}

func (s *Store) commitSkeleton(ctx context.Context, scope model.Scope, tokenHash string, b model.Batch) (model.Receipt, []ErrorTransition, error) {
	var receipt model.Receipt
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		if isBusy(err) {
			return receipt, nil, ErrBusy
		}
		return receipt, nil, ErrStorage
	}
	defer tx.Rollback()

	var sources int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sources WHERE workspace_id=? AND source_id=? AND revoked_at IS NULL`,
		scope.WorkspaceID, scope.SourceID,
	).Scan(&sources); err != nil {
		return receipt, nil, ErrStorage
	}
	if sources != 1 {
		if tokenHash != "" {
			return receipt, nil, ErrUnauthorized
		}
		return receipt, nil, ErrStorage
	}
	if tokenHash != "" {
		authNow := s.authNow().UTC().UnixMicro()
		var tokCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM source_tokens
			 WHERE workspace_id=? AND source_id=? AND token_hash=?
			   AND revoked_at IS NULL
			   AND (expires_at IS NULL OR expires_at > ?)`,
			scope.WorkspaceID, scope.SourceID, tokenHash, authNow,
		).Scan(&tokCount); err != nil {
			return receipt, nil, ErrStorage
		}
		if tokCount != 1 {
			return receipt, nil, ErrUnauthorized
		}
	}

	e := b.Events[0]
	var exists int
	err = tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM logs WHERE workspace_id=? AND source_id=? AND batch_id=?`,
		scope.WorkspaceID, scope.SourceID, b.BatchID,
	).Scan(&exists)
	if err != nil {
		return receipt, nil, ErrStorage
	}
	if exists > 0 {
		return receipt, nil, ErrReplayUnsupported
	}

	receiptAt, err := monotonicReceipt(ctx, tx, s.now())
	if err != nil {
		return receipt, nil, ErrStorage
	}
	now := receiptAt.UnixMicro()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO logs (workspace_id, source_id, batch_id, event_id, event_time, received_at, severity_number, severity_text, message, attributes, trace_id, span_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		scope.WorkspaceID, scope.SourceID, b.BatchID, e.EventID, e.EventTimeMicros, now,
		e.SeverityNumber, e.SeverityText, e.Message, string(e.Attributes),
		nilIfEmpty(e.TraceID), nilIfEmpty(e.SpanID),
	)
	if err != nil {
		return receipt, nil, ErrStorage
	}
	ingestID, err := res.LastInsertId()
	if err != nil {
		return receipt, nil, ErrStorage
	}
	tr, err := maybeTrackEventErrorTx(ctx, tx, scope, ingestID, now, &e)
	if err != nil {
		return receipt, nil, ErrStorage
	}
	if _, err = tx.ExecContext(ctx, `UPDATE metadata SET value=? WHERE key='watermark'`, fmt.Sprintf("%d", ingestID)); err != nil {
		return receipt, nil, ErrStorage
	}
	if err = tx.Commit(); err != nil {
		if isBusy(err) {
			return receipt, nil, ErrBusy
		}
		return receipt, nil, ErrStorage
	}
	var transitions []ErrorTransition
	if tr != nil {
		transitions = []ErrorTransition{*tr}
	}
	receipt = model.Receipt{
		Version:       model.SkeletonVersion,
		Protocol:      model.SkeletonProtocol,
		BatchID:       b.BatchID,
		Accepted:      1,
		FirstIngestID: fmt.Sprintf("%d", ingestID),
		LastIngestID:  fmt.Sprintf("%d", ingestID),
		ReceivedAt:    time.UnixMicro(now).UTC().Format(time.RFC3339Nano),
	}
	return receipt, transitions, nil
}

func nilIfEmpty(s *string) any {
	if s == nil || *s == "" {
		return nil
	}
	return *s
}

// monotonicReceipt is max(wall clock, last persisted receipt). A step
// backward must not store a received_at behind a row the live keyset has
// already passed. The floor is the metadata row plus the table max, so it
// survives a restart and a delete of the newest row.
//
// A forward spike pins receipt_hi. Later rows keep that receipt until the
// wall clock catches up, and retention, which uses receipt time, waits
// with them. A gap of more than a second is logged once per spike.
func monotonicReceipt(ctx context.Context, tx *sql.Tx, wall time.Time) (time.Time, error) {
	var hi, mx int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT CAST(value AS INTEGER) FROM metadata WHERE key='receipt_hi'), 0)`).Scan(&hi); err != nil {
		return time.Time{}, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(received_at), 0) FROM logs`).Scan(&mx); err != nil {
		return time.Time{}, err
	}
	if mx > hi {
		hi = mx
	}
	got := wall.UTC().Truncate(time.Microsecond).UnixMicro()
	if hi > got {
		noteReceiptSpike(hi - got)
		got = hi
	} else {
		noteReceiptCaughtUp()
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO metadata(key, value) VALUES('receipt_hi', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, strconv.FormatInt(got, 10)); err != nil {
		return time.Time{}, err
	}
	return time.UnixMicro(got).UTC(), nil
}

// receiptSpike logs one warning for a run of commits that stay ahead of the
// wall clock. The next warning waits until a commit is no longer ahead.
var receiptSpike struct {
	mu     sync.Mutex
	active bool
}

func noteReceiptSpike(behind int64) {
	if behind <= int64(time.Second/time.Microsecond) {
		return
	}
	receiptSpike.mu.Lock()
	defer receiptSpike.mu.Unlock()
	if receiptSpike.active {
		return
	}
	receiptSpike.active = true
	slog.Warn("receipt_hi ahead of wall clock", "behind_us", behind)
}

func noteReceiptCaughtUp() {
	receiptSpike.mu.Lock()
	receiptSpike.active = false
	receiptSpike.mu.Unlock()
}

func resetReceiptSpike() {
	receiptSpike.mu.Lock()
	receiptSpike.active = false
	receiptSpike.mu.Unlock()
}

func (s *Store) now() time.Time {
	fn, _ := s.clock.Load().(func() time.Time)
	if fn == nil {
		return time.Now()
	}
	return fn()
}

// Now is the clock used for retention cutoffs and cursor expiry.
func (s *Store) Now() time.Time {
	return s.now()
}

// SetClock replaces the clock. A nil function restores time.Now.
func (s *Store) SetClock(now func() time.Time) {
	if now == nil {
		s.clock.Store(func() time.Time { return time.Now() })
		return
	}
	s.clock.Store(now)
}

// Watermark reads the persisted commit watermark. It is not an in-memory counter.
func (s *Store) Watermark(ctx context.Context) (int64, error) {
	var id int64
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		var err error
		id, err = scanWatermark(ctx, conn)
		return err
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}
