package sqlite

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const (
	defaultCheckpointInterval  = 5 * time.Second
	defaultBurstWriteThreshold = 16
	defaultBurstCooldown       = time.Second
	defaultWALSoftLimitBytes   = 64 << 20  // 64 MiB
	defaultWALHardLimitBytes   = 256 << 20 // 256 MiB
	defaultCheckpointLagLimit  = 30 * time.Second
	defaultMaxReaderPause      = time.Second
	defaultReaderPauseCooldown = time.Second
	defaultMinFreeDiskPercent  = 20.0
	defaultMinFreeDiskBytes    = 100 << 20 // 100 MiB
)

// DiskStat reports available and total filesystem bytes for the storage volume.
type DiskStat struct {
	FreeBytes  int64
	TotalBytes int64
}

// DiskStatFunc inspects available filesystem space at path.
type DiskStatFunc func(path string) (DiskStat, error)

// CheckpointConfig tunes WAL checkpointing, reader-gap pressure handling, and disk guards.
type CheckpointConfig struct {
	Interval            time.Duration
	BurstWriteThreshold int
	BurstCooldown       time.Duration
	WALSoftLimitBytes   int64
	WALHardLimitBytes   int64
	CheckpointLagLimit  time.Duration
	MaxReaderPause      time.Duration
	ReaderPauseCooldown time.Duration
	MinFreeDiskPercent  float64
	MinFreeDiskBytes    int64
}

// DefaultCheckpointConfig returns the documented MVP checkpoint and disk-guard defaults.
func DefaultCheckpointConfig() CheckpointConfig {
	return CheckpointConfig{
		Interval:            defaultCheckpointInterval,
		BurstWriteThreshold: defaultBurstWriteThreshold,
		BurstCooldown:       defaultBurstCooldown,
		WALSoftLimitBytes:   defaultWALSoftLimitBytes,
		WALHardLimitBytes:   defaultWALHardLimitBytes,
		CheckpointLagLimit:  defaultCheckpointLagLimit,
		MaxReaderPause:      defaultMaxReaderPause,
		ReaderPauseCooldown: defaultReaderPauseCooldown,
		MinFreeDiskPercent:  defaultMinFreeDiskPercent,
		MinFreeDiskBytes:    defaultMinFreeDiskBytes,
	}
}

// CheckpointResult reports one bounded checkpoint execution.
type CheckpointResult struct {
	Mode               string
	Busy               bool
	LogFrames          int64
	CheckpointedFrames int64
	WALBytesBefore     int64
	WALBytesAfter      int64
	PressureTriggered  bool
	ReaderPaused       bool
	ReaderPauseMs      int64
	OK                 bool
	Duration           time.Duration
}

type activeReader struct {
	id        uint64
	startedAt time.Time
	deadline  time.Time
	cancel    context.CancelCauseFunc
}

// readerGate tracks active readers and allows brief (<=1s) admission pauses
// during checkpoint pressure without blocking forever.
type readerGate struct {
	mu      sync.Mutex
	paused  bool
	pauseCh chan struct{}
	nextID  uint64
	active  map[uint64]*activeReader
	drainCh chan struct{}
}

func newReaderGate() *readerGate {
	return &readerGate{
		active: make(map[uint64]*activeReader),
	}
}

func (g *readerGate) activeCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.active)
}

func (g *readerGate) acquire(ctx context.Context) (context.Context, func(), error) {
	for {
		g.mu.Lock()
		if !g.paused {
			g.nextID++
			id := g.nextID
			rctx, cancel := context.WithCancelCause(ctx)
			now := time.Now()
			dl, ok := ctx.Deadline()
			if !ok {
				dl = now.Add(queryTimeout)
			}
			g.active[id] = &activeReader{
				id:        id,
				startedAt: now,
				deadline:  dl,
				cancel:    cancel,
			}
			g.mu.Unlock()
			var once sync.Once
			release := func() {
				once.Do(func() {
					cancel(nil)
					g.mu.Lock()
					delete(g.active, id)
					if len(g.active) == 0 && g.drainCh != nil {
						close(g.drainCh)
						g.drainCh = nil
					}
					g.mu.Unlock()
				})
			}
			return rctx, release, nil
		}
		ch := g.pauseCh
		g.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
}

func (g *readerGate) pause() func() {
	g.mu.Lock()
	already := g.paused
	if !already {
		g.paused = true
		g.pauseCh = make(chan struct{})
	}
	g.mu.Unlock()
	if already {
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.paused = false
			if g.pauseCh != nil {
				close(g.pauseCh)
				g.pauseCh = nil
			}
			g.mu.Unlock()
		})
	}
}

func (g *readerGate) cancelOverDeadline(now time.Time) int {
	g.mu.Lock()
	var toCancel []context.CancelCauseFunc
	for _, ar := range g.active {
		if !now.Before(ar.deadline) {
			toCancel = append(toCancel, ar.cancel)
		}
	}
	g.mu.Unlock()
	for _, c := range toCancel {
		c(context.DeadlineExceeded)
	}
	return len(toCancel)
}

func (g *readerGate) waitDrain(ctx context.Context, maxWait time.Duration) bool {
	if maxWait <= 0 {
		g.mu.Lock()
		empty := len(g.active) == 0
		g.mu.Unlock()
		return empty
	}
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()

	for {
		g.cancelOverDeadline(time.Now())
		g.mu.Lock()
		if len(g.active) == 0 {
			g.mu.Unlock()
			return true
		}
		if g.drainCh == nil {
			g.drainCh = make(chan struct{})
		}
		ch := g.drainCh
		g.mu.Unlock()

		select {
		case <-ch:
		case <-tick.C:
		case <-timer.C:
			g.cancelOverDeadline(time.Now())
			g.mu.Lock()
			empty := len(g.active) == 0
			g.mu.Unlock()
			return empty
		case <-ctx.Done():
			return false
		}
	}
}

func (g *readerGate) oldestAgeMs(now time.Time) int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	var oldest time.Time
	for _, ar := range g.active {
		if oldest.IsZero() || ar.startedAt.Before(oldest) {
			oldest = ar.startedAt
		}
	}
	if oldest.IsZero() {
		return 0
	}
	d := now.Sub(oldest)
	if d < 0 {
		return 0
	}
	return d.Milliseconds()
}

type checkpointState struct {
	mu                    sync.Mutex
	cfg                   CheckpointConfig
	diskFn                DiskStatFunc
	dirtySince            time.Time
	writeGen              uint64
	writesSinceCheckpoint int
	lastBurstDispatchAt   time.Time
	lastReaderPauseAt     time.Time
	walBusy               bool
	walLogFrames          int64
	walCheckpointedFrames int64
	lastCheckpointOK      bool
	lastCheckpointAt      time.Time
	readerPauseCount      int64

	runMu   sync.Mutex
	loopMu  sync.Mutex
	stopCh  chan struct{}
	doneCh  chan struct{}
	burstCh chan struct{}
	running bool
}

func newCheckpointState() *checkpointState {
	return &checkpointState{
		cfg:              DefaultCheckpointConfig(),
		diskFn:           defaultDiskStat,
		lastCheckpointOK: true,
		burstCh:          make(chan struct{}, 1),
	}
}

func defaultDiskStat(path string) (DiskStat, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return DiskStat{}, err
	}
	if st.Bsize <= 0 {
		return DiskStat{}, errors.New("invalid statfs block size")
	}
	free := int64(st.Bavail) * int64(st.Bsize)
	total := int64(st.Blocks) * int64(st.Bsize)
	if free < 0 {
		free = 0
	}
	if total < 0 {
		total = 0
	}
	return DiskStat{FreeBytes: free, TotalBytes: total}, nil
}

// SetCheckpointConfig updates checkpoint, reader-gap, and disk-guard thresholds.
func (s *Store) SetCheckpointConfig(cfg CheckpointConfig) {
	if cfg.Interval <= 0 {
		cfg.Interval = defaultCheckpointInterval
	}
	if cfg.BurstWriteThreshold <= 0 {
		cfg.BurstWriteThreshold = defaultBurstWriteThreshold
	}
	if cfg.BurstCooldown <= 0 {
		cfg.BurstCooldown = defaultBurstCooldown
	}
	if cfg.WALSoftLimitBytes <= 0 {
		cfg.WALSoftLimitBytes = defaultWALSoftLimitBytes
	}
	if cfg.WALHardLimitBytes <= 0 {
		cfg.WALHardLimitBytes = defaultWALHardLimitBytes
	}
	if cfg.WALSoftLimitBytes > cfg.WALHardLimitBytes {
		cfg.WALSoftLimitBytes = cfg.WALHardLimitBytes
	}
	if cfg.CheckpointLagLimit <= 0 {
		cfg.CheckpointLagLimit = defaultCheckpointLagLimit
	}
	if cfg.MaxReaderPause <= 0 || cfg.MaxReaderPause > defaultMaxReaderPause {
		cfg.MaxReaderPause = defaultMaxReaderPause
	}
	if cfg.ReaderPauseCooldown <= 0 {
		cfg.ReaderPauseCooldown = defaultReaderPauseCooldown
	}
	if cfg.MinFreeDiskPercent < 0 {
		cfg.MinFreeDiskPercent = defaultMinFreeDiskPercent
	}
	if cfg.MinFreeDiskBytes < 0 {
		cfg.MinFreeDiskBytes = defaultMinFreeDiskBytes
	}
	s.ckpt.mu.Lock()
	s.ckpt.cfg = cfg
	s.ckpt.mu.Unlock()
}

// SetDiskStatFunc injects a disk-space probe (for deterministic disposable tests).
// Passing nil restores syscall.Statfs.
func (s *Store) SetDiskStatFunc(fn DiskStatFunc) {
	s.ckpt.mu.Lock()
	if fn == nil {
		s.ckpt.diskFn = defaultDiskStat
	} else {
		s.ckpt.diskFn = fn
	}
	s.ckpt.mu.Unlock()
}

func (s *Store) checkpointConfig() (CheckpointConfig, DiskStatFunc) {
	s.ckpt.mu.Lock()
	defer s.ckpt.mu.Unlock()
	return s.ckpt.cfg, s.ckpt.diskFn
}

func (s *Store) noteWriteCommit() {
	if s.ckpt == nil {
		return
	}
	now := s.now().UTC()
	realNow := time.Now()
	s.ckpt.mu.Lock()
	if s.ckpt.dirtySince.IsZero() {
		s.ckpt.dirtySince = now
	}
	s.ckpt.writeGen++
	s.ckpt.writesSinceCheckpoint++
	trigger := false
	if s.ckpt.writesSinceCheckpoint >= s.ckpt.cfg.BurstWriteThreshold {
		cooldown := s.ckpt.cfg.BurstCooldown
		if cooldown <= 0 {
			cooldown = defaultBurstCooldown
		}
		if s.ckpt.lastBurstDispatchAt.IsZero() || realNow.Sub(s.ckpt.lastBurstDispatchAt) >= cooldown {
			s.ckpt.writesSinceCheckpoint = 0
			s.ckpt.lastBurstDispatchAt = realNow
			trigger = true
		}
	}
	burstCh := s.ckpt.burstCh
	s.ckpt.mu.Unlock()

	if trigger && burstCh != nil {
		select {
		case burstCh <- struct{}{}:
		default:
		}
	}
}

func (s *Store) checkpointLagDuration() time.Duration {
	if s.ckpt == nil {
		return 0
	}
	s.ckpt.mu.Lock()
	dirty := s.ckpt.dirtySince
	s.ckpt.mu.Unlock()
	if dirty.IsZero() {
		return 0
	}
	d := s.now().UTC().Sub(dirty)
	if d < 0 {
		return 0
	}
	return d
}

func fileSizeBytes(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}

// evaluateDiskAndWAL checks WAL file size and disk headroom against configured guards.
func (s *Store) evaluateDiskAndWAL() (walBytes int64, disk DiskStat, freePct float64, diskGuard bool, walHard bool) {
	cfg, diskFn := s.checkpointConfig()
	walBytes = fileSizeBytes(s.dbPath + "-wal")
	walHard = cfg.WALHardLimitBytes > 0 && walBytes >= cfg.WALHardLimitBytes

	dir := filepath.Dir(s.dbPath)
	st, err := diskFn(dir)
	if err != nil || st.TotalBytes <= 0 {
		return walBytes, DiskStat{}, 0, true, walHard
	}
	disk = st
	freePct = (float64(st.FreeBytes) * 100.0) / float64(st.TotalBytes)
	if freePct < 0 {
		freePct = 0
	}
	diskGuard = (cfg.MinFreeDiskBytes > 0 && st.FreeBytes < cfg.MinFreeDiskBytes) ||
		(cfg.MinFreeDiskPercent > 0 && freePct < cfg.MinFreeDiskPercent)
	return walBytes, disk, freePct, diskGuard, walHard
}

// checkIngestAllowed enforces the WAL hard cap, disk reserve guard, and
// retention lag alarm before admitting new ingest batches.
// It never deletes logs early; callers must receive HTTP 503 storage_unavailable.
func (s *Store) checkIngestAllowed() error {
	if s.ckpt != nil {
		_, _, _, diskGuard, walHard := s.evaluateDiskAndWAL()
		if diskGuard || walHard {
			return ErrDiskGuard
		}
	}
	if s.RetentionAlarmActive() {
		return ErrStoragePressure
	}
	return nil
}

// CheckpointOnce runs one serialized WAL checkpoint. Under normal load it uses
// PASSIVE mode. When WAL >= WALSoftLimitBytes (default 64 MiB) or checkpoint
// lag >= CheckpointLagLimit (default 30s), it briefly pauses new reader
// admission (<=1s), cancels over-deadline readers, and attempts a coordinated
// TRUNCATE (if readers drained) or PASSIVE checkpoint.
// Never deletes -wal or -shm sidecars; busy/incomplete checkpoints set
// last_checkpoint_ok=false and are never reported as success.
func (s *Store) CheckpointOnce(ctx context.Context) (CheckpointResult, error) {
	s.ckpt.runMu.Lock()
	defer s.ckpt.runMu.Unlock()

	start := time.Now()
	cfg, _ := s.checkpointConfig()
	walBefore := fileSizeBytes(s.dbPath + "-wal")
	lag := s.checkpointLagDuration()
	pressure := (cfg.WALSoftLimitBytes > 0 && walBefore >= cfg.WALSoftLimitBytes) ||
		(cfg.CheckpointLagLimit > 0 && lag >= cfg.CheckpointLagLimit)

	res := CheckpointResult{
		Mode:              "PASSIVE",
		WALBytesBefore:    walBefore,
		PressureTriggered: pressure,
	}

	var busy int
	var logFrames, checkpointedFrames int64
	var ckptErr error
	var genBefore uint64

	realNow := time.Now()
	s.ckpt.mu.Lock()
	genBefore = s.ckpt.writeGen
	pauseCooldown := cfg.ReaderPauseCooldown
	if pauseCooldown <= 0 {
		pauseCooldown = defaultReaderPauseCooldown
	}
	canPause := pressure && (s.ckpt.lastReaderPauseAt.IsZero() || realNow.Sub(s.ckpt.lastReaderPauseAt) >= pauseCooldown)
	if canPause {
		s.ckpt.readerPauseCount++
	}
	s.ckpt.mu.Unlock()

	if canPause {
		maxPause := cfg.MaxReaderPause
		if maxPause <= 0 || maxPause > defaultMaxReaderPause {
			maxPause = defaultMaxReaderPause
		}
		res.ReaderPaused = true
		pauseStart := time.Now()

		func() {
			unpause := s.readers.pause()
			defer func() {
				unpause()
				doneAt := time.Now()
				res.ReaderPauseMs = doneAt.Sub(pauseStart).Milliseconds()
				s.ckpt.mu.Lock()
				s.ckpt.lastReaderPauseAt = doneAt
				s.ckpt.mu.Unlock()
			}()

			drainWait := maxPause / 2
			if drainWait > 400*time.Millisecond {
				drainWait = 400 * time.Millisecond
			}
			drained := s.readers.waitDrain(ctx, drainWait)
			mode := "PASSIVE"
			if drained {
				mode = "TRUNCATE"
			}
			res.Mode = mode

			s.ckpt.mu.Lock()
			genBefore = s.ckpt.writeGen
			s.ckpt.mu.Unlock()

			pauseDeadline := pauseStart.Add(maxPause)
			rem := time.Until(pauseDeadline)
			if rem > 0 {
				ckptCtx, cancel := context.WithTimeout(ctx, rem)
				busy, logFrames, checkpointedFrames, ckptErr = s.execCheckpoint(ckptCtx, mode)
				cancel()
			} else {
				ckptErr = context.DeadlineExceeded
			}
		}()
	} else if pressure && s.readers.activeCount() == 0 {
		res.Mode = "TRUNCATE"
		busy, logFrames, checkpointedFrames, ckptErr = s.execCheckpoint(ctx, "TRUNCATE")
	} else {
		busy, logFrames, checkpointedFrames, ckptErr = s.execCheckpoint(ctx, "PASSIVE")
	}

	res.Duration = time.Since(start)
	res.WALBytesAfter = fileSizeBytes(s.dbPath + "-wal")
	res.Busy = busy != 0
	res.LogFrames = logFrames
	res.CheckpointedFrames = checkpointedFrames

	now := s.now().UTC()
	if ckptErr != nil {
		res.OK = false
		s.ckpt.mu.Lock()
		s.ckpt.lastCheckpointOK = false
		if isBusy(ckptErr) {
			s.ckpt.walBusy = true
			res.Busy = true
		}
		if s.ckpt.dirtySince.IsZero() && res.WALBytesAfter > 0 {
			s.ckpt.dirtySince = now
		}
		s.ckpt.mu.Unlock()
		return res, ckptErr
	}

	ok := busy == 0 && logFrames >= 0 && checkpointedFrames >= 0 && (logFrames == 0 || checkpointedFrames >= logFrames)
	res.OK = ok

	s.ckpt.mu.Lock()
	s.ckpt.walBusy = busy != 0
	s.ckpt.walLogFrames = logFrames
	s.ckpt.walCheckpointedFrames = checkpointedFrames
	s.ckpt.lastCheckpointOK = ok
	if ok {
		s.ckpt.lastCheckpointAt = now
		if s.ckpt.writeGen == genBefore {
			s.ckpt.dirtySince = time.Time{}
			s.ckpt.writesSinceCheckpoint = 0
		} else {
			s.ckpt.dirtySince = now
		}
	} else if s.ckpt.dirtySince.IsZero() && (logFrames > checkpointedFrames || res.WALBytesAfter > 0) {
		s.ckpt.dirtySince = now
	}
	s.ckpt.mu.Unlock()

	if ok {
		_ = enforceSidecarPerms(s.dbPath)
	}
	return res, nil
}

func (s *Store) execCheckpoint(ctx context.Context, mode string) (busy int, logFrames, checkpointedFrames int64, err error) {
	stmt := "PRAGMA wal_checkpoint(PASSIVE)"
	if mode == "TRUNCATE" {
		stmt = "PRAGMA wal_checkpoint(TRUNCATE)"
	}
	err = s.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		return s.writer.QueryRowContext(ctx, stmt).Scan(&busy, &logFrames, &checkpointedFrames)
	})
	return busy, logFrames, checkpointedFrames, err
}

// StartCheckpointLoop launches the background checkpoint manager (5s while active
// and after write bursts). Stop it via StopCheckpointLoop or Store.Close.
func (s *Store) StartCheckpointLoop(interval time.Duration) {
	if interval > 0 {
		cfg, _ := s.checkpointConfig()
		cfg.Interval = interval
		s.SetCheckpointConfig(cfg)
	}
	s.ckpt.loopMu.Lock()
	defer s.ckpt.loopMu.Unlock()
	if s.ckpt.running {
		return
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	s.ckpt.stopCh = stopCh
	s.ckpt.doneCh = doneCh
	s.ckpt.running = true
	go s.checkpointLoop(stopCh, doneCh)
}

// StopCheckpointLoop stops the background checkpoint worker and waits for exit.
func (s *Store) StopCheckpointLoop() {
	s.ckpt.loopMu.Lock()
	if !s.ckpt.running {
		s.ckpt.loopMu.Unlock()
		return
	}
	stopCh := s.ckpt.stopCh
	doneCh := s.ckpt.doneCh
	s.ckpt.running = false
	s.ckpt.loopMu.Unlock()

	close(stopCh)
	<-doneCh
}

func (s *Store) checkpointLoop(stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	for {
		cfg, _ := s.checkpointConfig()
		timer := time.NewTimer(cfg.Interval)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-s.ckpt.burstCh:
			timer.Stop()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, _ = s.CheckpointOnce(ctx)
			cancel()
		case <-timer.C:
			if s.checkpointNeeded() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_, _ = s.CheckpointOnce(ctx)
				cancel()
			}
		}
	}
}

func (s *Store) checkpointNeeded() bool {
	s.ckpt.mu.Lock()
	active := !s.ckpt.dirtySince.IsZero() || s.ckpt.writesSinceCheckpoint > 0 || !s.ckpt.lastCheckpointOK
	s.ckpt.mu.Unlock()
	if active {
		return true
	}
	return fileSizeBytes(s.dbPath+"-wal") > 0
}

// StartBackgroundMaintenance starts both the bounded retention loop and
// the background checkpoint loop using configured intervals.
func (s *Store) StartBackgroundMaintenance() {
	s.StartRetentionLoop(0)
	s.StartCheckpointLoop(0)
}

// StopBackgroundMaintenance stops all background maintenance workers cleanly.
func (s *Store) StopBackgroundMaintenance() {
	if s.retention != nil {
		s.StopRetentionLoop()
	}
	if s.ckpt != nil {
		s.StopCheckpointLoop()
	}
}
