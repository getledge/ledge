package sqlite

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scott/ledge/internal/model"
)

func mustCommitBatchN(t *testing.T, s *Store, scope model.Scope, batchID string, n int, msgPrefix string, at time.Time) {
	t.Helper()
	events := make([]model.Event, n)
	ts := at.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	for i := 0; i < n; i++ {
		events[i] = model.Event{
			EventID:        fmt.Sprintf("20000000-%04x-4000-8000-%012x", i&0xffff, at.UnixMicro()&0xffffffffffff+int64(i)),
			EventTime:      ts,
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        fmt.Sprintf("%s item-%d payload-%s", msgPrefix, i, strings.Repeat("x", 128)),
			Attributes:     json.RawMessage(`{"component":"demo-api","idx":` + fmt.Sprintf("%d", i) + `}`),
		}
	}
	raw, err := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: batchID,
		Events:  events,
	})
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	b, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatalf("validate batch: %v", err)
	}
	if _, err := s.CommitNative(context.Background(), scope, b, len(raw)); err != nil {
		t.Fatalf("commit batch %s: %v", batchID, err)
	}
}

func testBackupKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	return k
}

func TestRetention7DayCutoffWatermarkAnd48hReceipts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()
	// Ensure disk guard won't interfere on CI hosts with tight disks.
	s.SetDiskStatFunc(func(string) (DiskStat, error) {
		return DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	ctx := context.Background()
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return t0 })

	// Commit 1,250 events across 7 batches (200*6 + 50) at t0.
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	for i := 0; i < 6; i++ {
		mustCommitBatchN(t, s, scope, fmt.Sprintf("30000000-0000-4000-8000-%012x", i+1), 200, "oldbatch", t0)
	}
	mustCommitBatchN(t, s, scope, "30000000-0000-4000-8000-000000000007", 50, "oldbatch", t0)

	// Commit 25 newer events at t0 + 5d.
	t5 := t0.Add(5 * 24 * time.Hour)
	s.SetClock(func() time.Time { return t5 })
	mustCommitBatchN(t, s, scope, "30000000-0000-4000-8000-000000000008", 25, "freshbatch", t5)

	wmBefore, err := s.Watermark(ctx)
	if err != nil || wmBefore != 1275 {
		t.Fatalf("watermark before retention: got %d err=%v want 1275", wmBefore, err)
	}

	// Verify EXPLAIN QUERY PLAN for retention selection uses idx_logs_retention.
	var planLines []string
	if err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		rows, err := conn.QueryContext(ctx,
			`EXPLAIN QUERY PLAN SELECT ingest_id FROM logs INDEXED BY `+IndexLogsRetention+` WHERE received_at < ? ORDER BY received_at ASC, ingest_id ASC LIMIT 1000`,
			retentionCutoff(t0.Add(8*24*time.Hour)),
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				return err
			}
			planLines = append(planLines, detail)
		}
		return rows.Err()
	}); err != nil {
		t.Fatalf("explain retention: %v", err)
	}
	if !strings.Contains(strings.Join(planLines, " "), IndexLogsRetention) {
		t.Fatalf("retention query plan did not use %s: %v", IndexLogsRetention, planLines)
	}

	// At t0 + 47h59m: no receipts or logs should be deleted (keep >=48h receipts!).
	s.SetClock(func() time.Time { return t0.Add(47*time.Hour + 59*time.Minute) })
	res, err := s.RetainOnce(ctx)
	if err != nil {
		t.Fatalf("retain 47h59m: %v", err)
	}
	if res.DeletedLogs != 0 || res.DeletedReceipts != 0 {
		t.Fatalf("47h59m deleted logs=%d receipts=%d want 0/0", res.DeletedLogs, res.DeletedReceipts)
	}

	// At t0 + 48h01m: the 7 t0 receipts expire and are deleted; the t5 receipt stays!
	s.SetClock(func() time.Time { return t0.Add(48*time.Hour + time.Minute) })
	res, err = s.RetainOnce(ctx)
	if err != nil {
		t.Fatalf("retain 48h01m: %v", err)
	}
	if res.DeletedLogs != 0 || res.DeletedReceipts != 7 {
		t.Fatalf("48h01m deleted logs=%d receipts=%d want 0/7", res.DeletedLogs, res.DeletedReceipts)
	}
	var remReceipts int
	if err := s.writer.QueryRowContext(ctx, `SELECT COUNT(*) FROM receipts`).Scan(&remReceipts); err != nil || remReceipts != 1 {
		t.Fatalf("remaining receipts: got %d err=%v want 1", remReceipts, err)
	}

	// Advance clock to t0 + 7d + 15m (expired by 15m > 10m lag alarm threshold).
	tExp := t0.Add(7*24*time.Hour + 15*time.Minute)
	s.SetClock(func() time.Time { return tExp })

	// Immediate query cutoff: search must already exclude t0 logs even before RetainOnce deletes them.
	recs, err := s.Search(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, model.Query{
		Sources:     []string{"src_demo_api"},
		From:        t0.Add(-time.Hour).Format(time.RFC3339),
		To:          t0.Add(time.Hour).Format(time.RFC3339),
		MinSeverity: 1,
		Terms:       []string{"oldbatch"},
		Limit:       200,
	})
	if err != nil {
		t.Fatalf("search expired before cleanup: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("search returned %d expired rows before cleanup, want 0", len(recs))
	}

	// First RetainOnce must delete <= 1,000 rows, leaving 250 expired rows with lag >= 900s and alarm active.
	// Receipt #8 (from t5 = t0+5d) also reached its 48h replay_until at t0+7d and is cleaned up here.
	res, err = s.RetainOnce(ctx)
	if err != nil {
		t.Fatalf("retain chunk 1: %v", err)
	}
	if res.DeletedLogs != 1000 || res.DeletedReceipts != 1 || !res.HasMoreLogs || res.LagSeconds < 900 || !res.AlarmActive {
		t.Fatalf("chunk 1 unexpected: %+v", res)
	}

	// While retention lag alarm is active, ingest must throttle with ErrStoragePressure.
	rawThrottle, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "30000000-0000-4000-8000-000000000099",
		Events: []model.Event{{
			EventID:        "30000000-0000-4000-8000-000000000099",
			EventTime:      tExp.Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "throttled",
			Attributes:     json.RawMessage(`{}`),
		}},
	})
	bThrottle, _ := model.ValidateNative(rawThrottle)
	if _, err := s.CommitNative(ctx, scope, bThrottle, len(rawThrottle)); !errors.Is(err, ErrStoragePressure) {
		t.Fatalf("ingest under retention alarm: got %v want ErrStoragePressure", err)
	}

	// Second RetainOnce drains the remaining 250 expired rows and clears the alarm.
	res, err = s.RetainOnce(ctx)
	if err != nil {
		t.Fatalf("retain chunk 2: %v", err)
	}
	if res.DeletedLogs != 250 || res.HasMoreLogs || res.LagSeconds != 0 || res.AlarmActive {
		t.Fatalf("chunk 2 unexpected: %+v", res)
	}

	// Verify FTS integrity after transactional deletes.
	integ, err := s.VerifyFTSIntegrity(ctx)
	if err != nil || !integ.IntegrityOK || !integ.ForeignKeysOK || !integ.FTSOK {
		t.Fatalf("integrity after partial delete: %+v err=%v", integ, err)
	}

	// Advance clock to t0 + 20d so EVERY remaining log row is deleted.
	tEmpty := t0.Add(20 * 24 * time.Hour)
	s.SetClock(func() time.Time { return tEmpty })
	res, err = s.RetainOnce(ctx)
	if err != nil {
		t.Fatalf("retain all: %v", err)
	}
	if res.DeletedLogs != 25 || res.DeletedReceipts != 0 || res.LagSeconds != 0 || res.AlarmActive {
		t.Fatalf("retain all unexpected: %+v", res)
	}
	var logCount int
	if err := s.writer.QueryRowContext(ctx, `SELECT COUNT(*) FROM logs`).Scan(&logCount); err != nil || logCount != 0 {
		t.Fatalf("logs count after full retention: %d err=%v want 0", logCount, err)
	}

	// Watermark and receipt_hi must NEVER reset even when 0 rows remain!
	wmAfter, err := s.Watermark(ctx)
	if err != nil || wmAfter != wmBefore {
		t.Fatalf("watermark reset! got %d want %d err=%v", wmAfter, wmBefore, err)
	}
	var receiptHi int64
	if err := s.writer.QueryRowContext(ctx, `SELECT CAST(value AS INTEGER) FROM metadata WHERE key='receipt_hi'`).Scan(&receiptHi); err != nil {
		t.Fatalf("read receipt_hi: %v", err)
	}
	if receiptHi < t5.UnixMicro() {
		t.Fatalf("receipt_hi regressed: got %d want >= %d", receiptHi, t5.UnixMicro())
	}

	// Verify FTS integrity on empty table, then ingest a fresh batch and verify ingest_id > wmBefore.
	if _, err := s.VerifyFTSIntegrity(ctx); err != nil {
		t.Fatalf("integrity on empty table: %v", err)
	}
	mustCommitBatchN(t, s, scope, "30000000-0000-4000-8000-000000000100", 1, "afterempty", tEmpty)
	wmNew, err := s.Watermark(ctx)
	if err != nil || wmNew <= wmBefore {
		t.Fatalf("new watermark after empty retention: got %d want > %d", wmNew, wmBefore)
	}
}

func TestRetentionBackgroundLoopStartStop(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetDiskStatFunc(func(string) (DiskStat, error) {
		return DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return t0 })
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	mustCommitBatchN(t, s, scope, "31000000-0000-4000-8000-000000000001", 50, "bgret", t0)

	s.SetClock(func() time.Time { return t0.Add(8 * 24 * time.Hour) })
	cfg := DefaultRetentionConfig()
	cfg.Interval = 20 * time.Millisecond
	cfg.ChunkSize = 20
	cfg.YieldInterval = 5 * time.Millisecond
	s.SetRetentionConfig(cfg)
	s.StartRetentionLoop(20 * time.Millisecond)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		if err := s.writer.QueryRow(`SELECT COUNT(*) FROM logs`).Scan(&n); err == nil && n == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.StopRetentionLoop()

	var n int
	if err := s.writer.QueryRow(`SELECT COUNT(*) FROM logs`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("background retention did not drain logs: count=%d err=%v", n, err)
	}
}

func TestIncrementalVacuumAndFTSMaintenance(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetDiskStatFunc(func(string) (DiskStat, error) {
		return DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	ctx := context.Background()
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return t0 })
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}

	// Insert enough rows to allocate dozens of pages.
	for i := 0; i < 6; i++ {
		mustCommitBatchN(t, s, scope, fmt.Sprintf("32000000-0000-4000-8000-%012x", i+1), 200, "vacuumbatch", t0)
	}
	// Expire and delete all 1,200 rows.
	s.SetClock(func() time.Time { return t0.Add(8 * 24 * time.Hour) })
	for i := 0; i < 3; i++ {
		if _, err := s.RetainOnce(ctx); err != nil {
			t.Fatalf("retain %d: %v", i, err)
		}
	}

	// Pass >256 to prove clamping to <=256 pages.
	vres, err := s.IncrementalVacuumStep(ctx, 999)
	if err != nil {
		t.Fatalf("incremental vacuum: %v", err)
	}
	if vres.RequestedPages != 256 {
		t.Fatalf("expected requested pages clamped to 256, got %d", vres.RequestedPages)
	}
	if vres.FreelistBefore < 50 || vres.ReclaimedPages < 50 || vres.FreelistAfter >= vres.FreelistBefore || vres.PagesAfter >= vres.PagesBefore {
		t.Fatalf("expected substantial freelist & page reclaim, got %+v", vres)
	}
	t.Logf("incremental_vacuum: before_freelist=%d after_freelist=%d before_pages=%d after_pages=%d reclaimed=%d dur=%s",
		vres.FreelistBefore, vres.FreelistAfter, vres.PagesBefore, vres.PagesAfter, vres.ReclaimedPages, vres.Duration)

	// Bounded FTS merge + integrity check.
	mres, err := s.FTSOptimizeStep(ctx)
	if err != nil {
		t.Fatalf("fts optimize: %v", err)
	}
	if mres.PagesBudget != 64 {
		t.Fatalf("expected FTS merge budget 64, got %d", mres.PagesBudget)
	}
	integ, err := s.VerifyFTSIntegrity(ctx)
	if err != nil || !integ.IntegrityOK || !integ.ForeignKeysOK || !integ.FTSOK {
		t.Fatalf("integrity check failed: %+v err=%v", integ, err)
	}
}

func TestCheckpointPassivePressureAndReaderStarvation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "ledge.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetDiskStatFunc(func(string) (DiskStat, error) {
		return DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	ctx := context.Background()
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return t0 })
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}

	// Commit writes so WAL grows.
	for i := 0; i < 4; i++ {
		mustCommitBatchN(t, s, scope, fmt.Sprintf("33000000-0000-4000-8000-%012x", i+1), 50, "ckptmsg", t0)
	}

	// Open an external read-only snapshot transaction to simulate a starving reader.
	roU := url.URL{Scheme: "file", Path: dbPath}
	roQ := roU.Query()
	roQ.Set("mode", "ro")
	roQ.Set("_query_only", "on")
	roU.RawQuery = roQ.Encode()
	blockerDB, err := sql.Open("sqlite3", roU.String())
	if err != nil {
		t.Fatal(err)
	}
	defer blockerDB.Close()
	blockerTx, err := blockerDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	var cnt int
	if err := blockerTx.QueryRowContext(ctx, `SELECT COUNT(*) FROM logs`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}

	// Write more frames AFTER the blocker snapshot started so checkpoint cannot advance past them.
	for i := 4; i < 8; i++ {
		mustCommitBatchN(t, s, scope, fmt.Sprintf("33000000-0000-4000-8000-%012x", i+1), 50, "ckptblocked", t0)
	}

	// Advance clock by 35s (>30s lag threshold) to trigger pressure & reader-gap pause.
	s.SetClock(func() time.Time { return t0.Add(35 * time.Second) })
	cpCfg := DefaultCheckpointConfig()
	cpCfg.MaxReaderPause = 300 * time.Millisecond
	s.SetCheckpointConfig(cpCfg)

	res, err := s.CheckpointOnce(ctx)
	if err != nil {
		t.Fatalf("checkpoint under blocker returned unexpected hard err: %v", err)
	}
	if !res.PressureTriggered || !res.ReaderPaused {
		t.Fatalf("expected pressure+reader pause, got %+v", res)
	}
	if res.ReaderPauseMs > 1000 {
		t.Fatalf("reader pause exceeded 1s bound: %dms", res.ReaderPauseMs)
	}
	if res.OK {
		t.Fatalf("busy/blocked checkpoint must NOT report OK=true: %+v", res)
	}

	// Verify Diagnostics exposes last_checkpoint_ok=false and WAL sidecar was NOT deleted.
	diag, err := s.Diagnostics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if diag.LastCheckpointOK {
		t.Fatalf("diagnostics reported last_checkpoint_ok=true despite blocked checkpoint")
	}
	if diag.ReaderPauseCount < 1 || diag.CheckpointLagSeconds < 30 {
		t.Fatalf("diagnostics missing pressure metrics: %+v", diag)
	}
	if _, err := os.Stat(dbPath + "-wal"); err != nil {
		t.Fatalf("WAL sidecar must never be manually deleted: %v", err)
	}

	// Release blocker and run coordinated checkpoint again -> TRUNCATE succeeds cleanly!
	if err := blockerTx.Rollback(); err != nil {
		t.Fatal(err)
	}
	res2, err := s.CheckpointOnce(ctx)
	if err != nil {
		t.Fatalf("checkpoint after blocker released: %v", err)
	}
	if !res2.OK || res2.Busy || res2.Mode != "TRUNCATE" || res2.WALBytesAfter != 0 {
		t.Fatalf("expected clean TRUNCATE recovery, got %+v", res2)
	}
	diag2, err := s.Diagnostics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !diag2.LastCheckpointOK || diag2.CheckpointLagSeconds != 0 {
		t.Fatalf("diagnostics did not clear after clean checkpoint: %+v", diag2)
	}

	// Mixed concurrent readers + writer + background checkpoint loop under -race.
	cpCfg.Interval = 50 * time.Millisecond
	cpCfg.BurstWriteThreshold = 2
	s.SetCheckpointConfig(cpCfg)
	s.StartCheckpointLoop(50 * time.Millisecond)

	var wg sync.WaitGroup
	var errCount atomic.Int32
	for w := 0; w < 2; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 6; i++ {
				bID := fmt.Sprintf("34000000-%04x-4000-8000-%012x", id, i+1)
				evTime := t0.Add(35 * time.Second)
				raw, _ := json.Marshal(model.Batch{
					Version: model.NativeVersion,
					BatchID: bID,
					Events: []model.Event{{
						EventID:        bID,
						EventTime:      evTime.Format(time.RFC3339Nano),
						SeverityNumber: 9,
						SeverityText:   "INFO",
						Message:        "mixed workload event",
						Attributes:     json.RawMessage(`{"k":"v"}`),
					}},
				})
				b, err := model.ValidateNative(raw)
				if err != nil {
					errCount.Add(1)
					return
				}
				if _, err := s.CommitNative(ctx, scope, b, len(raw)); err != nil {
					errCount.Add(1)
					return
				}
			}
		}(w)
	}
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := model.Query{
				Sources:     []string{"src_demo_api"},
				From:        t0.Add(-time.Hour).Format(time.RFC3339),
				To:          t0.Add(2 * time.Hour).Format(time.RFC3339),
				MinSeverity: 1,
				Limit:       20,
			}
			for i := 0; i < 10; i++ {
				if _, err := s.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, q); err != nil {
					errCount.Add(1)
					return
				}
			}
		}()
	}
	wg.Wait()
	s.StopCheckpointLoop()
	if errCount.Load() != 0 {
		t.Fatalf("mixed reader/writer/checkpoint errors: %d", errCount.Load())
	}
}

func TestDiskGuardAndWALHardCapStopIngestWithoutEarlyDelete(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "ledge.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	ctx := context.Background()
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return t0 })
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}

	// Healthy disk: commit baseline batch.
	var freeBytes, totalBytes atomic.Int64
	freeBytes.Store(50 << 30)
	totalBytes.Store(100 << 30)
	s.SetDiskStatFunc(func(string) (DiskStat, error) {
		return DiskStat{FreeBytes: freeBytes.Load(), TotalBytes: totalBytes.Load()}, nil
	})
	mustCommitBatchN(t, s, scope, "35000000-0000-4000-8000-000000000001", 20, "guardbase", t0)

	makeOne := func(id string) (model.Batch, int) {
		raw, _ := json.Marshal(model.Batch{
			Version: model.NativeVersion,
			BatchID: id,
			Events: []model.Event{{
				EventID:        id,
				EventTime:      t0.Format(time.RFC3339Nano),
				SeverityNumber: 9,
				SeverityText:   "INFO",
				Message:        "guard check",
				Attributes:     json.RawMessage(`{}`),
			}},
		})
		b, _ := model.ValidateNative(raw)
		return b, len(raw)
	}

	// Case 1: <20% free (15% free, even though > 100MiB).
	freeBytes.Store(15 << 30)
	totalBytes.Store(100 << 30)
	b1, n1 := makeOne("35000000-0000-4000-8000-000000000002")
	if _, err := s.CommitNative(ctx, scope, b1, n1); !errors.Is(err, ErrDiskGuard) {
		t.Fatalf("<20%% disk free: got %v want ErrDiskGuard", err)
	}

	// Case 2: >=20% free (50% free) BUT < configured byte reserve (50MiB < 100MiB).
	freeBytes.Store(50 << 20)
	totalBytes.Store(100 << 20)
	if _, err := s.CommitNative(ctx, scope, b1, n1); !errors.Is(err, ErrDiskGuard) {
		t.Fatalf("<byte reserve: got %v want ErrDiskGuard", err)
	}

	// Verify existing logs were NEVER silently deleted early and queries still succeed.
	recs, err := s.Search(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, model.Query{
		Sources:     []string{"src_demo_api"},
		From:        t0.Add(-time.Hour).Format(time.RFC3339),
		To:          t0.Add(time.Hour).Format(time.RFC3339),
		MinSeverity: 1,
		Limit:       50,
	})
	if err != nil || len(recs) != 20 {
		t.Fatalf("search under disk guard: got %d err=%v want 20", len(recs), err)
	}
	diag, err := s.Diagnostics(ctx)
	if err != nil || !diag.DiskGuardActive {
		t.Fatalf("expected disk_guard_active=true in diagnostics: %+v err=%v", diag, err)
	}

	// Recover disk -> ingest succeeds again.
	freeBytes.Store(50 << 30)
	totalBytes.Store(100 << 30)
	if _, err := s.CommitNative(ctx, scope, b1, n1); err != nil {
		t.Fatalf("ingest after disk recovery: %v", err)
	}

	// Case 3: WAL hard cap stops ingest with ErrDiskGuard until checkpoint reclaims WAL.
	cpCfg := DefaultCheckpointConfig()
	cpCfg.WALSoftLimitBytes = 8 << 10
	cpCfg.WALHardLimitBytes = 32 << 10
	s.SetCheckpointConfig(cpCfg)

	// Hold a read transaction so WAL accumulates beyond 32 KiB.
	roU := url.URL{Scheme: "file", Path: dbPath}
	roQ := roU.Query()
	roQ.Set("mode", "ro")
	roQ.Set("_query_only", "on")
	roU.RawQuery = roQ.Encode()
	blockerDB, err := sql.Open("sqlite3", roU.String())
	if err != nil {
		t.Fatal(err)
	}
	defer blockerDB.Close()
	blockerTx, err := blockerDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	var dummy int
	_ = blockerTx.QueryRowContext(ctx, `SELECT COUNT(*) FROM logs`).Scan(&dummy)

	var hitWALGuard bool
	for i := 0; i < 20; i++ {
		bID := fmt.Sprintf("36000000-0000-4000-8000-%012x", i+1)
		events := make([]model.Event, 50)
		for j := range events {
			events[j] = model.Event{
				EventID:        fmt.Sprintf("36000000-%04x-4000-8000-%012x", i, j+1),
				EventTime:      t0.Format(time.RFC3339Nano),
				SeverityNumber: 9,
				SeverityText:   "INFO",
				Message:        strings.Repeat("walgrowth", 40),
				Attributes:     json.RawMessage(`{}`),
			}
		}
		raw, _ := json.Marshal(model.Batch{Version: model.NativeVersion, BatchID: bID, Events: events})
		b, _ := model.ValidateNative(raw)
		if _, err := s.CommitNative(ctx, scope, b, len(raw)); errors.Is(err, ErrDiskGuard) {
			hitWALGuard = true
			break
		} else if err != nil {
			t.Fatalf("unexpected commit err: %v", err)
		}
	}
	if !hitWALGuard {
		t.Fatalf("expected WAL hard cap to return ErrDiskGuard")
	}
	diagWAL, err := s.Diagnostics(ctx)
	if err != nil || !diagWAL.WALHardCapActive {
		t.Fatalf("expected wal_hard_cap_active=true: %+v err=%v", diagWAL, err)
	}

	// Release blocker, checkpoint TRUNCATE -> WAL shrinks -> ingest recovers!
	_ = blockerTx.Rollback()
	if res, err := s.CheckpointOnce(ctx); err != nil || !res.OK {
		t.Fatalf("recovery checkpoint: %+v err=%v", res, err)
	}
	bRec, nRec := makeOne("36000000-0000-4000-8000-ffffffffffff")
	if _, err := s.CommitNative(ctx, scope, bRec, nRec); err != nil {
		t.Fatalf("ingest after WAL recovery failed: %v", err)
	}
}

func TestOnlineBackupConcurrentWritesAndRestoreIsolation(t *testing.T) {
	baseDir := t.TempDir()
	stateDir := filepath.Join(baseDir, "state")
	backupDir := filepath.Join(baseDir, "backups")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}

	s, err := Open(filepath.Join(stateDir, "ledge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetDiskStatFunc(func(string) (DiskStat, error) {
		return DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	ctx := context.Background()
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return t0 })
	s.SetAuthClock(func() time.Time { return t0 })

	// Populate membership, source, and logs so every sentinel is non-zero.
	if err := s.UpsertMembership(ctx, Membership{
		Issuer:      "https://idp.example.invalid",
		Subject:     "op-demo-1",
		WorkspaceID: "ws_demo_a",
		Role:        RoleOperator,
		Active:      true,
	}); err != nil {
		t.Fatalf("upsert membership: %v", err)
	}
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	for i := 0; i < 4; i++ {
		mustCommitBatchN(t, s, scope, fmt.Sprintf("37000000-0000-4000-8000-%012x", i+1), 50, "backupseed", t0)
	}

	// Issue a valid signed cursor BEFORE backup; restore must invalidate it by rotating cursor_epoch!
	qCursor := model.Query{
		Sources:     []string{"src_demo_api"},
		From:        t0.Add(-time.Hour).Format(time.RFC3339),
		To:          t0.Add(time.Hour).Format(time.RFC3339),
		MinSeverity: 1,
		Limit:       10,
	}
	firstPage, err := s.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, qCursor)
	if err != nil || firstPage.Next == "" {
		t.Fatalf("expected non-empty cursor before backup: len=%d next=%q err=%v", len(firstPage.Rows), firstPage.Next, err)
	}

	key := testBackupKey(t)

	// Start concurrent writers during OnlineBackup + test max-1 concurrent backup guard.
	stopWrites := make(chan struct{})
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for i := 0; i < 15; i++ {
			select {
			case <-stopWrites:
				return
			default:
			}
			bID := fmt.Sprintf("38000000-0000-4000-8000-%012x", i+1)
			raw, _ := json.Marshal(model.Batch{
				Version: model.NativeVersion,
				BatchID: bID,
				Events: []model.Event{{
					EventID:        bID,
					EventTime:      t0.Add(time.Duration(i) * time.Millisecond).Format(time.RFC3339Nano),
					SeverityNumber: 9,
					SeverityText:   "INFO",
					Message:        "concurrent write during backup",
					Attributes:     json.RawMessage(`{"live":true}`),
				}},
			})
			b, err := model.ValidateNative(raw)
			if err == nil {
				_, _ = s.CommitNative(ctx, scope, b, len(raw))
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	var backupErr2 atomic.Value
	backupDone := make(chan struct{})
	go func() {
		defer close(backupDone)
		time.Sleep(3 * time.Millisecond)
		if _, err := s.OnlineBackup(ctx, BackupConfig{
			DestDir:      backupDir,
			Key:          key,
			PagesPerStep: 4,
			StepSleep:    2 * time.Millisecond,
			Timeout:      30 * time.Second,
		}); err != nil {
			backupErr2.Store(err)
		}
	}()

	man, err := s.OnlineBackup(ctx, BackupConfig{
		DestDir:      backupDir,
		Key:          key,
		PagesPerStep: 4,
		StepSleep:    2 * time.Millisecond,
		Timeout:      30 * time.Second,
		BackupName:   "verified-snap-1",
	})
	close(stopWrites)
	writerWG.Wait()
	<-backupDone

	if err != nil {
		t.Fatalf("online backup under concurrent writes failed: %v", err)
	}
	if !man.Encrypted || man.Cipher != backupCipherName || man.SchemaVersion != 1 {
		t.Fatalf("unexpected manifest metadata: %+v", man)
	}
	if man.Sentinels.Logs < 200 || man.Sentinels.Receipts < 4 || man.Sentinels.Watermark < 200 || man.Sentinels.Sources < 2 || man.Sentinels.Memberships != 1 {
		t.Fatalf("unexpected sentinels: %+v", man.Sentinels)
	}
	if got2, ok := backupErr2.Load().(error); ok && got2 != nil && !errors.Is(got2, ErrBackupInProgress) {
		t.Fatalf("second concurrent backup returned unexpected error: %v", got2)
	}

	snapPath := filepath.Join(backupDir, man.SnapshotFile)
	manPath := filepath.Join(backupDir, man.ManifestFile)
	for _, p := range []string{snapPath, manPath} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat published file %s: %v", p, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 perms on %s, got %o", p, fi.Mode().Perm())
		}
	}
	origSnapBytes, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	origManBytes, err := os.ReadFile(manPath)
	if err != nil {
		t.Fatal(err)
	}

	// Ensure no leftover staging temp files exist.
	entries, _ := os.ReadDir(backupDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".backup-tmp-") {
			t.Fatalf("leftover temp file in backup dir: %s", e.Name())
		}
	}

	// Trigger a timed-out backup -> must delete temp files, retain previous verified snapshot, and raise backup_age_alarm!
	if _, err := s.OnlineBackup(ctx, BackupConfig{
		DestDir:      backupDir,
		Key:          key,
		PagesPerStep: 1,
		StepSleep:    50 * time.Millisecond,
		Timeout:      1 * time.Nanosecond,
		BackupName:   "failed-snap",
	}); err == nil {
		t.Fatalf("expected timed-out backup to fail")
	}
	// Verify prior verified snapshot & manifest untouched and no temp files remain.
	afterSnap, _ := os.ReadFile(snapPath)
	afterMan, _ := os.ReadFile(manPath)
	if !bytes.Equal(origSnapBytes, afterSnap) || !bytes.Equal(origManBytes, afterMan) {
		t.Fatalf("failed backup mutated prior verified snapshot")
	}
	entries, _ = os.ReadDir(backupDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".backup-tmp-") || strings.HasPrefix(e.Name(), "failed-snap") {
			t.Fatalf("failed backup left files behind: %s", e.Name())
		}
	}
	diagFail, err := s.Diagnostics(ctx)
	if err != nil || diagFail.LastBackupOK || !diagFail.BackupAgeAlarm {
		t.Fatalf("failed backup must set last_backup_ok=false and backup_age_alarm=true: %+v err=%v", diagFail, err)
	}

	// Negative restore tests:
	// 1. Refuse live state directory with existing DB.
	if _, err := RestoreFromBackup(ctx, RestoreConfig{
		ManifestPath: manPath,
		TargetDir:    stateDir,
		Key:          key,
	}); !errors.Is(err, ErrRestoreTargetNotEmpty) {
		t.Fatalf("restore onto live dir: got %v want ErrRestoreTargetNotEmpty", err)
	}

	// 2. Refuse directory with stale WAL/SHM sidecar only.
	staleDir := filepath.Join(baseDir, "stale-sidecar")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, "ledge.db-wal"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreFromBackup(ctx, RestoreConfig{
		ManifestPath: manPath,
		TargetDir:    staleDir,
		Key:          key,
	}); !errors.Is(err, ErrRestoreTargetNotEmpty) {
		t.Fatalf("restore onto stale sidecar dir: got %v want ErrRestoreTargetNotEmpty", err)
	}

	// 3. Refuse wrong key.
	wrongKeyDir := filepath.Join(baseDir, "restore-wrong-key")
	wrongKey := testBackupKey(t)
	if _, err := RestoreFromBackup(ctx, RestoreConfig{
		ManifestPath: manPath,
		TargetDir:    wrongKeyDir,
		Key:          wrongKey,
	}); !errors.Is(err, ErrRestoreVerification) {
		t.Fatalf("restore with wrong key: got %v want ErrRestoreVerification", err)
	}

	// 4. Refuse tampered manifest metadata (AAD mismatch).
	tamperedManPath := filepath.Join(baseDir, "tampered.manifest.json")
	tamperedMan := man
	tamperedMan.Watermark = man.Watermark + 999
	tamperedRaw, _ := json.Marshal(tamperedMan)
	if err := os.WriteFile(tamperedManPath, tamperedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreFromBackup(ctx, RestoreConfig{
		ManifestPath: tamperedManPath,
		SnapshotPath: snapPath,
		TargetDir:    filepath.Join(baseDir, "restore-tampered"),
		Key:          key,
	}); !errors.Is(err, ErrRestoreVerification) {
		t.Fatalf("restore with tampered manifest: got %v want ErrRestoreVerification", err)
	}

	// Positive isolated restore into clean 0700 directory.
	restoreDir := filepath.Join(baseDir, "restored-state")
	rep, err := RestoreFromBackup(ctx, RestoreConfig{
		ManifestPath: manPath,
		TargetDir:    restoreDir,
		Key:          key,
	})
	if err != nil {
		t.Fatalf("isolated restore failed: %v", err)
	}
	if !rep.IntegrityOK || !rep.ForeignKeysOK || !rep.FTSOK {
		t.Fatalf("restore report integrity flags failed: %+v", rep)
	}
	if rep.Sentinels != man.Sentinels || rep.SchemaVersion != man.SchemaVersion {
		t.Fatalf("restore sentinels mismatch: got %+v want %+v", rep.Sentinels, man.Sentinels)
	}
	if rep.OldCursorEpoch == rep.NewCursorEpoch || rep.NewCursorEpoch == "" {
		t.Fatalf("restore did not rotate cursor_epoch: old=%q new=%q", rep.OldCursorEpoch, rep.NewCursorEpoch)
	}
	fi, err := os.Stat(rep.TargetDBPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("restored DB perms: fi=%v err=%v want 0600", fi, err)
	}

	// Open restored DB and prove probe, FTS search, memberships, receipts, watermark, and cursor invalidation!
	restoredStore, err := Open(rep.TargetDBPath)
	if err != nil {
		t.Fatalf("open restored store: %v", err)
	}
	defer restoredStore.Close()
	restoredStore.SetClock(func() time.Time { return t0 })
	restoredStore.SetAuthClock(func() time.Time { return t0 })
	restoredStore.SetDiskStatFunc(func(string) (DiskStat, error) {
		return DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	if err := restoredStore.Probe(ctx); err != nil {
		t.Fatalf("restored probe: %v", err)
	}
	wmRestored, err := restoredStore.Watermark(ctx)
	if err != nil || wmRestored != man.Watermark {
		t.Fatalf("restored watermark: got %d want %d err=%v", wmRestored, man.Watermark, err)
	}
	mem, err := restoredStore.LookupMembership(ctx, "https://idp.example.invalid", "op-demo-1")
	if err != nil || mem.Role != RoleOperator || mem.WorkspaceID != "ws_demo_a" {
		t.Fatalf("restored membership mismatch: %+v err=%v", mem, err)
	}
	// Pre-restore cursor MUST be rejected because cursor_epoch rotated!
	qWithOldCursor := qCursor
	qWithOldCursor.Cursor = firstPage.Next
	if _, err := restoredStore.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, qWithOldCursor); !errors.Is(err, ErrCursorExpired) {
		t.Fatalf("pre-restore cursor on restored DB: got %v want ErrCursorExpired", err)
	}
	// Fresh FTS search works on restored DB.
	qFresh := qCursor
	qFresh.Terms = []string{"backupseed"}
	freshPage, err := restoredStore.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, qFresh)
	if err != nil || len(freshPage.Rows) != 10 {
		t.Fatalf("fresh search on restored DB: len=%d err=%v", len(freshPage.Rows), err)
	}
}
