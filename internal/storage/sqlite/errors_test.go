package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
)

func openErrorTestStore(t *testing.T) *Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	s.SetDiskStatFunc(func(string) (DiskStat, error) {
		return DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})
	return s
}

func commitNativeEvents(t *testing.T, s *Store, scope model.Scope, batchID string, events []model.Event) {
	t.Helper()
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
		t.Fatalf("validate native: %v", err)
	}
	if _, err := s.CommitNative(context.Background(), scope, b, len(raw)); err != nil {
		t.Fatalf("commit native %s: %v", batchID, err)
	}
}

func TestErrorFingerprintNormalizationAndExtraction(t *testing.T) {
	t.Parallel()

	// Volatile tokens (UUIDs, IPs, RFC3339 timestamps, hex tokens, numeric IDs) normalize identically.
	msgA := "connection failed at 2026-07-01T12:00:01.123Z for order 550e8400-e29b-41d4-a716-446655440000 host 192.0.2.10 ptr 0x1a2b3c4d hash deadbeef99 id 4219"
	msgB := "connection failed at 2026-07-02T09:15:30Z for order 11111111-2222-4333-8444-555555555555 host 192.0.2.99 ptr 0xfeedface hash a1b2c3d4e5 id 9981"

	normA := NormalizeErrorToken(msgA)
	normB := NormalizeErrorToken(msgB)
	if normA != normB {
		t.Fatalf("normalized tokens differ:\nA: %q\nB: %q", normA, normB)
	}
	for _, want := range []string{"<TS>", "<UUID>", "<IP>", "<HEX>", "<NUM>"} {
		if !strings.Contains(normA, want) {
			t.Fatalf("normalized token %q missing placeholder %s", normA, want)
		}
	}

	fpA, idA := ComputeErrorFingerprint("src_demo_api", "TimeoutError", "handler.go:42 +0x1a2b", msgA)
	fpB, idB := ComputeErrorFingerprint("src_demo_api", "TimeoutError", "handler.go:88 +0x9f0c", msgB)
	if fpA != fpB || idA != idB {
		t.Fatalf("expected identical fingerprint/id:\nA: %s %s\nB: %s %s", fpA, idA, fpB, idB)
	}
	if len(fpA) != 64 || !IsValidErrorIssueID(idA) {
		t.Fatalf("unexpected format: fp=%q id=%q", fpA, idA)
	}

	// Normal INFO log without structured error attributes must not be tracked.
	if _, ok := ExtractErrorInfo("src_demo_api", 9, "normal info log", json.RawMessage(`{"http":{"status":200}}`)); ok {
		t.Fatal("expected normal INFO log not to be tracked")
	}

	// INFO log with nested structured exception attributes IS tracked.
	nestedAttrs := json.RawMessage(`{"exception":{"type":"ValueError","message":"bad input 12345","stacktrace":"Traceback (most recent call last):\n  File \"app.py\", line 42, in parse_order\n    raise ValueError"}}`)
	info, ok := ExtractErrorInfo("src_demo_api", 9, "request finished", nestedAttrs)
	if !ok {
		t.Fatal("expected structured exception INFO log to be tracked")
	}
	if info.ExceptionType != "ValueError" || info.Title != "bad input 12345" || !strings.Contains(info.Culprit, "app.py") || !strings.Contains(info.Stacktrace, "parse_order") {
		t.Fatalf("unexpected extracted nested info: %+v", info)
	}

	// INFO log with flat dotted error attributes IS tracked.
	flatAttrs := json.RawMessage(`{"error.type":"DBPoolExhausted","error.message":"pool full","error.stack":"goroutine 1 [running]:\nmain.queryDB(0xc0001234)\n\t/app/db.go:87 +0x44"}`)
	infoFlat, ok := ExtractErrorInfo("src_demo_api", 9, "fallback", flatAttrs)
	if !ok {
		t.Fatal("expected flat error attributes to be tracked")
	}
	if infoFlat.ExceptionType != "DBPoolExhausted" || infoFlat.Title != "pool full" || !strings.Contains(infoFlat.Culprit, "main.queryDB") {
		t.Fatalf("unexpected extracted flat info: %+v", infoFlat)
	}

	// Bare ERROR / FATAL log falls back cleanly to severity and logger/source culprit.
	infoErr, ok := ExtractErrorInfo("src_demo_api", 21, strings.Repeat("a", 400), json.RawMessage(`{"logger":"billing.worker"}`))
	if !ok {
		t.Fatal("expected FATAL log to be tracked")
	}
	if infoErr.ExceptionType != "FATAL" || infoErr.Culprit != "billing.worker" || len(infoErr.Title) > maxErrorTitleBytes {
		t.Fatalf("unexpected fallback info: %+v (title len=%d)", infoErr, len(infoErr.Title))
	}
}

func TestErrorGroupingRegressionIgnoredAndIsolation(t *testing.T) {
	s := openErrorTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return t0 })

	// Verify PRAGMA user_version remains 1.
	var userVer int
	if err := s.writer.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&userVer); err != nil || userVer != 1 {
		t.Fatalf("PRAGMA user_version = %d err=%v want 1", userVer, err)
	}

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}
	traceA := "0123456789abcdef0123456789abcdef"
	spanA := "0123456789abcdef"

	// 1. Native batch with 2 identical-pattern errors (different UUID/IP/ID) + 1 normal INFO log.
	commitNativeEvents(t, s, scopeA, "10000000-0000-4000-8000-000000000001", []model.Event{
		{
			EventID:        "10000000-0000-4000-8000-000000000011",
			EventTime:      t0.Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "healthy request 100",
			Attributes:     json.RawMessage(`{"ok":true}`),
		},
		{
			EventID:        "10000000-0000-4000-8000-000000000012",
			EventTime:      t0.Add(time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "upstream failed for 550e8400-e29b-41d4-a716-446655440000 at 192.0.2.10 retry 1",
			Attributes:     json.RawMessage(`{"exception":{"type":"UpstreamTimeout","message":"upstream failed for 550e8400-e29b-41d4-a716-446655440000 at 192.0.2.10 retry 1","stacktrace":"at fetchOrder (client.js:44:12)\nat handle (server.js:18:5)"}}`),
			TraceID:        &traceA,
			SpanID:         &spanA,
		},
		{
			EventID:        "10000000-0000-4000-8000-000000000013",
			EventTime:      t0.Add(2 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 21,
			SeverityText:   "FATAL",
			Message:        "upstream failed for 99999999-e29b-41d4-a716-446655440099 at 192.0.2.77 retry 9",
			Attributes:     json.RawMessage(`{"exception":{"type":"UpstreamTimeout","message":"upstream failed for 99999999-e29b-41d4-a716-446655440099 at 192.0.2.77 retry 9","stacktrace":"at fetchOrder (client.js:44:12)\nat handle (server.js:18:5)"}}`),
			TraceID:        &traceA,
			SpanID:         &spanA,
		},
	})

	issues, err := s.ListErrorIssues(ctx, "ws_demo_a", ErrorIssueFilter{Status: ErrorStatusOpen})
	if err != nil {
		t.Fatalf("list open: %v", err)
	}
	if len(issues) != 1 {
		t.Fatalf("expected 1 grouped issue, got %d: %+v", len(issues), issues)
	}
	iss := issues[0]
	if iss.OccurrenceCount != 2 || iss.Severity != 21 || iss.Status != ErrorStatusOpen || iss.RegressionCount != 0 || iss.SampleTraceID != traceA {
		t.Fatalf("unexpected grouped issue: %+v", iss)
	}

	// Verify GetErrorIssue returns detail + sample event + stacktrace.
	det, err := s.GetErrorIssue(ctx, "ws_demo_a", iss.IssueID)
	if err != nil {
		t.Fatalf("get detail: %v", err)
	}
	if det.SampleEvent == nil || det.SampleEvent.IngestID != iss.SampleIngestID || !strings.Contains(det.Stacktrace, "fetchOrder") {
		t.Fatalf("unexpected issue detail: %+v", det)
	}

	// Cross-workspace isolation: ws_demo_b must NOT see or mutate ws_demo_a's issue.
	if _, err := s.GetErrorIssue(ctx, "ws_demo_b", iss.IssueID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-workspace GetErrorIssue err=%v want ErrNotFound", err)
	}
	if _, err := s.UpdateErrorIssueStatus(ctx, "ws_demo_b", iss.IssueID, ErrorStatusResolved); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-workspace UpdateErrorIssueStatus err=%v want ErrNotFound", err)
	}
	if wsBList, err := s.ListErrorIssues(ctx, "ws_demo_b", ErrorIssueFilter{Status: "all"}); err != nil || len(wsBList) != 0 {
		t.Fatalf("ws_demo_b list = %+v err=%v want empty", wsBList, err)
	}

	// 2. Resolve issue, then ingest matching OTLP error -> MUST automatically reopen with regression_count = 1!
	t1 := t0.Add(2 * time.Minute)
	s.SetClock(func() time.Time { return t1 })
	resolved, err := s.UpdateErrorIssueStatus(ctx, "ws_demo_a", iss.IssueID, ErrorStatusResolved)
	if err != nil {
		t.Fatalf("resolve issue: %v", err)
	}
	if resolved.Status != ErrorStatusResolved || resolved.ResolvedAt == "" {
		t.Fatalf("expected resolved status & resolved_at, got %+v", resolved)
	}

	t2 := t0.Add(5 * time.Minute)
	s.SetClock(func() time.Time { return t2 })
	otlpEvents := []model.Event{{
		EventID:         "10000000-0000-4000-8000-000000000021",
		EventTime:       t2.Format(time.RFC3339Nano),
		EventTimeMicros: t2.UnixMicro(),
		SeverityNumber:  17,
		SeverityText:    "ERROR",
		Message:         "upstream failed for aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee at 192.0.2.55 retry 3",
		Attributes:      json.RawMessage(`{"exception.type":"UpstreamTimeout","exception.message":"upstream failed for aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee at 192.0.2.55 retry 3","exception.stacktrace":"at fetchOrder (client.js:44:12)\nat handle (server.js:18:5)"}`),
	}}
	if _, err := s.CommitOTLP(ctx, scopeA, "", otlpEvents, 256); err != nil {
		t.Fatalf("commit otlp regression: %v", err)
	}

	reopened, err := s.GetErrorIssue(ctx, "ws_demo_a", iss.IssueID)
	if err != nil {
		t.Fatalf("get reopened: %v", err)
	}
	if reopened.Issue.Status != ErrorStatusOpen || reopened.Issue.RegressionCount != 1 || reopened.Issue.OccurrenceCount != 3 || reopened.Issue.ResolvedAt != "" {
		t.Fatalf("expected automatic regression reopen, got %+v", reopened.Issue)
	}

	// 3. Mark as ignored, then ingest matching legacy skeleton event -> MUST stay ignored!
	if _, err := s.UpdateErrorIssueStatus(ctx, "ws_demo_a", iss.IssueID, ErrorStatusIgnored); err != nil {
		t.Fatalf("ignore issue: %v", err)
	}
	t3 := t0.Add(6 * time.Minute)
	s.SetClock(func() time.Time { return t3 })
	skelBatch := model.Batch{
		Version: model.SkeletonVersion,
		BatchID: "10000000-0000-4000-8000-000000000031",
		Events: []model.Event{{
			EventID:         "10000000-0000-4000-8000-000000000032",
			EventTime:       t3.Format(time.RFC3339Nano),
			EventTimeMicros: t3.UnixMicro(),
			SeverityNumber:  17,
			SeverityText:    "ERROR",
			Message:         "upstream failed for 12345678-1234-4123-8123-1234567890ab at 192.0.2.88 retry 4",
			Attributes:      json.RawMessage(`{"exception":{"type":"UpstreamTimeout","message":"upstream failed for 12345678-1234-4123-8123-1234567890ab at 192.0.2.88 retry 4","stacktrace":"at fetchOrder (client.js:44:12)"}}`),
		}},
	}
	if _, err := s.Commit(ctx, scopeA, skelBatch); err != nil {
		t.Fatalf("commit skeleton: %v", err)
	}
	stillIgnored, err := s.GetErrorIssue(ctx, "ws_demo_a", iss.IssueID)
	if err != nil {
		t.Fatalf("get ignored: %v", err)
	}
	if stillIgnored.Issue.Status != ErrorStatusIgnored || stillIgnored.Issue.OccurrenceCount != 4 || stillIgnored.Issue.RegressionCount != 1 {
		t.Fatalf("ignored issue should remain ignored with count=4 regressions=1, got %+v", stillIgnored.Issue)
	}

	// 4. Separate workspace ws_demo_b ingests its own error independently.
	commitNativeEvents(t, s, scopeB, "10000000-0000-4000-8000-000000000041", []model.Event{{
		EventID:        "10000000-0000-4000-8000-000000000042",
		EventTime:      t3.Format(time.RFC3339Nano),
		SeverityNumber: 17,
		SeverityText:   "ERROR",
		Message:        "worker crash alpha",
		Attributes:     json.RawMessage(`{}`),
	}})
	wsBList, err := s.ListErrorIssues(ctx, "ws_demo_b", ErrorIssueFilter{Status: ErrorStatusOpen})
	if err != nil || len(wsBList) != 1 || wsBList[0].SourceID != "src_demo_worker" {
		t.Fatalf("ws_demo_b open list = %+v err=%v", wsBList, err)
	}
}

func TestErrorIssueWorkspaceCapEviction(t *testing.T) {
	s := openErrorTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return t0 })
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}

	// Commit 1 strictly oldest issue at t0 - 1s so its last_seen is uniquely oldest.
	oldestTime := t0.Add(-time.Second)
	s.SetClock(func() time.Time { return oldestTime })
	_, firstIssueID := ComputeErrorFingerprint("src_demo_api", "ERROR", "src_demo_api", "errkind_oldest_alpha")
	commitNativeEvents(t, s, scope, "20999999-0000-4000-8000-000000000001", []model.Event{{
		EventID:        "20999999-0000-4000-8000-000000000002",
		EventTime:      oldestTime.Format(time.RFC3339Nano),
		SeverityNumber: 17,
		SeverityText:   "ERROR",
		Message:        "errkind_oldest_alpha",
		Attributes:     json.RawMessage(`{}`),
	}})

	// Insert remaining maxErrorIssuesPerWorkspace-1 distinct error issues using native batches.
	remainingToCap := maxErrorIssuesPerWorkspace - 1
	const batchSize = 200
	for start := 0; start < remainingToCap; start += batchSize {
		n := batchSize
		if start+n > remainingToCap {
			n = remainingToCap - start
		}
		events := make([]model.Event, n)
		batchTime := t0.Add(time.Duration(start) * time.Millisecond)
		s.SetClock(func() time.Time { return batchTime })
		for j := 0; j < n; j++ {
			idx := start + j
			// Use distinct alphabetic suffix so numeric normalization keeps every fingerprint unique.
			tag := fmt.Sprintf("errkind_%c%c%c%c", 'a'+(idx/17576)%26, 'a'+(idx/676)%26, 'a'+(idx/26)%26, 'a'+idx%26)
			events[j] = model.Event{
				EventID:        fmt.Sprintf("20000000-0000-4000-8000-%012x", idx+1),
				EventTime:      batchTime.Format(time.RFC3339Nano),
				SeverityNumber: 17,
				SeverityText:   "ERROR",
				Message:        tag,
				Attributes:     json.RawMessage(`{}`),
			}
		}
		commitNativeEvents(t, s, scope, fmt.Sprintf("21000000-0000-4000-8000-%012x", start+1), events)
	}

	var cnt int
	if err := s.writer.QueryRowContext(ctx, `SELECT COUNT(*) FROM error_issues WHERE workspace_id='ws_demo_a'`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != maxErrorIssuesPerWorkspace {
		t.Fatalf("count before cap overflow = %d want %d", cnt, maxErrorIssuesPerWorkspace)
	}

	// Resolve one newer issue to verify eviction prefers non-open issues before oldest open.
	latestOpen, err := s.ListErrorIssues(ctx, "ws_demo_a", ErrorIssueFilter{Status: ErrorStatusOpen, Limit: 1})
	if err != nil || len(latestOpen) != 1 {
		t.Fatalf("list latest open: %v len=%d", err, len(latestOpen))
	}
	resolvedID := latestOpen[0].IssueID
	if _, err := s.UpdateErrorIssueStatus(ctx, "ws_demo_a", resolvedID, ErrorStatusResolved); err != nil {
		t.Fatalf("resolve newest issue: %v", err)
	}

	// Insert 1 more distinct issue -> resolved issue must be evicted first, cap stays 2048.
	s.SetClock(func() time.Time { return t0.Add(time.Minute) })
	commitNativeEvents(t, s, scope, "22000000-0000-4000-8000-000000000001", []model.Event{{
		EventID:        "22000000-0000-4000-8000-000000000002",
		EventTime:      t0.Add(time.Minute).Format(time.RFC3339Nano),
		SeverityNumber: 17,
		SeverityText:   "ERROR",
		Message:        "overflow_evicts_resolved",
		Attributes:     json.RawMessage(`{}`),
	}})

	if err := s.writer.QueryRowContext(ctx, `SELECT COUNT(*) FROM error_issues WHERE workspace_id='ws_demo_a'`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != maxErrorIssuesPerWorkspace {
		t.Fatalf("count after first overflow = %d want %d", cnt, maxErrorIssuesPerWorkspace)
	}
	if _, err := s.GetErrorIssue(ctx, "ws_demo_a", resolvedID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected resolved issue %s to be evicted first, got err=%v", resolvedID, err)
	}
	if _, err := s.GetErrorIssue(ctx, "ws_demo_a", firstIssueID); err != nil {
		t.Fatalf("expected oldest open issue %s to survive when a resolved issue existed, err=%v", firstIssueID, err)
	}

	// Now all 2048 are open; inserting another distinct issue evicts oldest open (firstIssueID).
	s.SetClock(func() time.Time { return t0.Add(2 * time.Minute) })
	commitNativeEvents(t, s, scope, "22000000-0000-4000-8000-000000000003", []model.Event{{
		EventID:        "22000000-0000-4000-8000-000000000004",
		EventTime:      t0.Add(2 * time.Minute).Format(time.RFC3339Nano),
		SeverityNumber: 17,
		SeverityText:   "ERROR",
		Message:        "overflow_evicts_oldest_open",
		Attributes:     json.RawMessage(`{}`),
	}})
	if _, err := s.GetErrorIssue(ctx, "ws_demo_a", firstIssueID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected oldest open issue %s to be evicted at cap, err=%v", firstIssueID, err)
	}
}

func TestErrorIssueRetentionAndBackupRestoreSentinels(t *testing.T) {
	s := openErrorTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return t0 })
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}

	// Commit 2 old error issues at t0.
	commitNativeEvents(t, s, scope, "30000000-0000-4000-8000-000000000001", []model.Event{
		{
			EventID:        "30000000-0000-4000-8000-000000000011",
			EventTime:      t0.Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "old failure alpha",
			Attributes:     json.RawMessage(`{}`),
		},
		{
			EventID:        "30000000-0000-4000-8000-000000000012",
			EventTime:      t0.Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "old failure beta",
			Attributes:     json.RawMessage(`{}`),
		},
	})

	// Commit 1 fresh error issue at t0 + 6 days.
	tFresh := t0.Add(6 * 24 * time.Hour)
	s.SetClock(func() time.Time { return tFresh })
	commitNativeEvents(t, s, scope, "30000000-0000-4000-8000-000000000002", []model.Event{{
		EventID:        "30000000-0000-4000-8000-000000000021",
		EventTime:      tFresh.Format(time.RFC3339Nano),
		SeverityNumber: 17,
		SeverityText:   "ERROR",
		Message:        "fresh failure gamma",
		Attributes:     json.RawMessage(`{"exception":{"type":"FreshErr","stacktrace":"at run (app.go:10)"}}`),
	}})

	// 1. Online encrypted backup & offline restore verifies ErrorIssues sentinel == 3.
	key := testBackupKey(t)
	backupDir := filepath.Join(t.TempDir(), "backups")
	restoreDir := filepath.Join(t.TempDir(), "restored")
	man, err := s.OnlineBackup(ctx, BackupConfig{
		DestDir: backupDir,
		Key:     key,
	})
	if err != nil {
		t.Fatalf("online backup: %v", err)
	}
	if man.Sentinels.ErrorIssues != 3 {
		t.Fatalf("backup manifest error_issues sentinel = %d want 3", man.Sentinels.ErrorIssues)
	}

	rep, err := RestoreFromBackup(ctx, RestoreConfig{
		ManifestPath: filepath.Join(backupDir, man.ManifestFile),
		TargetDir:    restoreDir,
		Key:          key,
	})
	if err != nil {
		t.Fatalf("restore from backup: %v", err)
	}
	if rep.Sentinels.ErrorIssues != 3 || !rep.IntegrityOK || !rep.FTSOK {
		t.Fatalf("unexpected restore report: %+v", rep)
	}

	restoredStore, err := Open(rep.TargetDBPath)
	if err != nil {
		t.Fatalf("open restored store: %v", err)
	}
	defer restoredStore.Close()
	restoredIssues, err := restoredStore.ListErrorIssues(ctx, "ws_demo_a", ErrorIssueFilter{Status: "all"})
	if err != nil || len(restoredIssues) != 3 {
		t.Fatalf("restored error issues = %d err=%v want 3", len(restoredIssues), err)
	}

	// 2. Advance clock to t0 + 8 days and run RetainOnce -> prunes the 2 old issues, keeps the 1 fresh issue.
	s.SetClock(func() time.Time { return t0.Add(8 * 24 * time.Hour) })
	retRes, err := s.RetainOnce(ctx)
	if err != nil {
		t.Fatalf("retain once: %v", err)
	}
	if retRes.DeletedErrorIssues != 2 {
		t.Fatalf("deleted error issues = %d want 2", retRes.DeletedErrorIssues)
	}
	remaining, err := s.ListErrorIssues(ctx, "ws_demo_a", ErrorIssueFilter{Status: "all"})
	if err != nil || len(remaining) != 1 || remaining[0].ExceptionType != "FreshErr" {
		t.Fatalf("remaining error issues after retention = %+v err=%v", remaining, err)
	}
}

func TestExtractMultiLanguageStackFramesAndDialects(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		severity int
		message  string
		attrs    string
		wantType string
		wantCul  string
	}{
		{
			name:     "python innermost user frame over uvicorn and site-packages",
			severity: 17,
			message:  "request failed",
			attrs: `{"exception.type":"ValueError","exception.message":"invalid sku 42","exception.stacktrace":` +
				`"Traceback (most recent call last):\n` +
				`  File \"/venv/lib/python3.12/site-packages/uvicorn/protocols/http/h11_impl.py\", line 407, in run_asgi\n` +
				`    result = await app(self.scope, self.receive, self.send)\n` +
				`  File \"/app/orders.py\", line 88, in save_order\n` +
				`    validate_sku(sku)\n` +
				`  File \"/venv/lib/python3.12/site-packages/pydantic/main.py\", line 214, in __init__\n` +
				`    raise ValueError('invalid sku 42')\n` +
				`ValueError: invalid sku 42"}`,
			wantType: "ValueError",
			wantCul:  `File "/app/orders.py", line 88, in save_order`,
		},
		{
			name:     "nodejs pino err object skips header parens and node internal frame",
			severity: 17,
			message:  "order save failed",
			attrs: `{"err":{"type":"TypeError","message":"Cannot read properties of undefined (reading 'id')","stack":` +
				`"TypeError: Cannot read properties of undefined (reading 'id')\n` +
				`    at Object.openSync (node:fs:581:18)\n` +
				`    at saveOrder (/app/dist/orders.js:42:12)\n` +
				`    at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)"}}`,
			wantType: "TypeError",
			wantCul:  "at saveOrder (/app/dist/orders.js:42:12)",
		},
		{
			name:     "rust backtrace skips unwind frames and pairs symbol with source path",
			severity: 21,
			message:  "panic in worker",
			attrs: `{"exception.type":"panic","exception.message":"index out of bounds","exception.stacktrace":` +
				`"   0: std::backtrace_rs::backtrace::libunwind::trace\n` +
				`             at /rustc/abcdef/library/std/src/backtrace.rs:105:5\n` +
				`   1: core::panicking::panic_fmt\n` +
				`             at /rustc/abcdef/library/core/src/panicking.rs:75:14\n` +
				`   2: demo_api::orders::save_order\n` +
				`             at ./src/orders.rs:88:12\n` +
				`   3: demo_api::http::create_order\n` +
				`             at ./src/http.rs:42:9"}`,
			wantType: "panic",
			wantCul:  "demo_api::orders::save_order (./src/orders.rs:88:12)",
		},
		{
			name:     "ruby rails backtrace skips gem frames",
			severity: 17,
			message:  "ActiveRecord::RecordNotFound",
			attrs: `{"exception.type":"ActiveRecord::RecordNotFound","exception.message":"Couldn't find Order","exception.stacktrace":` +
				`"/usr/local/bundle/gems/activerecord-7.2.0/lib/active_record/core.rb:267:in ` + "`find'" + `\n` +
				`/app/app/services/order_service.rb:42:in ` + "`save_order'" + `\n` +
				`/app/app/controllers/orders_controller.rb:18:in ` + "`create'" + `"}`,
			wantType: "ActiveRecord::RecordNotFound",
			wantCul:  "/app/app/services/order_service.rb:42:in `save_order'",
		},
		{
			name:     "php laravel trace skips vendor frames",
			severity: 17,
			message:  "checkout failed",
			attrs: `{"exception.type":"RuntimeException","exception.message":"gateway timeout","exception.stacktrace":` +
				`"#0 /app/vendor/laravel/framework/src/Illuminate/Http/Client/Response.php(120): throw()\n` +
				`#1 /app/app/Services/OrderService.php(42): App\\Services\\OrderService->charge()\n` +
				`#2 {main}"}`,
			wantType: "RuntimeException",
			wantCul:  `#1 /app/app/Services/OrderService.php(42): App\Services\OrderService->charge()`,
		},
		{
			name:     "rust stackless error falls back to target culprit",
			severity: 17,
			message:  "upstream timeout",
			attrs:    `{"target":"demo_api::orders"}`,
			wantType: "ERROR",
			wantCul:  "demo_api::orders",
		},
		{
			name:     "php monolog stackless error falls back to channel culprit",
			severity: 17,
			message:  "queue worker failed",
			attrs:    `{"channel":"billing"}`,
			wantType: "ERROR",
			wantCul:  "billing",
		},
		{
			name:     "non-rust ruby trace with timestamp and :: header is not hijacked by rust parser",
			severity: 17,
			message:  "record not found",
			attrs: `{"exception.type":"ActiveRecord::RecordNotFound","exception.message":"missing","exception.stacktrace":` +
				`"12:34:56 ActiveRecord::RecordNotFound\n` +
				`/app/app/services/order_service.rb:42:in ` + "`save_order'" + `"}`,
			wantType: "ActiveRecord::RecordNotFound",
			wantCul:  "/app/app/services/order_service.rb:42:in `save_order'",
		},
		{
			name:     "non-rust js trace with numeric status and :: header is not hijacked by rust parser",
			severity: 17,
			message:  "auth failed",
			attrs: `{"exception.type":"AuthError","exception.message":"invalid","exception.stacktrace":` +
				`"500: Auth::InvalidToken\n` +
				`    at verifyToken (/app/dist/auth.js:12:4)"}`,
			wantType: "AuthError",
			wantCul:  "at verifyToken (/app/dist/auth.js:12:4)",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			info, ok := ExtractErrorInfo("src_demo_api", tc.severity, tc.message, json.RawMessage(tc.attrs))
			if !ok {
				t.Fatalf("ExtractErrorInfo returned ok=false")
			}
			if info.ExceptionType != tc.wantType {
				t.Errorf("ExceptionType = %q, want %q", info.ExceptionType, tc.wantType)
			}
			if info.Culprit != tc.wantCul {
				t.Errorf("Culprit = %q, want %q", info.Culprit, tc.wantCul)
			}
		})
	}
}
