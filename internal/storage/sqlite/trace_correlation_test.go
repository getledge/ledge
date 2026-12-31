package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
)

const (
	synthTraceA = "4bf92f3577b34da6a3ce929d0e0e4736"
	synthTraceB = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	synthSpanA1 = "00f067aa0ba902b7"
	synthSpanA2 = "1122334455667788"
	synthSpanB1 = "99aabbccddeeff00"
)

func strPtr(s string) *string { return &s }

func nativeBatchWithTrace(t *testing.T, batchN int, when time.Time, msg string, traceID, spanID *string) model.Batch {
	t.Helper()
	when = when.UTC().Truncate(time.Microsecond)
	b := model.Batch{
		Version: model.NativeVersion,
		BatchID: fmt.Sprintf("%08x-0000-4000-8000-%012x", batchN, 1),
		Events: []model.Event{{
			EventID:        fmt.Sprintf("%08x-0000-4000-8000-%012x", batchN+5000, 1),
			EventTime:      when.Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        msg,
			Attributes:     json.RawMessage(`{"k":1}`),
			TraceID:        traceID,
			SpanID:         spanID,
		}},
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	out, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatalf("ValidateNative: %v", err)
	}
	return out
}

func otlpEventWithTrace(n int, when time.Time, msg string, traceID, spanID *string) model.Event {
	when = when.UTC().Truncate(time.Microsecond)
	return model.Event{
		EventID:         fmt.Sprintf("%08x-0000-4000-8000-%012x", n+9000, 1),
		EventTime:       when.Format(time.RFC3339Nano),
		EventTimeMicros: when.UnixMicro(),
		SeverityNumber:  17,
		SeverityText:    "ERROR",
		Message:         msg,
		Attributes:      json.RawMessage(`{"otel_scope":{"name":"demo"}}`),
		TraceID:         traceID,
		SpanID:          spanID,
	}
}

func TestTraceCorrelationIndexAndExplain(t *testing.T) {
	store, _ := freshStore(t)
	ctx := context.Background()

	var ver int
	if err := store.writer.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil {
		t.Fatal(err)
	}
	if ver != 1 {
		t.Fatalf("user_version: got %d want 1", ver)
	}

	var idxSQL string
	if err := store.writer.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='index' AND name=?`, IndexLogsWSTrace).Scan(&idxSQL); err != nil {
		t.Fatalf("missing index %s: %v", IndexLogsWSTrace, err)
	}
	if !strings.Contains(idxSQL, "WHERE trace_id IS NOT NULL AND trace_id != ''") {
		t.Fatalf("unexpected partial index definition: %s", idxSQL)
	}

	frozen := time.Date(2026, 6, 15, 12, 0, 30, 0, time.UTC)
	store.clock.Store(func() time.Time { return frozen })
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}

	b := nativeBatchWithTrace(t, 1, frozen.Add(-time.Minute), "trace explain synthetic", strPtr(synthTraceA), strPtr(synthSpanA1))
	if _, err := store.CommitNative(ctx, scope, b, 128); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		q    model.Query
	}{
		{
			name: "trace-only",
			q: model.Query{
				From:        frozen.Add(-15 * time.Minute).Format(time.RFC3339Nano),
				To:          frozen.Format(time.RFC3339Nano),
				MinSeverity: 1,
				TraceID:     synthTraceA,
				Limit:       50,
			},
		},
		{
			name: "trace-with-source",
			q: model.Query{
				Sources:     []string{"src_demo_api"},
				From:        frozen.Add(-15 * time.Minute).Format(time.RFC3339Nano),
				To:          frozen.Format(time.RFC3339Nano),
				MinSeverity: 1,
				TraceID:     synthTraceA,
				Limit:       50,
			},
		},
		{
			name: "trace-with-term",
			q: model.Query{
				Sources:     []string{"src_demo_api"},
				From:        frozen.Add(-15 * time.Minute).Format(time.RFC3339Nano),
				To:          frozen.Format(time.RFC3339Nano),
				MinSeverity: 1,
				TraceID:     synthTraceA,
				Terms:       []string{"explain"},
				Limit:       50,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := explainSearch(ctx, store, scope, tc.q)
			if err != nil {
				t.Fatalf("explain: %v", err)
			}
			t.Logf("%s plan:\n%s", tc.name, plan)
			if !strings.Contains(plan, IndexLogsWSTrace) {
				t.Fatalf("expected %s in plan:\n%s", IndexLogsWSTrace, plan)
			}
		})
	}
}

func TestTraceCorrelationNativeOTLPDetailAndLive(t *testing.T) {
	store, _ := freshStore(t)
	frozen := time.Date(2026, 6, 15, 12, 0, 30, 0, time.UTC)
	store.SetClock(func() time.Time { return frozen })
	ctx := context.Background()

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}

	// Commit native event with trace A + span A1
	nativeA := nativeBatchWithTrace(t, 10, frozen.Add(-2*time.Minute), "native trace A event", strPtr(synthTraceA), strPtr(synthSpanA1))
	if _, err := store.CommitNative(ctx, scopeA, nativeA, 256); err != nil {
		t.Fatal(err)
	}
	// Commit OTLP event with trace A + span A2
	otlpA := otlpEventWithTrace(11, frozen.Add(-time.Minute), "otlp trace A event", strPtr(synthTraceA), strPtr(synthSpanA2))
	if _, err := store.CommitOTLP(ctx, scopeA, "", []model.Event{otlpA}, 256); err != nil {
		t.Fatal(err)
	}
	// Commit native event with trace B + span B1
	nativeB := nativeBatchWithTrace(t, 12, frozen.Add(-30*time.Second), "native trace B event", strPtr(synthTraceB), strPtr(synthSpanB1))
	if _, err := store.CommitNative(ctx, scopeA, nativeB, 256); err != nil {
		t.Fatal(err)
	}
	// Commit native event with no trace/span
	noTrace := nativeBatchWithTrace(t, 13, frozen.Add(-20*time.Second), "native untraced event", nil, nil)
	if _, err := store.CommitNative(ctx, scopeA, noTrace, 256); err != nil {
		t.Fatal(err)
	}
	// Commit event in ws_demo_b sharing the EXACT SAME trace A!
	crossB := nativeBatchWithTrace(t, 14, frozen.Add(-10*time.Second), "workspace B trace A secret", strPtr(synthTraceA), strPtr(synthSpanA1))
	if _, err := store.CommitNative(ctx, scopeB, crossB, 256); err != nil {
		t.Fatal(err)
	}

	// 1. Search with TraceID returns both native & OTLP rows for trace A in ws_demo_a only.
	qA := model.Query{
		From:        frozen.Add(-15 * time.Minute).Format(time.RFC3339Nano),
		To:          frozen.Format(time.RFC3339Nano),
		MinSeverity: 1,
		TraceID:     synthTraceA,
		Limit:       20,
	}
	rows, err := store.Search(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, qA)
	if err != nil {
		t.Fatalf("Search ws_demo_a: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("ws_demo_a trace A rows: got %d want 2", len(rows))
	}
	// Ordered DESC by event_time: otlpA first, then nativeA.
	if rows[0].Message != "otlp trace A event" || rows[0].TraceID != synthTraceA || rows[0].SpanID != synthSpanA2 {
		t.Fatalf("row[0] = %+v", rows[0])
	}
	if rows[1].Message != "native trace A event" || rows[1].TraceID != synthTraceA || rows[1].SpanID != synthSpanA1 {
		t.Fatalf("row[1] = %+v", rows[1])
	}

	// 2. Detail returns exact TraceID + SpanID for traced rows, empty for untraced rows.
	det0, err := store.Detail(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, rows[0].IngestID)
	if err != nil {
		t.Fatalf("Detail otlp: %v", err)
	}
	if det0.TraceID != synthTraceA || det0.SpanID != synthSpanA2 {
		t.Fatalf("detail otlp trace/span: got %q/%q", det0.TraceID, det0.SpanID)
	}
	det1, err := store.Detail(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, rows[1].IngestID)
	if err != nil {
		t.Fatalf("Detail native: %v", err)
	}
	if det1.TraceID != synthTraceA || det1.SpanID != synthSpanA1 {
		t.Fatalf("detail native trace/span: got %q/%q", det1.TraceID, det1.SpanID)
	}

	// Verify untraced row has empty TraceID/SpanID in Search & Detail.
	allA, err := store.Search(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, model.Query{
		From:        frozen.Add(-15 * time.Minute).Format(time.RFC3339Nano),
		To:          frozen.Format(time.RFC3339Nano),
		MinSeverity: 1,
		Terms:       []string{"untraced"},
		Limit:       10,
	})
	if err != nil || len(allA) != 1 {
		t.Fatalf("untraced search: %v n=%d", err, len(allA))
	}
	if allA[0].TraceID != "" || allA[0].SpanID != "" {
		t.Fatalf("untraced row had trace=%q span=%q", allA[0].TraceID, allA[0].SpanID)
	}
	detUntraced, err := store.Detail(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, allA[0].IngestID)
	if err != nil || detUntraced.TraceID != "" || detUntraced.SpanID != "" {
		t.Fatalf("untraced detail: %v %+v", err, detUntraced)
	}

	// 3. Cross-workspace isolation: ws_demo_b sees ONLY its own row for synthTraceA.
	rowsB, err := store.Search(ctx, model.Scope{WorkspaceID: "ws_demo_b"}, qA)
	if err != nil {
		t.Fatalf("Search ws_demo_b: %v", err)
	}
	if len(rowsB) != 1 || rowsB[0].Message != "workspace B trace A secret" {
		t.Fatalf("ws_demo_b rows: %+v", rowsB)
	}
	if _, err := store.Detail(ctx, model.Scope{WorkspaceID: "ws_demo_b"}, rows[0].IngestID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-workspace Detail expected ErrNotFound, got %v", err)
	}

	// 4. LiveTail + Poll with TraceID filter returns only trace A rows in ws_demo_a, with TraceID/SpanID populated.
	pollA, err := store.Poll(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, LiveCursor{}, LiveFilter{TraceID: synthTraceA}, 0)
	if err != nil || pollA.Gap {
		t.Fatalf("Poll ws_demo_a: err=%v gap=%v", err, pollA.Gap)
	}
	if len(pollA.Rows) != 2 {
		t.Fatalf("Poll trace A rows: got %d want 2", len(pollA.Rows))
	}
	if pollA.Rows[0].TraceID != synthTraceA || pollA.Rows[0].SpanID != synthSpanA1 {
		t.Fatalf("poll row[0]: %+v", pollA.Rows[0])
	}
	if pollA.Rows[1].TraceID != synthTraceA || pollA.Rows[1].SpanID != synthSpanA2 {
		t.Fatalf("poll row[1]: %+v", pollA.Rows[1])
	}

	// Cross-workspace isolation on Poll.
	pollB, err := store.Poll(ctx, model.Scope{WorkspaceID: "ws_demo_b"}, LiveCursor{}, LiveFilter{TraceID: synthTraceA}, 0)
	if err != nil || pollB.Gap || len(pollB.Rows) != 1 || pollB.Rows[0].Message != "workspace B trace A secret" {
		t.Fatalf("Poll ws_demo_b: err=%v rows=%+v", err, pollB.Rows)
	}

	// LiveTail + new arrival matching vs non-matching trace.
	tail, _, err := store.LiveTail(ctx, model.Scope{WorkspaceID: "ws_demo_a"})
	if err != nil {
		t.Fatal(err)
	}
	afterOther := nativeBatchWithTrace(t, 15, frozen, "live non-matching trace", strPtr(synthTraceB), strPtr(synthSpanB1))
	if _, err := store.CommitNative(ctx, scopeA, afterOther, 128); err != nil {
		t.Fatal(err)
	}
	afterHit := otlpEventWithTrace(16, frozen, "live matching otlp trace A", strPtr(synthTraceA), strPtr(synthSpanA2))
	if _, err := store.CommitOTLP(ctx, scopeA, "", []model.Event{afterHit}, 128); err != nil {
		t.Fatal(err)
	}
	nextPoll, err := store.Poll(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, tail, LiveFilter{TraceID: synthTraceA}, 0)
	if err != nil || nextPoll.Gap || len(nextPoll.Rows) != 1 {
		t.Fatalf("tail poll: err=%v gap=%v rows=%+v", err, nextPoll.Gap, nextPoll.Rows)
	}
	if nextPoll.Rows[0].Message != "live matching otlp trace A" || nextPoll.Rows[0].TraceID != synthTraceA || nextPoll.Rows[0].SpanID != synthSpanA2 {
		t.Fatalf("tail poll row: %+v", nextPoll.Rows[0])
	}

	// 5. ReadSince also surfaces TraceID and SpanID.
	sinceRows, _, err := store.ReadSince(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, 0, 20)
	if err != nil {
		t.Fatalf("ReadSince: %v", err)
	}
	foundNative, foundOTLP := false, false
	for _, r := range sinceRows {
		if r.Message == "native trace A event" && r.TraceID == synthTraceA && r.SpanID == synthSpanA1 {
			foundNative = true
		}
		if r.Message == "otlp trace A event" && r.TraceID == synthTraceA && r.SpanID == synthSpanA2 {
			foundOTLP = true
		}
	}
	if !foundNative || !foundOTLP {
		t.Fatalf("ReadSince missing traced rows: native=%v otlp=%v", foundNative, foundOTLP)
	}
}

func TestTraceCorrelationCursorBindingAndPagination(t *testing.T) {
	store, _ := freshStore(t)
	frozen := time.Date(2026, 6, 15, 12, 0, 30, 0, time.UTC)
	store.SetClock(func() time.Time { return frozen })
	ctx := context.Background()
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}

	for i := 0; i < 3; i++ {
		when := frozen.Add(-time.Duration(3-i) * time.Minute)
		b := nativeBatchWithTrace(t, 100+i, when, fmt.Sprintf("trace A page row %d", i), strPtr(synthTraceA), strPtr(synthSpanA1))
		if _, err := store.CommitNative(ctx, scope, b, 128); err != nil {
			t.Fatal(err)
		}
	}
	bOther := nativeBatchWithTrace(t, 199, frozen.Add(-30*time.Second), "trace B decoy", strPtr(synthTraceB), strPtr(synthSpanB1))
	if _, err := store.CommitNative(ctx, scope, bOther, 128); err != nil {
		t.Fatal(err)
	}

	q := model.Query{
		From:        frozen.Add(-15 * time.Minute).Format(time.RFC3339Nano),
		To:          frozen.Format(time.RFC3339Nano),
		MinSeverity: 1,
		TraceID:     synthTraceA,
		Limit:       2,
	}
	p1, err := store.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, q)
	if err != nil || len(p1.Rows) != 2 || p1.Next == "" {
		t.Fatalf("page 1: err=%v rows=%d next=%t", err, len(p1.Rows), p1.Next != "")
	}

	// FiltersFromCursor must restore TraceID.
	restored, err := store.FiltersFromCursor(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, p1.Next)
	if err != nil {
		t.Fatalf("FiltersFromCursor: %v", err)
	}
	if restored.TraceID != synthTraceA {
		t.Fatalf("restored TraceID: got %q want %q", restored.TraceID, synthTraceA)
	}

	// Mismatched TraceID (different trace) must be rejected with ErrCursorInvalid.
	wrongTrace := q
	wrongTrace.TraceID = synthTraceB
	wrongTrace.Cursor = p1.Next
	if _, err := store.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, wrongTrace); !errors.Is(err, ErrCursorInvalid) {
		t.Fatalf("mismatched trace cursor: got %v want ErrCursorInvalid", err)
	}

	// Clearing TraceID on a trace-bound cursor must also be rejected with ErrCursorInvalid.
	noTrace := q
	noTrace.TraceID = ""
	noTrace.Cursor = p1.Next
	if _, err := store.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, noTrace); !errors.Is(err, ErrCursorInvalid) {
		t.Fatalf("cleared trace cursor: got %v want ErrCursorInvalid", err)
	}

	// Matching TraceID advances cleanly to page 2 and excludes trace B.
	p2q := q
	p2q.Cursor = p1.Next
	p2, err := store.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, p2q)
	if err != nil || len(p2.Rows) != 1 || p2.Next != "" {
		t.Fatalf("page 2: err=%v rows=%d next=%q", err, len(p2.Rows), p2.Next)
	}
	if p2.Rows[0].TraceID != synthTraceA || p2.Rows[0].Message != "trace A page row 0" {
		t.Fatalf("page 2 row: %+v", p2.Rows[0])
	}
}

func TestSavedViewTraceIDAndLegacyUpgrade(t *testing.T) {
	store, dbPath := freshStore(t)
	ctx := context.Background()

	// Simulate an older DB whose saved_views table lacked trace_id and idx_logs_ws_trace.
	if _, err := store.writer.ExecContext(ctx, `DROP TABLE saved_views`); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if _, err := store.writer.ExecContext(ctx, `DROP INDEX IF EXISTS `+IndexLogsWSTrace); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if _, err := store.writer.ExecContext(ctx, `CREATE TABLE saved_views (
		workspace_id TEXT NOT NULL,
		name TEXT NOT NULL,
		preset TEXT NOT NULL,
		min_severity INTEGER NOT NULL,
		sources TEXT NOT NULL,
		terms TEXT NOT NULL,
		predicates TEXT NOT NULL,
		PRIMARY KEY (workspace_id, name)
	)`); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if _, err := store.writer.ExecContext(ctx, `INSERT INTO saved_views(workspace_id, name, preset, min_severity, sources, terms, predicates)
		VALUES('ws_demo_a', 'legacy_view', '15m', 9, '["src_demo_api"]', '[]', '[]')`); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening must idempotently add trace_id column and idx_logs_ws_trace while keeping user_version=1.
	var err error
	store, err = Open(dbPath)
	if err != nil {
		t.Fatalf("reopen legacy: %v", err)
	}
	defer store.Close()

	var ver int
	if err := store.writer.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil {
		t.Fatal(err)
	}
	if ver != 1 {
		t.Fatalf("user_version after upgrade: got %d want 1", ver)
	}

	if err := store.SaveView(ctx, "ws_demo_a", SavedView{
		Name:        "trace_view",
		Preset:      "15m",
		MinSeverity: 1,
		TraceID:     synthTraceA,
		Sources:     []string{"src_demo_api"},
	}); err != nil {
		t.Fatalf("SaveView: %v", err)
	}

	views, err := store.ListViews(ctx, "ws_demo_a")
	if err != nil {
		t.Fatalf("ListViews: %v", err)
	}
	got := map[string]SavedView{}
	for _, v := range views {
		got[v.Name] = v
	}
	if got["legacy_view"].TraceID != "" {
		t.Fatalf("legacy_view trace_id: %q", got["legacy_view"].TraceID)
	}
	if got["trace_view"].TraceID != synthTraceA {
		t.Fatalf("trace_view trace_id: got %q want %q", got["trace_view"].TraceID, synthTraceA)
	}
	// Verify DB file permissions untouched and no extra schema errors.
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatal(err)
	}
	var nullCheck sql.NullString
	if err := store.writer.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='index' AND name=?`, IndexLogsWSTrace).Scan(&nullCheck); err != nil || !nullCheck.Valid {
		t.Fatalf("index missing after upgrade: %v %+v", err, nullCheck)
	}
}
