package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
)

func commitSyntheticBatch(t *testing.T, s *Store, scope model.Scope, batchNum int, events []model.Event) int64 {
	t.Helper()
	b := model.Batch{
		Version: model.NativeVersion,
		BatchID: fmt.Sprintf("%08x-0000-4000-8000-%012x", batchNum, 1),
		Events:  events,
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	valid, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatalf("validate batch: %v", err)
	}
	res, err := s.CommitNative(context.Background(), scope, valid, len(raw))
	if err != nil {
		t.Fatalf("commit batch: %v", err)
	}
	var rcpt struct {
		FirstIngestID string `json:"first_ingest_id"`
	}
	if err := json.Unmarshal(res.Body, &rcpt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	id, err := strconv.ParseInt(rcpt.FirstIngestID, 10, 64)
	if err != nil {
		t.Fatalf("parse first_ingest_id %q: %v", rcpt.FirstIngestID, err)
	}
	return id
}

func TestSurroundingOrderingBoundsIsolationAndRetention(t *testing.T) {
	store, _ := freshStore(t)
	ctx := context.Background()
	base := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return base })

	scopeA1 := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeA2 := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_other"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}

	if err := store.CreateSourceWithToken(ctx, "ws_demo_a", "src_demo_other", "other-svc", "staging", "tok_other_1", strings.Repeat("a", 64), "primary"); err != nil {
		t.Fatalf("create second source: %v", err)
	}

	// Insert an old event outside the 7d retention cutoff.
	store.SetClock(func() time.Time { return base.Add(-8 * 24 * time.Hour) })
	expiredID := commitSyntheticBatch(t, store, scopeA1, 1, []model.Event{{
		EventID:        "10000000-0000-4000-8000-000000000001",
		EventTime:      base.Add(-8 * 24 * time.Hour).Format(time.RFC3339Nano),
		SeverityNumber: 9,
		SeverityText:   "INFO",
		Message:        "expired old event",
		Attributes:     json.RawMessage(`{}`),
	}})

	// Insert 60 events in ws_demo_a / src_demo_api, including tied timestamps.
	store.SetClock(func() time.Time { return base })
	eventsA1 := make([]model.Event, 0, 60)
	for i := 0; i < 60; i++ {
		ts := base.Add(time.Duration(i) * time.Second)
		// Create a 3-way timestamp tie around index 30 (indices 29, 30, 31).
		if i >= 29 && i <= 31 {
			ts = base.Add(30 * time.Second)
		}
		ev := model.Event{
			EventID:        fmt.Sprintf("20000000-0000-4000-8000-%012d", i+1),
			EventTime:      ts.Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        fmt.Sprintf("seq-%02d", i),
			Attributes:     json.RawMessage(fmt.Sprintf(`{"idx":%d}`, i)),
		}
		if i == 30 {
			ev.TraceID = strPtr(synthTraceA)
			ev.SpanID = strPtr(synthSpanA1)
		}
		eventsA1 = append(eventsA1, ev)
	}
	firstA1ID := commitSyntheticBatch(t, store, scopeA1, 2, eventsA1)
	anchorID := firstA1ID + 30

	// Interleave events from another source in the same workspace and another workspace.
	commitSyntheticBatch(t, store, scopeA2, 3, []model.Event{{
		EventID:        "30000000-0000-4000-8000-000000000001",
		EventTime:      base.Add(30 * time.Second).Format(time.RFC3339Nano),
		SeverityNumber: 17,
		SeverityText:   "ERROR",
		Message:        "other source noise",
		Attributes:     json.RawMessage(`{}`),
	}})
	firstBID := commitSyntheticBatch(t, store, scopeB, 4, []model.Event{{
		EventID:        "40000000-0000-4000-8000-000000000001",
		EventTime:      base.Add(30 * time.Second).Format(time.RFC3339Nano),
		SeverityNumber: 17,
		SeverityText:   "ERROR",
		Message:        "other workspace secret",
		Attributes:     json.RawMessage(`{}`),
	}})

	// Verify EXPLAIN QUERY PLAN uses idx_logs_time without temp B-tree.
	beforePlan, afterPlan, err := explainSurrounding(ctx, store, "ws_demo_a", "src_demo_api", base.Add(30*time.Second).UnixMicro(), anchorID)
	if err != nil {
		t.Fatalf("explainSurrounding: %v", err)
	}
	for name, plan := range map[string]string{"before": beforePlan, "after": afterPlan} {
		if !strings.Contains(plan, IndexLogsTime) {
			t.Fatalf("%s plan does not use %s: %s", name, IndexLogsTime, plan)
		}
		if strings.Contains(strings.ToUpper(plan), "TEMP B-TREE") {
			t.Fatalf("%s plan uses TEMP B-TREE: %s", name, plan)
		}
	}

	// Default clamping: negative before/after defaults to 10.
	wsA := model.Scope{WorkspaceID: "ws_demo_a"}
	res, err := store.Surrounding(ctx, wsA, anchorID, -1, -5)
	if err != nil {
		t.Fatalf("Surrounding default: %v", err)
	}
	if res.Anchor.IngestID != strconv.FormatInt(anchorID, 10) || res.Anchor.Message != "seq-30" {
		t.Fatalf("unexpected anchor: %+v", res.Anchor)
	}
	if res.Anchor.TraceID != synthTraceA || res.Anchor.SpanID != synthSpanA1 {
		t.Fatalf("anchor trace/span not preserved: trace=%q span=%q", res.Anchor.TraceID, res.Anchor.SpanID)
	}
	if len(res.Before) != 10 || len(res.After) != 10 {
		t.Fatalf("default counts = (%d, %d), want (10, 10)", len(res.Before), len(res.After))
	}
	// Verify chronological ordering including tie-breaking on (event_time, ingest_id).
	for i, rec := range res.Before {
		want := fmt.Sprintf("seq-%02d", 20+i)
		if rec.Message != want || rec.SourceID != "src_demo_api" {
			t.Fatalf("before[%d] = (%s, %s), want (%s, src_demo_api)", i, rec.Message, rec.SourceID, want)
		}
	}
	for i, rec := range res.After {
		want := fmt.Sprintf("seq-%02d", 31+i)
		if rec.Message != want || rec.SourceID != "src_demo_api" {
			t.Fatalf("after[%d] = (%s, %s), want (%s, src_demo_api)", i, rec.Message, rec.SourceID, want)
		}
	}

	// Upper clamping: >25 clamps to 25.
	clamped, err := store.Surrounding(ctx, wsA, anchorID, 100, 50)
	if err != nil {
		t.Fatalf("Surrounding clamp 25: %v", err)
	}
	if len(clamped.Before) != 25 || len(clamped.After) != 25 {
		t.Fatalf("clamped counts = (%d, %d), want (25, 25)", len(clamped.Before), len(clamped.After))
	}
	if clamped.Before[0].Message != "seq-05" || clamped.Before[24].Message != "seq-29" {
		t.Fatalf("clamped before range = [%s..%s]", clamped.Before[0].Message, clamped.Before[24].Message)
	}
	if clamped.After[0].Message != "seq-31" || clamped.After[24].Message != "seq-55" {
		t.Fatalf("clamped after range = [%s..%s]", clamped.After[0].Message, clamped.After[24].Message)
	}

	// Explicit zero bounds return empty slices.
	zeroRes, err := store.Surrounding(ctx, wsA, anchorID, 0, 0)
	if err != nil {
		t.Fatalf("Surrounding zero: %v", err)
	}
	if len(zeroRes.Before) != 0 || len(zeroRes.After) != 0 || zeroRes.Before == nil || zeroRes.After == nil {
		t.Fatalf("zero bounds unexpected: before=%v after=%v", zeroRes.Before, zeroRes.After)
	}

	// Expired anchor returns ErrNotFound, and expired neighbors are excluded from Before.
	if _, err := store.Surrounding(ctx, wsA, expiredID, 5, 5); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired anchor err = %v, want ErrNotFound", err)
	}
	firstRes, err := store.Surrounding(ctx, wsA, firstA1ID, 10, 2)
	if err != nil {
		t.Fatalf("first retained event: %v", err)
	}
	if len(firstRes.Before) != 0 {
		t.Fatalf("expected expired neighbor excluded, got %d before rows: %+v", len(firstRes.Before), firstRes.Before)
	}

	// Cross-workspace anchor returns ErrNotFound.
	if _, err := store.Surrounding(ctx, model.Scope{WorkspaceID: "ws_demo_b"}, anchorID, 5, 5); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-workspace err = %v, want ErrNotFound", err)
	}
	if _, err := store.Surrounding(ctx, wsA, firstBID, 5, 5); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-workspace B->A err = %v, want ErrNotFound", err)
	}
	// Missing/non-positive IDs return ErrNotFound.
	if _, err := store.Surrounding(ctx, wsA, 999999, 5, 5); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing ID err = %v, want ErrNotFound", err)
	}
	if _, err := store.Surrounding(ctx, wsA, 0, 5, 5); !errors.Is(err, ErrNotFound) {
		t.Fatalf("zero ID err = %v, want ErrNotFound", err)
	}
}

func TestHistogramExactBucketsIsolationAndOmission(t *testing.T) {
	store, _ := freshStore(t)
	ctx := context.Background()
	base := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return base.Add(25 * time.Minute) })

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}

	// Window: [12:00, 12:24) with 24 buckets => 1 minute per bucket.
	// Place events across all 6 severities in known buckets.
	evsA := []model.Event{
		// Bucket 0: 12:00:10 -> TRACE(1), DEBUG(5)
		{EventID: "50000000-0000-4000-8000-000000000001", EventTime: base.Add(10 * time.Second).Format(time.RFC3339Nano), SeverityNumber: 1, SeverityText: "TRACE", Message: "m trace", Attributes: json.RawMessage(`{"env":"prod"}`)},
		{EventID: "50000000-0000-4000-8000-000000000002", EventTime: base.Add(20 * time.Second).Format(time.RFC3339Nano), SeverityNumber: 5, SeverityText: "DEBUG", Message: "m debug", Attributes: json.RawMessage(`{"env":"prod"}`)},
		// Bucket 5: 12:05:00..12:05:50 -> 2 INFO(9,10), 1 WARN(13)
		{EventID: "50000000-0000-4000-8000-000000000003", EventTime: base.Add(5 * time.Minute).Format(time.RFC3339Nano), SeverityNumber: 9, SeverityText: "INFO", Message: "m info1", Attributes: json.RawMessage(`{"env":"prod"}`)},
		{EventID: "50000000-0000-4000-8000-000000000004", EventTime: base.Add(5*time.Minute + 30*time.Second).Format(time.RFC3339Nano), SeverityNumber: 9, SeverityText: "INFO", Message: "m info2", Attributes: json.RawMessage(`{"env":"staging"}`)},
		{EventID: "50000000-0000-4000-8000-000000000005", EventTime: base.Add(5*time.Minute + 45*time.Second).Format(time.RFC3339Nano), SeverityNumber: 13, SeverityText: "WARN", Message: "m warn", Attributes: json.RawMessage(`{"env":"prod"}`)},
		// Bucket 23: 12:23:59 -> 1 ERROR(17), 1 FATAL(21)
		{EventID: "50000000-0000-4000-8000-000000000006", EventTime: base.Add(23*time.Minute + 50*time.Second).Format(time.RFC3339Nano), SeverityNumber: 17, SeverityText: "ERROR", Message: "m error", Attributes: json.RawMessage(`{"env":"prod"}`)},
		{EventID: "50000000-0000-4000-8000-000000000007", EventTime: base.Add(23*time.Minute + 59*time.Second).Format(time.RFC3339Nano), SeverityNumber: 21, SeverityText: "FATAL", Message: "m fatal", Attributes: json.RawMessage(`{"env":"prod"}`)},
	}
	commitSyntheticBatch(t, store, scopeA, 10, evsA)

	// Workspace B event in bucket 5 must NEVER appear in ws_demo_a histogram.
	commitSyntheticBatch(t, store, scopeB, 11, []model.Event{{
		EventID:        "60000000-0000-4000-8000-000000000001",
		EventTime:      base.Add(5*time.Minute + 15*time.Second).Format(time.RFC3339Nano),
		SeverityNumber: 21,
		SeverityText:   "FATAL",
		Message:        "other ws fatal",
		Attributes:     json.RawMessage(`{}`),
	}})

	q := model.Query{
		From:        base.Format(time.RFC3339Nano),
		To:          base.Add(24 * time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Limit:       200,
	}

	hist, err := store.Histogram(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, q, 24)
	if err != nil {
		t.Fatalf("Histogram: %v", err)
	}
	if hist.Omitted {
		t.Fatal("expected Omitted=false for small query")
	}
	if len(hist.Buckets) != 24 {
		t.Fatalf("buckets len = %d, want 24", len(hist.Buckets))
	}

	b0 := hist.Buckets[0]
	if b0.Trace != 1 || b0.Debug != 1 || b0.Total != 2 {
		t.Fatalf("bucket[0] = %+v, want trace=1 debug=1 total=2", b0)
	}
	b5 := hist.Buckets[5]
	if b5.Info != 2 || b5.Warn != 1 || b5.Fatal != 0 || b5.Total != 3 {
		t.Fatalf("bucket[5] = %+v, want info=2 warn=1 fatal=0 total=3", b5)
	}
	b23 := hist.Buckets[23]
	if b23.Error != 1 || b23.Fatal != 1 || b23.Total != 2 {
		t.Fatalf("bucket[23] = %+v, want error=1 fatal=1 total=2", b23)
	}

	var grandTotal int64
	for _, b := range hist.Buckets {
		grandTotal += b.Total
	}
	if grandTotal != 7 {
		t.Fatalf("grandTotal = %d, want 7", grandTotal)
	}

	// Verify bucket clamping: <12 clamps to 12, >48 clamps to 48, <=0 defaults to 24.
	h12, err := store.Histogram(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, q, 5)
	if err != nil || len(h12.Buckets) != 12 {
		t.Fatalf("clamp min: len=%d err=%v", len(h12.Buckets), err)
	}
	h48, err := store.Histogram(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, q, 100)
	if err != nil || len(h48.Buckets) != 48 {
		t.Fatalf("clamp max: len=%d err=%v", len(h48.Buckets), err)
	}
	hDef, err := store.Histogram(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, q, 0)
	if err != nil || len(hDef.Buckets) != 24 {
		t.Fatalf("clamp default: len=%d err=%v", len(hDef.Buckets), err)
	}

	// Verify predicate filtering in histogram.
	qPred := q
	qPred.Predicates = []model.Predicate{{Path: []string{"env"}, Op: "eq", Type: "string", Value: json.RawMessage(`"staging"`)}}
	hPred, err := store.Histogram(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, qPred, 24)
	if err != nil {
		t.Fatalf("Histogram predicate: %v", err)
	}
	if hPred.Buckets[5].Info != 1 || hPred.Buckets[5].Total != 1 {
		t.Fatalf("predicate bucket[5] = %+v, want info=1 total=1", hPred.Buckets[5])
	}

	// Workspace B sees only its own event.
	hB, err := store.Histogram(ctx, model.Scope{WorkspaceID: "ws_demo_b"}, q, 24)
	if err != nil {
		t.Fatalf("Histogram ws_demo_b: %v", err)
	}
	if hB.Buckets[5].Fatal != 1 || hB.Buckets[5].Total != 1 {
		t.Fatalf("ws_demo_b bucket[5] = %+v, want fatal=1 total=1", hB.Buckets[5])
	}

	// Honest Omitted:true when VM-step budget trips.
	// Insert enough rows to trip the real 100k VM-step cap on an unindexed JSON scan.
	batchNum := 100
	for b := 0; b < 30; b++ {
		evs := make([]model.Event, 200)
		for i := 0; i < 200; i++ {
			ts := base.Add(time.Duration(b*200+i) * 100 * time.Millisecond)
			evs[i] = model.Event{
				EventID:        fmt.Sprintf("7%07x-0000-4000-8000-%012d", b+1, i+1),
				EventTime:      ts.Format(time.RFC3339Nano),
				SeverityNumber: 9,
				SeverityText:   "INFO",
				Message:        "bulk histogram volume filler",
				Attributes:     json.RawMessage(`{"env":"bulk","nested":{"a":1,"b":2}}`),
			}
		}
		commitSyntheticBatch(t, store, scopeA, batchNum, evs)
		batchNum++
	}
	qBroad := model.Query{
		From:        base.Format(time.RFC3339Nano),
		To:          base.Add(24 * time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Predicates:  []model.Predicate{{Path: []string{"nested", "a"}, Op: "eq", Type: "integer", Value: json.RawMessage(`1`)}},
		Limit:       200,
	}
	omittedRes, err := store.Histogram(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, qBroad, 24)
	if err != nil {
		t.Fatalf("broad Histogram returned error instead of honest omission: %v", err)
	}
	if !omittedRes.Omitted || len(omittedRes.Buckets) != 0 {
		t.Fatalf("expected Omitted=true and empty buckets on 100k VM-step cap, got omitted=%v buckets=%d", omittedRes.Omitted, len(omittedRes.Buckets))
	}
}
