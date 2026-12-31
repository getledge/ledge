package sqlite

import (
	"context"
	"database/sql"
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

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	s, err := Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	s.SetDiskStatFunc(func(string) (DiskStat, error) {
		return DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})
	return s
}

func seedQueryOpEvents(t *testing.T, s *Store, now time.Time) {
	t.Helper()
	ctx := context.Background()
	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}

	eventsA := []model.Event{
		{
			EventID:        "22222222-0000-4000-8000-000000000001",
			EventTime:      now.Add(-6 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 9, SeverityText: "INFO",
			Message:    "healthcheck ok",
			Attributes: json.RawMessage(`{"http":{"status":200,"path":"/health"},"latency":10.5,"env":"prod"}`),
		},
		{
			EventID:        "22222222-0000-4000-8000-000000000002",
			EventTime:      now.Add(-5 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 13, SeverityText: "WARN",
			Message:    "payment retry slow",
			Attributes: json.RawMessage(`{"http":{"status":429,"path":"/api/v1/pay"},"latency":250.5,"env":"prod"}`),
		},
		{
			EventID:        "22222222-0000-4000-8000-000000000003",
			EventTime:      now.Add(-4 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 15, SeverityText: "WARN",
			Message:    "payment retry warning band",
			Attributes: json.RawMessage(`{"http":{"status":"500","path":"/api/v1/orders"},"latency":"999.9","env":"staging"}`),
		},
		{
			EventID:        "22222222-0000-4000-8000-000000000004",
			EventTime:      now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17, SeverityText: "ERROR",
			Message:    "payment gateway timeout",
			Attributes: json.RawMessage(`{"http":{"status":503,"path":"/api/v1/charge"},"latency":500.0,"env":"prod","pattern":"100%_a\\b_end"}`),
		},
		{
			EventID:        "22222222-0000-4000-8000-000000000005",
			EventTime:      now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17, SeverityText: "ERROR",
			Message:    "payment gateway healthcheck noise",
			Attributes: json.RawMessage(`{"http":{"status":500,"path":"/api/v2/charge"},"latency":500,"env":"prod","pattern":"100XYaZb_end"}`),
		},
		{
			EventID:        "22222222-0000-4000-8000-000000000006",
			EventTime:      now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 21, SeverityText: "FATAL",
			Message:    "database crash unrecoverable",
			Attributes: json.RawMessage(`{"http":{"status":true,"path":"/internal/db"},"latency":1200.25,"env":"prod"}`),
		},
	}

	rawA, err := json.Marshal(model.Batch{Version: model.NativeVersion, BatchID: "33333333-0000-4000-8000-000000000001", Events: eventsA})
	if err != nil {
		t.Fatal(err)
	}
	bA, err := model.ValidateNative(rawA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitNative(ctx, scopeA, bA, len(rawA)); err != nil {
		t.Fatal(err)
	}

	// Second workspace event that must never leak into ws_demo_a queries.
	rawB, err := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "33333333-0000-4000-8000-000000000002",
		Events: []model.Event{{
			EventID:        "22222222-0000-4000-8000-000000000099",
			EventTime:      now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17, SeverityText: "ERROR",
			Message:    "payment gateway timeout other workspace",
			Attributes: json.RawMessage(`{"http":{"status":503,"path":"/api/v1/charge"},"latency":500.0}`),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	bB, err := model.ValidateNative(rawB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitNative(ctx, scopeB, bB, len(rawB)); err != nil {
		t.Fatal(err)
	}
}

func TestSearchNumericAndStringPredicatesStrictTypesAndLikeEscaping(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	seedQueryOpEvents(t, s, now)

	ctx := context.Background()
	scopeA := model.Scope{WorkspaceID: "ws_demo_a"}
	baseQ := func() model.Query {
		return model.Query{
			Sources:     []string{"src_demo_api"},
			From:        now.Add(-10 * time.Minute).Format(time.RFC3339Nano),
			To:          now.Add(time.Minute).Format(time.RFC3339Nano),
			MinSeverity: 1,
			Limit:       50,
		}
	}

	// 1. Integer gte 500: matches 503 and 500, does NOT match string "500" or bool true or ws_demo_b
	q := baseQ()
	q.Predicates = []model.Predicate{{Path: []string{"http", "status"}, Op: "gte", Type: "integer", Value: json.RawMessage(`500`)}}
	rows, err := s.Search(ctx, scopeA, q)
	if err != nil {
		t.Fatalf("gte int: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("gte int got %d rows want 2: %+v", len(rows), rows)
	}
	for _, r := range rows {
		if r.EventID == "22222222-0000-4000-8000-000000000003" || r.EventID == "22222222-0000-4000-8000-000000000006" || r.EventID == "22222222-0000-4000-8000-000000000099" {
			t.Fatalf("gte int leaked wrong type or workspace row %s", r.EventID)
		}
	}

	// 2. Integer gt 500: matches only 503
	q = baseQ()
	q.Predicates = []model.Predicate{{Path: []string{"http", "status"}, Op: "gt", Type: "integer", Value: json.RawMessage(`500`)}}
	rows, err = s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 1 || rows[0].EventID != "22222222-0000-4000-8000-000000000004" {
		t.Fatalf("gt int got %+v err=%v", rows, err)
	}

	// 3. Real gte 500.0: matches 500.0 and 1200.25, does NOT match integer 500 or string "999.9"
	q = baseQ()
	q.Predicates = []model.Predicate{{Path: []string{"latency"}, Op: "gte", Type: "real", Value: json.RawMessage(`500.0`)}}
	rows, err = s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 2 {
		t.Fatalf("gte real got %d rows want 2, err=%v", len(rows), err)
	}

	// 4. Real lt 250.5: matches only 10.5
	q = baseQ()
	q.Predicates = []model.Predicate{{Path: []string{"latency"}, Op: "lt", Type: "real", Value: json.RawMessage(`250.5`)}}
	rows, err = s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 1 || rows[0].EventID != "22222222-0000-4000-8000-000000000001" {
		t.Fatalf("lt real got %+v err=%v", rows, err)
	}

	// 5. Real lte 250.5: matches 10.5 and 250.5
	q = baseQ()
	q.Predicates = []model.Predicate{{Path: []string{"latency"}, Op: "lte", Type: "real", Value: json.RawMessage(`250.5`)}}
	rows, err = s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 2 {
		t.Fatalf("lte real got %d rows want 2, err=%v", len(rows), err)
	}

	// 6. String prefix: /api/v1/ matches 3 rows
	q = baseQ()
	q.Predicates = []model.Predicate{{Path: []string{"http", "path"}, Op: "prefix", Type: "string", Value: json.RawMessage(`"/api/v1/"`)}}
	rows, err = s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 3 {
		t.Fatalf("prefix got %d rows want 3, err=%v", len(rows), err)
	}

	// 7. String contains with LIKE metacharacters (%, _, \) must match literal only
	q = baseQ()
	q.Predicates = []model.Predicate{{Path: []string{"pattern"}, Op: "contains", Type: "string", Value: json.RawMessage(`"100%_a\\b"`)}}
	rows, err = s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 1 || rows[0].EventID != "22222222-0000-4000-8000-000000000004" {
		t.Fatalf("escaped LIKE contains got %+v err=%v", rows, err)
	}

	// 8. String prefix on non-string field does not coerce integer/boolean
	q = baseQ()
	q.Predicates = []model.Predicate{{Path: []string{"http", "status"}, Op: "prefix", Type: "string", Value: json.RawMessage(`"50"`)}}
	rows, err = s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 1 || rows[0].EventID != "22222222-0000-4000-8000-000000000003" {
		t.Fatalf("prefix strict string type got %+v err=%v", rows, err)
	}
}

func TestSearchExcludeTermsExactSeveritiesExplainAndBudget(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	seedQueryOpEvents(t, s, now)

	ctx := context.Background()
	scopeA := model.Scope{WorkspaceID: "ws_demo_a"}
	baseQ := func() model.Query {
		return model.Query{
			Sources:     []string{"src_demo_api"},
			From:        now.Add(-10 * time.Minute).Format(time.RFC3339Nano),
			To:          now.Add(time.Minute).Format(time.RFC3339Nano),
			MinSeverity: 1,
			Limit:       50,
		}
	}

	// 1. Positive + Exclude FTS terms
	q := baseQ()
	q.Terms = []string{"payment"}
	q.ExcludeTerms = []string{"healthcheck"}
	rows, err := s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 3 {
		t.Fatalf("pos+exclude FTS got %d rows want 3, err=%v", len(rows), err)
	}
	for _, r := range rows {
		if strings.Contains(strings.ToLower(r.Message), "healthcheck") {
			t.Fatalf("excluded term matched: %s", r.Message)
		}
	}

	// 2. Standalone ExcludeTerms without positive Terms
	q = baseQ()
	q.ExcludeTerms = []string{"healthcheck", "crash"}
	rows, err = s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 3 {
		t.Fatalf("standalone exclude FTS got %d rows want 3, err=%v", len(rows), err)
	}
	for _, r := range rows {
		low := strings.ToLower(r.Message)
		if strings.Contains(low, "healthcheck") || strings.Contains(low, "crash") {
			t.Fatalf("standalone exclude leaked: %s", r.Message)
		}
	}

	// Verify EXPLAIN QUERY PLAN for standalone exclude uses time index
	plan, err := explainSearch(ctx, s, scopeA, q)
	if err != nil {
		t.Fatalf("explainSearch: %v", err)
	}
	if !strings.Contains(plan, "idx_logs_time") {
		t.Fatalf("standalone exclude plan did not use idx_logs_time:\n%s", plan)
	}

	// 3. FTS operator injection in ExcludeTerms is safely quoted as literal
	q = baseQ()
	q.ExcludeTerms = []string{`" OR "payment`, `NOT healthcheck`}
	rows, err = s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 6 {
		t.Fatalf("quoted exclude injection got %d rows want 6, err=%v", len(rows), err)
	}

	// 4. Exact severity band WARN (13 -> 13..16) matches 13 and 15, excludes INFO (9), ERROR (17), FATAL (21)
	q = baseQ()
	q.Severities = []int{13}
	rows, err = s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 2 {
		t.Fatalf("exact WARN got %d rows want 2, err=%v", len(rows), err)
	}
	for _, r := range rows {
		if r.SeverityNumber < 13 || r.SeverityNumber > 16 {
			t.Fatalf("exact WARN matched severity %d", r.SeverityNumber)
		}
	}

	// 5. Multi-severity WARN + FATAL ([13, 21])
	q = baseQ()
	q.Severities = []int{21, 13}
	rows, err = s.Search(ctx, scopeA, q)
	if err != nil || len(rows) != 3 {
		t.Fatalf("multi WARN+FATAL got %d rows want 3, err=%v", len(rows), err)
	}

	// 6. Histogram reflects ExcludeTerms, Severities, and new predicates
	q = baseQ()
	q.Severities = []int{17}
	q.ExcludeTerms = []string{"healthcheck"}
	q.Predicates = []model.Predicate{{Path: []string{"http", "status"}, Op: "gte", Type: "integer", Value: json.RawMessage(`500`)}}
	hist, err := s.Histogram(ctx, scopeA, q, 12)
	if err != nil || hist.Omitted {
		t.Fatalf("Histogram err=%v omitted=%v", err, hist.Omitted)
	}
	var total int64
	for _, b := range hist.Buckets {
		total += b.Total
	}
	if total != 1 {
		t.Fatalf("Histogram total = %d want 1", total)
	}
}

func TestCursorPaginationFreezesExcludeTermsSeveritiesAndNewPreds(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	seedQueryOpEvents(t, s, now)

	ctx := context.Background()
	scopeA := model.Scope{WorkspaceID: "ws_demo_a"}
	q := model.Query{
		Sources:      []string{"src_demo_api"},
		From:         now.Add(-10 * time.Minute).Format(time.RFC3339Nano),
		To:           now.Add(time.Minute).Format(time.RFC3339Nano),
		MinSeverity:  1,
		Severities:   []int{13, 17},
		ExcludeTerms: []string{"healthcheck"},
		Predicates:   []model.Predicate{{Path: []string{"http", "path"}, Op: "prefix", Type: "string", Value: json.RawMessage(`"/api/"`)}},
		Limit:        1,
	}

	p1, err := s.ReadPage(ctx, scopeA, q)
	if err != nil || len(p1.Rows) != 1 || p1.Next == "" {
		t.Fatalf("page 1: rows=%d next=%q err=%v", len(p1.Rows), p1.Next, err)
	}

	// FiltersFromCursor restores ExcludeTerms and Severities
	restored, err := s.FiltersFromCursor(ctx, scopeA, p1.Next)
	if err != nil {
		t.Fatalf("FiltersFromCursor: %v", err)
	}
	if len(restored.Severities) != 2 || restored.Severities[0] != 13 || restored.Severities[1] != 17 {
		t.Fatalf("restored Severities = %v", restored.Severities)
	}
	if len(restored.ExcludeTerms) != 1 || restored.ExcludeTerms[0] != "healthcheck" {
		t.Fatalf("restored ExcludeTerms = %v", restored.ExcludeTerms)
	}

	// Tampered ExcludeTerms fails with ErrCursorInvalid
	badEx := q
	badEx.Cursor = p1.Next
	badEx.ExcludeTerms = []string{"other"}
	if _, err := s.ReadPage(ctx, scopeA, badEx); !errors.Is(err, ErrCursorInvalid) {
		t.Fatalf("tampered ExcludeTerms err=%v want ErrCursorInvalid", err)
	}

	// Tampered Severities fails with ErrCursorInvalid
	badSev := q
	badSev.Cursor = p1.Next
	badSev.Severities = []int{17}
	if _, err := s.ReadPage(ctx, scopeA, badSev); !errors.Is(err, ErrCursorInvalid) {
		t.Fatalf("tampered Severities err=%v want ErrCursorInvalid", err)
	}

	// Page 2 succeeds cleanly with restored query
	p2, err := s.ReadPage(ctx, scopeA, restored)
	if err != nil || len(p2.Rows) != 1 || p2.Rows[0].EventID == p1.Rows[0].EventID {
		t.Fatalf("page 2: rows=%+v err=%v", p2.Rows, err)
	}
}

func TestSavedViewsMigrationAndRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "ledge.db")

	// Open normally, then simulate an older saved_views table missing exclude_terms and severities.
	s1, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	ctx := context.Background()
	_, err = s1.writer.ExecContext(ctx, `DROP TABLE saved_views`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s1.writer.ExecContext(ctx, `CREATE TABLE saved_views (
		workspace_id TEXT NOT NULL,
		name TEXT NOT NULL,
		preset TEXT NOT NULL,
		min_severity INTEGER NOT NULL,
		sources TEXT NOT NULL,
		terms TEXT NOT NULL,
		predicates TEXT NOT NULL,
		trace_id TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (workspace_id, name)
	)`)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open must additively migrate saved_views while keeping PRAGMA user_version = 1.
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open 2 after legacy saved_views: %v", err)
	}
	defer s2.Close()

	var uv int
	if err := s2.writer.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&uv); err != nil || uv != 1 {
		t.Fatalf("PRAGMA user_version = %d err=%v want 1", uv, err)
	}

	want := SavedView{
		Name:         "api_errors",
		Preset:       "1h",
		MinSeverity:  1,
		Severities:   []int{13, 17},
		Sources:      []string{"src_demo_api"},
		Terms:        []string{"payment"},
		ExcludeTerms: []string{"healthcheck"},
		Predicates: []model.Predicate{
			{Path: []string{"http", "status"}, Op: "gte", Type: "integer", Value: json.RawMessage(`500`)},
			{Path: []string{"http", "path"}, Op: "prefix", Type: "string", Value: json.RawMessage(`"/api/"`)},
		},
	}
	if err := s2.SaveView(ctx, "ws_demo_a", want); err != nil {
		t.Fatalf("SaveView: %v", err)
	}
	got, err := s2.ListViews(ctx, "ws_demo_a")
	if err != nil || len(got) != 1 {
		t.Fatalf("ListViews: %+v err=%v", got, err)
	}
	if len(got[0].Severities) != 2 || len(got[0].ExcludeTerms) != 1 || got[0].ExcludeTerms[0] != "healthcheck" || len(got[0].Predicates) != 2 {
		t.Fatalf("SavedView round-trip mismatch: %+v", got[0])
	}
	_ = sql.ErrNoRows
}

func TestLiveFilteringWithNewOperatorsExcludesAndSeverities(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	seedQueryOpEvents(t, s, now)

	ctx := context.Background()
	scopeA := model.Scope{WorkspaceID: "ws_demo_a"}

	filter := LiveFilter{
		Sources:      []string{"src_demo_api"},
		MinSeverity:  1,
		Severities:   []int{17},
		Terms:        []string{"payment"},
		ExcludeTerms: []string{"healthcheck"},
		Predicates: []model.Predicate{
			{Path: []string{"http", "status"}, Op: "gt", Type: "integer", Value: json.RawMessage(`500`)},
			{Path: []string{"latency"}, Op: "gte", Type: "real", Value: json.RawMessage(`500.0`)},
			{Path: []string{"http", "path"}, Op: "prefix", Type: "string", Value: json.RawMessage(`"/API/v1/"`)},
			{Path: []string{"pattern"}, Op: "contains", Type: "string", Value: json.RawMessage(`"100%_a\\b"`)},
		},
	}

	// HeadlessTail
	rows, _, gap, err := s.HeadlessTail(ctx, scopeA, filter, 50)
	if err != nil || gap || len(rows) != 1 || rows[0].EventID != "22222222-0000-4000-8000-000000000004" {
		t.Fatalf("HeadlessTail got rows=%+v gap=%v err=%v", rows, gap, err)
	}

	// HeadlessPoll
	pRows, _, pGap, err := s.HeadlessPoll(ctx, scopeA, 0, filter, 50)
	if err != nil || pGap || len(pRows) != 1 || pRows[0].EventID != "22222222-0000-4000-8000-000000000004" {
		t.Fatalf("HeadlessPoll got rows=%+v gap=%v err=%v", pRows, pGap, err)
	}

	// Live Poll
	page, err := s.Poll(ctx, scopeA, LiveCursor{}, filter, now.UnixMicro())
	if err != nil || page.Gap || len(page.Rows) != 1 || page.Rows[0].EventID != "22222222-0000-4000-8000-000000000004" {
		t.Fatalf("Poll got page=%+v err=%v", page, err)
	}
}

func TestStandaloneExcludeTermsUnder100kStepBudget(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	ctx := context.Background()
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}

	// Insert 150 events where most contain "common_noise"
	events := make([]model.Event, 0, 150)
	for i := 0; i < 150; i++ {
		msg := "common_noise heartbeat ok"
		if i%10 == 0 {
			msg = fmt.Sprintf("important order event %d", i)
		}
		events = append(events, model.Event{
			EventID:        fmt.Sprintf("44444444-0000-4000-8000-%012d", i+1),
			EventTime:      now.Add(-time.Duration(150-i) * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 9, SeverityText: "INFO",
			Message:    msg,
			Attributes: json.RawMessage(`{"idx":` + fmt.Sprintf("%d", i) + `}`),
		})
	}
	raw, err := json.Marshal(model.Batch{Version: model.NativeVersion, BatchID: "44444444-0000-4000-8000-000000000001", Events: events})
	if err != nil {
		t.Fatal(err)
	}
	b, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitNative(ctx, scope, b, len(raw)); err != nil {
		t.Fatal(err)
	}

	page, err := s.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, model.Query{
		Sources:      []string{"src_demo_api"},
		From:         now.Add(-10 * time.Minute).Format(time.RFC3339Nano),
		To:           now.Add(time.Minute).Format(time.RFC3339Nano),
		MinSeverity:  1,
		ExcludeTerms: []string{"common_noise"},
		Limit:        50,
	})
	if err != nil {
		t.Fatalf("standalone exclude over 150 rows failed: %v", err)
	}
	if len(page.Rows) != 15 {
		t.Fatalf("got %d rows want 15", len(page.Rows))
	}
}
