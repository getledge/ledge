package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
)

func commitPredEvent(t *testing.T, store *Store, scope model.Scope, n int, when time.Time, msg, attrs string) {
	t.Helper()
	when = when.UTC().Truncate(time.Microsecond)
	b := model.Batch{
		Version: model.NativeVersion,
		BatchID: fmt.Sprintf("%08x-0000-4000-8000-%012x", 7000+n, 1),
		Events: []model.Event{{
			EventID:        fmt.Sprintf("%08x-0000-4000-8000-%012x", 8000+n, 1),
			EventTime:      when.Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        msg,
			Attributes:     json.RawMessage(attrs),
		}},
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatalf("ValidateNative(%s): %v", msg, err)
	}
	if _, err := store.CommitNative(context.Background(), scope, valid, len(raw)); err != nil {
		t.Fatalf("CommitNative(%s): %v", msg, err)
	}
}

func msgSet(rows []model.Record) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Message
	}
	sort.Strings(out)
	return out
}

func TestPredicatesNeqAndExistsSearchAndLiveParity(t *testing.T) {
	store, _ := freshStore(t)
	ctx := context.Background()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}

	fixtures := []struct {
		msg   string
		attrs string
	}{
		{"r_str_prod", `{"env":"prod","task":{"attempt":1},"ratio":1.5,"ok":true,"nullable":null}`},
		{"r_str_stage", `{"env":"staging","task":{"attempt":2},"ratio":2.5,"ok":false,"nullable":"set"}`},
		{"r_str_dev", `{"env":"dev","task":{"attempt":3},"ratio":3.5,"ok":false}`},
		{"r_wrong_types", `{"env":42,"task":{"attempt":"1"},"ratio":1,"ok":"true"}`},
		{"r_missing", `{"other":"x"}`},
		{"r_empty_nested", `{"task":{}}`},
	}
	for i, fx := range fixtures {
		commitPredEvent(t, store, scope, i+1, now.Add(-time.Duration(len(fixtures)-i)*time.Second), fx.msg, fx.attrs)
	}

	baseQ := model.Query{
		Sources:     []string{"src_demo_api"},
		From:        now.Add(-time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Limit:       200,
	}

	cases := []struct {
		name string
		pred model.Predicate
		want []string
	}{
		{
			name: "neq-string",
			pred: model.Predicate{Path: []string{"env"}, Op: "neq", Type: "string", Value: []byte(`"prod"`)},
			want: []string{"r_str_dev", "r_str_stage"},
		},
		{
			name: "neq-integer",
			pred: model.Predicate{Path: []string{"task", "attempt"}, Op: "neq", Type: "integer", Value: []byte("1")},
			want: []string{"r_str_dev", "r_str_stage"},
		},
		{
			name: "neq-real",
			pred: model.Predicate{Path: []string{"ratio"}, Op: "neq", Type: "real", Value: []byte("1.5")},
			want: []string{"r_str_dev", "r_str_stage"},
		},
		{
			name: "neq-boolean-true",
			pred: model.Predicate{Path: []string{"ok"}, Op: "neq", Type: "boolean", Value: []byte("true")},
			want: []string{"r_str_dev", "r_str_stage"},
		},
		{
			name: "neq-boolean-false",
			pred: model.Predicate{Path: []string{"ok"}, Op: "neq", Type: "boolean", Value: []byte("false")},
			want: []string{"r_str_prod"},
		},
		{
			name: "exists-nested",
			pred: model.Predicate{Path: []string{"task", "attempt"}, Op: "exists"},
			want: []string{"r_str_dev", "r_str_prod", "r_str_stage", "r_wrong_types"},
		},
		{
			name: "exists-includes-json-null",
			pred: model.Predicate{Path: []string{"nullable"}, Op: "exists", Type: "any"},
			want: []string{"r_str_prod", "r_str_stage"},
		},
		{
			name: "exists-object-value",
			pred: model.Predicate{Path: []string{"task"}, Op: "exists", Type: "exists"},
			want: []string{"r_empty_nested", "r_str_dev", "r_str_prod", "r_str_stage", "r_wrong_types"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQ
			q.Predicates = []model.Predicate{tc.pred}
			page, err := store.ReadPage(ctx, scope, q)
			if err != nil {
				t.Fatalf("ReadPage: %v", err)
			}
			gotSearch := msgSet(page.Rows)

			livePage, err := store.Poll(ctx, scope, LiveCursor{}, LiveFilter{
				Sources:     []string{"src_demo_api"},
				MinSeverity: 1,
				Predicates:  []model.Predicate{tc.pred},
			}, 0)
			if err != nil {
				t.Fatalf("Poll: %v", err)
			}
			gotLive := msgSet(livePage.Rows)

			if fmt.Sprint(gotSearch) != fmt.Sprint(tc.want) {
				t.Fatalf("ReadPage=%v want %v", gotSearch, tc.want)
			}
			if fmt.Sprint(gotLive) != fmt.Sprint(tc.want) {
				t.Fatalf("Poll=%v want %v (search=%v)", gotLive, tc.want, gotSearch)
			}
		})
	}
}

func TestPredicatesNeqAndExistsCursorPagination(t *testing.T) {
	store, _ := freshStore(t)
	ctx := context.Background()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}

	commitPredEvent(t, store, scope, 1, now.Add(-30*time.Second), "m1", `{"env":"staging"}`)
	commitPredEvent(t, store, scope, 2, now.Add(-20*time.Second), "m2", `{"env":"dev"}`)
	commitPredEvent(t, store, scope, 3, now.Add(-10*time.Second), "m3", `{"env":"prod"}`)
	commitPredEvent(t, store, scope, 4, now.Add(-5*time.Second), "m4", `{"env":"qa"}`)

	// Paginate neq with Limit=1 across all 3 non-prod rows.
	neqQ := model.Query{
		Sources:     []string{"src_demo_api"},
		From:        now.Add(-time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Predicates:  []model.Predicate{{Path: []string{"env"}, Op: "neq", Type: "string", Value: []byte(`"prod"`)}},
		Limit:       1,
	}
	var seen []string
	curQ := neqQ
	for i := 0; i < 5; i++ {
		page, err := store.ReadPage(ctx, scope, curQ)
		if err != nil {
			t.Fatalf("neq page %d: %v", i, err)
		}
		for _, r := range page.Rows {
			seen = append(seen, r.Message)
		}
		if page.Next == "" {
			break
		}
		// Tampering op from neq to eq with the signed cursor must fail.
		tampered := neqQ
		tampered.Cursor = page.Next
		tampered.Predicates = []model.Predicate{{Path: []string{"env"}, Op: "eq", Type: "string", Value: []byte(`"prod"`)}}
		if _, err := store.ReadPage(ctx, scope, tampered); !errors.Is(err, ErrCursorInvalid) {
			t.Fatalf("tampered neq->eq cursor: got %v want ErrCursorInvalid", err)
		}
		curQ.Cursor = page.Next
	}
	if fmt.Sprint(seen) != "[m4 m2 m1]" {
		t.Fatalf("neq paginated rows = %v want [m4 m2 m1]", seen)
	}

	// Paginate exists with Limit=2, also verifying Type normalization ("any" vs "") matches cursor.
	exQ := model.Query{
		Sources:     []string{"src_demo_api"},
		From:        now.Add(-time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Predicates:  []model.Predicate{{Path: []string{"env"}, Op: "exists", Type: "any"}},
		Limit:       2,
	}
	p1, err := store.ReadPage(ctx, scope, exQ)
	if err != nil || len(p1.Rows) != 2 || p1.Next == "" {
		t.Fatalf("exists page 1: err=%v rows=%d next=%t", err, len(p1.Rows), p1.Next != "")
	}
	// Changing exists to missing must fail with ErrCursorInvalid.
	tamperedEx := exQ
	tamperedEx.Cursor = p1.Next
	tamperedEx.Predicates = []model.Predicate{{Path: []string{"env"}, Op: "missing"}}
	if _, err := store.ReadPage(ctx, scope, tamperedEx); !errors.Is(err, ErrCursorInvalid) {
		t.Fatalf("tampered exists->missing cursor: got %v want ErrCursorInvalid", err)
	}
	// Continuing with normalized empty Type on exists must succeed.
	nextEx := exQ
	nextEx.Cursor = p1.Next
	nextEx.Predicates = []model.Predicate{{Path: []string{"env"}, Op: "exists"}}
	p2, err := store.ReadPage(ctx, scope, nextEx)
	if err != nil || len(p2.Rows) != 2 || p2.Next != "" {
		t.Fatalf("exists page 2: err=%v rows=%d next=%q", err, len(p2.Rows), p2.Next)
	}
}
