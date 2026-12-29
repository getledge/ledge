package model

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

func baseQuery() Query {
	now := time.Date(2026, 1, 2, 3, 15, 0, 0, time.UTC)
	return Query{
		Sources:     []string{"src_demo_api"},
		From:        now.Add(-15 * time.Minute).Format(time.RFC3339Nano),
		To:          now.Format(time.RFC3339Nano),
		MinSeverity: 9,
		Terms:       []string{"synthetic"},
		Limit:       200,
	}
}

func TestValidateQueryBounds(t *testing.T) {
	q := baseQuery()
	if err := ValidateQuery(q); err != nil {
		t.Fatal(err)
	}
	wide := q
	from, _ := time.Parse(time.RFC3339Nano, q.From)
	wide.To = from.Add(MaxWindow).Format(time.RFC3339Nano)
	if err := ValidateQuery(wide); err != nil {
		t.Fatal(err)
	}
	wide.To = from.Add(MaxWindow + time.Microsecond).Format(time.RFC3339Nano)
	if err := ValidateQuery(wide); err == nil {
		t.Fatal("expected window rejection")
	}
	tooMany := q
	tooMany.Terms = []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
	if err := ValidateQuery(tooMany); err == nil {
		t.Fatal("expected term cap")
	}
	long := q
	long.Terms = []string{strings.Repeat("x", MaxTermBytes+1)}
	if err := ValidateQuery(long); err == nil {
		t.Fatal("expected term length")
	}
	big := q
	big.Cursor = strings.Repeat("a", MaxQueryBytes+1)
	if err := ValidateQuery(big); err == nil {
		t.Fatal("expected 4KiB rejection")
	}
}

func TestPredicatePaths(t *testing.T) {
	q := baseQuery()
	q.Predicates = []Predicate{{Path: []string{"task", "attempt"}, Op: "eq", Type: "integer", Value: []byte("1")}}
	if err := ValidateQuery(q); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		p    Predicate
		path bool
	}{
		{"dot", Predicate{Path: []string{"a.b"}, Op: "eq", Type: "string", Value: []byte(`"x"`)}, true},
		{"quote", Predicate{Path: []string{"a'b"}, Op: "missing"}, true},
		{"index", Predicate{Path: []string{"0"}, Op: "missing"}, true},
		{"bracket", Predicate{Path: []string{"a[0]"}, Op: "missing"}, true},
		{"nine", Predicate{Path: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, Op: "missing"}, false},
		{"missing-with-value", Predicate{Path: []string{"a"}, Op: "missing", Type: "null"}, false},
		{"bool-as-int", Predicate{Path: []string{"a"}, Op: "eq", Type: "integer", Value: []byte("true")}, false},
		{"real-word", Predicate{Path: []string{"a"}, Op: "eq", Type: "real", Value: []byte("true")}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQuery()
			q.Predicates = []Predicate{tc.p}
			err := ValidateQuery(q)
			if tc.path {
				if err != ErrUnsupportedPath {
					t.Fatalf("got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
	okReal := baseQuery()
	okReal.Predicates = []Predicate{{Path: []string{"ratio"}, Op: "eq", Type: "real", Value: []byte("1.5")}}
	if err := ValidateQuery(okReal); err != nil {
		t.Fatal(err)
	}
	nine := baseQuery()
	nine.Predicates = make([]Predicate, 9)
	for i := range nine.Predicates {
		nine.Predicates[i] = Predicate{Path: []string{"a"}, Op: "missing"}
	}
	if err := ValidateQuery(nine); err == nil {
		t.Fatal("expected predicate cap")
	}
}

func TestValidateQueryDoesNotMutateSharedPredicates(t *testing.T) {
	q := baseQuery()
	q.Predicates = []Predicate{{Path: []string{"n"}, Op: "eq", Type: "integer", Value: []byte(" 1 ")}}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := ValidateQuery(q); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if string(q.Predicates[0].Value) != " 1 " {
		t.Fatalf("caller predicate changed: %q", q.Predicates[0].Value)
	}
}

func TestValidateQueryTraceID(t *testing.T) {
	q := baseQuery()
	q.TraceID = ""
	if err := ValidateQuery(q); err != nil {
		t.Fatalf("empty trace_id should be valid: %v", err)
	}
	q.TraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	if err := ValidateQuery(q); err != nil {
		t.Fatalf("valid trace_id rejected: %v", err)
	}
	bad := []struct {
		name string
		val  string
	}{
		{"all-zero", "00000000000000000000000000000000"},
		{"uppercase", "4BF92F3577B34DA6A3CE929D0E0E4736"},
		{"short", "4bf92f3577b34da6a3ce929d0e0e473"},
		{"long-33", "4bf92f3577b34da6a3ce929d0e0e47360"},
		{"over-128", strings.Repeat("a", 129)},
		{"leading-space", " 4bf92f3577b34da6a3ce929d0e0e4736"},
		{"trailing-space", "4bf92f3577b34da6a3ce929d0e0e4736 "},
		{"internal-space", "4bf92f3577b34da6 a3ce929d0e0e473"},
		{"newline", "4bf92f3577b34da6a3ce929d0e0e473\n"},
		{"nul-byte", "4bf92f3577b34da6a3ce929d0e0e473\x00"},
		{"non-hex", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQuery()
			q.TraceID = tc.val
			if err := ValidateQuery(q); err != ErrValidation {
				t.Fatalf("trace_id %q: got %v want ErrValidation", tc.val, err)
			}
		})
	}
}

func TestRecordTraceSpanJSON(t *testing.T) {
	withTrace := Record{
		EventID:    "00000001-0000-4000-8000-000000000001",
		IngestID:   "1",
		SourceID:   "src_demo_api",
		Attributes: json.RawMessage(`{}`),
		TraceID:    "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:     "00f067aa0ba902b7",
	}
	b, err := json.Marshal(withTrace)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"`) || !strings.Contains(string(b), `"span_id":"00f067aa0ba902b7"`) {
		t.Fatalf("expected trace_id and span_id in JSON: %s", b)
	}

	withoutTrace := Record{
		EventID:    "00000002-0000-4000-8000-000000000002",
		IngestID:   "2",
		SourceID:   "src_demo_api",
		Attributes: json.RawMessage(`{}`),
	}
	b2, err := json.Marshal(withoutTrace)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b2), `"trace_id"`) || strings.Contains(string(b2), `"span_id"`) {
		t.Fatalf("empty trace_id/span_id must be omitted: %s", b2)
	}
}

func TestPredicateTrailingTokensRejected(t *testing.T) {
	cases := []struct {
		name string
		typ  string
		raw  string
	}{
		{"int_trailing_bracket", "integer", "42]"},
		{"int_trailing_brace", "integer", "42}"},
		{"int_trailing_num", "integer", "42 43"},
		{"real_trailing_bracket", "real", "1.5]"},
		{"real_trailing_brace", "real", "1.5}"},
		{"real_trailing_num", "real", "1.5 2.5"},
		{"str_trailing_bracket", "string", `"abc"]`},
		{"str_trailing_brace", "string", `"abc"}`},
		{"str_trailing_str", "string", `"abc" "def"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQuery()
			q.Predicates = []Predicate{{
				Path:  []string{"k"},
				Op:    "eq",
				Type:  tc.typ,
				Value: []byte(tc.raw),
			}}
			if err := ValidateQuery(q); err != ErrValidation {
				t.Fatalf("ValidateQuery(%s, %q): got %v want ErrValidation", tc.typ, tc.raw, err)
			}
		})
	}
	if _, err := CanonicalAttributes([]byte(`{"a":1}]`)); err != ErrValidation {
		t.Fatalf("CanonicalAttributes trailing bracket: got %v want ErrValidation", err)
	}
}

func TestPredicatesNeqAndExists(t *testing.T) {
	valid := []struct {
		name string
		p    Predicate
	}{
		{"neq-string", Predicate{Path: []string{"env"}, Op: "neq", Type: "string", Value: []byte(`"prod"`)}},
		{"neq-integer", Predicate{Path: []string{"task", "attempt"}, Op: "neq", Type: "integer", Value: []byte(`1`)}},
		{"neq-real", Predicate{Path: []string{"ratio"}, Op: "neq", Type: "real", Value: []byte(`1.5`)}},
		{"neq-bool-true", Predicate{Path: []string{"ok"}, Op: "neq", Type: "boolean", Value: []byte(`true`)}},
		{"neq-bool-false", Predicate{Path: []string{"ok"}, Op: "neq", Type: "boolean", Value: []byte(`false`)}},
		{"exists-empty-type", Predicate{Path: []string{"task", "attempt"}, Op: "exists"}},
		{"exists-any-type", Predicate{Path: []string{"task", "attempt"}, Op: "exists", Type: "any"}},
		{"exists-exists-type", Predicate{Path: []string{"task", "attempt"}, Op: "exists", Type: "exists"}},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQuery()
			q.Predicates = []Predicate{tc.p}
			if err := ValidateQuery(q); err != nil {
				t.Fatalf("expected valid predicate %+v, got %v", tc.p, err)
			}
		})
	}

	invalid := []struct {
		name string
		p    Predicate
		want error
	}{
		{"neq-null", Predicate{Path: []string{"a"}, Op: "neq", Type: "null", Value: []byte("null")}, ErrValidation},
		{"neq-empty-type", Predicate{Path: []string{"a"}, Op: "neq", Type: "", Value: []byte(`"x"`)}, ErrValidation},
		{"neq-bad-int", Predicate{Path: []string{"a"}, Op: "neq", Type: "integer", Value: []byte("1.5")}, ErrValidation},
		{"neq-int-trailing", Predicate{Path: []string{"a"}, Op: "neq", Type: "integer", Value: []byte("1]")}, ErrValidation},
		{"neq-bad-real", Predicate{Path: []string{"a"}, Op: "neq", Type: "real", Value: []byte("true")}, ErrValidation},
		{"neq-bad-bool", Predicate{Path: []string{"a"}, Op: "neq", Type: "boolean", Value: []byte("1")}, ErrValidation},
		{"neq-bad-string", Predicate{Path: []string{"a"}, Op: "neq", Type: "string", Value: []byte(`unquoted`)}, ErrValidation},
		{"neq-str-trailing", Predicate{Path: []string{"a"}, Op: "neq", Type: "string", Value: []byte(`"a" "b"`)}, ErrValidation},
		{"neq-bad-path", Predicate{Path: []string{"a.b"}, Op: "neq", Type: "string", Value: []byte(`"x"`)}, ErrUnsupportedPath},
		{"exists-with-value", Predicate{Path: []string{"a"}, Op: "exists", Value: []byte(`"x"`)}, ErrValidation},
		{"exists-bad-type", Predicate{Path: []string{"a"}, Op: "exists", Type: "string"}, ErrValidation},
		{"exists-bad-path", Predicate{Path: []string{"a[0]"}, Op: "exists"}, ErrUnsupportedPath},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQuery()
			q.Predicates = []Predicate{tc.p}
			if err := ValidateQuery(q); err != tc.want {
				t.Fatalf("ValidateQuery(%+v): got %v want %v", tc.p, err, tc.want)
			}
		})
	}
}
