package model

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func baseValidQuery() Query {
	return Query{
		Sources:     []string{"src_demo_api"},
		From:        "2026-07-01T12:00:00Z",
		To:          "2026-07-01T12:15:00Z",
		MinSeverity: 1,
		Limit:       50,
	}
}

func TestValidateNumericAndStringPredicateOperators(t *testing.T) {
	validCases := []struct {
		name string
		pred Predicate
	}{
		{"gt int", Predicate{Path: []string{"http", "status"}, Op: "gt", Type: "integer", Value: json.RawMessage(`400`)}},
		{"gte int", Predicate{Path: []string{"http", "status"}, Op: "gte", Type: "integer", Value: json.RawMessage(`500`)}},
		{"lt int", Predicate{Path: []string{"attempt"}, Op: "lt", Type: "integer", Value: json.RawMessage(`3`)}},
		{"lte negative int", Predicate{Path: []string{"delta"}, Op: "lte", Type: "integer", Value: json.RawMessage(`-5`)}},
		{"gt real", Predicate{Path: []string{"latency_ms"}, Op: "gt", Type: "real", Value: json.RawMessage(`12.5`)}},
		{"lte real", Predicate{Path: []string{"latency_ms"}, Op: "lte", Type: "real", Value: json.RawMessage(`0.25`)}},
		{"prefix string", Predicate{Path: []string{"http", "path"}, Op: "prefix", Type: "string", Value: json.RawMessage(`"/api/v1"`)}},
		{"contains string", Predicate{Path: []string{"err"}, Op: "contains", Type: "string", Value: json.RawMessage(`"timeout"`)}},
		{"prefix max len", Predicate{Path: []string{"k"}, Op: "prefix", Type: "string", Value: json.RawMessage(`"` + strings.Repeat("a", MaxTermBytes) + `"`)}},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			q := baseValidQuery()
			q.Predicates = []Predicate{tc.pred}
			if err := ValidateQuery(q); err != nil {
				t.Fatalf("expected valid, got %v", err)
			}
		})
	}

	invalidCases := []struct {
		name string
		pred Predicate
	}{
		{"gt string", Predicate{Path: []string{"http", "status"}, Op: "gt", Type: "string", Value: json.RawMessage(`"500"`)}},
		{"gte bool", Predicate{Path: []string{"ok"}, Op: "gte", Type: "boolean", Value: json.RawMessage(`true`)}},
		{"lt null", Predicate{Path: []string{"err"}, Op: "lt", Type: "null"}},
		{"lte empty type", Predicate{Path: []string{"x"}, Op: "lte", Type: "", Value: json.RawMessage(`5`)}},
		{"gt int with float", Predicate{Path: []string{"x"}, Op: "gt", Type: "integer", Value: json.RawMessage(`1.5`)}},
		{"gt int with string json", Predicate{Path: []string{"x"}, Op: "gt", Type: "integer", Value: json.RawMessage(`"5"`)}},
		{"prefix integer", Predicate{Path: []string{"x"}, Op: "prefix", Type: "integer", Value: json.RawMessage(`5`)}},
		{"contains real", Predicate{Path: []string{"x"}, Op: "contains", Type: "real", Value: json.RawMessage(`1.5`)}},
		{"prefix bool", Predicate{Path: []string{"x"}, Op: "prefix", Type: "boolean", Value: json.RawMessage(`true`)}},
		{"contains null", Predicate{Path: []string{"x"}, Op: "contains", Type: "null"}},
		{"prefix empty string", Predicate{Path: []string{"x"}, Op: "prefix", Type: "string", Value: json.RawMessage(`""`)}},
		{"contains empty string", Predicate{Path: []string{"x"}, Op: "contains", Type: "string", Value: json.RawMessage(`""`)}},
		{"prefix over 128 bytes", Predicate{Path: []string{"x"}, Op: "prefix", Type: "string", Value: json.RawMessage(`"` + strings.Repeat("a", MaxTermBytes+1) + `"`)}},
		{"contains NUL byte", Predicate{Path: []string{"x"}, Op: "contains", Type: "string", Value: json.RawMessage(`"a\u0000b"`)}},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			q := baseValidQuery()
			q.Predicates = []Predicate{tc.pred}
			if err := ValidateQuery(q); !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation, got %v", err)
			}
		})
	}
}

func TestValidateExcludeTermsAndSeverities(t *testing.T) {
	// Combined Terms + ExcludeTerms <= 8
	q := baseValidQuery()
	q.Terms = []string{"a", "b", "c", "d"}
	q.ExcludeTerms = []string{"e", "f", "g", "h"}
	if err := ValidateQuery(q); err != nil {
		t.Fatalf("8 combined terms should be valid: %v", err)
	}
	q.ExcludeTerms = append(q.ExcludeTerms, "i")
	if err := ValidateQuery(q); !errors.Is(err, ErrValidation) {
		t.Fatalf("9 combined terms should fail with ErrValidation, got %v", err)
	}

	// Invalid exclude terms
	for _, bad := range []string{"", strings.Repeat("x", MaxTermBytes+1), "bad\x00term", string([]byte{0xff, 0xfe})} {
		q := baseValidQuery()
		q.ExcludeTerms = []string{bad}
		if err := ValidateQuery(q); !errors.Is(err, ErrValidation) {
			t.Fatalf("exclude term %q should fail with ErrValidation, got %v", bad, err)
		}
	}

	// Severities validation & band helpers
	q = baseValidQuery()
	q.Severities = []int{17, 13, 17}
	if err := ValidateQuery(q); err != nil {
		t.Fatalf("valid severities rejected: %v", err)
	}
	norm, err := NormalizeSeverities(q.Severities)
	if err != nil || !reflect.DeepEqual(norm, []int{13, 17}) {
		t.Fatalf("NormalizeSeverities = %v, %v", norm, err)
	}

	// Too many severities (> 6)
	q.Severities = []int{1, 5, 9, 13, 17, 21, 22}
	if err := ValidateQuery(q); !errors.Is(err, ErrValidation) {
		t.Fatalf("7 severities should fail, got %v", err)
	}
	// Out of range
	for _, bad := range []int{0, -1, 25} {
		q := baseValidQuery()
		q.Severities = []int{bad}
		if err := ValidateQuery(q); !errors.Is(err, ErrValidation) {
			t.Fatalf("severity %d should fail, got %v", bad, err)
		}
	}

	// Band matching
	if !SeverityMatches(13, 1, []int{13}) || !SeverityMatches(16, 1, []int{13}) {
		t.Fatal("WARN band should match 13..16")
	}
	if SeverityMatches(12, 1, []int{13}) || SeverityMatches(17, 1, []int{13}) {
		t.Fatal("WARN band must not match INFO (12) or ERROR (17)")
	}
	if !SeverityMatches(17, 13, nil) || SeverityMatches(9, 13, nil) {
		t.Fatal("empty Severities must fall back to MinSeverity")
	}
}

func TestParseQueryBarFullSyntaxAndRoundTrip(t *testing.T) {
	trace := "0123456789abcdef0123456789abcdef"
	raw := `source:src_demo_api level:WARN,ERROR trace:` + trace +
		` timeout "db lock" -healthcheck -"noisy probe"` +
		` http.status>=500 latency<1.5 env=prod env!=staging` +
		` http.path^=/api/ msg~="conn reset" ok=true err=null` +
		` code="500" user.id:* -debug.dump:*`

	// Too many predicates (11 > 8) must fail closed!
	if _, err := ParseQueryBar(raw); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for >8 predicates, got %v", err)
	}

	// Valid query within bounds (8 predicates, 4 terms combined)
	validRaw := `source:src_demo_api level:WARN,ERROR trace:` + trace +
		` timeout "db lock" -healthcheck -"noisy probe"` +
		` http.status>=500 latency<1.5 env!=staging` +
		` http.path^=/api/ msg~="conn reset" ok=true` +
		` code="500" -debug.dump:*`

	parsed, err := ParseQueryBar(validRaw)
	if err != nil {
		t.Fatalf("ParseQueryBar failed: %v", err)
	}
	if !reflect.DeepEqual(parsed.Sources, []string{"src_demo_api"}) {
		t.Fatalf("Sources = %v", parsed.Sources)
	}
	if !reflect.DeepEqual(parsed.Severities, []int{13, 17}) {
		t.Fatalf("Severities = %v", parsed.Severities)
	}
	if parsed.TraceID != trace {
		t.Fatalf("TraceID = %q", parsed.TraceID)
	}
	if !reflect.DeepEqual(parsed.Terms, []string{"timeout", "db lock"}) {
		t.Fatalf("Terms = %v", parsed.Terms)
	}
	if !reflect.DeepEqual(parsed.ExcludeTerms, []string{"healthcheck", "noisy probe"}) {
		t.Fatalf("ExcludeTerms = %v", parsed.ExcludeTerms)
	}
	if len(parsed.Predicates) != 8 {
		t.Fatalf("len(Predicates) = %d want 8", len(parsed.Predicates))
	}
	// Verify quoted "500" stays Type == "string"
	codePred := parsed.Predicates[6]
	if codePred.Op != "eq" || codePred.Type != "string" || string(codePred.Value) != `"500"` {
		t.Fatalf("quoted numeric value was not kept as string: %+v", codePred)
	}
	// Verify missing predicate
	missPred := parsed.Predicates[7]
	if missPred.Op != "missing" || !reflect.DeepEqual(missPred.Path, []string{"debug", "dump"}) {
		t.Fatalf("missing pred mismatch: %+v", missPred)
	}

	// Verify round-trip via FormatQueryBar -> ParseQueryBar
	q := baseValidQuery()
	q.Sources = nil
	q, err = MergeQueryBar(q, validRaw)
	if err != nil {
		t.Fatalf("MergeQueryBar: %v", err)
	}
	formatted := FormatQueryBar(q)
	rt, err := ParseQueryBar(formatted)
	if err != nil {
		t.Fatalf("round-trip ParseQueryBar(%q): %v", formatted, err)
	}
	if !reflect.DeepEqual(rt.Sources, parsed.Sources) ||
		!reflect.DeepEqual(rt.Severities, parsed.Severities) ||
		rt.TraceID != parsed.TraceID ||
		!reflect.DeepEqual(rt.Terms, parsed.Terms) ||
		!reflect.DeepEqual(rt.ExcludeTerms, parsed.ExcludeTerms) ||
		len(rt.Predicates) != len(parsed.Predicates) {
		t.Fatalf("round-trip mismatch:\nformatted=%q\ngot=%+v\nwant=%+v", formatted, rt, parsed)
	}
	for i := range parsed.Predicates {
		if !predicatesEqual(rt.Predicates[i], parsed.Predicates[i]) {
			t.Fatalf("round-trip pred[%d] got=%+v want=%+v", i, rt.Predicates[i], parsed.Predicates[i])
		}
	}
}

func TestParseQueryBarMinSeverityAndExistsAndNull(t *testing.T) {
	parsed, err := ParseQueryBar(`level>=WARN err=null user.id:* latency>0.5 count<=10`)
	if err != nil {
		t.Fatalf("ParseQueryBar: %v", err)
	}
	if !parsed.HasMinSeverity || parsed.MinSeverity != 13 {
		t.Fatalf("MinSeverity = %d (has=%v) want 13", parsed.MinSeverity, parsed.HasMinSeverity)
	}
	if len(parsed.Predicates) != 4 {
		t.Fatalf("Predicates = %+v", parsed.Predicates)
	}
	if parsed.Predicates[0].Op != "eq" || parsed.Predicates[0].Type != "null" {
		t.Fatalf("null pred = %+v", parsed.Predicates[0])
	}
	if parsed.Predicates[1].Op != "exists" {
		t.Fatalf("exists pred = %+v", parsed.Predicates[1])
	}
	if parsed.Predicates[2].Op != "gt" || parsed.Predicates[2].Type != "real" {
		t.Fatalf("gt real pred = %+v", parsed.Predicates[2])
	}
	if parsed.Predicates[3].Op != "lte" || parsed.Predicates[3].Type != "integer" {
		t.Fatalf("lte int pred = %+v", parsed.Predicates[3])
	}

	// severity>=ERROR alias
	parsed2, err := ParseQueryBar(`severity>=ERROR`)
	if err != nil || !parsed2.HasMinSeverity || parsed2.MinSeverity != 17 {
		t.Fatalf("severity>=ERROR: %+v, %v", parsed2, err)
	}
}

func TestParseQueryBarFailClosedCases(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{"unclosed quote", `"unclosed phrase`, ErrValidation},
		{"unclosed negated quote", `-"unclosed`, ErrValidation},
		{"unclosed value quote", `env="prod`, ErrValidation},
		{"trailing chars after quote", `"hello"world`, ErrValidation},
		{"trailing chars after value quote", `env="prod"extra`, ErrValidation},
		{"empty quote", `""`, ErrValidation},
		{"empty negated quote", `-""`, ErrValidation},
		{"bare dash", `-`, ErrValidation},
		{"unsupported path", `bad-key=val`, ErrUnsupportedPath},
		{"unsupported path missing", `-bad-key:*`, ErrUnsupportedPath},
		{"unsupported path exists", `bad-key:*`, ErrUnsupportedPath},
		{"gt with quoted string", `http.status>"500"`, ErrValidation},
		{"gte with non-numeric", `http.status>=abc`, ErrValidation},
		{"lt with boolean", `flag<true`, ErrValidation},
		{"lte with null", `err<=null`, ErrValidation},
		{"neq with null", `err!=null`, ErrValidation},
		{"prefix empty", `http.path^=""`, ErrValidation},
		{"contains empty", `msg~=""`, ErrValidation},
		{"invalid level", `level:BOGUS`, ErrValidation},
		{"empty level item", `level:WARN,`, ErrValidation},
		{"unsupported level op", `level<WARN`, ErrValidation},
		{"invalid trace", `trace:nothex`, ErrValidation},
		{"conflicting trace", `trace:0123456789abcdef0123456789abcdef trace:fedcba9876543210fedcba9876543210`, ErrValidation},
		{"invalid source", `source:BAD-SRC`, ErrValidation},
		{"unknown colon directive", `unknown:value`, ErrValidation},
		{"negated predicate", `-http.status=500`, ErrValidation},
		{"too many terms", `a b c d e -f -g -h -i`, ErrValidation},
		{"missing rhs", `env=`, ErrValidation},
		{"missing lhs", `=prod`, ErrValidation},
		{"nul byte", "foo\x00bar", ErrValidation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseQueryBar(tc.raw)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseQueryBar(%q) err=%v want %v", tc.raw, err, tc.wantErr)
			}
		})
	}
}

func TestFormatQueryBarWholeNumberRealsRoundTrip(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		wantFmt   string
		wantValue string
	}{
		{"positive whole real", `latency>=500.0`, `latency>=500.0`, `500`},
		{"zero real", `latency=0.0`, `latency=0.0`, `0`},
		{"negative whole real", `delta>=-10.0`, `delta>=-10.0`, `-10`},
		{"fractional real", `latency>12.5`, `latency>12.5`, `12.5`},
		{"scientific real", `latency<1e-05`, `latency<1e-05`, `1e-05`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := baseValidQuery()
			q.Sources = nil
			merged, err := MergeQueryBar(q, tc.raw)
			if err != nil {
				t.Fatalf("MergeQueryBar(%q): %v", tc.raw, err)
			}
			if len(merged.Predicates) != 1 || merged.Predicates[0].Type != "real" {
				t.Fatalf("expected real predicate, got %+v", merged.Predicates)
			}
			formatted := FormatQueryBar(merged)
			if formatted != tc.wantFmt {
				t.Fatalf("FormatQueryBar = %q want %q", formatted, tc.wantFmt)
			}
			rt, err := ParseQueryBar(formatted)
			if err != nil {
				t.Fatalf("round-trip ParseQueryBar(%q): %v", formatted, err)
			}
			if len(rt.Predicates) != 1 || rt.Predicates[0].Type != "real" || string(rt.Predicates[0].Value) != tc.wantValue {
				t.Fatalf("round-trip pred = %+v, want Type=real Value=%s", rt.Predicates, tc.wantValue)
			}
		})
	}
}

func TestMergeQueryBarOverlappingSeveritiesDedupBeforeMax(t *testing.T) {
	base := baseValidQuery()
	base.Severities = []int{9, 13, 17, 21}

	// Raw concatenation length is 4 + 3 = 7 (> MaxSeverities=6), but unique union has size 4.
	merged, err := MergeQueryBar(base, `level:WARN,ERROR,FATAL`)
	if err != nil {
		t.Fatalf("MergeQueryBar overlapping severities failed: %v", err)
	}
	want := []int{9, 13, 17, 21}
	if !reflect.DeepEqual(merged.Severities, want) {
		t.Fatalf("Severities = %v want %v", merged.Severities, want)
	}

	// Unique union of 6 severities succeeds.
	base6 := baseValidQuery()
	base6.Severities = []int{1, 5, 9, 13}
	merged6, err := MergeQueryBar(base6, `level:WARN,ERROR,FATAL`)
	if err != nil {
		t.Fatalf("MergeQueryBar 6 unique severities failed: %v", err)
	}
	if !reflect.DeepEqual(merged6.Severities, []int{1, 5, 9, 13, 17, 21}) {
		t.Fatalf("Severities = %v", merged6.Severities)
	}

	// Unique union exceeding 6 distinct values must still fail closed with ErrValidation.
	baseOver := baseValidQuery()
	baseOver.Severities = []int{1, 2, 5, 9, 13}
	if _, err := MergeQueryBar(baseOver, `level:ERROR,FATAL`); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for 7 distinct severities, got %v", err)
	}
}
