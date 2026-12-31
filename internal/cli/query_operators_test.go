package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/cli"
	"github.com/getledge/ledge/internal/model"
)

func TestParsePredicateNewOperatorsAndShorthands(t *testing.T) {
	valid := []struct {
		raw  string
		want model.Predicate
	}{
		{
			raw:  "http.status:gte:integer:500",
			want: model.Predicate{Path: []string{"http", "status"}, Op: "gte", Type: "integer", Value: json.RawMessage(`500`)},
		},
		{
			raw:  "http.status>=500",
			want: model.Predicate{Path: []string{"http", "status"}, Op: "gte", Type: "integer", Value: json.RawMessage(`500`)},
		},
		{
			raw:  "latency>1.5",
			want: model.Predicate{Path: []string{"latency"}, Op: "gt", Type: "real", Value: json.RawMessage(`1.5`)},
		},
		{
			raw:  "attempt<=3",
			want: model.Predicate{Path: []string{"attempt"}, Op: "lte", Type: "integer", Value: json.RawMessage(`3`)},
		},
		{
			raw:  "latency<0.25",
			want: model.Predicate{Path: []string{"latency"}, Op: "lt", Type: "real", Value: json.RawMessage(`0.25`)},
		},
		{
			raw:  "env!=staging",
			want: model.Predicate{Path: []string{"env"}, Op: "neq", Type: "string", Value: json.RawMessage(`"staging"`)},
		},
		{
			raw:  "http.path^=/api/",
			want: model.Predicate{Path: []string{"http", "path"}, Op: "prefix", Type: "string", Value: json.RawMessage(`"/api/"`)},
		},
		{
			raw:  "http.url^=https://example.invalid/v1",
			want: model.Predicate{Path: []string{"http", "url"}, Op: "prefix", Type: "string", Value: json.RawMessage(`"https://example.invalid/v1"`)},
		},
		{
			raw:  "msg~=timeout",
			want: model.Predicate{Path: []string{"msg"}, Op: "contains", Type: "string", Value: json.RawMessage(`"timeout"`)},
		},
		{
			raw:  "msg:contains:string:db:lock",
			want: model.Predicate{Path: []string{"msg"}, Op: "contains", Type: "string", Value: json.RawMessage(`"db:lock"`)},
		},
	}
	for _, tc := range valid {
		got, err := cli.ParsePredicate(tc.raw)
		if err != nil {
			t.Fatalf("ParsePredicate(%q) unexpected err: %v", tc.raw, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("ParsePredicate(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}

	invalid := []string{
		"http.status:gt:string:500",
		"http.status:gte:boolean:true",
		"http.status:lt:null:",
		"http.status>=abc",
		"http.path:prefix:integer:5",
		"http.path:prefix:string:",
		"http.path^=",
		"msg~=",
		"bad-path>=500",
	}
	for _, raw := range invalid {
		if got, err := cli.ParsePredicate(raw); err == nil {
			t.Fatalf("ParsePredicate(%q) expected error, got %+v", raw, got)
		}
	}
}

func TestCLIQueryAndTailWithNewOperatorsExcludesExactSeverityAndQueryBar(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	// Seed an extra WARN event so exact-severity can be verified distinctly from ERROR.
	commitEvents(t, env.store, "ws_demo_a", "src_demo_api", "66666666-0000-4000-8000-000000000001", []model.Event{
		{
			EventID:        "66666666-0000-4000-8000-000000000101",
			EventTime:      env.now.Add(-90 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 13,
			SeverityText:   "WARN",
			Message:        "upstream slow warning",
			Attributes:     json.RawMessage(`{"env":"prod","http":{"status":429,"path":"/api/v1/checkout"},"latency":12.5}`),
		},
	})

	baseArgs := []string{"--url", env.httpSrv.URL, "--token-file", env.readFile}

	// 1. --exact-severity WARN matches ONLY WARN (not INFO or ERROR)
	var out, errBuf bytes.Buffer
	args := append([]string{"query"}, baseArgs...)
	args = append(args, "--since", "15m", "--exact-severity", "WARN", "--format", "jsonl")
	if code := cli.Run(ctx, args, &out, &errBuf); code != cli.ExitOK {
		t.Fatalf("exact-severity WARN: code=%d stderr=%s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "upstream slow warning") {
		t.Fatalf("exact-severity WARN unexpected output:\n%s", out.String())
	}

	// 2. --exclude-term + shorthand --pred (gte, neq, prefix, contains)
	out.Reset()
	errBuf.Reset()
	args = append([]string{"query"}, baseArgs...)
	args = append(args,
		"--since", "15m",
		"--term", "payment",
		"--exclude-term", "retry",
		"--pred", "task.attempt>=2",
		"--pred", "env!=staging",
		"--format", "jsonl",
	)
	if code := cli.Run(ctx, args, &out, &errBuf); code != cli.ExitOK {
		t.Fatalf("exclude-term + shorthand pred: code=%d stderr=%s", code, errBuf.String())
	}
	lines = strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "upstream payment timeout") || strings.Contains(lines[0], "retry") {
		t.Fatalf("exclude-term + pred unexpected output:\n%s", out.String())
	}

	// 3. --q unified query bar on `query`
	out.Reset()
	errBuf.Reset()
	args = append([]string{"query"}, baseArgs...)
	args = append(args,
		"--since", "15m",
		"--q", `level:WARN http.status>=400 http.path^=/api/v1/ latency>10.0`,
		"--format", "jsonl",
	)
	if code := cli.Run(ctx, args, &out, &errBuf); code != cli.ExitOK {
		t.Fatalf("--q query: code=%d stderr=%s", code, errBuf.String())
	}
	lines = strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "upstream slow warning") {
		t.Fatalf("--q query unexpected output:\n%s", out.String())
	}

	// 4. --q on `tail --once`
	out.Reset()
	errBuf.Reset()
	args = append([]string{"tail"}, baseArgs...)
	args = append(args,
		"--q", `level:ERROR task.attempt>=2 -retry`,
		"--once",
		"--format", "jsonl",
	)
	if code := cli.Run(ctx, args, &out, &errBuf); code != cli.ExitOK {
		t.Fatalf("--q tail: code=%d stderr=%s", code, errBuf.String())
	}
	lines = strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "upstream payment timeout") {
		t.Fatalf("--q tail unexpected output:\n%s", out.String())
	}

	// 5. Invalid --q fails locally with ExitUsage (2)
	out.Reset()
	errBuf.Reset()
	args = append([]string{"query"}, baseArgs...)
	args = append(args, "--q", `"unclosed quote`)
	if code := cli.Run(ctx, args, &out, &errBuf); code != cli.ExitUsage {
		t.Fatalf("invalid --q code=%d want %d stderr=%s", code, cli.ExitUsage, errBuf.String())
	}
}
