package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/server"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

func TestCLIContextEndToEnd(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { store.Close() })

	ctx := context.Background()
	base := time.Date(2026, 9, 3, 10, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return base.Add(2 * time.Minute) })

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}

	evs := make([]model.Event, 15)
	for i := range evs {
		evs[i] = model.Event{
			EventID:        fmt.Sprintf("12000000-0000-4000-8000-%012d", i+1),
			EventTime:      base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        fmt.Sprintf("cli-ctx-%02d", i),
			Attributes:     json.RawMessage(`{"step":1}`),
		}
		if i == 7 {
			evs[i].SeverityNumber = 17
			evs[i].SeverityText = "ERROR"
		}
	}
	rawA, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "12000000-0000-4000-8000-000000000999",
		Events:  evs,
	})
	batchA, err := model.ValidateNative(rawA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitNative(ctx, scopeA, batchA, len(rawA)); err != nil {
		t.Fatal(err)
	}

	rawB, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "13000000-0000-4000-8000-000000000999",
		Events: []model.Event{{
			EventID:        "13000000-0000-4000-8000-000000000001",
			EventTime:      base.Add(7 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "ws-b-secret",
			Attributes:     json.RawMessage(`{}`),
		}},
	})
	batchB, err := model.ValidateNative(rawB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitNative(ctx, scopeB, batchB, len(rawB)); err != nil {
		t.Fatal(err)
	}

	_, roTok, err := store.CreateAPIToken(ctx, "ws_demo_a", "cli-ctx-ro", sqlite.APIScopeRead, "op", 0)
	if err != nil {
		t.Fatal(err)
	}
	tokFile := filepath.Join(dir, "read.token")
	if err := os.WriteFile(tokFile, []byte(roTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewUnstartedServer(nil)
	srv, err := server.NewWithConfig(store, server.Config{
		Origin:     "http://" + ts.Listener.Addr().String(),
		ReadToken:  strings.Repeat("a", 64),
		WriteToken: strings.Repeat("b", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv
	ts.Start()
	t.Cleanup(ts.Close)

	// 1. Default compact output around anchor ingest_id=8 (cli-ctx-07): anchor line marked with "> ".
	var out, errBuf bytes.Buffer
	code := Run(ctx, []string{"context", "8", "--url", ts.URL, "--token-file", tokFile}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("compact context code=%d stderr=%s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 15 {
		t.Fatalf("compact lines = %d, want 15:\n%s", len(lines), out.String())
	}
	if !strings.HasPrefix(lines[7], "> ") || !strings.Contains(lines[7], "cli-ctx-07") {
		t.Fatalf("anchor line not marked cleanly: %q", lines[7])
	}
	if !strings.HasPrefix(lines[0], "  ") || !strings.Contains(lines[0], "cli-ctx-00") {
		t.Fatalf("first before line unexpected: %q", lines[0])
	}
	if !strings.HasPrefix(lines[14], "  ") || !strings.Contains(lines[14], "cli-ctx-14") {
		t.Fatalf("last after line unexpected: %q", lines[14])
	}
	if strings.Contains(out.String(), "ws-b-secret") {
		t.Fatal("leaked cross-workspace event")
	}

	// 2. Custom --before/--after with jsonl format.
	out.Reset()
	errBuf.Reset()
	code = Run(ctx, []string{"context", "8", "--before", "2", "--after", "1", "--format", "jsonl", "--url", ts.URL, "--token-file", tokFile}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("jsonl context code=%d stderr=%s", code, errBuf.String())
	}
	jLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(jLines) != 4 {
		t.Fatalf("jsonl lines = %d, want 4:\n%s", len(jLines), out.String())
	}
	wantMsgs := []string{"cli-ctx-05", "cli-ctx-06", "cli-ctx-07", "cli-ctx-08"}
	for i, ln := range jLines {
		var rec model.Record
		if err := json.Unmarshal([]byte(ln), &rec); err != nil {
			t.Fatalf("jsonl line %d decode: %v", i, err)
		}
		if rec.Message != wantMsgs[i] {
			t.Fatalf("jsonl[%d] = %q, want %q", i, rec.Message, wantMsgs[i])
		}
	}

	// 3. JSON format with --before 0 --after 2 and --id flag.
	out.Reset()
	errBuf.Reset()
	code = Run(ctx, []string{"context", "--id", "8", "--before", "0", "--after", "2", "--format", "json", "--url", ts.URL, "--token-file", tokFile}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("json context code=%d stderr=%s", code, errBuf.String())
	}
	var cResp ContextResponse
	if err := json.Unmarshal(out.Bytes(), &cResp); err != nil {
		t.Fatalf("json context decode: %v", err)
	}
	if cResp.Anchor.IngestID != "8" || len(cResp.Before) != 0 || len(cResp.After) != 2 {
		t.Fatalf("unexpected json context response: %+v", cResp)
	}

	// 4. Cross-workspace event (ingest_id=16) returns ExitError (404) without leaking token.
	out.Reset()
	errBuf.Reset()
	code = Run(ctx, []string{"context", "16", "--url", ts.URL, "--token-file", tokFile}, &out, &errBuf)
	if code != ExitError {
		t.Fatalf("cross-workspace code=%d want %d", code, ExitError)
	}
	if strings.Contains(errBuf.String(), roTok) {
		t.Fatal("stderr leaked read token")
	}

	// 5. Usage validation errors return ExitUsage (2).
	for _, badArgs := range [][]string{
		{"context"},
		{"context", "abc", "--url", ts.URL, "--token-file", tokFile},
		{"context", "8", "--before", "-1", "--url", ts.URL, "--token-file", tokFile},
		{"context", "8", "--before", "26", "--url", ts.URL, "--token-file", tokFile},
		{"context", "8", "--after", "99", "--url", ts.URL, "--token-file", tokFile},
		{"context", "8", "--format", "xml", "--url", ts.URL, "--token-file", tokFile},
	} {
		out.Reset()
		errBuf.Reset()
		if got := Run(ctx, badArgs, &out, &errBuf); got != ExitUsage {
			t.Fatalf("args %v: code=%d want %d (stderr=%s)", badArgs, got, ExitUsage, errBuf.String())
		}
	}
}
