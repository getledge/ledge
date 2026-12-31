package ship

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/cli"
	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/server"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

type testLedgeEnv struct {
	store      *sqlite.Store
	srv        *server.Server
	ts         *httptest.Server
	writeToken string
	tokenFile  string
	workspace  string
	sourceID   string
}

func startTestLedge(t *testing.T) *testLedgeEnv {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	store, err := sqlite.Open(filepath.Join(stateDir, "ledge.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.SetDiskStatFunc(func(string) (sqlite.DiskStat, error) {
		return sqlite.DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	ctx := context.Background()
	ws := "ws_ship_test"
	srcID := "src_ship_demo"
	tokBytes := make([]byte, 32)
	_, _ = rand.Read(tokBytes)
	writeTok := hex.EncodeToString(tokBytes)
	tokHashSum := sha256.Sum256([]byte(writeTok))
	tokHash := hex.EncodeToString(tokHashSum[:])
	if err := store.CreateSourceWithToken(ctx, ws, srcID, "demo-svc", "staging", "tok_ship_1", tokHash, "shipper"); err != nil {
		t.Fatalf("CreateSourceWithToken: %v", err)
	}

	randBuf := make([]byte, 32)
	_, _ = rand.Read(randBuf)
	localRead := hex.EncodeToString(randBuf)
	_, _ = rand.Read(randBuf)
	localWrite := hex.EncodeToString(randBuf)

	ts := httptest.NewUnstartedServer(nil)
	srv, err := server.NewWithConfig(store, server.Config{
		Origin:     "http://" + ts.Listener.Addr().String(),
		ReadToken:  localRead,
		WriteToken: localWrite,
	})
	if err != nil {
		t.Fatalf("server.NewWithConfig: %v", err)
	}
	ts.Config.Handler = srv
	ts.Start()
	t.Cleanup(ts.Close)

	tokFile := filepath.Join(dir, "write.token")
	if err := os.WriteFile(tokFile, []byte(writeTok+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	return &testLedgeEnv{
		store:      store,
		srv:        srv,
		ts:         ts,
		writeToken: writeTok,
		tokenFile:  tokFile,
		workspace:  ws,
		sourceID:   srcID,
	}
}

func TestIntegrationEndToEndShipStructuredPlainAndErrors(t *testing.T) {
	env := startTestLedge(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	traceID := "abcdef0123456789abcdef0123456789"
	spanID := "0123456789abcdef"
	extraSecret := "SYNTH_LITERAL_777"

	lines := []string{
		// 1. Filtered DEBUG event (should be skipped at --min-level info)
		fmt.Sprintf(`{"time":%q,"level":"DEBUG","msg":"debug noise"}`, now.Add(-3*time.Second).Format(time.RFC3339Nano)),
		// 2. Stale event outside -7d admission window (should be dropped without poisoning batch)
		`{"time":"2020-01-01T00:00:00Z","level":"INFO","msg":"stale ancient log"}`,
		// 3. Structured INFO with trace/span, int vs float, reserved key, sensitive fields, secrets
		fmt.Sprintf(`{"time":%q,"level":"INFO","msg":"request done with %s and %s","trace_id":%q,"span_id":%q,"service":"app-svc","attempt":2,"latency_ms":1.0,"password":"secret-pw","nested":{"api_token":"drop-tok","ok":true},"key_%s":"v"}`,
			now.Add(-2*time.Second).Format(time.RFC3339Nano), env.writeToken, extraSecret, traceID, spanID, extraSecret),
		// 4. Structured ERROR with flat dotted exception.* attributes for Error Tracking
		fmt.Sprintf(`{"time":%q,"level":"ERROR","msg":"database write failed","trace_id":%q,"span_id":%q,"exception.type":"*sqlite.Error","exception.message":"database is locked","exception.stacktrace":"goroutine 1:\nmain.saveOrder(order.go:88)\nmain.handleHTTP(http.go:42)"}`,
			now.Add(-1*time.Second).Format(time.RFC3339Nano), traceID, spanID),
		// 5. Plain-text fallback line with panic escalation
		"panic: synthetic plain text crash with " + extraSecret,
	}

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"--url", env.ts.URL,
		"--token-file", env.tokenFile,
		"--stdin",
		"--min-level", "info",
		"--flush-interval", "50ms",
		"--extra-secret", extraSecret,
	}, strings.NewReader(strings.Join(lines, "\n")+"\n"), &stdout, &stderr)
	if code != cli.ExitOK {
		t.Fatalf("ship Run code=%d want 0 (stderr=%s)", code, stderr.String())
	}

	// Query all stored events in SQLite.
	ctx := context.Background()
	rows, err := env.store.Search(ctx, model.Scope{WorkspaceID: env.workspace}, model.Query{
		From:        now.Add(-5 * time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(1 * time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Limit:       50,
	})
	if err != nil {
		t.Fatalf("store.Search: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d stored rows, want 3 (rows=%+v)", len(rows), rows)
	}

	// Verify trace correlation query returns the 2 traced events.
	traceRows, err := env.store.Search(ctx, model.Scope{WorkspaceID: env.workspace}, model.Query{
		From:        now.Add(-5 * time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(1 * time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		TraceID:     traceID,
		Limit:       50,
	})
	if err != nil {
		t.Fatalf("store.Search(trace): %v", err)
	}
	if len(traceRows) != 2 {
		t.Fatalf("got %d traced rows, want 2", len(traceRows))
	}

	// Verify redaction, reserved root key prefixing, and plain-text escalation.
	var foundInfo, foundPlain bool
	for _, r := range rows {
		blob := r.Message + " " + string(r.Attributes)
		for _, forbidden := range []string{env.writeToken, extraSecret, "secret-pw", "drop-tok", "password", "api_token"} {
			if strings.Contains(blob, forbidden) {
				t.Errorf("stored event %s leaked %q: %s", r.IngestID, forbidden, blob)
			}
		}
		if strings.Contains(r.Message, "request done") {
			foundInfo = true
			if r.TraceID != traceID || r.SpanID != spanID {
				t.Errorf("info trace/span = (%q,%q)", r.TraceID, r.SpanID)
			}
			attrsStr := string(r.Attributes)
			if !strings.Contains(attrsStr, `"attr_service":"app-svc"`) {
				t.Errorf("expected attr_service in %s", attrsStr)
			}
			if !strings.Contains(attrsStr, `"attempt":2`) || !strings.Contains(attrsStr, `"latency_ms":1.0`) {
				t.Errorf("numeric types not preserved in %s", attrsStr)
			}
			if !strings.Contains(attrsStr, `"key_[REDACTED]":"v"`) {
				t.Errorf("extra secret not scrubbed in key: %s", attrsStr)
			}
		}
		if strings.Contains(r.Message, "synthetic plain text crash") {
			foundPlain = true
			if r.SeverityNumber != 21 || r.SeverityText != "FATAL" {
				t.Errorf("plain text severity = (%d, %q), want FATAL", r.SeverityNumber, r.SeverityText)
			}
			if !strings.Contains(string(r.Attributes), `"format":"text"`) {
				t.Errorf("expected format=text in %s", r.Attributes)
			}
		}
	}
	if !foundInfo || !foundPlain {
		t.Fatalf("missing expected rows: foundInfo=%v foundPlain=%v", foundInfo, foundPlain)
	}

	// Verify Error Tracking (/errors) created issues and extracted stack trace.
	issues, err := env.store.ListErrorIssues(ctx, env.workspace, sqlite.ErrorIssueFilter{Status: sqlite.ErrorStatusOpen})
	if err != nil {
		t.Fatalf("ListErrorIssues: %v", err)
	}
	var sqliteIssue *sqlite.ErrorIssue
	for i := range issues {
		if issues[i].ExceptionType == "*sqlite.Error" {
			sqliteIssue = &issues[i]
			break
		}
	}
	if sqliteIssue == nil {
		t.Fatalf("expected *sqlite.Error issue in %+v", issues)
	}
	if sqliteIssue.SampleTraceID != traceID {
		t.Errorf("issue SampleTraceID = %q, want %q", sqliteIssue.SampleTraceID, traceID)
	}
	detail, err := env.store.GetErrorIssue(ctx, env.workspace, sqliteIssue.IssueID)
	if err != nil {
		t.Fatalf("GetErrorIssue: %v", err)
	}
	if !strings.Contains(detail.Stacktrace, "main.saveOrder(order.go:88)") {
		t.Errorf("expected extracted stacktrace, got %q", detail.Stacktrace)
	}
}

func TestIntegrationCursorPersistenceAndResume(t *testing.T) {
	env := startTestLedge(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	var mode atomic.Int32 // 0 = forward to Ledge, 1 = 503, 2 = 401
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case 2:
			w.WriteHeader(http.StatusUnauthorized)
			return
		default:
			req := r.Clone(r.Context())
			req.Host = env.ts.Listener.Addr().String()
			env.srv.ServeHTTP(w, req)
		}
	}))
	defer proxy.Close()

	dir := t.TempDir()
	cursorFile := filepath.Join(dir, "ship.cursor")

	makeEntry := func(cursor, msg string) string {
		b, _ := json.Marshal(map[string]any{
			"__CURSOR":             cursor,
			"__REALTIME_TIMESTAMP": fmt.Sprintf("%d", now.UnixMicro()),
			"PRIORITY":             "6",
			"_SYSTEMD_UNIT":        "demo.service",
			"_PID":                 "1234",
			"MESSAGE":              fmt.Sprintf(`{"time":%q,"level":"INFO","msg":%q}`, now.Format(time.RFC3339Nano), msg),
		})
		return string(b)
	}

	// Phase 1: 503 fails delivery -> cursor file must NOT be created.
	mode.Store(1)
	sh503, err := New(Config{
		Endpoint:      proxy.URL,
		Token:         env.writeToken,
		CursorFile:    cursorFile,
		FlushInterval: 50 * time.Millisecond,
		RetryBudget:   300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sh503.StreamJournaldReader(context.Background(), strings.NewReader(makeEntry("s=1;i=10", "fail-503")+"\n")); err != nil {
		t.Fatal(err)
	}
	_ = sh503.Close(context.Background())
	if _, err := os.Stat(cursorFile); !os.IsNotExist(err) {
		t.Fatalf("cursor file must not exist after 503 failure, err=%v", err)
	}

	// Phase 2: 401 fails delivery -> cursor file must NOT be created.
	mode.Store(2)
	sh401, err := New(Config{
		Endpoint:      proxy.URL,
		Token:         env.writeToken,
		CursorFile:    cursorFile,
		FlushInterval: 50 * time.Millisecond,
		RetryBudget:   2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sh401.StreamJournaldReader(context.Background(), strings.NewReader(makeEntry("s=1;i=10", "fail-401")+"\n")); err != nil {
		t.Fatal(err)
	}
	_ = sh401.Close(context.Background())
	if !sh401.Unauthorized() {
		t.Fatal("expected Unauthorized() == true")
	}
	if _, err := os.Stat(cursorFile); !os.IsNotExist(err) {
		t.Fatalf("cursor file must not exist after 401 failure, err=%v", err)
	}

	// Phase 3: HTTP 200 via synthetic fake journalctl binary -> persists cursor, then resumes with --after-cursor.
	mode.Store(0)
	argsLog := filepath.Join(dir, "journalctl.args")
	feedFile := filepath.Join(dir, "journalctl.feed")
	fakeBin := filepath.Join(dir, "fake-journalctl")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\ncat %q\n", argsLog, feedFile)
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	// Run 1: fresh start (no cursor file) -> expects --lines 0, persists s=1;i=20.
	run1Feed := makeEntry("s=1;i=10", "first event") + "\n" + makeEntry("s=1;i=20", "second event") + "\n"
	if err := os.WriteFile(feedFile, []byte(run1Feed), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := runWithJournalctl(context.Background(), []string{
		"--url", proxy.URL,
		"--token-file", env.tokenFile,
		"--unit", "demo.service",
		"--cursor-file", cursorFile,
		"--flush-interval", "50ms",
	}, strings.NewReader(""), &out, &errBuf, fakeBin)
	if code != cli.ExitOK {
		t.Fatalf("run 1 code=%d want 0 (stderr=%s)", code, errBuf.String())
	}
	gotCursor, err := ReadCursor(cursorFile)
	if err != nil || gotCursor != "s=1;i=20" {
		t.Fatalf("cursor after run 1 = (%q, %v), want s=1;i=20", gotCursor, err)
	}

	// Run 2: resumes with --after-cursor s=1;i=20, persists s=1;i=30.
	run2Feed := makeEntry("s=1;i=30", "third event") + "\n"
	if err := os.WriteFile(feedFile, []byte(run2Feed), 0o600); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	code = runWithJournalctl(context.Background(), []string{
		"--url", proxy.URL,
		"--token-file", env.tokenFile,
		"--unit", "demo.service",
		"--cursor-file", cursorFile,
		"--flush-interval", "50ms",
	}, strings.NewReader(""), &out, &errBuf, fakeBin)
	if code != cli.ExitOK {
		t.Fatalf("run 2 code=%d want 0 (stderr=%s)", code, errBuf.String())
	}
	gotCursor, err = ReadCursor(cursorFile)
	if err != nil || gotCursor != "s=1;i=30" {
		t.Fatalf("cursor after run 2 = (%q, %v), want s=1;i=30", gotCursor, err)
	}

	loggedArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	argLines := strings.Split(strings.TrimSpace(string(loggedArgs)), "\n")
	if len(argLines) != 2 {
		t.Fatalf("expected 2 journalctl invocations, got: %q", string(loggedArgs))
	}
	if argLines[0] != "--unit demo.service --output json --follow --lines 0" {
		t.Errorf("run 1 args = %q", argLines[0])
	}
	if argLines[1] != "--unit demo.service --output json --follow --after-cursor s=1;i=20" {
		t.Errorf("run 2 args = %q", argLines[1])
	}

	// Verify all 3 events stored in SQLite with systemd metadata.
	rows, err := env.store.Search(context.Background(), model.Scope{WorkspaceID: env.workspace}, model.Query{
		From:        now.Add(-5 * time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(1 * time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Limit:       50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("stored rows = %d, want 3", len(rows))
	}
	for _, r := range rows {
		if !strings.Contains(string(r.Attributes), `"unit":"demo.service"`) {
			t.Errorf("expected systemd.unit metadata in %s", r.Attributes)
		}
	}
}

func TestIntegrationRetryIdempotencyAnd401ImmediateStop(t *testing.T) {
	env := startTestLedge(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	var (
		mu       sync.Mutex
		attempts int
		bodies   [][]byte
		batchIDs []string
	)
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var envObj struct {
			BatchID string `json:"batch_id"`
		}
		_ = json.Unmarshal(body, &envObj)

		mu.Lock()
		attempts++
		cur := attempts
		bodies = append(bodies, body)
		batchIDs = append(batchIDs, envObj.BatchID)
		mu.Unlock()

		switch cur {
		case 1:
			// Transient 503 before commit with Retry-After: 0 (must clamp >= 250ms).
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case 2:
			// Commit to real Ledge, then simulate lost post-commit response by returning 503!
			req2 := r.Clone(r.Context())
			req2.Host = env.ts.Listener.Addr().String()
			req2.Body = io.NopCloser(bytes.NewReader(body))
			rec := httptest.NewRecorder()
			env.srv.ServeHTTP(rec, req2)
			if rec.Code != http.StatusOK {
				t.Errorf("underlying commit failed with %d: %s", rec.Code, rec.Body.String())
			}
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		default:
			// Attempt 3: replay identical batch_id -> real Ledge returns stored receipt, zero duplicates.
			req3 := r.Clone(r.Context())
			req3.Host = env.ts.Listener.Addr().String()
			req3.Body = io.NopCloser(bytes.NewReader(body))
			env.srv.ServeHTTP(w, req3)
		}
	}))
	defer flaky.Close()

	input := fmt.Sprintf(
		`{"time":%q,"level":"INFO","msg":"idempotent-1"}`+"\n"+
			`{"time":%q,"level":"WARN","msg":"idempotent-2"}`+"\n",
		now.Format(time.RFC3339Nano),
		now.Format(time.RFC3339Nano),
	)

	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{
		"--url", flaky.URL,
		"--token-file", env.tokenFile,
		"--stdin",
		"--flush-interval", "50ms",
		"--retry-budget", "10s",
	}, strings.NewReader(input), &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("ship Run code=%d want 0 (stderr=%s)", code, errBuf.String())
	}

	mu.Lock()
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
	for i := 1; i < len(batchIDs); i++ {
		if batchIDs[i] != batchIDs[0] {
			t.Fatalf("batch_id changed across retries: %v", batchIDs)
		}
		if !bytes.Equal(bodies[i], bodies[0]) {
			t.Fatalf("payload bytes changed across retries")
		}
	}
	mu.Unlock()

	// Verify ZERO duplicate rows in SQLite despite post-commit replay.
	rows, err := env.store.Search(context.Background(), model.Scope{WorkspaceID: env.workspace}, model.Query{
		From:        now.Add(-5 * time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(1 * time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Limit:       50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("stored rows = %d, want 2 (no duplicates on replay)", len(rows))
	}

	// Verify immediate stop on 401 with zero retries and exit code 1.
	var unauthCalls atomic.Int32
	unauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unauthCalls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer unauthSrv.Close()

	errBuf.Reset()
	code = Run(context.Background(), []string{
		"--url", unauthSrv.URL,
		"--token-file", env.tokenFile,
		"--stdin",
		"--flush-interval", "50ms",
		"--retry-budget", "10s",
	}, strings.NewReader(input), &out, &errBuf)
	if code != cli.ExitError {
		t.Fatalf("401 exit code = %d, want %d", code, cli.ExitError)
	}
	if unauthCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 HTTP call on 401 (no retries), got %d", unauthCalls.Load())
	}
	if !strings.Contains(errBuf.String(), "unauthorized") {
		t.Fatalf("expected unauthorized diagnostic on stderr, got: %s", errBuf.String())
	}
}

func TestIntegrationJournalctlCleanExitAfterStdoutEOF(t *testing.T) {
	env := startTestLedge(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	dir := t.TempDir()
	cursorFile := filepath.Join(dir, "demo.cursor")
	feedFile := filepath.Join(dir, "journalctl.feed")

	entry := fmt.Sprintf(`{"__CURSOR":%q,"__REALTIME_TIMESTAMP":"%d","PRIORITY":"6","_SYSTEMD_UNIT":"demo.service","_PID":"4242","MESSAGE":%q}`,
		"s=1;i=99",
		now.UnixMicro(),
		`{"level":"INFO","msg":"eof before exit"}`,
	)
	if err := os.WriteFile(feedFile, []byte(entry+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Explicitly close stdout before exiting 0 to deterministically exercise the
	// EOF-before-Wait window (regression test for premature cancelCmd before cmd.Wait).
	fakeBin := filepath.Join(dir, "fake-journalctl-eof")
	script := fmt.Sprintf("#!/bin/sh\ncat %q\nexec 1>&-\nsleep 0.05\nexit 0\n", feedFile)
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := runWithJournalctl(context.Background(), []string{
		"--url", env.ts.URL,
		"--token-file", env.tokenFile,
		"--unit", "demo.service",
		"--cursor-file", cursorFile,
		"--flush-interval", "50ms",
	}, strings.NewReader(""), &out, &errBuf, fakeBin)
	if code != cli.ExitOK {
		t.Fatalf("code=%d want 0 (stderr=%s)", code, errBuf.String())
	}
	gotCursor, err := ReadCursor(cursorFile)
	if err != nil || gotCursor != "s=1;i=99" {
		t.Fatalf("cursor = (%q, %v), want s=1;i=99", gotCursor, err)
	}
}
