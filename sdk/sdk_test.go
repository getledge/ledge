package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type capturedBatch struct {
	Version int         `json:"version"`
	BatchID string      `json:"batch_id"`
	Events  []wireEvent `json:"events"`
}

func startFakeLedge(t *testing.T, wantToken string, failFirst int32, statusOnFail int) (*httptest.Server, *[]capturedBatch, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var batches []capturedBatch
	var calls atomic.Int32
	var seq atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != NativePath {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if n := calls.Add(1); n <= failFirst {
			if statusOnFail == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "0")
			}
			http.Error(w, "transient", statusOnFail)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		var b capturedBatch
		if err := json.Unmarshal(body, &b); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		mu.Lock()
		batches = append(batches, b)
		mu.Unlock()

		first := seq.Add(1)
		last := first + int64(len(b.Events)) - 1
		seq.Store(last)
		now := time.Now().UTC()
		resp := map[string]any{
			"version":         1,
			"batch_id":        b.BatchID,
			"accepted":        len(b.Events),
			"first_ingest_id": "1",
			"last_ingest_id":  "1",
			"received_at":     now.Format(time.RFC3339Nano),
			"replay_until":    now.Add(48 * time.Hour).Format(time.RFC3339Nano),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv, &batches, &mu
}

func TestInitFromEnvDisabledWhenUnset(t *testing.T) {
	t.Setenv("LEDGE_INGEST_URL", "")
	t.Setenv("LEDGE_INGEST_TOKEN", "")
	t.Setenv("LEDGE_INGEST_TOKEN_FILE", "")

	c, err := InitFromEnv("demo-svc")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.Enabled() {
		t.Fatal("expected disabled client when env vars are unset")
	}
	restore := c.InstallDefault()
	defer restore()

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})
	wrapped := c.WrapHTTP(next)
	rr := httptest.NewRecorder()
	wrapped.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/test", nil))
	if rr.Code != http.StatusAccepted {
		t.Fatalf("got status %d, want 202", rr.Code)
	}
	if err := c.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown disabled client: %v", err)
	}
}

func TestInitFromEnvTokenFileAndBaseURL(t *testing.T) {
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	srv, batches, mu := startFakeLedge(t, tok, 0, 0)

	dir := t.TempDir()
	tokPath := filepath.Join(dir, "ledge.token")
	if err := os.WriteFile(tokPath, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("LEDGE_INGEST_URL", srv.URL) // base URL without /api/v1/batches
	t.Setenv("LEDGE_INGEST_TOKEN_FILE", tokPath)
	t.Setenv("LEDGE_INGEST_TOKEN", "")
	t.Setenv("LEDGE_ENV", "staging")

	c, err := InitFromEnv("demo-svc", "super-secret-value")
	if err != nil {
		t.Fatalf("InitFromEnv failed: %v", err)
	}
	if !c.Enabled() {
		t.Fatal("expected enabled client")
	}

	logger := slog.New(c.Handler())
	logger.Info("hello super-secret-value",
		slog.String("password", "hunter2"),
		slog.String("api_token", tok),
		slog.String("service", "reserved-key-test"),
		slog.String("user_note", "contains "+tok+" inside"),
		slog.Any("err", errors.New("boom super-secret-value")),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(*batches) != 1 || len((*batches)[0].Events) != 1 {
		t.Fatalf("got %d batches, want 1 batch with 1 event", len(*batches))
	}
	ev := (*batches)[0].Events[0]
	if strings.Contains(ev.Message, "super-secret-value") {
		t.Fatalf("secret leaked in message: %q", ev.Message)
	}
	if !strings.Contains(ev.Message, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in message: %q", ev.Message)
	}

	var attrs map[string]any
	if err := json.Unmarshal(ev.Attributes, &attrs); err != nil {
		t.Fatalf("unmarshal attributes: %v", err)
	}
	if _, exists := attrs["password"]; exists {
		t.Fatal("password key should have been dropped")
	}
	if _, exists := attrs["api_token"]; exists {
		t.Fatal("api_token key should have been dropped")
	}
	if _, exists := attrs["service"]; exists {
		t.Fatal("reserved root key 'service' must not appear at root")
	}
	if attrs["attr_service"] != "reserved-key-test" {
		t.Fatalf("expected reserved root key remapped to attr_service, got %#v", attrs["attr_service"])
	}
	if note, _ := attrs["user_note"].(string); strings.Contains(note, tok) {
		t.Fatalf("token leaked in user_note: %q", note)
	}
	if errStr, _ := attrs["err"].(string); strings.Contains(errStr, "super-secret-value") {
		t.Fatalf("secret leaked in err attr: %q", errStr)
	}
	appMap, _ := attrs["app"].(map[string]any)
	if appMap["name"] != "demo-svc" || appMap["env"] != "staging" {
		t.Fatalf("unexpected app metadata: %#v", appMap)
	}
}

func TestInstallDefaultBridgesStdlibLogAndSlogWithoutDoubling(t *testing.T) {
	const tok = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	srv, batches, mu := startFakeLedge(t, tok, 0, 0)

	c, err := New(Config{
		Endpoint:      srv.URL,
		Token:         tok,
		Service:       "bridge-test",
		FlushInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var stderrBuf bytes.Buffer
	prevOut := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(&stderrBuf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	}()

	restore := c.InstallDefault()
	log.Printf("stdlib message: ready")
	slog.Info("slog message: ok", "step", 2)
	restore()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	if !strings.Contains(stderrBuf.String(), "stdlib message: ready\n") {
		t.Fatalf("stderr did not preserve stdlib log output: %q", stderrBuf.String())
	}

	mu.Lock()
	defer mu.Unlock()
	var events []wireEvent
	for _, b := range *batches {
		events = append(events, b.Events...)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want exactly 2 (no double logging): %#v", len(events), events)
	}
}

func TestWrapHTTPTraceErrorsAndPanic(t *testing.T) {
	const tok = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	srv, batches, mu := startFakeLedge(t, tok, 0, 0)

	c, err := New(Config{
		Endpoint:      srv.URL,
		Token:         tok,
		Service:       "http-test",
		FlushInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		traceID, spanID := TraceFromContext(r.Context())
		if len(traceID) != 32 || len(spanID) != 16 {
			t.Errorf("missing trace context: %q %q", traceID, spanID)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/boom", func(w http.ResponseWriter, r *http.Request) {
		c.RecordError(r.Context(), errors.New("db locked"), "query failed", slog.String("table", "items"))
		http.Error(w, "internal error", http.StatusInternalServerError)
	})
	mux.HandleFunc("/panic", func(w http.ResponseWriter, r *http.Request) {
		panic("unexpected nil pointer")
	})

	wrapped := c.WrapHTTP(mux)

	// 1. Quiet /health 200 should not emit an event.
	wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/health", nil))

	// 2. Normal request with traceparent + query string (query must NOT be logged).
	req := httptest.NewRequest(http.MethodGet, "/ok?secret=must-not-log", nil)
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	wrapped.ServeHTTP(httptest.NewRecorder(), req)

	// 3. 5xx error + RecordError.
	wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/boom", nil))

	// 4. Panic capture (must record FATAL with stacktrace and re-panic).
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/panic", nil))
	}()
	if !panicked {
		t.Fatal("expected panic to propagate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	var events []wireEvent
	for _, b := range *batches {
		events = append(events, b.Events...)
	}
	// Expect 4 events: /ok INFO, /boom RecordError ERROR, /boom HTTP5xx ERROR, /panic FATAL.
	if len(events) != 4 {
		t.Fatalf("got %d events, want 4: %#v", len(events), events)
	}

	var foundTrace, foundRecordErr, foundHTTP5xx, foundPanic bool
	for _, ev := range events {
		if strings.Contains(string(ev.Attributes), "must-not-log") || strings.Contains(ev.Message, "must-not-log") {
			t.Fatalf("query string leaked into event: %+v", ev)
		}
		if ev.TraceID == "4bf92f3577b34da6a3ce929d0e0e4736" && ev.SeverityText == "INFO" {
			foundTrace = true
		}
		if ev.SeverityText == "ERROR" && strings.Contains(string(ev.Attributes), "exception.stacktrace") && strings.Contains(ev.Message, "query failed") {
			foundRecordErr = true
		}
		if ev.SeverityText == "ERROR" && strings.Contains(string(ev.Attributes), "HTTP5xxError") {
			foundHTTP5xx = true
		}
		if ev.SeverityText == "FATAL" && strings.Contains(string(ev.Attributes), `"exception.type":"panic"`) && strings.Contains(string(ev.Attributes), "exception.stacktrace") {
			foundPanic = true
		}
	}
	if !foundTrace || !foundRecordErr || !foundHTTP5xx || !foundPanic {
		t.Fatalf("missing expected events: trace=%v recordErr=%v http5xx=%v panic=%v", foundTrace, foundRecordErr, foundHTTP5xx, foundPanic)
	}
}

func TestRetryAndUnauthorizedStop(t *testing.T) {
	const tok = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	srv, batches, mu := startFakeLedge(t, tok, 1, http.StatusServiceUnavailable)

	c, err := New(Config{
		Endpoint:      srv.URL,
		Token:         tok,
		FlushInterval: 10 * time.Millisecond,
		RetryBudget:   5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	slog.New(c.Handler()).Info("retry-me")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	st := c.Stats()
	if st.Retries < 1 || st.AckedEvents != 1 {
		t.Fatalf("expected retry + ack, got %+v", st)
	}
	mu.Lock()
	if len(*batches) != 1 {
		t.Fatalf("expected 1 acked batch, got %d", len(*batches))
	}
	mu.Unlock()

	// Unauthorized stops delivery immediately.
	srvUnauth, _, _ := startFakeLedge(t, "different-token", 0, 0)
	var gotReason atomic.Value
	c2, err := New(Config{
		Endpoint:      srvUnauth.URL,
		Token:         tok,
		FlushInterval: 10 * time.Millisecond,
		OnDiagnostic: func(d Diagnostic) {
			gotReason.Store(d.Reason)
		},
	})
	if err != nil {
		t.Fatalf("New c2: %v", err)
	}
	slog.New(c2.Handler()).Info("will-fail-auth")
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	_ = c2.Shutdown(ctx2)
	if gotReason.Load() != ReasonUnauthorized {
		t.Fatalf("got diagnostic %v, want %v", gotReason.Load(), ReasonUnauthorized)
	}
}

func TestNormalizeEndpointRejectsUnsafeURLs(t *testing.T) {
	bad := []string{
		"",
		"http://example.com/api/v1/batches",
		"http://127.0.0.1/api/v1/batches",
		"https://logs.example.com/wrong/path",
		"https://user:pass@logs.example.com/api/v1/batches",
		"https://logs.example.com/api/v1/batches?x=1",
		"ftp://logs.example.com/api/v1/batches",
	}
	for _, u := range bad {
		if _, err := normalizeEndpoint(u); err == nil {
			t.Errorf("normalizeEndpoint(%q) unexpectedly succeeded", u)
		}
	}
	good := map[string]string{
		"https://logs.example.com":                "https://logs.example.com/api/v1/batches",
		"https://logs.example.com/":               "https://logs.example.com/api/v1/batches",
		"https://logs.example.com/api/v1/batches": "https://logs.example.com/api/v1/batches",
		"http://127.0.0.1:8092":                   "http://127.0.0.1:8092/api/v1/batches",
	}
	for in, want := range good {
		got, err := normalizeEndpoint(in)
		if err != nil {
			t.Errorf("normalizeEndpoint(%q) error: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("normalizeEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}
