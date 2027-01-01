package cli_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/cli"
	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/server"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

type testEnv struct {
	store      *sqlite.Store
	httpSrv    *httptest.Server
	tlsSrv     *httptest.Server
	caCertPath string
	readTok    string
	opTok      string
	readFile   string
	opFile     string
	now        time.Time
	traceID    string
	spanID     string
	ingestID1  string
	ingestID2  string
}

func writePrivateTokenFile(t *testing.T, dir, name, tok string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	return p
}

func commitEvents(t *testing.T, store *sqlite.Store, ws, src, batchID string, events []model.Event) {
	t.Helper()
	raw, err := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: batchID,
		Events:  events,
	})
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	b, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatalf("validate native: %v", err)
	}
	if _, err := store.CommitNative(context.Background(), model.Scope{WorkspaceID: ws, SourceID: src}, b, len(raw)); err != nil {
		t.Fatalf("commit native: %v", err)
	}
}

func setupTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatalf("chmod stateDir: %v", err)
	}
	store, err := sqlite.Open(filepath.Join(stateDir, "ledge.db"))
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	store.SetDiskStatFunc(func(string) (sqlite.DiskStat, error) {
		return sqlite.DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	now := time.Now().UTC().Truncate(time.Microsecond)
	ctx := context.Background()

	// Create read-scoped and operator_read-scoped API tokens.
	_, readTok, err := store.CreateAPIToken(ctx, "ws_demo_a", "cli-read", sqlite.APIScopeRead, "op_demo", 0)
	if err != nil {
		t.Fatalf("create read api token: %v", err)
	}
	_, opTok, err := store.CreateAPIToken(ctx, "ws_demo_a", "cli-op", sqlite.APIScopeOperatorRead, "op_demo", 0)
	if err != nil {
		t.Fatalf("create op api token: %v", err)
	}

	// Seed events with attributes and trace/span IDs.
	traceID := "abcdef0123456789abcdef0123456789"
	spanID := "0123456789abcdef"
	commitEvents(t, store, "ws_demo_a", "src_demo_api", "11111111-0000-4000-8000-000000000001", []model.Event{
		{
			EventID:        "11111111-0000-4000-8000-000000000101",
			EventTime:      now.Add(-4 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "checkout request started",
			Attributes:     json.RawMessage(`{"env":"staging","task":{"attempt":1},"ok":true}`),
		},
		{
			EventID:        "11111111-0000-4000-8000-000000000102",
			EventTime:      now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "upstream payment timeout",
			Attributes:     json.RawMessage(`{"env":"prod","task":{"attempt":2},"latency":1.5,"ok":false}`),
			TraceID:        &traceID,
			SpanID:         &spanID,
		},
		{
			EventID:        "11111111-0000-4000-8000-000000000103",
			EventTime:      now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "upstream payment timeout retry",
			Attributes:     json.RawMessage(`{"env":"prod","task":{"attempt":3},"err":null}`),
			TraceID:        &traceID,
		},
	})

	// Save one investigation view.
	if err := store.SaveView(ctx, "ws_demo_a", sqlite.SavedView{
		Name:        "prod-errors",
		Preset:      "15m",
		MinSeverity: 17,
		TraceID:     traceID,
		Sources:     []string{"src_demo_api"},
		Terms:       []string{"payment"},
	}); err != nil {
		t.Fatalf("save view: %v", err)
	}

	// Start loopback HTTP server using server.NewWithConfig.
	randBytes := make([]byte, 32)
	_, _ = rand.Read(randBytes)
	localRead := hex.EncodeToString(randBytes)
	_, _ = rand.Read(randBytes)
	localWrite := hex.EncodeToString(randBytes)

	httpSrv := httptest.NewUnstartedServer(nil)
	httpOrigin := "http://" + httpSrv.Listener.Addr().String()
	srvHTTP, err := server.NewWithConfig(store, server.Config{
		Origin:     httpOrigin,
		ReadToken:  localRead,
		WriteToken: localWrite,
	})
	if err != nil {
		t.Fatalf("server.NewWithConfig(http): %v", err)
	}
	httpSrv.Config.Handler = srvHTTP
	httpSrv.Start()
	t.Cleanup(httpSrv.Close)

	// Start TLS HTTPS server using server.NewWithConfig + OIDC config.
	tlsSrv := httptest.NewUnstartedServer(nil)
	tlsOrigin := "https://" + tlsSrv.Listener.Addr().String()
	srvTLS, err := server.NewWithConfig(store, server.Config{
		Origin: tlsOrigin,
		TLS:    true,
		OIDC: &server.OIDCConfig{
			Issuer:                "https://idp.example.invalid",
			ClientID:              "ledge-cli-test",
			RedirectURL:           tlsOrigin + "/auth/callback",
			AuthorizationEndpoint: "https://idp.example.invalid/authorize",
			TokenEndpoint:         "https://idp.example.invalid/token",
			JWKSURL:               "https://idp.example.invalid/jwks",
		},
	})
	if err != nil {
		t.Fatalf("server.NewWithConfig(tls): %v", err)
	}
	tlsSrv.Config.Handler = srvTLS
	tlsSrv.StartTLS()
	t.Cleanup(tlsSrv.Close)

	// Write TLS server's self-signed certificate as PEM CA bundle for --ca-cert.
	caCertPath := filepath.Join(dir, "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: tlsSrv.Certificate().Raw,
	})
	if err := os.WriteFile(caCertPath, certPEM, 0o644); err != nil {
		t.Fatalf("write ca cert: %v", err)
	}

	readFile := writePrivateTokenFile(t, dir, "read.token", readTok)
	opFile := writePrivateTokenFile(t, dir, "op.token", opTok)

	// Query back the ingest IDs so detail tests are exact.
	page, err := store.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, model.Query{
		From:        now.Add(-15 * time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Limit:       10,
	})
	if err != nil || len(page.Rows) < 2 {
		t.Fatalf("seed readback failed: rows=%d err=%v", len(page.Rows), err)
	}

	return &testEnv{
		store:      store,
		httpSrv:    httpSrv,
		tlsSrv:     tlsSrv,
		caCertPath: caCertPath,
		readTok:    readTok,
		opTok:      opTok,
		readFile:   readFile,
		opFile:     opFile,
		now:        now,
		traceID:    traceID,
		spanID:     spanID,
		ingestID1:  page.Rows[0].IngestID,
		ingestID2:  page.Rows[1].IngestID,
	}
}

func TestCLIQueryFormatsFiltersPaginationAndFailOnMatch(t *testing.T) {
	env := setupTestEnv(t)

	// Test across both loopback HTTP and TLS HTTPS with --ca-cert.
	endpoints := []struct {
		name string
		args []string
	}{
		{
			name: "loopback-http",
			args: []string{"--url", env.httpSrv.URL, "--token-file", env.readFile},
		},
		{
			name: "tls-ca-cert",
			args: []string{"--url", env.tlsSrv.URL, "--token-file", env.readFile, "--ca-cert", env.caCertPath},
		},
	}

	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			ctx := context.Background()

			// 1. compact format with --since and default limit
			var out, errBuf bytes.Buffer
			args := append([]string{"query"}, ep.args...)
			args = append(args, "--since", "30m", "--source", "src_demo_api")
			code := cli.Run(ctx, args, &out, &errBuf)
			if code != cli.ExitOK {
				t.Fatalf("compact query code=%d stderr=%s", code, errBuf.String())
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if len(lines) != 3 {
				t.Fatalf("expected 3 compact lines, got %d:\n%s", len(lines), out.String())
			}
			if !strings.Contains(out.String(), "upstream payment timeout") || !strings.Contains(out.String(), "trace="+env.traceID) {
				t.Fatalf("unexpected compact output:\n%s", out.String())
			}

			// 2. jsonl format with --pred (both shorthand path=value AND typed path:op:type:value) + --trace-id + --severity
			out.Reset()
			errBuf.Reset()
			args = append([]string{"query"}, ep.args...)
			args = append(args,
				"--since", "15m",
				"--severity", "ERROR",
				"--trace-id", env.traceID,
				"--pred", "env=prod",
				"--pred", "task.attempt:eq:integer:2",
				"--pred", "ok:eq:boolean:false",
				"--pred", "latency:eq:real:1.5",
				"--term", "payment timeout",
				"--format", "jsonl",
			)
			code = cli.Run(ctx, args, &out, &errBuf)
			if code != cli.ExitOK {
				t.Fatalf("jsonl pred query code=%d stderr=%s", code, errBuf.String())
			}
			jLines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if len(jLines) != 1 {
				t.Fatalf("expected 1 jsonl row, got %d:\n%s", len(jLines), out.String())
			}
			var rec model.Record
			if err := json.Unmarshal([]byte(jLines[0]), &rec); err != nil {
				t.Fatalf("unmarshal jsonl row: %v", err)
			}
			if rec.Message != "upstream payment timeout" || rec.SpanID != env.spanID {
				t.Fatalf("unexpected jsonl record: %+v", rec)
			}

			// 3. --view + --format json + --limit 1 -> cursor pagination
			out.Reset()
			errBuf.Reset()
			args = append([]string{"query"}, ep.args...)
			args = append(args, "--view", "prod-errors", "--limit", "1", "--format", "json")
			code = cli.Run(ctx, args, &out, &errBuf)
			if code != cli.ExitOK {
				t.Fatalf("view query page 1 code=%d stderr=%s", code, errBuf.String())
			}
			var page1 cli.QueryResponse
			if err := json.Unmarshal(out.Bytes(), &page1); err != nil {
				t.Fatalf("unmarshal page1 json: %v\n%s", err, out.String())
			}
			if len(page1.Rows) != 1 || !page1.HasMore || page1.NextCursor == "" {
				t.Fatalf("unexpected page1: %+v", page1)
			}

			// Follow page 2 using cursor-only request!
			out.Reset()
			errBuf.Reset()
			args = append([]string{"query"}, ep.args...)
			args = append(args, "--cursor", page1.NextCursor, "--format", "json")
			code = cli.Run(ctx, args, &out, &errBuf)
			if code != cli.ExitOK {
				t.Fatalf("cursor page 2 code=%d stderr=%s", code, errBuf.String())
			}
			var page2 cli.QueryResponse
			if err := json.Unmarshal(out.Bytes(), &page2); err != nil {
				t.Fatalf("unmarshal page2 json: %v", err)
			}
			if len(page2.Rows) != 1 || page2.HasMore || page2.Rows[0].IngestID == page1.Rows[0].IngestID {
				t.Fatalf("unexpected page2: %+v", page2)
			}

			// 4. --pred null and missing forms
			out.Reset()
			errBuf.Reset()
			args = append([]string{"query"}, ep.args...)
			args = append(args, "--pred", "err:eq:null:", "--pred", "latency:missing", "--format", "jsonl")
			code = cli.Run(ctx, args, &out, &errBuf)
			if code != cli.ExitOK {
				t.Fatalf("null/missing pred query code=%d stderr=%s", code, errBuf.String())
			}
			if !strings.Contains(out.String(), "upstream payment timeout retry") {
				t.Fatalf("expected retry row for null/missing pred, got:\n%s", out.String())
			}

			// 5. --fail-on-match: exit 3 when matched, exit 0 when zero matches
			out.Reset()
			errBuf.Reset()
			args = append([]string{"query"}, ep.args...)
			args = append(args, "--severity", "ERROR", "--fail-on-match")
			code = cli.Run(ctx, args, &out, &errBuf)
			if code != cli.ExitMatch {
				t.Fatalf("fail-on-match with hits: code=%d want %d (stderr=%s)", code, cli.ExitMatch, errBuf.String())
			}
			if strings.TrimSpace(out.String()) == "" {
				t.Fatal("expected matched rows on stdout even when exiting with code 3")
			}

			out.Reset()
			errBuf.Reset()
			args = append([]string{"query"}, ep.args...)
			args = append(args, "--severity", "FATAL", "--fail-on-match")
			code = cli.Run(ctx, args, &out, &errBuf)
			if code != cli.ExitOK {
				t.Fatalf("fail-on-match with zero hits: code=%d want %d (stderr=%s)", code, cli.ExitOK, errBuf.String())
			}
			if strings.TrimSpace(out.String()) != "" {
				t.Fatalf("expected empty stdout for zero matches, got: %s", out.String())
			}
		})
	}
}

func TestCLITailOnceMultiPollGapAndBackoff(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	// 1. tail --once over TLS
	var out, errBuf bytes.Buffer
	code := cli.Run(ctx, []string{
		"tail",
		"--url", env.tlsSrv.URL,
		"--token-file", env.readFile,
		"--ca-cert", env.caCertPath,
		"--severity", "ERROR",
		"--once",
		"--format", "jsonl",
	}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("tail --once code=%d stderr=%s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("tail --once got %d lines, want 2:\n%s", len(lines), out.String())
	}

	// 2. tail multi-poll receiving newly ingested event over loopback HTTP
	out.Reset()
	errBuf.Reset()
	tailCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	doneCh := make(chan int, 1)
	go func() {
		doneCh <- cli.Run(tailCtx, []string{
			"tail",
			"--url", env.httpSrv.URL,
			"--token-file", env.readFile,
			"--severity", "ERROR",
			"--interval", "250ms",
			"--max-polls", "4",
			"--format", "compact",
		}, &out, &errBuf)
	}()

	time.Sleep(350 * time.Millisecond)
	commitEvents(t, env.store, "ws_demo_a", "src_demo_api", "22222222-0000-4000-8000-000000000001", []model.Event{{
		EventID:        "22222222-0000-4000-8000-000000000101",
		EventTime:      time.Now().UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
		SeverityNumber: 17,
		SeverityText:   "ERROR",
		Message:        "live arrival during multi-poll",
		Attributes:     json.RawMessage(`{"live":true}`),
	}})

	code = <-doneCh
	if code != cli.ExitOK {
		t.Fatalf("multi-poll tail code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "live arrival during multi-poll") {
		t.Fatalf("multi-poll did not receive newly ingested event:\nstdout=%s\nstderr=%s", out.String(), errBuf.String())
	}

	// 3. Synthetic server returning gap:true and transient 429/503 backoff
	var pollCalls atomic.Int32
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/live/tail":
			_ = json.NewEncoder(w).Encode(cli.LiveResponse{
				Rows:      []model.Record{},
				Watermark: 10,
				Gap:       true,
			})
		case "/api/v1/live/poll":
			n := pollCalls.Add(1)
			if n == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"code":"rate_limited","message":"Rate limit exceeded"}}`))
				return
			}
			_ = json.NewEncoder(w).Encode(cli.LiveResponse{
				Rows: []model.Record{{
					IngestID:       "11",
					SourceID:       "src_demo_api",
					EventTime:      "2026-07-01T12:00:00Z",
					SeverityNumber: 17,
					SeverityText:   "ERROR",
					Message:        "recovered after 429",
				}},
				Watermark: 11,
				Gap:       true,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSrv.Close()

	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{
		"tail",
		"--url", mockSrv.URL,
		"--token-file", env.readFile,
		"--interval", "250ms",
		"--max-polls", "2",
	}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("backoff tail code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "recovered after 429") {
		t.Fatalf("expected recovery event on stdout, got: %s", out.String())
	}
	if !strings.Contains(errBuf.String(), "gap detected") || !strings.Contains(errBuf.String(), "backing off") {
		t.Fatalf("expected gap and backoff notices on stderr, got: %s", errBuf.String())
	}
}

func TestCLIDetailSourcesViewsAndDiagnostics(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	// 1. detail: positional ID before flags (pretty) + --id flag (json) + missing 404 (exit 1)
	var out, errBuf bytes.Buffer
	code := cli.Run(ctx, []string{
		"detail", env.ingestID2,
		"--url", env.tlsSrv.URL,
		"--token-file", env.readFile,
		"--ca-cert", env.caCertPath,
	}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("detail pretty code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Ingest ID:   "+env.ingestID2) || !strings.Contains(out.String(), "Attributes:") {
		t.Fatalf("unexpected detail pretty output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{
		"detail",
		"--url", env.httpSrv.URL,
		"--token-file", env.readFile,
		"--id", env.ingestID1,
		"--format", "json",
	}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("detail json code=%d stderr=%s", code, errBuf.String())
	}
	var evResp cli.EventResponse
	if err := json.Unmarshal(out.Bytes(), &evResp); err != nil {
		t.Fatalf("unmarshal detail json: %v\n%s", err, out.String())
	}
	if evResp.Event.IngestID != env.ingestID1 {
		t.Fatalf("detail ingest_id=%q want %q", evResp.Event.IngestID, env.ingestID1)
	}

	// Missing event -> 404 -> exit 1
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{
		"detail", "999999",
		"--url", env.httpSrv.URL,
		"--token-file", env.readFile,
	}, &out, &errBuf)
	if code != cli.ExitError {
		t.Fatalf("missing detail code=%d want %d", code, cli.ExitError)
	}
	if !strings.Contains(errBuf.String(), "404") || !strings.Contains(errBuf.String(), "not_found") {
		t.Fatalf("unexpected 404 stderr: %s", errBuf.String())
	}

	// 2. sources: table + json
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"sources", "--url", env.httpSrv.URL, "--token-file", env.readFile}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("sources table code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "SOURCE_ID") || !strings.Contains(out.String(), "src_demo_api") {
		t.Fatalf("unexpected sources table:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"sources", "--url", env.tlsSrv.URL, "--token-file", env.readFile, "--ca-cert", env.caCertPath, "--format", "json"}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("sources json code=%d stderr=%s", code, errBuf.String())
	}
	var srcResp cli.SourcesResponse
	if err := json.Unmarshal(out.Bytes(), &srcResp); err != nil || len(srcResp.Sources) == 0 {
		t.Fatalf("unexpected sources json: err=%v resp=%+v", err, srcResp)
	}

	// 3. views: table + json
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"views", "--url", env.httpSrv.URL, "--token-file", env.readFile}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("views table code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "NAME") || !strings.Contains(out.String(), "prod-errors") {
		t.Fatalf("unexpected views table:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"views", "--url", env.tlsSrv.URL, "--token-file", env.readFile, "--ca-cert", env.caCertPath, "--format", "json"}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("views json code=%d stderr=%s", code, errBuf.String())
	}
	var viewsResp cli.ViewsResponse
	if err := json.Unmarshal(out.Bytes(), &viewsResp); err != nil || len(viewsResp.Views) != 1 || viewsResp.Views[0].Name != "prod-errors" {
		t.Fatalf("unexpected views json: err=%v resp=%+v", err, viewsResp)
	}

	// 4. diagnostics: operator_read -> exit 0; read -> 403 exit 1
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"diagnostics", "--url", env.tlsSrv.URL, "--token-file", env.opFile, "--ca-cert", env.caCertPath}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("diagnostics operator_read code=%d stderr=%s", code, errBuf.String())
	}
	var diag map[string]any
	if err := json.Unmarshal(out.Bytes(), &diag); err != nil {
		t.Fatalf("unmarshal diagnostics: %v\n%s", err, out.String())
	}
	if _, ok := diag["store"]; !ok {
		t.Fatalf("diagnostics missing store key: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"diagnostics", "--url", env.httpSrv.URL, "--token-file", env.readFile}, &out, &errBuf)
	if code != cli.ExitError {
		t.Fatalf("diagnostics read-only code=%d want %d", code, cli.ExitError)
	}
	if !strings.Contains(errBuf.String(), "403") || !strings.Contains(errBuf.String(), "forbidden") {
		t.Fatalf("expected 403 forbidden error, got: %s", errBuf.String())
	}
}

func TestCLISecurityGuards(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Reject non-loopback http://, localhost http://, missing port, userinfo, query string, fragment (all exit 2)
	badURLs := []string{
		"http://logs.example.invalid:8787",
		"http://10.0.0.5:8787",
		"http://localhost:8787",
		"http://127.0.0.1",
		"http://[::1]",
		"https://user:pass@logs.example.invalid",
		"https://logs.example.invalid?foo=bar",
		"https://logs.example.invalid?",
		"https://logs.example.invalid#frag",
		"https://logs.example.invalid#",
		"https://logs.example.invalid/extra/path",
		"ftp://127.0.0.1:8787",
	}
	for _, u := range badURLs {
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{"sources", "--url", u, "--token-file", env.readFile}, &out, &errBuf)
		if code != cli.ExitUsage {
			t.Fatalf("bad URL %q: code=%d want %d (stderr=%s)", u, code, cli.ExitUsage, errBuf.String())
		}
	}

	// Verify loopback IPv6 [::1]:port passes URL validation cleanly.
	if got, err := cli.ValidateBaseURL("http://[::1]:8787/"); err != nil || got != "http://[::1]:8787" {
		t.Fatalf("expected [::1]:8787 valid, got %q err=%v", got, err)
	}

	// 2. Reject 0644 token file (exit 2)
	worldFile := filepath.Join(tmp, "world.token")
	if err := os.WriteFile(worldFile, []byte(env.readTok+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := cli.Run(ctx, []string{"sources", "--url", env.httpSrv.URL, "--token-file", worldFile}, &out, &errBuf)
	if code != cli.ExitUsage {
		t.Fatalf("0644 token file: code=%d want %d (stderr=%s)", code, cli.ExitUsage, errBuf.String())
	}

	// Reject 0700 (executable) token file (exit 2)
	execFile := filepath.Join(tmp, "exec.token")
	if err := os.WriteFile(execFile, []byte(env.readTok+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"sources", "--url", env.httpSrv.URL, "--token-file", execFile}, &out, &errBuf)
	if code != cli.ExitUsage {
		t.Fatalf("0700 token file: code=%d want %d (stderr=%s)", code, cli.ExitUsage, errBuf.String())
	}

	// 3. Reject symlink token file (O_NOFOLLOW -> exit 2)
	symPath := filepath.Join(tmp, "sym.token")
	if err := os.Symlink(env.readFile, symPath); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"sources", "--url", env.httpSrv.URL, "--token-file", symPath}, &out, &errBuf)
	if code != cli.ExitUsage {
		t.Fatalf("symlink token file: code=%d want %d (stderr=%s)", code, cli.ExitUsage, errBuf.String())
	}

	// 4. Reject plaintext --token CLI flag (exit 2)
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"sources", "--url", env.httpSrv.URL, "--token", env.readTok}, &out, &errBuf)
	if code != cli.ExitUsage {
		t.Fatalf("--token flag: code=%d want %d", code, cli.ExitUsage)
	}
	if strings.Contains(out.String(), env.readTok) || strings.Contains(errBuf.String(), env.readTok) {
		t.Fatal("secret token leaked in output when --token flag was rejected")
	}

	// 5. Reject 302 redirect without forwarding Authorization header
	var targetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"sources", "--url", redirector.URL, "--token-file", env.readFile}, &out, &errBuf)
	if code != cli.ExitError {
		t.Fatalf("302 redirect: code=%d want %d (stderr=%s)", code, cli.ExitError, errBuf.String())
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times; Authorization header may have been forwarded", targetHits.Load())
	}
	if !strings.Contains(errBuf.String(), "302") {
		t.Fatalf("expected 302 error in stderr, got: %s", errBuf.String())
	}

	// 6. Verify token never appears in stdout or stderr even if server echoes it in error body
	secretTok := "ledge_ro_" + strings.Repeat("b", 64)
	secretFile := writePrivateTokenFile(t, tmp, "secret.token", secretTok)
	echoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintf(w, `{"error":{"code":"unauthorized","message":"rejected bearer %s"}}`, secretTok)
	}))
	defer echoSrv.Close()

	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"sources", "--url", echoSrv.URL, "--token-file", secretFile}, &out, &errBuf)
	if code != cli.ExitError {
		t.Fatalf("echo error: code=%d want %d", code, cli.ExitError)
	}
	if strings.Contains(out.String(), secretTok) || strings.Contains(errBuf.String(), secretTok) {
		t.Fatalf("secret token leaked in CLI output!\nstdout=%s\nstderr=%s", out.String(), errBuf.String())
	}

	// 7. Reject oversized response (> 2 MiB)
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte(" "), cli.MaxResponseBytes+16))
	}))
	defer bigSrv.Close()

	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"sources", "--url", bigSrv.URL, "--token-file", env.readFile}, &out, &errBuf)
	if code != cli.ExitError {
		t.Fatalf("oversized response: code=%d want %d", code, cli.ExitError)
	}
	if !strings.Contains(errBuf.String(), "2 MiB") {
		t.Fatalf("expected 2 MiB error message, got: %s", errBuf.String())
	}

	// 8. TLS server without --ca-cert must fail certificate verification (exit 1)
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"sources", "--url", env.tlsSrv.URL, "--token-file", env.readFile}, &out, &errBuf)
	if code != cli.ExitError {
		t.Fatalf("untrusted self-signed TLS without --ca-cert: code=%d want %d", code, cli.ExitError)
	}

	// 9. Env var fallback: LEDGE_URL and LEDGE_READ_TOKEN
	t.Setenv("LEDGE_URL", env.httpSrv.URL)
	t.Setenv("LEDGE_READ_TOKEN", env.readTok)
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"sources"}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("env var fallback code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "src_demo_api") {
		t.Fatalf("env var fallback output missing src_demo_api: %s", out.String())
	}
}

func TestCLIQuery12hPreset(t *testing.T) {
	var gotPreset string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Preset string `json:"preset"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotPreset = body.Preset
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":1,"rows":[],"next_cursor":"","window":{"from":"2026-07-01T00:00:00Z","to":"2026-07-01T12:00:00Z"}}`))
	}))
	defer srv.Close()

	tokFile := filepath.Join(t.TempDir(), "read.token")
	if err := os.WriteFile(tokFile, []byte("ledge_ro_test_token_12h\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := cli.Run(context.Background(), []string{"query", "--url", srv.URL, "--token-file", tokFile, "--preset", "12h"}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("query --preset 12h: code=%d stderr=%s", code, errBuf.String())
	}
	if gotPreset != "12h" {
		t.Fatalf("query --preset 12h sent %q, want 12h", gotPreset)
	}
}
