//go:build cgo

package mcp_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/cli"
	"github.com/getledge/ledge/internal/mcp"
	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/server"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

func setupRealLedgeEnv(t *testing.T) (baseURL, readTok, opTok, traceID string) {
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
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.SetDiskStatFunc(func(string) (sqlite.DiskStat, error) {
		return sqlite.DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	ctx := context.Background()
	_, readTok, err = store.CreateAPIToken(ctx, "ws_demo_a", "mcp-ro", sqlite.APIScopeRead, "op", 0)
	if err != nil {
		t.Fatalf("create read token: %v", err)
	}
	_, opTok, err = store.CreateAPIToken(ctx, "ws_demo_a", "mcp-op", sqlite.APIScopeOperatorRead, "op", 0)
	if err != nil {
		t.Fatalf("create op token: %v", err)
	}

	if err := store.SaveView(ctx, "ws_demo_a", sqlite.SavedView{
		Name:        "mcp-errors",
		Preset:      "1h",
		MinSeverity: 17,
		Sources:     []string{"src_demo_api"},
	}); err != nil {
		t.Fatalf("save view: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	traceID = "0123456789abcdef0123456789abcdef"
	spanID := "0123456789abcdef"
	tid := traceID
	sid := spanID

	events := []model.Event{
		{
			EventID:        "81000000-0000-4000-8000-000000000001",
			EventTime:      now.Add(-40 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "mcp-ctx-before-1",
			Attributes:     json.RawMessage(`{"http":{"status":200},"step":1}`),
		},
		{
			EventID:        "81000000-0000-4000-8000-000000000002",
			EventTime:      now.Add(-30 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "mcp-ctx-before-2",
			Attributes:     json.RawMessage(`{"http":{"status":200},"step":2}`),
		},
		{
			EventID:        "81000000-0000-4000-8000-000000000003",
			EventTime:      now.Add(-20 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "mcp payment timeout on order 42",
			TraceID:        &tid,
			SpanID:         &sid,
			Attributes:     json.RawMessage(`{"http":{"status":500},"exception":{"type":"PaymentTimeoutError","message":"mcp payment timeout on order 42","stacktrace":"at chargeCard (billing.go:88)"}}`),
		},
		{
			EventID:        "81000000-0000-4000-8000-000000000004",
			EventTime:      now.Add(-10 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 13,
			SeverityText:   "WARN",
			Message:        "mcp-ctx-after-1",
			Attributes:     json.RawMessage(`{"http":{"status":429},"step":4}`),
		},
	}

	rawA, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "81000000-0000-4000-8000-000000000999",
		Events:  events,
	})
	batchA, err := model.ValidateNative(rawA)
	if err != nil {
		t.Fatalf("validate batchA: %v", err)
	}
	if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}, batchA, len(rawA)); err != nil {
		t.Fatalf("commit batchA: %v", err)
	}

	// Cross-workspace event to verify isolation.
	rawB, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "82000000-0000-4000-8000-000000000999",
		Events: []model.Event{{
			EventID:        "82000000-0000-4000-8000-000000000001",
			EventTime:      now.Add(-5 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "workspace-b-isolated-secret",
			Attributes:     json.RawMessage(`{}`),
		}},
	})
	batchB, err := model.ValidateNative(rawB)
	if err != nil {
		t.Fatalf("validate batchB: %v", err)
	}
	if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}, batchB, len(rawB)); err != nil {
		t.Fatalf("commit batchB: %v", err)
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
		t.Fatalf("server init: %v", err)
	}
	ts.Config.Handler = srv
	ts.Start()
	t.Cleanup(ts.Close)

	return ts.URL, readTok, opTok, traceID
}

func runRealMCPSession(t *testing.T, baseURL, tok string, allowTriage bool, lines ...string) []rpcRespEnvelope {
	t.Helper()
	client, err := cli.NewClient(cli.ClientConfig{
		BaseURL: baseURL,
		Token:   tok,
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	resps, stderr := runSession(t, mcp.Config{
		Backend:     cli.NewMCPBackend(client),
		Version:     "v0.12.0-e2e",
		AllowTriage: allowTriage,
		Secret:      tok,
	}, lines...)
	if strings.Contains(stderr, tok) {
		t.Fatal("stderr leaked token")
	}
	for _, r := range resps {
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), tok) {
			t.Fatal("stdout leaked token")
		}
		if strings.Contains(string(raw), "workspace-b-isolated-secret") {
			t.Fatal("stdout leaked cross-workspace event")
		}
	}
	return resps
}

func decodeToolResult(t *testing.T, env rpcRespEnvelope) toolResultPayload {
	t.Helper()
	if env.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", env.Error)
	}
	var tr toolResultPayload
	if err := json.Unmarshal(env.Result, &tr); err != nil {
		t.Fatalf("decode toolCallResult: %v\nraw: %s", err, string(env.Result))
	}
	if len(tr.Content) == 0 {
		t.Fatalf("empty tool result content: %+v", tr)
	}
	return tr
}

func TestEndToEndAllToolsAgainstRealLedgeServer(t *testing.T) {
	baseURL, readTok, opTok, traceID := setupRealLedgeEnv(t)

	// 1. Read-scoped token, default read-only mode (--allow-triage=false).
	resps := runRealMCPSession(t, baseURL, readTok, false,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		// Query page 1 with limit=2 and histogram
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"preset":"1h","sources":["src_demo_api"],"limit":2,"include_histogram":true}}}`,
		// Get event 3
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ledge_get_event","arguments":{"ingest_id":"3"}}}`,
		// Cross-workspace event 5 -> 404 isError=true
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ledge_get_event","arguments":{"ingest_id":"5"}}}`,
		// Surrounding context around event 3
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ledge_get_event_context","arguments":{"ingest_id":"3","before":2,"after":1}}}`,
		// Tail logs filtered by trace_id
		fmt.Sprintf(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"ledge_tail_logs","arguments":{"trace_id":%q,"limit":10}}}`, traceID),
		// List sources
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ledge_list_sources","arguments":{}}}`,
		// List views
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ledge_list_views","arguments":{}}}`,
		// List errors
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"ledge_list_errors","arguments":{"status":"open","source_id":"src_demo_api","limit":10}}}`,
		// Diagnostics with read-only token -> isError=true mentioning operator_read
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"ledge_get_diagnostics","arguments":{}}}`,
		// Triage disabled when --allow-triage=false -> JSON-RPC -32602
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":"err_0123456789abcdef","status":"resolved"}}}`,
	)

	if len(resps) != 13 {
		t.Fatalf("got %d responses, want 13", len(resps))
	}

	// Verify initialize + ping + tools/list (9 tools)
	if resps[0].Error != nil || resps[1].Error != nil || string(resps[1].Result) != `{}` {
		t.Fatalf("handshake failed: %+v %+v", resps[0], resps[1])
	}
	var listRes struct {
		Tools []map[string]any `json:"tools"`
	}
	if err := json.Unmarshal(resps[2].Result, &listRes); err != nil || len(listRes.Tools) != 9 {
		t.Fatalf("tools/list count=%d want 9 (err=%v)", len(listRes.Tools), err)
	}

	// Query page 1 -> verify rows, histogram, and next_cursor
	qTR := decodeToolResult(t, resps[3])
	if qTR.IsError {
		t.Fatalf("ledge_query_logs failed: %s", qTR.Content[0].Text)
	}
	var page1 cli.QueryResponse
	if err := json.Unmarshal([]byte(qTR.Content[0].Text), &page1); err != nil {
		t.Fatalf("decode page1: %v", err)
	}
	if len(page1.Rows) != 2 || !page1.HasMore || page1.NextCursor == "" || page1.Histogram == nil {
		t.Fatalf("unexpected page1: rows=%d hasMore=%v cursor=%q hist=%v", len(page1.Rows), page1.HasMore, page1.NextCursor, page1.Histogram != nil)
	}

	// Get event 3
	evTR := decodeToolResult(t, resps[4])
	if evTR.IsError || !strings.Contains(evTR.Content[0].Text, "mcp payment timeout") {
		t.Fatalf("ledge_get_event failed: %+v", evTR)
	}

	// Cross-workspace event 5 -> 404 isError=true
	evCrossTR := decodeToolResult(t, resps[5])
	if !evCrossTR.IsError || !strings.Contains(evCrossTR.Content[0].Text, "404") {
		t.Fatalf("expected 404 isError for cross-workspace event, got %+v", evCrossTR)
	}

	// Surrounding context around event 3
	ctxTR := decodeToolResult(t, resps[6])
	if ctxTR.IsError {
		t.Fatalf("ledge_get_event_context failed: %+v", ctxTR)
	}
	var ctxResp cli.ContextResponse
	if err := json.Unmarshal([]byte(ctxTR.Content[0].Text), &ctxResp); err != nil {
		t.Fatalf("decode context: %v", err)
	}
	if ctxResp.Anchor.IngestID != "3" || len(ctxResp.Before) != 2 || len(ctxResp.After) != 1 {
		t.Fatalf("unexpected context response: anchor=%s before=%d after=%d", ctxResp.Anchor.IngestID, len(ctxResp.Before), len(ctxResp.After))
	}

	// Tail logs filtered by trace_id
	tailTR := decodeToolResult(t, resps[7])
	if tailTR.IsError {
		t.Fatalf("ledge_tail_logs failed: %+v", tailTR)
	}
	var tailResp cli.LiveResponse
	if err := json.Unmarshal([]byte(tailTR.Content[0].Text), &tailResp); err != nil || len(tailResp.Rows) != 1 || tailResp.Rows[0].TraceID != traceID {
		t.Fatalf("unexpected tailResp: %+v (err=%v)", tailResp, err)
	}

	// List sources
	srcTR := decodeToolResult(t, resps[8])
	if srcTR.IsError || !strings.Contains(srcTR.Content[0].Text, "src_demo_api") {
		t.Fatalf("ledge_list_sources failed: %+v", srcTR)
	}

	// List views
	viewTR := decodeToolResult(t, resps[9])
	if viewTR.IsError || !strings.Contains(viewTR.Content[0].Text, "mcp-errors") {
		t.Fatalf("ledge_list_views failed: %+v", viewTR)
	}

	// List errors -> extract issue_id
	errListTR := decodeToolResult(t, resps[10])
	if errListTR.IsError {
		t.Fatalf("ledge_list_errors failed: %+v", errListTR)
	}
	var errList cli.ErrorIssuesResponse
	if err := json.Unmarshal([]byte(errListTR.Content[0].Text), &errList); err != nil || len(errList.Issues) != 1 {
		t.Fatalf("unexpected errList: %+v (err=%v)", errList, err)
	}
	issueID := errList.Issues[0].IssueID

	// Diagnostics with read token -> clear operator_read error
	diagReadTR := decodeToolResult(t, resps[11])
	if !diagReadTR.IsError || !strings.Contains(diagReadTR.Content[0].Text, "operator_read") {
		t.Fatalf("expected operator_read error on diagnostics with read token, got %+v", diagReadTR)
	}

	// Triage disabled -> JSON-RPC -32602
	if resps[12].Error == nil || resps[12].Error.Code != mcp.CodeInvalidParams || !strings.Contains(resps[12].Error.Message, "disabled") {
		t.Fatalf("expected disabled -32602 error, got %+v", resps[12])
	}

	// 2. Cursor pagination (page 2 using cursor alone), get error detail, diagnostics & triage with operator_read token + --allow-triage=true.
	opResps := runRealMCPSession(t, baseURL, opTok, true,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"cursor":%q}}}`, page1.NextCursor),
		fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_get_error","arguments":{"issue_id":%q}}}`, issueID),
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ledge_get_diagnostics","arguments":{}}}`,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":%q,"status":"resolved"}}}`, issueID),
		fmt.Sprintf(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":%q,"status":"open"}}}`, issueID),
	)
	if len(opResps) != 5 {
		t.Fatalf("got %d op responses, want 5", len(opResps))
	}

	// Page 2 via cursor alone returns the remaining 2 events
	p2TR := decodeToolResult(t, opResps[0])
	if p2TR.IsError {
		t.Fatalf("cursor page 2 failed: %+v", p2TR)
	}
	var page2 cli.QueryResponse
	if err := json.Unmarshal([]byte(p2TR.Content[0].Text), &page2); err != nil || len(page2.Rows) != 2 {
		t.Fatalf("unexpected page2: %+v (err=%v)", page2, err)
	}

	// Get error detail includes stacktrace + sample_event
	errDetTR := decodeToolResult(t, opResps[1])
	if errDetTR.IsError {
		t.Fatalf("ledge_get_error failed: %+v", errDetTR)
	}
	var errDet cli.ErrorIssueDetailResponse
	if err := json.Unmarshal([]byte(errDetTR.Content[0].Text), &errDet); err != nil {
		t.Fatalf("decode error detail: %v", err)
	}
	if errDet.Issue.IssueID != issueID || !strings.Contains(errDet.Stacktrace, "billing.go:88") || errDet.SampleEvent == nil {
		t.Fatalf("unexpected error detail: %+v", errDet)
	}

	// Diagnostics succeeds with operator_read token
	diagOpTR := decodeToolResult(t, opResps[2])
	if diagOpTR.IsError || !strings.Contains(diagOpTR.Content[0].Text, `"store"`) || len(diagOpTR.StructuredContent) == 0 {
		t.Fatalf("operator diagnostics failed: %+v", diagOpTR)
	}

	// Resolve + reopen via ledge_update_error_status
	resTR := decodeToolResult(t, opResps[3])
	if resTR.IsError || !strings.Contains(resTR.Content[0].Text, `"resolved"`) {
		t.Fatalf("resolve failed: %+v", resTR)
	}
	reopenTR := decodeToolResult(t, opResps[4])
	if reopenTR.IsError || !strings.Contains(reopenTR.Content[0].Text, `"open"`) {
		t.Fatalf("reopen failed: %+v", reopenTR)
	}

	// 3. Verify --allow-triage=true with read-only token returns clear operator_read error (403).
	roTriageResps := runRealMCPSession(t, baseURL, readTok, true,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":%q,"status":"resolved"}}}`, issueID),
	)
	roTriageTR := decodeToolResult(t, roTriageResps[0])
	if !roTriageTR.IsError || !strings.Contains(roTriageTR.Content[0].Text, "operator_read") {
		t.Fatalf("expected operator_read error when read token calls triage, got %+v", roTriageTR)
	}

	// 4. Verify cli.RunWithStdin end-to-end with token file.
	tokFile := filepath.Join(t.TempDir(), "read.token")
	if err := os.WriteFile(tokFile, []byte(readTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := cli.RunWithStdin(
		context.Background(),
		[]string{"mcp", "--url", baseURL, "--token-file", tokFile},
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"),
		&out,
		&errBuf,
	)
	if code != cli.ExitOK {
		t.Fatalf("cli.RunWithStdin mcp exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"result":{}`) {
		t.Fatalf("unexpected cli.RunWithStdin mcp stdout: %s", out.String())
	}
}
