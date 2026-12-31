package server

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
	"testing"
	"time"

	"github.com/getledge/ledge/internal/mcp"
	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

type mcpTestEnv struct {
	srv      *Server
	ts       *httptest.Server
	store    *sqlite.Store
	readTok  string
	opTok    string
	wsBTok   string
	writeTok string
	traceID  string
}

func setupMCPHTTPTestEnv(t *testing.T, allowTriage bool) *mcpTestEnv {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatalf("chmod stateDir: %v", err)
	}
	st, err := sqlite.Open(filepath.Join(stateDir, "ledge.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetDiskStatFunc(func(string) (sqlite.DiskStat, error) {
		return sqlite.DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	ctx := context.Background()
	_, readTok, err := st.CreateAPIToken(ctx, "ws_demo_a", "mcp-http-ro", sqlite.APIScopeRead, "op", 0)
	if err != nil {
		t.Fatalf("create read token: %v", err)
	}
	_, opTok, err := st.CreateAPIToken(ctx, "ws_demo_a", "mcp-http-op", sqlite.APIScopeOperatorRead, "op", 0)
	if err != nil {
		t.Fatalf("create op token: %v", err)
	}
	_, wsBTok, err := st.CreateAPIToken(ctx, "ws_demo_b", "mcp-http-wsb", sqlite.APIScopeOperatorRead, "op", 0)
	if err != nil {
		t.Fatalf("create ws_b token: %v", err)
	}
	writeTok := "ledge_src_synthetic_write_token_0123456789abcdef0123456789abcdef"
	writeSum := sha256.Sum256([]byte(writeTok))
	if err := st.CreateSourceWithToken(ctx, "ws_demo_a", "src_mcp_extra", "mcp-extra", "prod", "tok_demo_a_1", hex.EncodeToString(writeSum[:]), "ingest"); err != nil {
		t.Fatalf("create source ws_demo_a: %v", err)
	}
	otherSum := sha256.Sum256([]byte("ledge_src_other_write_token_0123456789abcdef0123456789abcdef0123"))
	if err := st.CreateSourceWithToken(ctx, "ws_demo_b", "src_other_api", "other-api", "prod", "tok_demo_b_1", hex.EncodeToString(otherSum[:]), "ingest"); err != nil {
		t.Fatalf("create source ws_demo_b: %v", err)
	}

	if err := st.SaveView(ctx, "ws_demo_a", sqlite.SavedView{
		Name:        "mcp-errors",
		Preset:      "1h",
		MinSeverity: 17,
		Sources:     []string{"src_demo_api"},
	}); err != nil {
		t.Fatalf("save view: %v", err)
	}
	if err := st.SaveView(ctx, "ws_demo_b", sqlite.SavedView{
		Name:        "wsb-secret-view",
		Preset:      "1h",
		MinSeverity: 1,
		Sources:     []string{"src_other_api"},
	}); err != nil {
		t.Fatalf("save ws_b view: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	traceID := "0123456789abcdef0123456789abcdef"
	spanID := "0123456789abcdef"
	tid, sid := traceID, spanID

	eventsA := []model.Event{
		{
			EventID:        "91000000-0000-4000-8000-000000000001",
			EventTime:      now.Add(-40 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "http-mcp-before-1",
			Attributes:     json.RawMessage(`{"http":{"status":200},"step":1}`),
		},
		{
			EventID:        "91000000-0000-4000-8000-000000000002",
			EventTime:      now.Add(-30 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "http-mcp-before-2",
			Attributes:     json.RawMessage(`{"http":{"status":200},"step":2}`),
		},
		{
			EventID:        "91000000-0000-4000-8000-000000000003",
			EventTime:      now.Add(-20 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "http-mcp payment timeout on order 99",
			TraceID:        &tid,
			SpanID:         &sid,
			Attributes:     json.RawMessage(`{"http":{"status":500},"exception":{"type":"PaymentTimeoutError","message":"http-mcp payment timeout on order 99","stacktrace":"at charge (billing.go:42)"}}`),
		},
		{
			EventID:        "91000000-0000-4000-8000-000000000004",
			EventTime:      now.Add(-10 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 13,
			SeverityText:   "WARN",
			Message:        "http-mcp-after-1",
			Attributes:     json.RawMessage(`{"http":{"status":429},"step":4}`),
		},
	}
	rawA, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "91000000-0000-4000-8000-000000000999",
		Events:  eventsA,
	})
	batchA, err := model.ValidateNative(rawA)
	if err != nil {
		t.Fatalf("validate batchA: %v", err)
	}
	if _, err := st.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}, batchA, len(rawA)); err != nil {
		t.Fatalf("commit batchA: %v", err)
	}

	rawB, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "92000000-0000-4000-8000-000000000999",
		Events: []model.Event{{
			EventID:        "92000000-0000-4000-8000-000000000001",
			EventTime:      now.Add(-15 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "wsb-isolated-secret-error",
			Attributes:     json.RawMessage(`{"tenant":"b"}`),
		}},
	})
	batchB, err := model.ValidateNative(rawB)
	if err != nil {
		t.Fatalf("validate batchB: %v", err)
	}
	if _, err := st.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_other_api"}, batchB, len(rawB)); err != nil {
		t.Fatalf("commit batchB: %v", err)
	}

	rb := make([]byte, 32)
	_, _ = rand.Read(rb)
	localRead := hex.EncodeToString(rb)
	_, _ = rand.Read(rb)
	localWrite := hex.EncodeToString(rb)

	ts := httptest.NewUnstartedServer(nil)
	srv, err := NewWithConfig(st, Config{
		Origin:         "http://" + ts.Listener.Addr().String(),
		ReadToken:      localRead,
		WriteToken:     localWrite,
		MCPAllowTriage: allowTriage,
		Version:        "v0.12.0-test",
	})
	if err != nil {
		t.Fatalf("server init: %v", err)
	}
	ts.Config.Handler = srv
	ts.Start()
	t.Cleanup(func() {
		ts.Close()
		srv.Close()
	})

	return &mcpTestEnv{
		srv:      srv,
		ts:       ts,
		store:    st,
		readTok:  readTok,
		opTok:    opTok,
		wsBTok:   wsBTok,
		writeTok: writeTok,
		traceID:  traceID,
	}
}

func (e *mcpTestEnv) postMCP(t *testing.T, token, body string, extraHeaders map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.ts.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	// Mirror standard MCP Streamable HTTP headers.
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", mcp.ProtocolVersionLatest)
	for k, v := range extraHeaders {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post /mcp: %v", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return res, raw
}

type rpcTestEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type mcpToolCallEnvelope struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	IsError           bool            `json:"isError"`
}

func decodeRPC(t *testing.T, raw []byte) rpcTestEnvelope {
	t.Helper()
	var env rpcTestEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("decode JSON-RPC %q: %v", string(raw), err)
	}
	return env
}

func TestMCPHTTPFullStreamableLifecycleAndTools(t *testing.T) {
	env := setupMCPHTTPTestEnv(t, false)

	// 1. initialize (standard Streamable HTTP handshake)
	res, raw := env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"demo-mcp-client","version":"1.0.0"}}}`, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200; body=%s", res.StatusCode, string(raw))
	}
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if cc := res.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("unexpected Cache-Control: %q", cc)
	}
	if xcto := res.Header.Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Fatalf("unexpected X-Content-Type-Options: %q", xcto)
	}
	if rp := res.Header.Get("Referrer-Policy"); rp != "no-referrer" {
		t.Fatalf("unexpected Referrer-Policy: %q", rp)
	}
	initResp := decodeRPC(t, raw)
	if initResp.Error != nil {
		t.Fatalf("initialize error: %+v", initResp.Error)
	}
	var initResult struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(initResp.Result, &initResult); err != nil {
		t.Fatalf("decode init result: %v", err)
	}
	if initResult.ProtocolVersion != mcp.ProtocolVersionLatest {
		t.Fatalf("protocolVersion = %q, want %q", initResult.ProtocolVersion, mcp.ProtocolVersionLatest)
	}
	if initResult.ServerInfo.Name != mcp.ServerName || initResult.ServerInfo.Version != "v0.12.0-test" {
		t.Fatalf("unexpected serverInfo: %+v", initResult.ServerInfo)
	}

	// 2. notifications/initialized -> 202 Accepted with empty body
	res, raw = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil)
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("notifications/initialized status = %d, want 202; body=%s", res.StatusCode, string(raw))
	}
	if len(bytes.TrimSpace(raw)) != 0 {
		t.Fatalf("expected empty body for 202 notification, got %q", string(raw))
	}

	// 3. ping -> 200 OK
	res, raw = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":2,"method":"ping"}`, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("ping status = %d, want 200", res.StatusCode)
	}
	if decodeRPC(t, raw).Error != nil {
		t.Fatalf("ping error: %s", string(raw))
	}

	// 4. tools/list -> 9 read-only tools, no triage tool by default
	res, raw = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("tools/list status = %d, want 200", res.StatusCode)
	}
	var listRes struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(decodeRPC(t, raw).Result, &listRes); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if len(listRes.Tools) != 9 {
		t.Fatalf("got %d tools, want 9 read-only tools", len(listRes.Tools))
	}
	for _, tool := range listRes.Tools {
		if tool.Name == "ledge_update_error_status" {
			t.Fatal("triage tool must not be advertised when MCPAllowTriage is false")
		}
	}

	// 5. ledge_query_logs with trace_id + histogram
	res, raw = env.postMCP(t, env.readTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"preset":"1h","trace_id":%q,"include_histogram":true}}}`, env.traceID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("query status = %d", res.StatusCode)
	}
	var callRes mcpToolCallEnvelope
	if err := json.Unmarshal(decodeRPC(t, raw).Result, &callRes); err != nil {
		t.Fatalf("decode query tool result: %v", err)
	}
	if callRes.IsError {
		t.Fatalf("query failed: %+v", callRes)
	}
	var qPayload struct {
		Rows []struct {
			IngestID string `json:"ingest_id"`
			Message  string `json:"message"`
		} `json:"rows"`
		Histogram *struct {
			Buckets []any `json:"buckets"`
		} `json:"histogram"`
	}
	if err := json.Unmarshal(callRes.StructuredContent, &qPayload); err != nil {
		t.Fatalf("decode structured query result: %v", err)
	}
	if len(qPayload.Rows) != 1 || qPayload.Rows[0].Message != "http-mcp payment timeout on order 99" {
		t.Fatalf("unexpected query rows: %+v", qPayload.Rows)
	}
	if qPayload.Histogram == nil || len(qPayload.Histogram.Buckets) == 0 {
		t.Fatalf("expected non-empty histogram: %+v", qPayload.Histogram)
	}
	errorIngestID := qPayload.Rows[0].IngestID

	// 6. ledge_query_logs cursor-only pagination
	_, raw = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"preset":"1h","limit":2}}}`, nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	var page1 struct {
		Rows       []any  `json:"rows"`
		NextCursor string `json:"next_cursor"`
		HasMore    bool   `json:"has_more"`
	}
	_ = json.Unmarshal(callRes.StructuredContent, &page1)
	if len(page1.Rows) != 2 || !page1.HasMore || page1.NextCursor == "" {
		t.Fatalf("expected page 1 with next_cursor, got %+v", page1)
	}
	_, raw = env.postMCP(t, env.readTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"cursor":%q}}}`, page1.NextCursor), nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if callRes.IsError {
		t.Fatalf("cursor-only pagination failed: %+v", callRes)
	}
	var page2 struct {
		Rows []any `json:"rows"`
	}
	_ = json.Unmarshal(callRes.StructuredContent, &page2)
	if len(page2.Rows) != 2 {
		t.Fatalf("expected 2 rows on page 2, got %d", len(page2.Rows))
	}

	// Cross-workspace cursor reuse must fail.
	_, raw = env.postMCP(t, env.wsBTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"cursor":%q}}}`, page1.NextCursor), nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if !callRes.IsError || !strings.Contains(callRes.Content[0].Text, "403") {
		t.Fatalf("expected 403 cross-workspace cursor rejection, got %+v", callRes)
	}

	// 7. ledge_get_event & ledge_get_event_context
	_, raw = env.postMCP(t, env.readTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"ledge_get_event","arguments":{"ingest_id":%q}}}`, errorIngestID), nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if callRes.IsError || !strings.Contains(callRes.Content[0].Text, "http-mcp payment timeout") {
		t.Fatalf("ledge_get_event failed: %+v", callRes)
	}

	_, raw = env.postMCP(t, env.readTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ledge_get_event_context","arguments":{"ingest_id":%q,"before":2,"after":1}}}`, errorIngestID), nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if callRes.IsError || !strings.Contains(callRes.Content[0].Text, "http-mcp-before-1") || !strings.Contains(callRes.Content[0].Text, "http-mcp-after-1") {
		t.Fatalf("ledge_get_event_context failed: %+v", callRes)
	}

	// Cross-workspace event and context lookups must return 404.
	_, raw = env.postMCP(t, env.wsBTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ledge_get_event","arguments":{"ingest_id":%q}}}`, errorIngestID), nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if !callRes.IsError || !strings.Contains(callRes.Content[0].Text, "404") {
		t.Fatalf("expected 404 for cross-workspace event, got %+v", callRes)
	}
	_, raw = env.postMCP(t, env.wsBTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":"ctx-wsb","method":"tools/call","params":{"name":"ledge_get_event_context","arguments":{"ingest_id":%q,"before":1,"after":1}}}`, errorIngestID), nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if !callRes.IsError || !strings.Contains(callRes.Content[0].Text, "404") {
		t.Fatalf("expected 404 for cross-workspace event context, got %+v", callRes)
	}

	// 8. ledge_tail_logs
	_, raw = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"ledge_tail_logs","arguments":{"min_severity":13,"limit":10}}}`, nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if callRes.IsError || !strings.Contains(callRes.Content[0].Text, "http-mcp-after-1") || strings.Contains(callRes.Content[0].Text, "wsb-isolated-secret-error") {
		t.Fatalf("ledge_tail_logs unexpected result: %+v", callRes)
	}

	// 9. ledge_list_sources & ledge_list_views (workspace isolated)
	_, raw = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"ledge_list_sources","arguments":{}}}`, nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if callRes.IsError || !strings.Contains(callRes.Content[0].Text, "src_demo_api") || strings.Contains(callRes.Content[0].Text, "src_other_api") {
		t.Fatalf("ledge_list_sources isolation failed: %+v", callRes)
	}

	_, raw = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"ledge_list_views","arguments":{}}}`, nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if callRes.IsError || !strings.Contains(callRes.Content[0].Text, "mcp-errors") || strings.Contains(callRes.Content[0].Text, "wsb-secret-view") {
		t.Fatalf("ledge_list_views isolation failed: %+v", callRes)
	}

	// 10. ledge_list_errors & ledge_get_error
	_, raw = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"ledge_list_errors","arguments":{"status":"open"}}}`, nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if callRes.IsError {
		t.Fatalf("ledge_list_errors failed: %+v", callRes)
	}
	var errList struct {
		Issues []struct {
			IssueID string `json:"issue_id"`
		} `json:"issues"`
	}
	_ = json.Unmarshal(callRes.StructuredContent, &errList)
	if len(errList.Issues) != 1 {
		t.Fatalf("expected 1 open issue in ws_demo_a, got %d", len(errList.Issues))
	}
	issueID := errList.Issues[0].IssueID

	_, raw = env.postMCP(t, env.readTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"ledge_get_error","arguments":{"issue_id":%q}}}`, issueID), nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if callRes.IsError || !strings.Contains(callRes.Content[0].Text, "billing.go:42") {
		t.Fatalf("ledge_get_error failed: %+v", callRes)
	}

	// Cross-workspace error issue inspection must return 404.
	_, raw = env.postMCP(t, env.wsBTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":"err-wsb","method":"tools/call","params":{"name":"ledge_get_error","arguments":{"issue_id":%q}}}`, issueID), nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if !callRes.IsError || !strings.Contains(callRes.Content[0].Text, "404") {
		t.Fatalf("expected 404 for cross-workspace error issue, got %+v", callRes)
	}

	// 11. ledge_get_diagnostics: read token -> isError:true, operator_read token -> succeeds
	_, raw = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"ledge_get_diagnostics","arguments":{}}}`, nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if !callRes.IsError || !strings.Contains(callRes.Content[0].Text, "operator_read") {
		t.Fatalf("expected read token denied on diagnostics, got %+v", callRes)
	}

	_, raw = env.postMCP(t, env.opTok, `{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"ledge_get_diagnostics","arguments":{}}}`, nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if callRes.IsError || !strings.Contains(callRes.Content[0].Text, "ws_demo_a") {
		t.Fatalf("operator_read diagnostics failed: %+v", callRes)
	}

	// 12. Disabled triage tool returns JSON-RPC -32602 even with operator_read token
	_, raw = env.postMCP(t, env.opTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":%q,"status":"resolved"}}}`, issueID), nil)
	rpcErr := decodeRPC(t, raw)
	if rpcErr.Error == nil || rpcErr.Error.Code != mcp.CodeInvalidParams {
		t.Fatalf("expected JSON-RPC -32602 when MCPAllowTriage=false, got %s", string(raw))
	}
}

func TestMCPHTTPAllowTriageOptIn(t *testing.T) {
	env := setupMCPHTTPTestEnv(t, true)

	// tools/list advertises all 10 tools including ledge_update_error_status.
	_, raw := env.postMCP(t, env.opTok, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil)
	var listRes struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &listRes)
	if len(listRes.Tools) != 10 {
		t.Fatalf("got %d tools with MCPAllowTriage=true, want 10", len(listRes.Tools))
	}

	// Grab issue ID.
	_, raw = env.postMCP(t, env.opTok, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_list_errors","arguments":{"status":"open"}}}`, nil)
	var callRes mcpToolCallEnvelope
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	var errList struct {
		Issues []struct {
			IssueID string `json:"issue_id"`
		} `json:"issues"`
	}
	_ = json.Unmarshal(callRes.StructuredContent, &errList)
	issueID := errList.Issues[0].IssueID

	// read-scoped token must still be denied on ledge_update_error_status.
	_, raw = env.postMCP(t, env.readTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":%q,"status":"resolved"}}}`, issueID), nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if !callRes.IsError || !strings.Contains(callRes.Content[0].Text, "operator_read") {
		t.Fatalf("expected read token denied on triage, got %+v", callRes)
	}

	// Cross-workspace operator_read token must not update ws_demo_a's issue.
	_, raw = env.postMCP(t, env.wsBTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":"triage-wsb","method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":%q,"status":"resolved"}}}`, issueID), nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if !callRes.IsError || !strings.Contains(callRes.Content[0].Text, "404") {
		t.Fatalf("expected 404 for cross-workspace triage, got %+v", callRes)
	}

	// operator_read token succeeds.
	_, raw = env.postMCP(t, env.opTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":%q,"status":"resolved"}}}`, issueID), nil)
	callRes = mcpToolCallEnvelope{}
	_ = json.Unmarshal(decodeRPC(t, raw).Result, &callRes)
	if callRes.IsError || !strings.Contains(callRes.Content[0].Text, `"status": "resolved"`) {
		t.Fatalf("expected operator_read triage to succeed, got %+v", callRes)
	}
}

func TestMCPHTTPSecurityControls(t *testing.T) {
	env := setupMCPHTTPTestEnv(t, false)

	// 1. Non-POST methods return 405 with Allow: POST.
	for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPut} {
		req, _ := http.NewRequest(method, env.ts.URL+"/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+env.readTok)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s /mcp: %v", method, err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s /mcp status = %d, want 405", method, res.StatusCode)
		}
		if allow := res.Header.Get("Allow"); allow != http.MethodPost {
			t.Fatalf("%s /mcp Allow = %q, want POST", method, allow)
		}
	}

	// 2. Missing auth, invalid token, and write source token all rejected 401.
	for name, tok := range map[string]string{
		"missing": "",
		"bogus":   "ledge_ro_0000000000000000000000000000000000000000000000000000000000000000",
		"write":   env.writeTok,
	} {
		res, _ := env.postMCP(t, tok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil)
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("auth %s: status = %d, want 401", name, res.StatusCode)
		}
	}

	// 3. Cross-origin, null, empty, and duplicate Origin headers rejected 403; matching Origin accepted 200.
	for name, originVal := range map[string]string{
		"cross-origin": "https://evil.example",
		"null-origin":  "null",
	} {
		res, _ := env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, map[string]string{
			"Origin": originVal,
		})
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s status = %d, want 403", name, res.StatusCode)
		}
	}
	dupReq, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	dupReq.Header.Set("Authorization", "Bearer "+env.readTok)
	dupReq.Header.Set("Content-Type", "application/json")
	dupReq.Header.Add("Origin", env.ts.URL)
	dupReq.Header.Add("Origin", "https://evil.example")
	dupRes, err := http.DefaultClient.Do(dupReq)
	if err != nil {
		t.Fatalf("duplicate origin req: %v", err)
	}
	dupRes.Body.Close()
	if dupRes.StatusCode != http.StatusForbidden {
		t.Fatalf("duplicate Origin status = %d, want 403", dupRes.StatusCode)
	}
	emptyOriginReq, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	emptyOriginReq.Header.Set("Authorization", "Bearer "+env.readTok)
	emptyOriginReq.Header.Set("Content-Type", "application/json")
	emptyOriginReq.Header["Origin"] = []string{""}
	emptyOriginRes, err := http.DefaultClient.Do(emptyOriginReq)
	if err != nil {
		t.Fatalf("empty origin req: %v", err)
	}
	emptyOriginRes.Body.Close()
	if emptyOriginRes.StatusCode != http.StatusForbidden {
		t.Fatalf("empty Origin status = %d, want 403", emptyOriginRes.StatusCode)
	}
	res, _ := env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, map[string]string{
		"Origin": env.ts.URL,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("same-origin status = %d, want 200", res.StatusCode)
	}

	// 4. Unsupported Content-Type rejected 415.
	res, _ = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, map[string]string{
		"Content-Type": "text/plain",
	})
	if res.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("bad Content-Type status = %d, want 415", res.StatusCode)
	}

	// 5. Oversized request body (>64 KiB) rejected 413.
	bigBody := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("a", maxAPIRequestBytes+1024) + `"}}`
	res, _ = env.postMCP(t, env.readTok, bigBody, nil)
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", res.StatusCode)
	}

	// 6. Query string rejected 400 by ServeHTTP.
	req, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/mcp?foo=bar", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer "+env.readTok)
	req.Header.Set("Content-Type", "application/json")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("query string req: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("query string status = %d, want 400", res.StatusCode)
	}

	// 7. Malformed JSON returns JSON-RPC Parse error (-32700) without crashing.
	res, raw := env.postMCP(t, env.readTok, `{not valid json`, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("malformed json status = %d, want 200", res.StatusCode)
	}
	if errEnv := decodeRPC(t, raw); errEnv.Error == nil || errEnv.Error.Code != mcp.CodeParseError {
		t.Fatalf("expected parse error -32700, got %s", string(raw))
	}

	// 8. Bearer token is redacted if echoed back via an error message or log content.
	_, raw = env.postMCP(t, env.readTok, fmt.Sprintf(`{"jsonrpc":"2.0","id":99,"method":"unknown_%s"}`, env.readTok), nil)
	if strings.Contains(string(raw), env.readTok) {
		t.Fatalf("bearer token leaked in MCP response: %s", string(raw))
	}
	if !strings.Contains(string(raw), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] placeholder in response: %s", string(raw))
	}

	// 9. Per-token rate limiting returns 429 with Retry-After.
	env.srv.apiLimiter = newRateLimiter(0.01, 1)
	res1, _ := env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":100,"method":"ping"}`, nil)
	if res1.StatusCode != http.StatusOK {
		t.Fatalf("first rate-limited req status = %d, want 200", res1.StatusCode)
	}
	res2, _ := env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":101,"method":"ping"}`, nil)
	if res2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second rate-limited req status = %d, want 429", res2.StatusCode)
	}
	if res2.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429")
	}
}

func TestMCPHTTPResponseSizeCapPreservesID(t *testing.T) {
	env := setupMCPHTTPTestEnv(t, false)
	origMax := maxMCPResponseBytes
	maxMCPResponseBytes = 256
	t.Cleanup(func() { maxMCPResponseBytes = origMax })

	// Numeric ID must remain JSON number (not base64 string).
	res, raw := env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"preset":"1h"}}}`, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("numeric id cap status = %d, want 200", res.StatusCode)
	}
	rpcResp := decodeRPC(t, raw)
	if string(bytes.TrimSpace(rpcResp.ID)) != "42" {
		t.Fatalf("numeric id = %s, want 42 (raw=%s)", string(rpcResp.ID), string(raw))
	}
	var callRes mcpToolCallEnvelope
	if err := json.Unmarshal(rpcResp.Result, &callRes); err != nil {
		t.Fatalf("decode capped result: %v", err)
	}
	if !callRes.IsError || len(callRes.Content) == 0 || !strings.Contains(callRes.Content[0].Text, "Response size limit exceeded") {
		t.Fatalf("expected bounded isError tool result, got %+v", callRes)
	}

	// String ID must remain exact JSON string (not base64 string).
	res, raw = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":"req-cap-1","method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"preset":"1h"}}}`, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("string id cap status = %d, want 200", res.StatusCode)
	}
	rpcResp = decodeRPC(t, raw)
	if string(bytes.TrimSpace(rpcResp.ID)) != `"req-cap-1"` {
		t.Fatalf("string id = %s, want \"req-cap-1\" (raw=%s)", string(rpcResp.ID), string(raw))
	}
}

func TestMCPHTTPToolCallAcceptsMeta(t *testing.T) {
	env := setupMCPHTTPTestEnv(t, false)

	res, raw := env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledge_list_sources","arguments":{},"_meta":{"progressToken":"p-1"}}}`, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", res.StatusCode, string(raw))
	}
	rpcResp := decodeRPC(t, raw)
	if rpcResp.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", rpcResp.Error)
	}
	var callRes mcpToolCallEnvelope
	if err := json.Unmarshal(rpcResp.Result, &callRes); err != nil {
		t.Fatalf("decode tool result: %v", err)
	}
	if callRes.IsError {
		t.Fatalf("expected successful tool call with _meta, got error: %+v", callRes)
	}

	res, raw = env.postMCP(t, env.readTok, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_list_sources","_meta":"bad"}}`, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("non-object _meta status = %d, want 200", res.StatusCode)
	}
	rpcResp = decodeRPC(t, raw)
	if rpcResp.Error == nil || rpcResp.Error.Code != mcp.CodeInvalidParams {
		t.Fatalf("expected -32602 invalid params for non-object _meta, got %s", string(raw))
	}
}
