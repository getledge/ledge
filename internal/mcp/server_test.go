package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/mcp"
	"github.com/getledge/ledge/internal/model"
)

type fakeBackend struct {
	mu                sync.Mutex
	lastQuery         mcp.QueryRequest
	lastEventID       string
	lastContextID     string
	lastContextBefore int
	lastContextAfter  int
	lastTail          mcp.LiveTailRequest
	lastErrorsReq     mcp.ErrorIssuesQueryRequest
	lastErrorID       string
	lastUpdateID      string
	lastUpdateStatus  string
	updateCalls       int

	queryResp       any
	queryErr        error
	eventResp       any
	eventErr        error
	contextResp     any
	contextErr      error
	tailResp        any
	tailErr         error
	sourcesResp     any
	sourcesErr      error
	viewsResp       any
	viewsErr        error
	errorsResp      any
	errorsErr       error
	errorDetailResp any
	errorDetailErr  error
	diagResp        json.RawMessage
	diagErr         error
	updateResp      any
	updateErr       error
}

func (f *fakeBackend) QueryLogs(_ context.Context, req mcp.QueryRequest) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastQuery = req
	if f.queryErr != nil {
		return nil, f.queryErr
	}
	if f.queryResp != nil {
		return f.queryResp, nil
	}
	return map[string]any{"rows": []any{}, "next_cursor": "", "has_more": false, "watermark": 0}, nil
}

func (f *fakeBackend) GetEvent(_ context.Context, ingestID string) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastEventID = ingestID
	if f.eventErr != nil {
		return nil, f.eventErr
	}
	if f.eventResp != nil {
		return f.eventResp, nil
	}
	return map[string]any{"event": map[string]any{"ingest_id": ingestID}}, nil
}

func (f *fakeBackend) GetEventContext(_ context.Context, ingestID string, before, after int) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastContextID = ingestID
	f.lastContextBefore = before
	f.lastContextAfter = after
	if f.contextErr != nil {
		return nil, f.contextErr
	}
	if f.contextResp != nil {
		return f.contextResp, nil
	}
	return map[string]any{"anchor": map[string]any{"ingest_id": ingestID}, "before": []any{}, "after": []any{}}, nil
}

func (f *fakeBackend) TailLogs(_ context.Context, req mcp.LiveTailRequest) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastTail = req
	if f.tailErr != nil {
		return nil, f.tailErr
	}
	if f.tailResp != nil {
		return f.tailResp, nil
	}
	return map[string]any{"rows": []any{}, "watermark": 1, "gap": false}, nil
}

func (f *fakeBackend) ListSources(_ context.Context) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sourcesErr != nil {
		return nil, f.sourcesErr
	}
	if f.sourcesResp != nil {
		return f.sourcesResp, nil
	}
	return map[string]any{"sources": []any{}}, nil
}

func (f *fakeBackend) ListViews(_ context.Context) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.viewsErr != nil {
		return nil, f.viewsErr
	}
	if f.viewsResp != nil {
		return f.viewsResp, nil
	}
	return map[string]any{"views": []any{}}, nil
}

func (f *fakeBackend) ListErrors(_ context.Context, req mcp.ErrorIssuesQueryRequest) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastErrorsReq = req
	if f.errorsErr != nil {
		return nil, f.errorsErr
	}
	if f.errorsResp != nil {
		return f.errorsResp, nil
	}
	return map[string]any{"issues": []any{}}, nil
}

func (f *fakeBackend) GetError(_ context.Context, issueID string) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastErrorID = issueID
	if f.errorDetailErr != nil {
		return nil, f.errorDetailErr
	}
	if f.errorDetailResp != nil {
		return f.errorDetailResp, nil
	}
	return map[string]any{"issue": map[string]any{"issue_id": issueID}}, nil
}

func (f *fakeBackend) GetDiagnostics(_ context.Context) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.diagErr != nil {
		return nil, f.diagErr
	}
	if f.diagResp != nil {
		return f.diagResp, nil
	}
	return json.RawMessage(`{"store":{"ok":true}}`), nil
}

func (f *fakeBackend) UpdateErrorStatus(_ context.Context, issueID, status string) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updateCalls++
	f.lastUpdateID = issueID
	f.lastUpdateStatus = status
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	if f.updateResp != nil {
		return f.updateResp, nil
	}
	return map[string]any{"issue": map[string]any{"issue_id": issueID, "status": status}}, nil
}

type rpcRespEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type toolResultPayload struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	IsError           bool            `json:"isError"`
}

func runSession(t *testing.T, cfg mcp.Config, inputLines ...string) ([]rpcRespEnvelope, string) {
	t.Helper()
	var in bytes.Buffer
	for _, ln := range inputLines {
		in.WriteString(ln)
		in.WriteByte('\n')
	}
	var out, errBuf bytes.Buffer
	cfg.In = &in
	cfg.Out = &out
	cfg.Err = &errBuf
	srv, err := mcp.NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	rawOut := strings.TrimSpace(out.String())
	if rawOut == "" {
		return nil, errBuf.String()
	}
	lines := strings.Split(rawOut, "\n")
	resps := make([]rpcRespEnvelope, 0, len(lines))
	for i, ln := range lines {
		var env rpcRespEnvelope
		if err := json.Unmarshal([]byte(ln), &env); err != nil {
			t.Fatalf("stdout line %d is not valid JSON-RPC: %v\nline: %s", i, err, ln)
		}
		if env.JSONRPC != "2.0" {
			t.Fatalf("stdout line %d jsonrpc=%q want 2.0", i, env.JSONRPC)
		}
		resps = append(resps, env)
	}
	return resps, errBuf.String()
}

func TestInitializeProtocolNegotiationAndNotifications(t *testing.T) {
	cases := []struct {
		name     string
		reqProto string
		want     string
	}{
		{"latest", "2025-03-26", "2025-03-26"},
		{"compat", "2024-11-05", "2024-11-05"},
		{"unsupported-falls-back", "2099-01-01", "2025-03-26"},
		{"omitted-falls-back", "", "2025-03-26"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			initReq := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{"roots":{"listChanged":true}},"clientInfo":{"name":"test","version":"1.0"}}}`, tc.reqProto)
			resps, stderr := runSession(t, mcp.Config{
				Backend: &fakeBackend{},
				Version: "v0.12.0-test",
			},
				initReq,
				`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
				`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}`,
				`{"jsonrpc":"2.0","id":"p1","method":"ping"}`,
			)
			if stderr != "" {
				t.Fatalf("unexpected stderr: %q", stderr)
			}
			// Notifications must produce zero responses; only initialize + ping respond.
			if len(resps) != 2 {
				t.Fatalf("got %d responses, want 2: %+v", len(resps), resps)
			}
			if string(resps[0].ID) != "1" || resps[0].Error != nil {
				t.Fatalf("unexpected initialize response: %+v", resps[0])
			}
			var initRes struct {
				ProtocolVersion string `json:"protocolVersion"`
				Capabilities    struct {
					Tools map[string]any `json:"tools"`
				} `json:"capabilities"`
				ServerInfo struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"serverInfo"`
			}
			if err := json.Unmarshal(resps[0].Result, &initRes); err != nil {
				t.Fatalf("decode initialize result: %v", err)
			}
			if initRes.ProtocolVersion != tc.want {
				t.Fatalf("protocolVersion=%q want %q", initRes.ProtocolVersion, tc.want)
			}
			if initRes.Capabilities.Tools == nil {
				t.Fatal("capabilities.tools must be present as object {}")
			}
			if initRes.ServerInfo.Name != "ledge-mcp" || initRes.ServerInfo.Version != "v0.12.0-test" {
				t.Fatalf("unexpected serverInfo: %+v", initRes.ServerInfo)
			}
			if string(resps[1].ID) != `"p1"` || string(resps[1].Result) != `{}` {
				t.Fatalf("unexpected ping response: %+v", resps[1])
			}
		})
	}
}

func TestToolsListAndAllowTriageGating(t *testing.T) {
	t.Run("read-only-default", func(t *testing.T) {
		fb := &fakeBackend{}
		resps, _ := runSession(t, mcp.Config{Backend: fb, AllowTriage: false},
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":"err_0123456789abcdef","status":"resolved"}}}`,
			`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
		)
		if len(resps) != 3 {
			t.Fatalf("got %d responses, want 3", len(resps))
		}
		var list struct {
			Tools []struct {
				Name        string `json:"name"`
				Annotations struct {
					ReadOnlyHint    bool `json:"readOnlyHint"`
					DestructiveHint bool `json:"destructiveHint"`
					IdempotentHint  bool `json:"idempotentHint"`
					OpenWorldHint   bool `json:"openWorldHint"`
				} `json:"annotations"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(resps[0].Result, &list); err != nil {
			t.Fatalf("decode tools/list: %v", err)
		}
		if len(list.Tools) != 9 {
			t.Fatalf("tools count=%d want 9", len(list.Tools))
		}
		for _, tool := range list.Tools {
			if tool.Name == "ledge_update_error_status" {
				t.Fatal("ledge_update_error_status must not be listed when --allow-triage is false")
			}
			if !tool.Annotations.ReadOnlyHint || tool.Annotations.DestructiveHint || !tool.Annotations.IdempotentHint || tool.Annotations.OpenWorldHint {
				t.Fatalf("unexpected annotations on %s: %+v", tool.Name, tool.Annotations)
			}
		}
		// Calling ledge_update_error_status must fail explicitly without invoking backend or killing session.
		if resps[1].Error == nil || resps[1].Error.Code != mcp.CodeInvalidParams || !strings.Contains(resps[1].Error.Message, "disabled") {
			t.Fatalf("expected disabled -32602 error, got %+v", resps[1])
		}
		if fb.updateCalls != 0 {
			t.Fatalf("backend UpdateErrorStatus called %d times, want 0", fb.updateCalls)
		}
		// Session remained alive.
		if string(resps[2].Result) != `{}` {
			t.Fatalf("ping after disabled call failed: %+v", resps[2])
		}
	})

	t.Run("allow-triage-enabled", func(t *testing.T) {
		fb := &fakeBackend{}
		resps, _ := runSession(t, mcp.Config{Backend: fb, AllowTriage: true},
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":"err_0123456789abcdef","status":"resolved"}}}`,
		)
		if len(resps) != 2 {
			t.Fatalf("got %d responses, want 2", len(resps))
		}
		var list struct {
			Tools []struct {
				Name        string `json:"name"`
				Annotations struct {
					ReadOnlyHint    bool `json:"readOnlyHint"`
					DestructiveHint bool `json:"destructiveHint"`
				} `json:"annotations"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(resps[0].Result, &list); err != nil {
			t.Fatalf("decode tools/list: %v", err)
		}
		if len(list.Tools) != 10 {
			t.Fatalf("tools count=%d want 10", len(list.Tools))
		}
		found := false
		for _, tool := range list.Tools {
			if tool.Name == "ledge_update_error_status" {
				found = true
				if tool.Annotations.ReadOnlyHint {
					t.Fatal("ledge_update_error_status must have readOnlyHint=false")
				}
			}
		}
		if !found {
			t.Fatal("ledge_update_error_status missing when --allow-triage is true")
		}
		if resps[1].Error != nil {
			t.Fatalf("unexpected RPC error: %+v", resps[1].Error)
		}
		var tr toolResultPayload
		if err := json.Unmarshal(resps[1].Result, &tr); err != nil {
			t.Fatalf("decode tool result: %v", err)
		}
		if tr.IsError || fb.updateCalls != 1 || fb.lastUpdateID != "err_0123456789abcdef" || fb.lastUpdateStatus != "resolved" {
			t.Fatalf("unexpected update call: tr=%+v fb=(%d,%s,%s)", tr, fb.updateCalls, fb.lastUpdateID, fb.lastUpdateStatus)
		}
	})
}

func TestJSONRPCErrorHandlingAndOversizedLine(t *testing.T) {
	huge := `{"jsonrpc":"2.0","id":99,"method":"ping","pad":"` + strings.Repeat("a", mcp.MaxMessageBytes+1024) + `"}`

	resps, _ := runSession(t, mcp.Config{Backend: &fakeBackend{}},
		`{not valid json`,
		`[1,2,3]`,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"no/such/method"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":"not-an-object"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ledge_query_logs","extra":1}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ledge_does_not_exist"}}`,
		huge,
		`{"jsonrpc":"2.0","id":6,"method":"ping"}`,
	)

	wantCodes := []int{
		mcp.CodeParseError,
		mcp.CodeInvalidRequest,
		mcp.CodeInvalidRequest,
		mcp.CodeInvalidRequest,
		mcp.CodeInvalidRequest,
		mcp.CodeMethodNotFound,
		mcp.CodeInvalidParams,
		mcp.CodeInvalidParams,
		mcp.CodeInvalidParams,
		mcp.CodeInvalidRequest, // oversized > 1 MiB line
	}
	if len(resps) != len(wantCodes)+1 {
		t.Fatalf("got %d responses, want %d: %+v", len(resps), len(wantCodes)+1, resps)
	}
	for i, code := range wantCodes {
		if resps[i].Error == nil || resps[i].Error.Code != code {
			t.Fatalf("resp[%d] error=%+v want code %d", i, resps[i].Error, code)
		}
	}
	// Stream recovered cleanly after >1 MiB line.
	last := resps[len(resps)-1]
	if string(last.ID) != "6" || last.Error != nil || string(last.Result) != `{}` {
		t.Fatalf("ping after oversized line failed: %+v", last)
	}
}

func TestStrictToolArgumentValidationAndClamping(t *testing.T) {
	fb := &fakeBackend{}
	resps, _ := runSession(t, mcp.Config{Backend: fb, AllowTriage: true},
		// Unknown field on query
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"unknown_key":1}}}`,
		// Wrong type for min_severity
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"min_severity":"ERROR"}}}`,
		// Out-of-range limit
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"limit":0}}}`,
		// Preset combined with from
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"preset":"15m","from":"2026-07-01T00:00:00Z"}}}`,
		// Invalid ingest_id
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ledge_get_event","arguments":{"ingest_id":"../1"}}}`,
		// Unknown arg on zero-arg tool
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ledge_list_sources","arguments":{"foo":"bar"}}}`,
		// Invalid issue_id
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ledge_get_error","arguments":{"issue_id":"bad"}}}`,
		// Invalid status on list_errors
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"ledge_list_errors","arguments":{"status":"deleted"}}}`,
		// Invalid status on update_error_status
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":"err_0123456789abcdef","status":"all"}}}`,
		// Valid context clamping: negative before -> 0, overflow after -> 25
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ledge_get_event_context","arguments":{"ingest_id":"42","before":-5,"after":99}}}`,
		// Valid cursor-only query preserves empty limit so server applies cursor filters
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"cursor":"signed-cursor-token"}}}`,
	)

	if len(resps) != 11 {
		t.Fatalf("got %d responses, want 11", len(resps))
	}
	for i := 0; i < 9; i++ {
		if resps[i].Error != nil {
			t.Fatalf("resp[%d] unexpected RPC error (want tool isError=true): %+v", i, resps[i].Error)
		}
		var tr toolResultPayload
		if err := json.Unmarshal(resps[i].Result, &tr); err != nil {
			t.Fatalf("decode resp[%d]: %v", i, err)
		}
		if !tr.IsError {
			t.Fatalf("resp[%d] expected isError=true, got %+v", i, tr)
		}
	}

	// Check clamping on resp[9]
	var ctxRes toolResultPayload
	if err := json.Unmarshal(resps[9].Result, &ctxRes); err != nil || ctxRes.IsError {
		t.Fatalf("resp[9] unexpected failure: %v %+v", err, ctxRes)
	}
	if fb.lastContextID != "42" || fb.lastContextBefore != 0 || fb.lastContextAfter != 25 {
		t.Fatalf("context clamping mismatch: id=%s before=%d after=%d", fb.lastContextID, fb.lastContextBefore, fb.lastContextAfter)
	}

	// Check cursor-only on resp[10]
	var qRes toolResultPayload
	if err := json.Unmarshal(resps[10].Result, &qRes); err != nil || qRes.IsError {
		t.Fatalf("resp[10] unexpected failure: %v %+v", err, qRes)
	}
	if fb.lastQuery.Cursor != "signed-cursor-token" || fb.lastQuery.Limit != 0 || fb.lastQuery.Preset != "" {
		t.Fatalf("cursor-only query polluted request: %+v", fb.lastQuery)
	}

	// Check 12h preset accepted and forwarded
	p12Resps, _ := runSession(t, mcp.Config{Backend: fb, AllowTriage: true},
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"preset":"12h"}}}`,
	)
	if len(p12Resps) != 1 || p12Resps[0].Error != nil {
		t.Fatalf("12h preset response: %+v", p12Resps)
	}
	var p12Res toolResultPayload
	if err := json.Unmarshal(p12Resps[0].Result, &p12Res); err != nil || p12Res.IsError {
		t.Fatalf("12h preset unexpected failure: %v %+v", err, p12Res)
	}
	if fb.lastQuery.Preset != "12h" {
		t.Fatalf("12h preset not forwarded: %+v", fb.lastQuery)
	}
}

func TestSecretRedactionAndDiagnosticsScopeMessage(t *testing.T) {
	secret := "ledge_ro_deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789ab"
	fb := &fakeBackend{
		queryErr: errors.New("upstream error with bearer " + secret + " leaked"),
		diagErr: &mcp.APIError{
			Status:  http.StatusForbidden,
			Code:    "forbidden",
			Message: "Operator read scope required for " + secret,
		},
	}

	resps, stderr := runSession(t, mcp.Config{
		Backend: fb,
		Secret:  secret,
	},
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_get_diagnostics","arguments":{}}}`,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"unknown_%s"}`, secret),
	)

	if strings.Contains(stderr, secret) {
		t.Fatal("stderr leaked secret token")
	}
	if len(resps) != 3 {
		t.Fatalf("got %d responses, want 3", len(resps))
	}

	for i, r := range resps {
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), secret) {
			t.Fatalf("response[%d] leaked secret token: %s", i, string(raw))
		}
	}

	var qRes, dRes toolResultPayload
	_ = json.Unmarshal(resps[0].Result, &qRes)
	_ = json.Unmarshal(resps[1].Result, &dRes)
	if !qRes.IsError || !strings.Contains(qRes.Content[0].Text, "[REDACTED]") {
		t.Fatalf("expected redacted query error, got %+v", qRes)
	}
	if !dRes.IsError || !strings.Contains(dRes.Content[0].Text, "operator_read") {
		t.Fatalf("expected clear operator_read diagnostics error, got %+v", dRes)
	}
}

func TestContextCancellationExitsCleanly(t *testing.T) {
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })

	var out, errBuf bytes.Buffer
	srv, err := mcp.NewServer(mcp.Config{
		Backend: &fakeBackend{},
		In:      pr,
		Out:     &out,
		Err:     &errBuf,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx)
	}()

	// Send one ping and verify server is active, then cancel context while pipe is open.
	if _, err := io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error on context cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit promptly after context cancellation")
	}
}

func TestPredicateValidationInsideQueryAndTail(t *testing.T) {
	fb := &fakeBackend{}
	validPreds, _ := json.Marshal([]model.Predicate{{
		Path:  []string{"http", "status"},
		Op:    "eq",
		Type:  "integer",
		Value: json.RawMessage(`500`),
	}})
	resps, _ := runSession(t, mcp.Config{Backend: fb},
		fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledge_tail_logs","arguments":{"predicates":%s}}}`, string(validPreds)),
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_tail_logs","arguments":{"predicates":[{"path":["bad-key"],"op":"eq","type":"string","value":"x"}]}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ledge_tail_logs","arguments":{"predicates":[{"path":["ok"],"op":"eq","type":"string","value":"x","bogus":1}]}}}`,
	)
	if len(resps) != 3 {
		t.Fatalf("got %d responses, want 3", len(resps))
	}
	var r0, r1, r2 toolResultPayload
	_ = json.Unmarshal(resps[0].Result, &r0)
	_ = json.Unmarshal(resps[1].Result, &r1)
	_ = json.Unmarshal(resps[2].Result, &r2)
	if r0.IsError || len(fb.lastTail.Predicates) != 1 {
		t.Fatalf("valid predicate failed: %+v", r0)
	}
	if !r1.IsError {
		t.Fatalf("invalid predicate path should fail: %+v", r1)
	}
	if !r2.IsError {
		t.Fatalf("unknown field inside predicate should fail: %+v", r2)
	}
}

func TestHandleMessageDirect(t *testing.T) {
	fb := &fakeBackend{}
	srv, err := mcp.NewServer(mcp.Config{
		Backend: fb,
		Version: "v1.2.3",
		Secret:  "ledge_ro_supersecret",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Notification produces no payload and isNotification=true.
	resp, isNote, err := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if err != nil || !isNote || len(resp) != 0 {
		t.Fatalf("notification: got resp=%q isNote=%v err=%v", string(resp), isNote, err)
	}

	// Valid request returns marshaled JSON-RPC response.
	resp, isNote, err = srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":7,"method":"ping"}`))
	if err != nil || isNote {
		t.Fatalf("ping: got isNote=%v err=%v", isNote, err)
	}
	var env rpcRespEnvelope
	if err := json.Unmarshal(resp, &env); err != nil {
		t.Fatalf("unmarshal ping response: %v", err)
	}
	if string(env.ID) != "7" || env.Error != nil {
		t.Fatalf("unexpected ping response: %s", string(resp))
	}

	// Oversized frame returns JSON-RPC Invalid Request.
	big := bytes.Repeat([]byte("a"), mcp.MaxMessageBytes+1)
	resp, isNote, err = srv.HandleMessage(context.Background(), big)
	if err != nil || isNote {
		t.Fatalf("oversized: got isNote=%v err=%v", isNote, err)
	}
	env = rpcRespEnvelope{}
	_ = json.Unmarshal(resp, &env)
	if env.Error == nil || env.Error.Code != mcp.CodeInvalidRequest {
		t.Fatalf("expected invalid request for oversized frame, got %s", string(resp))
	}

	// Secret is scrubbed from error messages.
	resp, isNote, err = srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":8,"method":"bad_ledge_ro_supersecret"}`))
	if err != nil || isNote {
		t.Fatalf("secret test: got isNote=%v err=%v", isNote, err)
	}
	if strings.Contains(string(resp), "ledge_ro_supersecret") || !strings.Contains(string(resp), "[REDACTED]") {
		t.Fatalf("secret not redacted in HandleMessage: %s", string(resp))
	}
}

func TestToolCallParamsMetaHandling(t *testing.T) {
	fb := &fakeBackend{}
	resps, _ := runSession(t, mcp.Config{Backend: fb},
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledge_list_sources","arguments":{},"_meta":{"progressToken":"tok-1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_list_sources","_meta":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ledge_list_sources","_meta":null}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ledge_list_sources","_meta":"not-an-object"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ledge_list_sources","_meta":[1,2]}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ledge_list_sources","_meta":42}}`,
	)
	if len(resps) != 6 {
		t.Fatalf("got %d responses, want 6", len(resps))
	}
	for i := 0; i < 3; i++ {
		if resps[i].Error != nil {
			t.Fatalf("resp[%d] unexpected RPC error: %+v", i, resps[i].Error)
		}
		var tr toolResultPayload
		if err := json.Unmarshal(resps[i].Result, &tr); err != nil {
			t.Fatalf("decode resp[%d]: %v", i, err)
		}
		if tr.IsError {
			t.Fatalf("resp[%d] expected success, got tool error: %+v", i, tr)
		}
	}
	for i := 3; i < 6; i++ {
		if resps[i].Error == nil || resps[i].Error.Code != mcp.CodeInvalidParams {
			t.Fatalf("resp[%d] expected -32602 invalid params for non-object _meta, got %+v", i, resps[i])
		}
	}
}
