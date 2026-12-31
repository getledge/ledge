package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

func apiReq(t *testing.T, method, target, token, contentType string, body []byte) (int, http.Header, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, target, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, respBody
}

func assertAPIHeaders(t *testing.T, hdr http.Header) {
	t.Helper()
	if got := hdr.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want application/json; charset=utf-8", got)
	}
	if got := hdr.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := hdr.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := hdr.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
	}
}

func assertAPIErrorCode(t *testing.T, body []byte, wantCode string) {
	t.Helper()
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("unmarshal error body %q: %v", string(body), err)
	}
	if env.Error.Code != wantCode {
		t.Fatalf("error.code = %q, want %q (body: %s)", env.Error.Code, wantCode, string(body))
	}
	if env.Error.Message == "" {
		t.Fatalf("error.message empty (body: %s)", string(body))
	}
}

func commitNativeFixture(t *testing.T, store *sqlite.Store, ws, src, batchID string, events []model.Event) {
	t.Helper()
	raw, err := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: batchID,
		Events:  events,
	})
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	batch, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatalf("validate native: %v", err)
	}
	if _, err := store.CommitNative(context.Background(), model.Scope{WorkspaceID: ws, SourceID: src}, batch, len(raw)); err != nil {
		t.Fatalf("commit native (%s/%s): %v", ws, src, err)
	}
}

func TestHeadlessAPIAuthMatrixAndCredentialSeparation(t *testing.T) {
	store, ts, readTok, writeTok, _ := newTestApp(t)
	ctx := context.Background()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	// Create a DB write-only source token in ws_demo_a.
	srcTokPlain, srcTokID, err := mintSourceToken()
	if err != nil {
		t.Fatalf("mint source token: %v", err)
	}
	if err := store.CreateSourceWithToken(ctx, "ws_demo_a", "src_extra", "extra-svc", "staging", srcTokID, sha256Hex(srcTokPlain), "ingest"); err != nil {
		t.Fatalf("create source with token: %v", err)
	}

	// Create read, operator_read, expiring, and revocable API tokens.
	_, roTokA, err := store.CreateAPIToken(ctx, "ws_demo_a", "ro-a", sqlite.APIScopeRead, "op_a", 0)
	if err != nil {
		t.Fatalf("create ro-a: %v", err)
	}
	_, opTokA, err := store.CreateAPIToken(ctx, "ws_demo_a", "op-a", sqlite.APIScopeOperatorRead, "op_a", 0)
	if err != nil {
		t.Fatalf("create op-a: %v", err)
	}
	revMeta, revTokA, err := store.CreateAPIToken(ctx, "ws_demo_a", "rev-a", sqlite.APIScopeRead, "op_a", 0)
	if err != nil {
		t.Fatalf("create rev-a: %v", err)
	}
	if err := store.RevokeAPIToken(ctx, "ws_demo_a", revMeta.TokenID); err != nil {
		t.Fatalf("revoke rev-a: %v", err)
	}
	_, expTokA, err := store.CreateAPIToken(ctx, "ws_demo_a", "exp-a", sqlite.APIScopeRead, "op_a", time.Minute)
	if err != nil {
		t.Fatalf("create exp-a: %v", err)
	}
	store.SetAuthClock(func() time.Time { return now.Add(2 * time.Minute) })

	// 1. Write source_token and loopback WriteToken MUST be rejected (401) on EVERY /api/v1/* read endpoint.
	readEndpoints := []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodPost, "/api/v1/query", []byte(`{"preset":"15m"}`)},
		{http.MethodGet, "/api/v1/events/1", nil},
		{http.MethodPost, "/api/v1/live/tail", []byte(`{}`)},
		{http.MethodPost, "/api/v1/live/poll", []byte(`{"after_id":0}`)},
		{http.MethodGet, "/api/v1/sources", nil},
		{http.MethodGet, "/api/v1/views", nil},
		{http.MethodGet, "/api/v1/diagnostics", nil},
	}

	for _, badTok := range []struct {
		name string
		tok  string
	}{
		{"missing", ""},
		{"source_token", srcTokPlain},
		{"write_token", writeTok},
		{"revoked_api_token", revTokA},
		{"expired_api_token", expTokA},
		{"unknown_api_token", "ledge_ro_" + strings.Repeat("a", 64)},
	} {
		for _, ep := range readEndpoints {
			ct := ""
			if ep.body != nil {
				ct = "application/json"
			}
			code, hdr, body := apiReq(t, ep.method, ts.URL+ep.path, badTok.tok, ct, ep.body)
			if code != http.StatusUnauthorized {
				t.Fatalf("%s on %s %s: status=%d want 401 (body=%s)", badTok.name, ep.method, ep.path, code, string(body))
			}
			assertAPIHeaders(t, hdr)
			assertAPIErrorCode(t, body, "unauthorized")
		}
	}

	// 2. Read api_tokens MUST be rejected (401) on native ingest, OTLP ingest, and skeleton ingest.
	nativeBody, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "22222222-0000-4000-8000-000000000001",
		Events: []model.Event{{
			EventID:        "22222222-0000-4000-8000-000000000002",
			EventTime:      now.Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "should be rejected",
			Attributes:     json.RawMessage(`{}`),
		}},
	})
	otlpBody, _ := proto.Marshal(&collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{}},
	})
	skelBody := validBatch(t, 1)

	for _, tok := range []string{roTokA, opTokA} {
		code, _, _ := apiReq(t, http.MethodPost, ts.URL+"/api/v1/batches", tok, "application/json", nativeBody)
		if code != http.StatusUnauthorized {
			t.Fatalf("api_token on /api/v1/batches: status=%d want 401", code)
		}
		code, _, _ = apiReq(t, http.MethodPost, ts.URL+"/v1/logs", tok, "application/x-protobuf", otlpBody)
		if code != http.StatusUnauthorized {
			t.Fatalf("api_token on /v1/logs: status=%d want 401", code)
		}
		code, _, _ = apiReq(t, http.MethodPost, ts.URL+"/api/experimental/skeleton/batches", tok, "application/json", skelBody)
		if code != http.StatusUnauthorized {
			t.Fatalf("api_token on /api/experimental/skeleton/batches: status=%d want 401", code)
		}
	}

	// 3. Scope check on /api/v1/diagnostics: read -> 403, operator_read -> 200, local readTok -> 200.
	code, hdr, body := apiReq(t, http.MethodGet, ts.URL+"/api/v1/diagnostics", roTokA, "", nil)
	if code != http.StatusForbidden {
		t.Fatalf("read token on diagnostics: status=%d want 403 body=%s", code, string(body))
	}
	assertAPIHeaders(t, hdr)
	assertAPIErrorCode(t, body, "forbidden")

	for _, tok := range []string{opTokA, readTok} {
		code, hdr, body = apiReq(t, http.MethodGet, ts.URL+"/api/v1/diagnostics", tok, "", nil)
		if code != http.StatusOK {
			t.Fatalf("operator/local token on diagnostics: status=%d want 200 body=%s", code, string(body))
		}
		assertAPIHeaders(t, hdr)
		var diag map[string]any
		if err := json.Unmarshal(body, &diag); err != nil {
			t.Fatalf("unmarshal diag: %v", err)
		}
		if _, ok := diag["store"]; !ok {
			t.Fatalf("diagnostics missing store key: %s", string(body))
		}
	}

	// 4. Transient storage failure during API token lookup MUST return 503 storage_unavailable (NOT 401).
	store.Close()
	code, hdr, body = apiReq(t, http.MethodGet, ts.URL+"/api/v1/sources", roTokA, "", nil)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("closed store auth: status=%d want 503 body=%s", code, string(body))
	}
	assertAPIHeaders(t, hdr)
	if hdr.Get("Retry-After") != "5" {
		t.Fatalf("Retry-After = %q want 5", hdr.Get("Retry-After"))
	}
	assertAPIErrorCode(t, body, "storage_unavailable")
}

func TestHeadlessAPIWorkspaceIsolationAllEndpoints(t *testing.T) {
	store, ts, _, _, _ := newTestApp(t)
	ctx := context.Background()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	_, tokA, err := store.CreateAPIToken(ctx, "ws_demo_a", "ro-a", sqlite.APIScopeRead, "op_a", 0)
	if err != nil {
		t.Fatalf("create tokA: %v", err)
	}
	_, tokB, err := store.CreateAPIToken(ctx, "ws_demo_b", "ro-b", sqlite.APIScopeRead, "op_b", 0)
	if err != nil {
		t.Fatalf("create tokB: %v", err)
	}

	// Seed 3 events in ws_demo_a and 2 events in ws_demo_b.
	commitNativeFixture(t, store, "ws_demo_a", "src_demo_api", "33333333-0000-4000-8000-000000000001", []model.Event{
		{
			EventID:        "33333333-0000-4000-8000-000000000101",
			EventTime:      now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "wsa_only_alpha 1",
			Attributes:     json.RawMessage(`{"ws":"a"}`),
		},
		{
			EventID:        "33333333-0000-4000-8000-000000000102",
			EventTime:      now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "wsa_only_alpha 2",
			Attributes:     json.RawMessage(`{"ws":"a"}`),
		},
		{
			EventID:        "33333333-0000-4000-8000-000000000103",
			EventTime:      now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "wsa_only_alpha 3",
			Attributes:     json.RawMessage(`{"ws":"a"}`),
		},
	})
	commitNativeFixture(t, store, "ws_demo_b", "src_demo_worker", "44444444-0000-4000-8000-000000000001", []model.Event{
		{
			EventID:        "44444444-0000-4000-8000-000000000101",
			EventTime:      now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "wsb_only_beta 1",
			Attributes:     json.RawMessage(`{"ws":"b"}`),
		},
		{
			EventID:        "44444444-0000-4000-8000-000000000102",
			EventTime:      now.Add(-1 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "wsb_only_beta 2",
			Attributes:     json.RawMessage(`{"ws":"b"}`),
		},
	})

	// Save one view in ws_demo_a and one view in ws_demo_b.
	if err := store.SaveView(ctx, "ws_demo_a", sqlite.SavedView{
		Name: "view_a", Preset: "15m", MinSeverity: 17, Sources: []string{"src_demo_api"},
	}); err != nil {
		t.Fatalf("save view_a: %v", err)
	}
	if err := store.SaveView(ctx, "ws_demo_b", sqlite.SavedView{
		Name: "view_b", Preset: "15m", MinSeverity: 9, Sources: []string{"src_demo_worker"},
	}); err != nil {
		t.Fatalf("save view_b: %v", err)
	}

	// 1. /api/v1/query isolation & cursor cross-workspace 403.
	code, _, body := apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tokA, "application/json", []byte(`{"preset":"15m","limit":1}`))
	if code != http.StatusOK {
		t.Fatalf("query A: status=%d body=%s", code, string(body))
	}
	var qA apiQueryResponse
	if err := json.Unmarshal(body, &qA); err != nil {
		t.Fatalf("unmarshal qA: %v", err)
	}
	if len(qA.Rows) != 1 || !qA.HasMore || qA.NextCursor == "" || qA.Rows[0].SourceID != "src_demo_api" {
		t.Fatalf("unexpected qA: %+v", qA)
	}
	idA := qA.Rows[0].IngestID

	// Send ws_demo_a cursor using ws_demo_b token -> 403 forbidden!
	cursorPayload, _ := json.Marshal(map[string]string{"cursor": qA.NextCursor})
	code, hdr, body := apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tokB, "application/json", cursorPayload)
	if code != http.StatusForbidden {
		t.Fatalf("cross-ws cursor: status=%d want 403 body=%s", code, string(body))
	}
	assertAPIHeaders(t, hdr)
	assertAPIErrorCode(t, body, "forbidden")

	// Query in ws_demo_b must never see wsa_only_alpha.
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tokB, "application/json", []byte(`{"preset":"15m","terms":["wsa_only_alpha"]}`))
	if code != http.StatusOK {
		t.Fatalf("query B: status=%d body=%s", code, string(body))
	}
	var qB apiQueryResponse
	_ = json.Unmarshal(body, &qB)
	if len(qB.Rows) != 0 {
		t.Fatalf("ws_demo_b saw ws_demo_a rows: %+v", qB.Rows)
	}

	// 2. /api/v1/events/{id} isolation.
	code, _, body = apiReq(t, http.MethodGet, ts.URL+"/api/v1/events/"+idA, tokA, "", nil)
	if code != http.StatusOK {
		t.Fatalf("event A with tokA: status=%d body=%s", code, string(body))
	}
	code, _, body = apiReq(t, http.MethodGet, ts.URL+"/api/v1/events/"+idA, tokB, "", nil)
	if code != http.StatusNotFound {
		t.Fatalf("event A with tokB: status=%d want 404 body=%s", code, string(body))
	}
	assertAPIErrorCode(t, body, "not_found")

	// 3. /api/v1/live/tail and /api/v1/live/poll isolation.
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/live/tail", tokA, "application/json", []byte(`{"limit":50}`))
	if code != http.StatusOK || bytes.Contains(body, []byte("wsb_only_beta")) {
		t.Fatalf("tail A leaked ws_demo_b: status=%d body=%s", code, string(body))
	}
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/live/poll", tokB, "application/json", []byte(`{"after_id":0,"limit":50}`))
	if code != http.StatusOK || bytes.Contains(body, []byte("wsa_only_alpha")) {
		t.Fatalf("poll B leaked ws_demo_a: status=%d body=%s", code, string(body))
	}

	// 4. /api/v1/sources isolation.
	code, _, body = apiReq(t, http.MethodGet, ts.URL+"/api/v1/sources", tokA, "", nil)
	if code != http.StatusOK || !bytes.Contains(body, []byte("src_demo_api")) || bytes.Contains(body, []byte("src_demo_worker")) {
		t.Fatalf("sources A isolation failed: status=%d body=%s", code, string(body))
	}
	code, _, body = apiReq(t, http.MethodGet, ts.URL+"/api/v1/sources", tokB, "", nil)
	if code != http.StatusOK || !bytes.Contains(body, []byte("src_demo_worker")) || bytes.Contains(body, []byte("src_demo_api")) {
		t.Fatalf("sources B isolation failed: status=%d body=%s", code, string(body))
	}

	// 5. /api/v1/views isolation + cross-workspace view query returns 404.
	code, _, body = apiReq(t, http.MethodGet, ts.URL+"/api/v1/views", tokA, "", nil)
	if code != http.StatusOK || !bytes.Contains(body, []byte("view_a")) || bytes.Contains(body, []byte("view_b")) {
		t.Fatalf("views A isolation failed: status=%d body=%s", code, string(body))
	}
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tokA, "application/json", []byte(`{"view":"view_b"}`))
	if code != http.StatusNotFound {
		t.Fatalf("cross-ws view query: status=%d want 404 body=%s", code, string(body))
	}
	assertAPIErrorCode(t, body, "not_found")
}

func TestHeadlessAPIFunctionalQueriesLiveErrorsAndRateLimit(t *testing.T) {
	store, ts, _, _, _ := newTestApp(t)
	ctx := context.Background()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	_, tok, err := store.CreateAPIToken(ctx, "ws_demo_a", "functional", sqlite.APIScopeRead, "op_a", 0)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	trace1 := "abcdef0123456789abcdef0123456789"
	span1 := "0123456789abcdef"
	commitNativeFixture(t, store, "ws_demo_a", "src_demo_api", "55555555-0000-4000-8000-000000000001", []model.Event{
		{
			EventID:        "55555555-0000-4000-8000-000000000101",
			EventTime:      now.Add(-5 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "request started checkout",
			Attributes:     json.RawMessage(`{"http":{"status":200},"ok":true}`),
		},
		{
			EventID:        "55555555-0000-4000-8000-000000000102",
			EventTime:      now.Add(-4 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "upstream payment timeout",
			Attributes:     json.RawMessage(`{"http":{"status":504},"attempt":3}`),
			TraceID:        &trace1,
			SpanID:         &span1,
		},
		{
			EventID:        "55555555-0000-4000-8000-000000000103",
			EventTime:      now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "upstream payment timeout retry",
			Attributes:     json.RawMessage(`{"http":{"status":504},"attempt":4}`),
			TraceID:        &trace1,
		},
	})

	// 1. Time range + FTS terms + typed predicates + trace_id.
	qBody, _ := json.Marshal(map[string]any{
		"from":         now.Add(-10 * time.Minute).Format(time.RFC3339Nano),
		"to":           now.Add(time.Minute).Format(time.RFC3339Nano),
		"sources":      []string{"src_demo_api"},
		"min_severity": 17,
		"terms":        []string{"payment timeout"},
		"trace_id":     trace1,
		"predicates": []map[string]any{
			{"path": []string{"http", "status"}, "op": "eq", "type": "integer", "value": 504},
		},
		"limit": 1,
	})
	code, hdr, body := apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tok, "application/json", qBody)
	if code != http.StatusOK {
		t.Fatalf("filtered query: status=%d body=%s", code, string(body))
	}
	assertAPIHeaders(t, hdr)
	var page1 apiQueryResponse
	if err := json.Unmarshal(body, &page1); err != nil {
		t.Fatalf("unmarshal page1: %v", err)
	}
	if len(page1.Rows) != 1 || !page1.HasMore || page1.NextCursor == "" || page1.Rows[0].TraceID != trace1 {
		t.Fatalf("unexpected page1: %+v", page1)
	}

	// 2. Paginate with next_cursor.
	curBody, _ := json.Marshal(map[string]string{"cursor": page1.NextCursor})
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tok, "application/json", curBody)
	if code != http.StatusOK {
		t.Fatalf("page2 query: status=%d body=%s", code, string(body))
	}
	var page2 apiQueryResponse
	_ = json.Unmarshal(body, &page2)
	if len(page2.Rows) != 1 || page2.HasMore || page2.Rows[0].IngestID == page1.Rows[0].IngestID || page2.Rows[0].SpanID != span1 {
		t.Fatalf("unexpected page2: %+v", page2)
	}

	// 3. Cursor expired -> 410 cursor_expired after epoch rotation.
	if err := store.RotateCursorEpoch(ctx); err != nil {
		t.Fatalf("rotate cursor epoch: %v", err)
	}
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tok, "application/json", curBody)
	if code != http.StatusGone {
		t.Fatalf("expired cursor: status=%d want 410 body=%s", code, string(body))
	}
	assertAPIErrorCode(t, body, "cursor_expired")

	// 4. Saved view lookup.
	if err := store.SaveView(ctx, "ws_demo_a", sqlite.SavedView{
		Name: "payment-errs", Preset: "15m", MinSeverity: 17, TraceID: trace1, Sources: []string{"src_demo_api"}, Terms: []string{"payment"},
	}); err != nil {
		t.Fatalf("save view: %v", err)
	}
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tok, "application/json", []byte(`{"view":"payment-errs"}`))
	if code != http.StatusOK {
		t.Fatalf("view query: status=%d body=%s", code, string(body))
	}
	var vPage apiQueryResponse
	_ = json.Unmarshal(body, &vPage)
	if len(vPage.Rows) != 2 {
		t.Fatalf("view query rows = %d want 2", len(vPage.Rows))
	}

	// Missing view -> 404.
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tok, "application/json", []byte(`{"view":"does-not-exist"}`))
	if code != http.StatusNotFound {
		t.Fatalf("missing view: status=%d want 404 body=%s", code, string(body))
	}
	assertAPIErrorCode(t, body, "not_found")

	// 5. Event detail + 404 missing + 400 invalid ID.
	code, _, body = apiReq(t, http.MethodGet, ts.URL+"/api/v1/events/999999", tok, "", nil)
	if code != http.StatusNotFound {
		t.Fatalf("missing event: status=%d want 404 body=%s", code, string(body))
	}
	assertAPIErrorCode(t, body, "not_found")
	for _, badID := range []string{"0", "-5", "abc", "01", "1/extra"} {
		code, _, body = apiReq(t, http.MethodGet, ts.URL+"/api/v1/events/"+badID, tok, "", nil)
		if code != http.StatusBadRequest {
			t.Fatalf("bad event id %q: status=%d want 400 body=%s", badID, code, string(body))
		}
		assertAPIErrorCode(t, body, "invalid_event_id")
	}

	// 6. Strict JSON validation: unknown field, trailing tokens, >64KiB body, bad Content-Type, negative after_id.
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tok, "application/json", []byte(`{"unknown_field":1}`))
	if code != http.StatusBadRequest {
		t.Fatalf("unknown field: status=%d want 400 body=%s", code, string(body))
	}
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tok, "application/json", []byte(`{"preset":"15m"}{"extra":1}`))
	if code != http.StatusBadRequest {
		t.Fatalf("trailing tokens: status=%d want 400 body=%s", code, string(body))
	}
	huge := append([]byte(`{"terms":["`), bytes.Repeat([]byte("a"), 65*1024)...)
	huge = append(huge, []byte(`"]}`)...)
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tok, "application/json", huge)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request: status=%d want 413 body=%s", code, string(body))
	}
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tok, "text/plain", []byte(`{"preset":"15m"}`))
	if code != http.StatusUnsupportedMediaType {
		t.Fatalf("bad media type: status=%d want 415 body=%s", code, string(body))
	}
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/live/poll", tok, "application/json", []byte(`{"after_id":-1}`))
	if code != http.StatusBadRequest {
		t.Fatalf("negative after_id: status=%d want 400 body=%s", code, string(body))
	}

	// 7. Live tail + live poll handoff.
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/live/tail", tok, "application/json", []byte(`{"limit":2}`))
	if code != http.StatusOK {
		t.Fatalf("live tail: status=%d body=%s", code, string(body))
	}
	var tailResp apiLiveResponse
	_ = json.Unmarshal(body, &tailResp)
	if len(tailResp.Rows) != 2 || tailResp.Gap || tailResp.Watermark == 0 {
		t.Fatalf("unexpected tail resp: %+v", tailResp)
	}
	commitNativeFixture(t, store, "ws_demo_a", "src_demo_api", "55555555-0000-4000-8000-000000000002", []model.Event{{
		EventID:        "55555555-0000-4000-8000-000000000104",
		EventTime:      now.Format(time.RFC3339Nano),
		SeverityNumber: 17,
		SeverityText:   "ERROR",
		Message:        "fresh live arrival",
		Attributes:     json.RawMessage(`{}`),
	}})
	pollReq, _ := json.Marshal(map[string]any{"after_id": tailResp.Watermark, "min_severity": 17})
	code, _, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/live/poll", tok, "application/json", pollReq)
	if code != http.StatusOK {
		t.Fatalf("live poll: status=%d body=%s", code, string(body))
	}
	var pollResp apiLiveResponse
	_ = json.Unmarshal(body, &pollResp)
	if len(pollResp.Rows) != 1 || pollResp.Rows[0].Message != "fresh live arrival" || pollResp.Watermark <= tailResp.Watermark {
		t.Fatalf("unexpected poll resp: %+v", pollResp)
	}

	// 8. Broad query -> 422 query_too_broad (100k VM-step cap enforced).
	seedRows := make([]sqlite.BaselineSeedRow, 20000)
	for i := range seedRows {
		tsMicro := now.Add(-time.Duration(i+1) * time.Second).UnixMicro()
		seedRows[i] = sqlite.BaselineSeedRow{
			WorkspaceID:    "ws_demo_a",
			SourceID:       "src_demo_api",
			BatchID:        "66666666-0000-4000-8000-000000000001",
			EventID:        fmt.Sprintf("66666666-0000-4000-8000-%012d", i+1),
			EventTimeMicro: tsMicro,
			ReceivedMicro:  tsMicro,
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "common broad query filler token",
			AttributesJSON: `{"task":{"attempt":1}}`,
		}
	}
	if _, err := store.SeedBaselineRows(ctx, seedRows); err != nil {
		t.Fatalf("seed baseline rows: %v", err)
	}
	broadBody, _ := json.Marshal(map[string]any{
		"from":  now.Add(-6 * 24 * time.Hour).Format(time.RFC3339Nano),
		"to":    now.Add(time.Minute).Format(time.RFC3339Nano),
		"terms": []string{"common"},
		"predicates": []map[string]any{
			{"path": []string{"task", "attempt"}, "op": "eq", "type": "integer", "value": 999},
		},
		"limit": 50,
	})
	code, hdr, body = apiReq(t, http.MethodPost, ts.URL+"/api/v1/query", tok, "application/json", broadBody)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("broad query: status=%d want 422 body=%s", code, string(body))
	}
	assertAPIHeaders(t, hdr)
	assertAPIErrorCode(t, body, "query_too_broad")

	// 9. Per-token rate limiting -> 429 rate_limited with Retry-After (AuthClock is frozen).
	_, rlTok, err := store.CreateAPIToken(ctx, "ws_demo_a", "rate-limit-test", sqlite.APIScopeRead, "op_a", 0)
	if err != nil {
		t.Fatalf("create rl token: %v", err)
	}
	got429 := false
	for i := 0; i < defaultAPIRateBurst+5; i++ {
		code, hdr, body = apiReq(t, http.MethodGet, ts.URL+"/api/v1/sources", rlTok, "", nil)
		if code == http.StatusTooManyRequests {
			assertAPIHeaders(t, hdr)
			if hdr.Get("Retry-After") == "" {
				t.Fatal("429 missing Retry-After header")
			}
			assertAPIErrorCode(t, body, "rate_limited")
			got429 = true
			break
		}
		if code != http.StatusOK {
			t.Fatalf("rate limit iteration %d: unexpected status %d body=%s", i, code, string(body))
		}
	}
	if !got429 {
		t.Fatalf("expected 429 after exceeding burst %d", defaultAPIRateBurst)
	}
}

func TestAdminUIAPITokenCreateAndRevokeFlow(t *testing.T) {
	store, ts, readTok, _, _ := newTestApp(t)
	origin := "http://" + ts.Listener.Addr().String()

	client, csrf := login(t, ts, readTok)

	// CSRF failure must be rejected with 403.
	code, _, _ := postForm(t, client, origin, "/admin/api-tokens/create", url.Values{
		"csrf":  {"0000000000000000000000000000000000000000000000000000000000000000"},
		"name":  {"bad-csrf"},
		"scope": {"read"},
	}, false)
	if code != http.StatusForbidden {
		t.Fatalf("bad csrf create: status=%d want 403", code)
	}

	// Create operator_read API token via admin UI with expiry_days=30.
	code, hdr, body := postForm(t, client, origin, "/admin/api-tokens/create", url.Values{
		"csrf":        {csrf},
		"name":        {"cli-bot <script>"},
		"scope":       {"operator_read"},
		"expiry_days": {"30"},
	}, false)
	if code != http.StatusCreated {
		t.Fatalf("create api token UI: status=%d want 201 body=%s", code, string(body))
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q want no-store", hdr.Get("Cache-Control"))
	}
	// Verify strict html/template escaping of name.
	if bytes.Contains(body, []byte("<script>")) || !bytes.Contains(body, []byte("&lt;script&gt;")) {
		t.Fatalf("expected escaped script tag in admin HTML")
	}

	tokRe := regexp.MustCompile(`id="minted-api-token-value">(ledge_ro_[0-9a-f]{64})<`)
	m := tokRe.FindSubmatch(body)
	if m == nil {
		t.Fatalf("minted-api-token-value not found in response: %s", string(body))
	}
	mintedPlain := string(m[1])

	idRe := regexp.MustCompile(`name="token_id" value="(atok_[0-9a-f]{16})"`)
	im := idRe.FindSubmatch(body)
	if im == nil {
		t.Fatalf("token_id not found in revoke form: %s", string(body))
	}
	tokID := string(im[1])

	// Subsequent GET /admin/sources and GET /admin/tokens MUST NOT show the plaintext token again.
	for _, path := range []string{"/admin/sources", "/admin/tokens"} {
		resp, err := client.Get(origin + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		pageBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d", path, resp.StatusCode)
		}
		if bytes.Contains(pageBody, []byte(mintedPlain)) {
			t.Fatalf("plaintext API token reappeared on subsequent GET %s", path)
		}
		if path == "/admin/tokens" {
			if !bytes.Contains(pageBody, []byte("Read-Only API Tokens")) || !bytes.Contains(pageBody, []byte(tokID)) {
				t.Fatalf("admin tokens page missing Read-Only API Tokens section or token id")
			}
		}
	}

	// Minted token works on /api/v1/diagnostics (operator_read scope).
	code, _, body = apiReq(t, http.MethodGet, ts.URL+"/api/v1/diagnostics", mintedPlain, "", nil)
	if code != http.StatusOK {
		t.Fatalf("minted operator_read token on diagnostics: status=%d body=%s", code, string(body))
	}

	// Revoke token via admin UI.
	code, _, body = postForm(t, client, origin, "/admin/api-tokens/revoke", url.Values{
		"csrf":     {csrf},
		"token_id": {tokID},
	}, false)
	if code != http.StatusOK {
		t.Fatalf("revoke api token UI: status=%d want 200 body=%s", code, string(body))
	}
	if !bytes.Contains(body, []byte("revoked")) {
		t.Fatalf("expected revoked badge in UI response")
	}

	// Revoked token is immediately rejected with 401.
	code, _, _ = apiReq(t, http.MethodGet, ts.URL+"/api/v1/diagnostics", mintedPlain, "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("revoked token on diagnostics: status=%d want 401", code)
	}

	// Non-operator (reader role) session MUST receive 403 on create & revoke.
	readerSessHash := sha256Hex("reader-session-token-for-api-ui-test")
	readerRaw := randHex(t, 32)
	readerCSRF := randHex(t, 32)
	_ = readerSessHash
	if err := store.CreateSession(context.Background(), sqlite.Session{
		SessionHash: sha256Hex(readerRaw),
		WorkspaceID: "ws_demo_a",
		Role:        sqlite.RoleReader,
		Issuer:      "local",
		Subject:     "reader_demo",
		CSRF:        readerCSRF,
		ExpiresAt:   store.AuthNow().Add(15 * time.Minute).UnixMicro(),
	}, false); err != nil {
		t.Fatalf("create reader session: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPost, origin+"/admin/api-tokens/create", strings.NewReader(url.Values{
		"csrf":  {readerCSRF},
		"name":  {"denied"},
		"scope": {"read"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: readerRaw})
	rResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("reader post: %v", err)
	}
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusForbidden {
		t.Fatalf("reader role create api token: status=%d want 403", rResp.StatusCode)
	}
}
