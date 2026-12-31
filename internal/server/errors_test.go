package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

func TestErrorsUIRBACEscapingAndCorrelatedLogs(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })
	idp.clock = store.AuthNow

	ts, origin := startOIDCServer(t, store, idp, 50, 100)
	ctx := context.Background()
	for _, m := range []sqlite.Membership{
		{Issuer: idp.srv.URL, Subject: "sub_err_op", WorkspaceID: "ws_demo_a", Role: sqlite.RoleOperator, Active: true},
		{Issuer: idp.srv.URL, Subject: "sub_err_rd", WorkspaceID: "ws_demo_a", Role: sqlite.RoleReader, Active: true},
		{Issuer: idp.srv.URL, Subject: "sub_err_wsb", WorkspaceID: "ws_demo_b", Role: sqlite.RoleOperator, Active: true},
	} {
		if err := store.UpsertMembership(ctx, m); err != nil {
			t.Fatal(err)
		}
	}

	// Ingest an error with hostile <script> HTML payload in message, exception, and stacktrace,
	// plus a redacted secret placeholder and a canary string NOT present in attributes.
	traceID := "abcdef0123456789abcdef0123456789"
	spanID := "abcdef0123456789"
	hostileStack := "<script>alert('xss_stack')</script>\nat handleOrder (checkout.js:55:9)"
	attrsJSON, err := json.Marshal(map[string]any{
		"exception": map[string]any{
			"type":       "<img src=x onerror=alert(1)>",
			"message":    "<script>alert('xss_title')</script> checkout failed",
			"stacktrace": hostileStack,
		},
		"authorization": "[REDACTED]",
	})
	if err != nil {
		t.Fatal(err)
	}
	rawBatch, err := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "40000000-0000-4000-8000-000000000001",
		Events: []model.Event{{
			EventID:        "40000000-0000-4000-8000-000000000011",
			EventTime:      now.Add(-time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "checkout failed <script>alert('xss_msg')</script>",
			Attributes:     attrsJSON,
			TraceID:        &traceID,
			SpanID:         &spanID,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := model.ValidateNative(rawBatch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}, b, len(rawBatch)); err != nil {
		t.Fatal(err)
	}

	issues, err := store.ListErrorIssues(ctx, "ws_demo_a", sqlite.ErrorIssueFilter{Status: sqlite.ErrorStatusOpen})
	if err != nil || len(issues) != 1 {
		t.Fatalf("list issues: %v len=%d", err, len(issues))
	}
	issueID := issues[0].IssueID

	opClient, opCSRF, st := oidcSignIn(t, ts, origin, idp, "sub_err_op", "RS256")
	if st != http.StatusOK {
		t.Fatalf("op login: %d", st)
	}
	rdClient, rdCSRF, st := oidcSignIn(t, ts, origin, idp, "sub_err_rd", "RS256")
	if st != http.StatusOK {
		t.Fatalf("rd login: %d", st)
	}
	wsbClient, wsbCSRF, st := oidcSignIn(t, ts, origin, idp, "sub_err_wsb", "RS256")
	if st != http.StatusOK {
		t.Fatalf("wsb login: %d", st)
	}

	// 1. Both operator and reader see "Errors" link in topbar on /investigate and can load GET /errors.
	for _, tc := range []struct {
		name   string
		client *http.Client
	}{
		{"operator", opClient},
		{"reader", rdClient},
	} {
		resp, err := tc.client.Get(origin + "/errors")
		if err != nil {
			t.Fatalf("%s GET /errors: %v", tc.name, err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s GET /errors status=%d", tc.name, resp.StatusCode)
		}
		html := string(bodyBytes)
		if !strings.Contains(html, `href="/errors">Errors</a>`) || !strings.Contains(html, issueID) {
			t.Fatalf("%s /errors missing nav or issue %s", tc.name, issueID)
		}
		// Hostile script payloads MUST be HTML-escaped; zero raw <script> or inline style=.
		if strings.Contains(html, "<script>alert") || strings.Contains(html, "<img src=x") || strings.Contains(html, `style="`) {
			t.Fatalf("%s /errors leaked unescaped HTML or inline style:\n%s", tc.name, html)
		}
		if !strings.Contains(html, "&lt;script&gt;alert") {
			t.Fatalf("%s /errors missing escaped script content", tc.name)
		}
		if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
			t.Fatalf("%s missing strict CSP: %q", tc.name, csp)
		}
	}

	// 2. Query string on /errors is rejected with 400 (no-query-string invariant).
	qResp, err := opClient.Get(origin + "/errors?status=open")
	if err != nil {
		t.Fatal(err)
	}
	qResp.Body.Close()
	if qResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("GET /errors?status=open = %d want 400", qResp.StatusCode)
	}

	// 3. Reader inspects issue via POST /errors/detail: sees escaped stacktrace & "View correlated logs",
	//    does NOT see operator status buttons, and receives 403 on POST /errors/status.
	detVals := url.Values{"csrf": {rdCSRF}, "issue_id": {issueID}, "status_filter": {"open"}}
	code, _, detBody := postForm(t, rdClient, origin, "/errors/detail", detVals, true)
	if code != http.StatusOK {
		t.Fatalf("reader detail status=%d body=%s", code, detBody)
	}
	detHTML := string(detBody)
	for _, want := range []string{
		issueID,
		"&lt;script&gt;alert(&#39;xss_stack&#39;)&lt;/script&gt;",
		"btn-correlated-logs",
		traceID,
		"[REDACTED]",
	} {
		if !strings.Contains(detHTML, want) {
			t.Fatalf("reader detail missing %q in:\n%s", want, detHTML)
		}
	}
	for _, forbid := range []string{
		"<script>alert",
		"btn-error-resolve",
		"btn-error-ignore",
		"btn-error-reopen",
	} {
		if strings.Contains(detHTML, forbid) {
			t.Fatalf("reader detail must not contain %q", forbid)
		}
	}

	// Reader submitting "View correlated logs" form lands on /investigate/search with the matching log row.
	corrForm := extractFormByButtonID(t, detHTML, "btn-correlated-logs")
	cCode, _, cBody := postForm(t, rdClient, origin, "/investigate/search", corrForm, false)
	if cCode != http.StatusOK || !strings.Contains(string(cBody), "checkout failed") {
		t.Fatalf("correlated logs jump failed: status=%d body=%s", cCode, cBody)
	}

	// Reader attempting POST /errors/status receives 403 Forbidden.
	rdMut := url.Values{"csrf": {rdCSRF}, "issue_id": {issueID}, "status": {"resolved"}, "status_filter": {"open"}}
	if mCode, _, _ := postForm(t, rdClient, origin, "/errors/status", rdMut, true); mCode != http.StatusForbidden {
		t.Fatalf("reader POST /errors/status = %d want 403", mCode)
	}

	// Cross-workspace operator gets 404 on detail & status.
	wsbDet := url.Values{"csrf": {wsbCSRF}, "issue_id": {issueID}, "status_filter": {"open"}}
	if wCode, _, _ := postForm(t, wsbClient, origin, "/errors/detail", wsbDet, true); wCode != http.StatusNotFound {
		t.Fatalf("cross-ws detail = %d want 404", wCode)
	}
	wsbMut := url.Values{"csrf": {wsbCSRF}, "issue_id": {issueID}, "status": {"resolved"}, "status_filter": {"open"}}
	if wCode, _, _ := postForm(t, wsbClient, origin, "/errors/status", wsbMut, true); wCode != http.StatusNotFound {
		t.Fatalf("cross-ws status = %d want 404", wCode)
	}

	// 4. Operator inspects detail (sees Resolve & Ignore buttons) and updates status via POST /errors/status.
	opDetVals := url.Values{"csrf": {opCSRF}, "issue_id": {issueID}, "status_filter": {"open"}}
	code, _, opDetBody := postForm(t, opClient, origin, "/errors/detail", opDetVals, true)
	if code != http.StatusOK || !strings.Contains(string(opDetBody), "btn-error-resolve") || !strings.Contains(string(opDetBody), "btn-error-ignore") {
		t.Fatalf("operator detail missing action buttons: code=%d body=%s", code, opDetBody)
	}

	// Wrong CSRF is rejected with 403.
	badCSRF := url.Values{"csrf": {strings.Repeat("0", 64)}, "issue_id": {issueID}, "status": {"resolved"}, "status_filter": {"open"}}
	if bCode, _, _ := postForm(t, opClient, origin, "/errors/status", badCSRF, true); bCode != http.StatusForbidden {
		t.Fatalf("bad csrf POST /errors/status = %d want 403", bCode)
	}

	// Operator resolves issue -> 200 and appears on GET /errors/resolved.
	opResolve := url.Values{"csrf": {opCSRF}, "issue_id": {issueID}, "status": {"resolved"}, "status_filter": {"open"}}
	code, _, resBody := postForm(t, opClient, origin, "/errors/status", opResolve, true)
	if code != http.StatusOK || !strings.Contains(string(resBody), "Issue marked as resolved.") || !strings.Contains(string(resBody), "btn-error-reopen") {
		t.Fatalf("operator resolve failed: code=%d body=%s", code, resBody)
	}

	resTabResp, err := opClient.Get(origin + "/errors/resolved")
	if err != nil {
		t.Fatal(err)
	}
	resTabBody, _ := io.ReadAll(resTabResp.Body)
	resTabResp.Body.Close()
	if resTabResp.StatusCode != http.StatusOK || !strings.Contains(string(resTabBody), issueID) {
		t.Fatalf("GET /errors/resolved status=%d missing %s", resTabResp.StatusCode, issueID)
	}
}

func TestErrorsAPIAuthMatrixAndCanaryAbsence(t *testing.T) {
	store, ts, _, writeTok, _ := newTestApp(t)
	ctx := context.Background()
	now := time.Date(2026, 8, 5, 13, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	// Mint read, operator_read (ws_demo_a), and operator_read (ws_demo_b) API tokens + a write source_token.
	_, readTokA, err := store.CreateAPIToken(ctx, "ws_demo_a", "ci-reader", sqlite.APIScopeRead, "op", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, opTokA, err := store.CreateAPIToken(ctx, "ws_demo_a", "ops-triage", sqlite.APIScopeOperatorRead, "op", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, opTokB, err := store.CreateAPIToken(ctx, "ws_demo_b", "wsb-triage", sqlite.APIScopeOperatorRead, "op", 0)
	if err != nil {
		t.Fatal(err)
	}
	srcTokPlain, srcTokID, err := mintSourceToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSourceWithToken(ctx, "ws_demo_a", "src_err_extra", "err-svc", "staging", srcTokID, sha256Hex(srcTokPlain), "write"); err != nil {
		t.Fatal(err)
	}

	canary := "CANARY_ERR_SECRET_DO_NOT_LEAK"
	rawBatch, err := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "50000000-0000-4000-8000-000000000001",
		Events: []model.Event{{
			EventID:        "50000000-0000-4000-8000-000000000011",
			EventTime:      now.Add(-10 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "db timeout talking to 192.0.2.42",
			Attributes:     json.RawMessage(`{"exception":{"type":"DBTimeout","message":"db timeout talking to 192.0.2.42","stacktrace":"at query (db.go:77)"},"secret":"[REDACTED]"}`),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := model.ValidateNative(rawBatch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}, b, len(rawBatch)); err != nil {
		t.Fatal(err)
	}

	doAPI := func(method, path, token, body string) (int, []byte) {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	// 1. source_token and loopback write.token are rejected with 401 on all /api/v1/errors* endpoints.
	for _, tok := range []string{"", srcTokPlain, writeTok} {
		if code, _ := doAPI(http.MethodGet, "/api/v1/errors", tok, ""); code != http.StatusUnauthorized {
			t.Fatalf("GET /api/v1/errors with unauthorized/write token = %d want 401", code)
		}
		if code, _ := doAPI(http.MethodPost, "/api/v1/errors/query", tok, `{"status":"open"}`); code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v1/errors/query with unauthorized/write token = %d want 401", code)
		}
	}

	// 2. read scope can list, query, and inspect detail.
	code, listRaw := doAPI(http.MethodGet, "/api/v1/errors", readTokA, "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/errors (read) = %d body=%s", code, listRaw)
	}
	var listResp apiErrorIssuesResponse
	if err := json.Unmarshal(listRaw, &listResp); err != nil || len(listResp.Issues) != 1 {
		t.Fatalf("decode list: %v resp=%+v", err, listResp)
	}
	issueID := listResp.Issues[0].IssueID
	if bytes.Contains(listRaw, []byte(canary)) {
		t.Fatal("canary leaked in list response")
	}

	code, qRaw := doAPI(http.MethodPost, "/api/v1/errors/query", readTokA, `{"status":"open","source_id":"src_demo_api","limit":10}`)
	if code != http.StatusOK || !strings.Contains(string(qRaw), issueID) {
		t.Fatalf("POST /api/v1/errors/query (read) = %d body=%s", code, qRaw)
	}

	code, detRaw := doAPI(http.MethodGet, "/api/v1/errors/"+issueID, readTokA, "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/errors/{id} (read) = %d body=%s", code, detRaw)
	}
	var detResp sqlite.ErrorIssueDetail
	if err := json.Unmarshal(detRaw, &detResp); err != nil || detResp.Issue.IssueID != issueID || detResp.SampleEvent == nil || !strings.Contains(detResp.Stacktrace, "db.go:77") {
		t.Fatalf("unexpected detail response: %v %+v", err, detResp)
	}

	// 3. read scope MUST receive 403 forbidden on POST /api/v1/errors/{id}/status!
	code, statusDenyRaw := doAPI(http.MethodPost, "/api/v1/errors/"+issueID+"/status", readTokA, `{"status":"resolved"}`)
	if code != http.StatusForbidden || !strings.Contains(string(statusDenyRaw), `"forbidden"`) {
		t.Fatalf("POST /api/v1/errors/{id}/status with read scope = %d body=%s want 403 forbidden", code, statusDenyRaw)
	}

	// 4. Cross-workspace operator_read token (ws_demo_b) receives 404 on GET & POST status.
	if code, _ := doAPI(http.MethodGet, "/api/v1/errors/"+issueID, opTokB, ""); code != http.StatusNotFound {
		t.Fatalf("cross-ws GET /api/v1/errors/{id} = %d want 404", code)
	}
	if code, _ := doAPI(http.MethodPost, "/api/v1/errors/"+issueID+"/status", opTokB, `{"status":"resolved"}`); code != http.StatusNotFound {
		t.Fatalf("cross-ws POST /api/v1/errors/{id}/status = %d want 404", code)
	}

	// 5. Malformed issue ID -> 400, unknown JSON field -> 400.
	if code, _ := doAPI(http.MethodGet, "/api/v1/errors/not-valid-id", readTokA, ""); code != http.StatusBadRequest {
		t.Fatalf("malformed issue id GET = %d want 400", code)
	}
	if code, _ := doAPI(http.MethodPost, "/api/v1/errors/query", readTokA, `{"status":"open","extra":1}`); code != http.StatusBadRequest {
		t.Fatalf("unknown JSON field = %d want 400", code)
	}

	// 6. operator_read scope succeeds on POST /api/v1/errors/{id}/status (resolved -> ignored -> open).
	for _, nextStatus := range []string{"resolved", "ignored", "open"} {
		code, raw := doAPI(http.MethodPost, "/api/v1/errors/"+issueID+"/status", opTokA, `{"status":"`+nextStatus+`"}`)
		if code != http.StatusOK {
			t.Fatalf("operator_read status=%s code=%d body=%s", nextStatus, code, raw)
		}
		var out apiErrorIssueResponse
		if err := json.Unmarshal(raw, &out); err != nil || out.Issue.Status != nextStatus {
			t.Fatalf("unexpected status response: %v %+v", err, out)
		}
	}
}
