package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/alerts"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

func startOIDCServerWithAlerts(t *testing.T, store *sqlite.Store, idp *mockIDP, eng *alerts.Engine) (*httptest.Server, string) {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("unstarted")
	}))
	origin := "https://" + ts.Listener.Addr().String()
	srv, err := NewWithConfig(store, Config{
		Origin: origin,
		TLS:    true,
		Alerts: eng,
		OIDC: &OIDCConfig{
			Issuer:      idp.srv.URL,
			ClientID:    "demo-client",
			RedirectURL: origin + "/auth/callback",
			HTTPClient:  idp.srv.Client(),
		},
		RateLimitPerSec: 50,
		RateBurst:       100,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	ts.Config.Handler = srv
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts, origin
}

func TestAlertsUIRBACCSRFAndSecretNeverEchoed(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })
	idp.clock = store.AuthNow

	var hookMu sync.Mutex
	var hookSigs []string
	var hookBodies [][]byte
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		hookMu.Lock()
		hookSigs = append(hookSigs, r.Header.Get("X-Ledge-Signature-256"))
		hookBodies = append(hookBodies, b)
		hookMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	eng := alerts.NewEngine(store, alerts.Config{
		AllowLoopbackHTTP: true,
		EvalInterval:      time.Hour,
		RetryBaseDelay:    5 * time.Millisecond,
	})
	t.Cleanup(eng.Close)

	ts, origin := startOIDCServerWithAlerts(t, store, idp, eng)
	ctx := context.Background()
	for _, m := range []sqlite.Membership{
		{Issuer: idp.srv.URL, Subject: "sub_alr_op", WorkspaceID: "ws_demo_a", Role: sqlite.RoleOperator, Active: true},
		{Issuer: idp.srv.URL, Subject: "sub_alr_rd", WorkspaceID: "ws_demo_a", Role: sqlite.RoleReader, Active: true},
		{Issuer: idp.srv.URL, Subject: "sub_alr_wsb", WorkspaceID: "ws_demo_b", Role: sqlite.RoleOperator, Active: true},
	} {
		if err := store.UpsertMembership(ctx, m); err != nil {
			t.Fatal(err)
		}
	}

	opClient, opCSRF, st := oidcSignIn(t, ts, origin, idp, "sub_alr_op", "RS256")
	if st != http.StatusOK {
		t.Fatalf("op login: %d", st)
	}
	rdClient, rdCSRF, st := oidcSignIn(t, ts, origin, idp, "sub_alr_rd", "RS256")
	if st != http.StatusOK {
		t.Fatalf("rd login: %d", st)
	}
	wsbClient, wsbCSRF, st := oidcSignIn(t, ts, origin, idp, "sub_alr_wsb", "RS256")
	if st != http.StatusOK {
		t.Fatalf("wsb login: %d", st)
	}

	// 1. Both operator and reader can view /alerts and see topbar Alerts link.
	for _, tc := range []struct {
		name   string
		client *http.Client
	}{
		{"operator", opClient},
		{"reader", rdClient},
	} {
		resp, err := tc.client.Get(origin + "/alerts")
		if err != nil {
			t.Fatalf("%s GET /alerts: %v", tc.name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s GET /alerts status=%d", tc.name, resp.StatusCode)
		}
		html := string(body)
		if !strings.Contains(html, `href="/alerts">Alerts</a>`) {
			t.Fatalf("%s /alerts missing topbar Alerts link", tc.name)
		}
		if strings.Contains(html, `style="`) || strings.Contains(html, `onclick=`) {
			t.Fatalf("%s /alerts violated CSP (inline style or onclick)", tc.name)
		}
	}

	// Query string on /alerts must be rejected with 400.
	respQ, err := opClient.Get(origin + "/alerts?x=1")
	if err != nil {
		t.Fatal(err)
	}
	respQ.Body.Close()
	if respQ.StatusCode != http.StatusBadRequest {
		t.Fatalf("GET /alerts?x=1 status=%d, want 400", respQ.StatusCode)
	}

	canaryVal := strings.Join([]string{"synthetic", "ui", "canary", "val"}, "-")
	bearerPath := "/services/T000/B000/bearer-path-segment"

	// 2. Reader receives 403 on create.
	code, _, _ := postForm(t, rdClient, origin, "/alerts/create", url.Values{
		"csrf":             {rdCSRF},
		"name":             {"reader_attempt"},
		"kind":             {"error_new"},
		"min_severity":     {"17"},
		"cooldown_seconds": {"300"},
		"webhook_format":   {"json"},
		"webhook_url":      {hookSrv.URL + bearerPath},
	}, false)
	if code != http.StatusForbidden {
		t.Fatalf("reader POST /alerts/create got %d, want 403", code)
	}

	// 3. Bad CSRF and bad Origin rejected with 403.
	code, _, _ = postForm(t, opClient, origin, "/alerts/create", url.Values{
		"csrf":        {"0000000000000000000000000000000000000000000000000000000000000000"},
		"name":        {"bad_csrf"},
		"kind":        {"error_new"},
		"webhook_url": {hookSrv.URL + bearerPath},
	}, false)
	if code != http.StatusForbidden {
		t.Fatalf("bad CSRF got %d, want 403", code)
	}

	badOrigReq, _ := http.NewRequest(http.MethodPost, origin+"/alerts/create", strings.NewReader(url.Values{
		"csrf":        {opCSRF},
		"name":        {"bad_origin"},
		"kind":        {"error_new"},
		"webhook_url": {hookSrv.URL + bearerPath},
	}.Encode()))
	badOrigReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badOrigReq.Header.Set("Origin", "https://evil.example.com")
	badOrigResp, err := opClient.Do(badOrigReq)
	if err != nil {
		t.Fatal(err)
	}
	badOrigResp.Body.Close()
	if badOrigResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad Origin got %d, want 403", badOrigResp.StatusCode)
	}

	// 4. Operator creates signed rule -> 201 Created, secret NEVER echoed in HTML.
	code, _, createBody := postForm(t, opClient, origin, "/alerts/create", url.Values{
		"csrf":             {opCSRF},
		"name":             {"prod_err_hook"},
		"kind":             {"error_new"},
		"source_id":        {"src_demo_api"},
		"min_severity":     {"17"},
		"cooldown_seconds": {"300"},
		"webhook_format":   {"json"},
		"webhook_url":      {hookSrv.URL + bearerPath},
		"signing_secret":   {canaryVal},
	}, false)
	if code != http.StatusCreated {
		t.Fatalf("operator POST /alerts/create got %d: %s", code, string(createBody))
	}
	if strings.Contains(string(createBody), canaryVal) {
		t.Fatal("create response HTML leaked signing_secret!")
	}
	if !strings.Contains(string(createBody), "prod_err_hook") || !strings.Contains(string(createBody), "HMAC-SHA256") {
		t.Fatalf("create response missing rule or HMAC badge")
	}

	// 4b. Reader GET /alerts masks webhook URL path tokens (only scheme://host/*** shown).
	rdAlertsResp, err := rdClient.Get(origin + "/alerts")
	if err != nil {
		t.Fatal(err)
	}
	rdAlertsBody, _ := io.ReadAll(rdAlertsResp.Body)
	rdAlertsResp.Body.Close()
	if rdAlertsResp.StatusCode != http.StatusOK {
		t.Fatalf("reader GET /alerts status=%d", rdAlertsResp.StatusCode)
	}
	if strings.Contains(string(rdAlertsBody), "bearer-path-segment") {
		t.Fatal("reader GET /alerts leaked webhook URL path token!")
	}
	if !strings.Contains(string(rdAlertsBody), hookSrv.URL+"/***") {
		t.Fatalf("reader GET /alerts did not render masked webhook URL %q", hookSrv.URL+"/***")
	}

	// 4c. Large valid percent-encoded URL (>4 KiB form body, <=2048 byte URL) succeeds on /alerts/create.
	// Characters like '/' and '&' and '=' expand 3x in application/x-www-form-urlencoded.
	longURL := hookSrv.URL + "/hook?" + strings.Repeat("k=/&", 480)
	if len(longURL) > sqlite.MaxAlertWebhookURLBytes {
		longURL = longURL[:sqlite.MaxAlertWebhookURLBytes]
	}
	longForm := url.Values{
		"csrf":           {opCSRF},
		"name":           {"long_url_rule"},
		"kind":           {"error_new"},
		"webhook_url":    {longURL},
		"signing_secret": {strings.Repeat("x!", 120)},
	}
	if len(longForm.Encode()) <= 4096 {
		t.Fatalf("test setup error: expected form body > 4096 bytes, got %d", len(longForm.Encode()))
	}
	code, _, longBody := postForm(t, opClient, origin, "/alerts/create", longForm, false)
	if code != http.StatusCreated {
		t.Fatalf("long valid form POST /alerts/create got %d: %s", code, string(longBody))
	}
	allRules, err := store.ListAlertRules(ctx, "ws_demo_a")
	if err != nil || len(allRules) != 2 {
		t.Fatalf("expected 2 rules, got %v len=%d", err, len(allRules))
	}
	var ruleID string
	for _, r := range allRules {
		if r.Name == "prod_err_hook" {
			ruleID = r.RuleID
		} else if r.Name == "long_url_rule" {
			_ = store.DeleteAlertRule(ctx, "ws_demo_a", r.RuleID)
		}
	}
	if ruleID == "" {
		t.Fatal("prod_err_hook rule not found")
	}

	// 5. Reader gets 403 on toggle, test, delete.
	for _, ep := range []struct {
		path string
		vals url.Values
	}{
		{"/alerts/toggle", url.Values{"csrf": {rdCSRF}, "rule_id": {ruleID}, "enabled": {"0"}}},
		{"/alerts/test", url.Values{"csrf": {rdCSRF}, "rule_id": {ruleID}}},
		{"/alerts/delete", url.Values{"csrf": {rdCSRF}, "rule_id": {ruleID}}},
	} {
		c, _, _ := postForm(t, rdClient, origin, ep.path, ep.vals, false)
		if c != http.StatusForbidden {
			t.Fatalf("reader POST %s got %d, want 403", ep.path, c)
		}
	}

	// 6. Workspace B operator gets 404 on ws_demo_a rule toggle/test/delete and does not see it on GET /alerts.
	respB, err := wsbClient.Get(origin + "/alerts")
	if err != nil {
		t.Fatal(err)
	}
	bodyB, _ := io.ReadAll(respB.Body)
	respB.Body.Close()
	if strings.Contains(string(bodyB), ruleID) || strings.Contains(string(bodyB), "prod_err_hook") {
		t.Fatal("ws_demo_b saw ws_demo_a alert rule!")
	}
	for _, ep := range []struct {
		path string
		vals url.Values
	}{
		{"/alerts/toggle", url.Values{"csrf": {wsbCSRF}, "rule_id": {ruleID}, "enabled": {"0"}}},
		{"/alerts/test", url.Values{"csrf": {wsbCSRF}, "rule_id": {ruleID}}},
		{"/alerts/delete", url.Values{"csrf": {wsbCSRF}, "rule_id": {ruleID}}},
	} {
		c, _, _ := postForm(t, wsbClient, origin, ep.path, ep.vals, false)
		if c != http.StatusNotFound {
			t.Fatalf("ws_demo_b POST %s on ws_demo_a rule got %d, want 404", ep.path, c)
		}
	}

	// 7. Operator sends test webhook -> delivered with valid HMAC signature, secret never echoed.
	code, _, testBody := postForm(t, opClient, origin, "/alerts/test", url.Values{
		"csrf":    {opCSRF},
		"rule_id": {ruleID},
	}, false)
	if code != http.StatusOK {
		t.Fatalf("operator POST /alerts/test got %d: %s", code, string(testBody))
	}
	if strings.Contains(string(testBody), canaryVal) {
		t.Fatal("test response HTML leaked signing_secret!")
	}
	hookMu.Lock()
	if len(hookBodies) != 1 {
		t.Fatalf("expected 1 webhook received, got %d", len(hookBodies))
	}
	wantSig := alerts.ComputeSignature(canaryVal, hookBodies[0])
	if hookSigs[0] != wantSig {
		t.Fatalf("webhook signature mismatch: got %q want %q", hookSigs[0], wantSig)
	}
	hookMu.Unlock()

	// 8. /admin/diagnostics exposes alerts_sent / alerts_failed / alerts_dropped and no secret.
	diagResp, err := opClient.Get(origin + "/admin/diagnostics")
	if err != nil {
		t.Fatal(err)
	}
	diagBytes, _ := io.ReadAll(diagResp.Body)
	diagResp.Body.Close()
	if diagResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /admin/diagnostics status=%d", diagResp.StatusCode)
	}
	if strings.Contains(string(diagBytes), canaryVal) {
		t.Fatal("diagnostics leaked signing_secret!")
	}
	var diagMap map[string]any
	if err := json.Unmarshal(diagBytes, &diagMap); err != nil {
		t.Fatal(err)
	}
	if diagMap["alerts_sent"] != float64(1) {
		t.Fatalf("expected alerts_sent=1, got %v", diagMap["alerts_sent"])
	}
	if _, ok := diagMap["alerts_failed"]; !ok {
		t.Fatal("missing alerts_failed in diagnostics")
	}
	if _, ok := diagMap["alerts_dropped"]; !ok {
		t.Fatal("missing alerts_dropped in diagnostics")
	}

	// 9. Toggle & delete rule.
	code, _, _ = postForm(t, opClient, origin, "/alerts/toggle", url.Values{
		"csrf":    {opCSRF},
		"rule_id": {ruleID},
		"enabled": {"0"},
	}, false)
	if code != http.StatusOK {
		t.Fatalf("toggle disable got %d", code)
	}
	gotRule, err := store.GetAlertRule(ctx, "ws_demo_a", ruleID)
	if err != nil || gotRule.Enabled {
		t.Fatalf("expected rule disabled, err=%v enabled=%v", err, gotRule.Enabled)
	}

	code, _, _ = postForm(t, opClient, origin, "/alerts/delete", url.Values{
		"csrf":    {opCSRF},
		"rule_id": {ruleID},
	}, false)
	if code != http.StatusOK {
		t.Fatalf("delete got %d", code)
	}
	remaining, _ := store.ListAlertRules(ctx, "ws_demo_a")
	if len(remaining) != 0 {
		t.Fatalf("expected 0 rules after delete, got %d", len(remaining))
	}
}

func TestAlertsCreateRejectsLoopbackWhenDisallowed(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })
	idp.clock = store.AuthNow

	eng := alerts.NewEngine(store, alerts.Config{
		AllowLoopbackHTTP: false,
		EvalInterval:      time.Hour,
	})
	t.Cleanup(eng.Close)

	ts, origin := startOIDCServerWithAlerts(t, store, idp, eng)
	ctx := context.Background()
	if err := store.UpsertMembership(ctx, sqlite.Membership{
		Issuer: idp.srv.URL, Subject: "sub_strict_op", WorkspaceID: "ws_demo_a", Role: sqlite.RoleOperator, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	opClient, opCSRF, st := oidcSignIn(t, ts, origin, idp, "sub_strict_op", "RS256")
	if st != http.StatusOK {
		t.Fatalf("login: %d", st)
	}

	for _, badURL := range []string{
		"http://127.0.0.1:8787/hook",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.1/internal",
	} {
		code, _, _ := postForm(t, opClient, origin, "/alerts/create", url.Values{
			"csrf":        {opCSRF},
			"name":        {"blocked_rule"},
			"kind":        {"error_new"},
			"webhook_url": {badURL},
		}, false)
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for blocked URL %q, got %d", badURL, code)
		}
	}
}

func TestAlertsHeadlessAPIAndDiagnostics(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })
	idp.clock = store.AuthNow

	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	eng := alerts.NewEngine(store, alerts.Config{
		AllowLoopbackHTTP: true,
		EvalInterval:      time.Hour,
		RetryBaseDelay:    5 * time.Millisecond,
		TestTimeout:       200 * time.Millisecond,
	})
	t.Cleanup(eng.Close)

	ts, origin := startOIDCServerWithAlerts(t, store, idp, eng)
	ctx := context.Background()

	apiCanary := strings.Join([]string{"synthetic", "api", "canary", "val"}, "-")
	ruleA, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:          "api_test_rule",
		Kind:          sqlite.AlertKindErrorNew,
		Enabled:       true,
		WebhookURL:    hookSrv.URL + "/webhooks/12345/bearer-api-path",
		WebhookFormat: sqlite.AlertFormatJSON,
		SigningSecret: apiCanary,
	})
	if err != nil {
		t.Fatal(err)
	}

	releaseHang := make(chan struct{})
	hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-releaseHang:
		case <-time.After(10 * time.Second):
		}
	}))
	defer func() {
		close(releaseHang)
		hangSrv.Close()
	}()
	hangRule, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:          "api_timeout_rule",
		Kind:          sqlite.AlertKindErrorNew,
		Enabled:       true,
		WebhookURL:    hangSrv.URL + "/hang",
		WebhookFormat: sqlite.AlertFormatJSON,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, readTokA, err := store.CreateAPIToken(ctx, "ws_demo_a", "reader-tok", sqlite.APIScopeRead, "sub_op", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, opTokA, err := store.CreateAPIToken(ctx, "ws_demo_a", "op-tok", sqlite.APIScopeOperatorRead, "sub_op", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, opTokB, err := store.CreateAPIToken(ctx, "ws_demo_b", "op-tok-b", sqlite.APIScopeOperatorRead, "sub_op_b", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Mint a write-only source token and verify strict credential separation (401).
	writeTokPlain, writeTokID, err := mintSourceToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSourceWithToken(ctx, "ws_demo_a", "src_write_only", "demo-w", "staging", writeTokID, sha256Hex(writeTokPlain), "w"); err != nil {
		t.Fatal(err)
	}

	doAPI := func(method, path, tok string, body []byte) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, origin+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	// 1. Write source token rejected with 401.
	if st, _ := doAPI(http.MethodGet, "/api/v1/alerts", writeTokPlain, nil); st != http.StatusUnauthorized {
		t.Fatalf("write token GET /api/v1/alerts got %d, want 401", st)
	}

	// 2. read token can GET /api/v1/alerts and /api/v1/alerts/deliveries; secret NEVER exposed
	//    and webhook URL path tokens are masked for read scope.
	st, body := doAPI(http.MethodGet, "/api/v1/alerts", readTokA, nil)
	if st != http.StatusOK {
		t.Fatalf("read token GET /api/v1/alerts got %d: %s", st, string(body))
	}
	if strings.Contains(string(body), apiCanary) {
		t.Fatal("GET /api/v1/alerts leaked signing_secret!")
	}
	if strings.Contains(string(body), "bearer-api-path") {
		t.Fatal("read token GET /api/v1/alerts leaked webhook URL bearer path!")
	}
	var listResp apiAlertsListResponse
	if err := json.Unmarshal(body, &listResp); err != nil || len(listResp.Rules) != 2 {
		t.Fatalf("unexpected /api/v1/alerts response: err=%v body=%s", err, string(body))
	}
	foundMasked := false
	for _, r := range listResp.Rules {
		if r.RuleID == ruleA.RuleID {
			if !r.HasSigningSecret || r.WebhookURL != hookSrv.URL+"/***" {
				t.Fatalf("unexpected read-scope rule representation: %+v", r)
			}
			foundMasked = true
		}
	}
	if !foundMasked {
		t.Fatal("ruleA missing from GET /api/v1/alerts")
	}

	// 2b. operator_read token sees the full configured webhook URL.
	st, opListBody := doAPI(http.MethodGet, "/api/v1/alerts", opTokA, nil)
	if st != http.StatusOK || !strings.Contains(string(opListBody), "bearer-api-path") {
		t.Fatalf("operator_read token should see full webhook_url: st=%d body=%s", st, string(opListBody))
	}
	if strings.Contains(string(opListBody), apiCanary) {
		t.Fatal("operator_read GET /api/v1/alerts leaked signing_secret!")
	}

	// 3. read token gets 403 on POST /api/v1/alerts/{id}/test.
	if st, _ := doAPI(http.MethodPost, "/api/v1/alerts/"+ruleA.RuleID+"/test", readTokA, []byte(`{}`)); st != http.StatusForbidden {
		t.Fatalf("read token POST /api/v1/alerts/{id}/test got %d, want 403", st)
	}

	// 4. Workspace B operator_read token gets 404 on ws_demo_a rule and empty lists.
	if st, _ := doAPI(http.MethodPost, "/api/v1/alerts/"+ruleA.RuleID+"/test", opTokB, []byte(`{}`)); st != http.StatusNotFound {
		t.Fatalf("ws_demo_b POST /api/v1/alerts/{id}/test got %d, want 404", st)
	}
	st, bodyB := doAPI(http.MethodGet, "/api/v1/alerts", opTokB, nil)
	if st != http.StatusOK || strings.Contains(string(bodyB), ruleA.RuleID) {
		t.Fatalf("ws_demo_b GET /api/v1/alerts leaked ws_demo_a rule: st=%d body=%s", st, string(bodyB))
	}

	// 5. Workspace A operator_read token triggers test webhook (200 OK).
	st, testBody := doAPI(http.MethodPost, "/api/v1/alerts/"+ruleA.RuleID+"/test", opTokA, nil)
	if st != http.StatusOK {
		t.Fatalf("op token POST /api/v1/alerts/{id}/test got %d: %s", st, string(testBody))
	}
	if strings.Contains(string(testBody), apiCanary) {
		t.Fatal("POST /api/v1/alerts/{id}/test leaked signing_secret!")
	}
	var testResp apiAlertTestResponse
	if err := json.Unmarshal(testBody, &testResp); err != nil || testResp.Delivery.Status != sqlite.AlertDeliverySent || testResp.Delivery.HTTPStatus != 200 {
		t.Fatalf("unexpected test delivery response: err=%v body=%s", err, string(testBody))
	}

	// 5b. Hanging webhook returns clean 200 OK with delivery.status="failed" (never 503).
	st, hangBody := doAPI(http.MethodPost, "/api/v1/alerts/"+hangRule.RuleID+"/test", opTokA, nil)
	if st != http.StatusOK {
		t.Fatalf("hanging webhook POST /api/v1/alerts/{id}/test got %d (want 200): %s", st, string(hangBody))
	}
	var hangResp apiAlertTestResponse
	if err := json.Unmarshal(hangBody, &hangResp); err != nil || hangResp.Delivery.Status != sqlite.AlertDeliveryFailed || hangResp.Delivery.ErrorSummary != "request timeout" {
		t.Fatalf("unexpected timeout test delivery response: err=%v body=%s", err, string(hangBody))
	}

	// 6. GET /api/v1/alerts/deliveries returns both recorded deliveries (sent + failed).
	st, delivBody := doAPI(http.MethodGet, "/api/v1/alerts/deliveries", readTokA, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/v1/alerts/deliveries got %d: %s", st, string(delivBody))
	}
	var delivResp apiAlertDeliveriesResponse
	if err := json.Unmarshal(delivBody, &delivResp); err != nil || len(delivResp.Deliveries) != 2 {
		t.Fatalf("unexpected deliveries response: err=%v body=%s", err, string(delivBody))
	}

	// 7. GET /api/v1/diagnostics reports alerts_sent=1, alerts_failed=1, alerts_dropped=0.
	st, diagBody := doAPI(http.MethodGet, "/api/v1/diagnostics", opTokA, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/v1/diagnostics got %d: %s", st, string(diagBody))
	}
	var diagMap map[string]any
	if err := json.Unmarshal(diagBody, &diagMap); err != nil {
		t.Fatal(err)
	}
	if diagMap["alerts_sent"] != float64(1) || diagMap["alerts_failed"] != float64(1) || diagMap["alerts_dropped"] != float64(0) {
		t.Fatalf("unexpected alert counters in /api/v1/diagnostics: %s", string(diagBody))
	}
}
