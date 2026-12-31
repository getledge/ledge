package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/storage/sqlite"
)

func noRedirectClient(t *testing.T, base *http.Client) *http.Client {
	t.Helper()
	var jar http.CookieJar
	if base != nil && base.Jar != nil {
		jar = base.Jar
	} else {
		jar, _ = cookiejar.New(nil)
	}
	c := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if base != nil && base.Transport != nil {
		c.Transport = base.Transport
	}
	return c
}

func TestSessionTimeoutBrowserRedirectsAndNotice(t *testing.T) {
	store, ts, readTok, _, _ := newTestApp(t)
	origin := "http://" + ts.Listener.Addr().String()
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	client, csrf := login(t, ts, readTok)
	noRedir := noRedirectClient(t, client)

	// Sanity check: active session loads /investigate with 200.
	reqOK, _ := http.NewRequest(http.MethodGet, origin+"/investigate", nil)
	reqOK.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	respOK, err := noRedir.Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("active session GET /investigate = %d want 200", respOK.StatusCode)
	}

	// Expire the 15-minute session.
	store.SetAuthClock(func() time.Time { return now.Add(sessionTTL + time.Minute) })

	// 1. Browser refresh (GET with Accept: text/html) on all UI HTML pages redirects 303 -> /login
	//    and sets the one-shot session_expired notice cookie.
	uiGetPaths := []string{
		"/investigate",
		"/errors",
		"/errors/open",
		"/errors/resolved",
		"/errors/ignored",
		"/errors/all",
		"/alerts",
		"/admin/sources",
		"/security",
	}
	for _, path := range uiGetPaths {
		req, _ := http.NewRequest(http.MethodGet, origin+path, nil)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		resp, err := noRedir.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Fatalf("browser GET %s after timeout: status=%d location=%q want 303 /login", path, resp.StatusCode, resp.Header.Get("Location"))
		}
		var noticeCk *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == noticeCookie {
				noticeCk = c
			}
		}
		if noticeCk == nil || noticeCk.Value != noticeSessionExpired || !noticeCk.HttpOnly || noticeCk.SameSite != http.SameSiteStrictMode {
			t.Fatalf("browser GET %s missing/bad notice cookie: %+v", path, noticeCk)
		}
	}

	// Following the redirect to /login renders the friendly notice once, then clears the cookie.
	loginReq1, _ := http.NewRequest(http.MethodGet, origin+"/login", nil)
	loginReq1.Header.Set("Accept", "text/html")
	loginResp1, err := noRedir.Do(loginReq1)
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(loginResp1.Body)
	loginResp1.Body.Close()
	if loginResp1.StatusCode != http.StatusOK {
		t.Fatalf("GET /login = %d", loginResp1.StatusCode)
	}
	if !strings.Contains(string(body1), "Your session expired. Please sign in again.") {
		t.Fatalf("expected session expired notice on /login, got:\n%s", body1)
	}
	// Second load of /login must NOT repeat the notice.
	loginReq2, _ := http.NewRequest(http.MethodGet, origin+"/login", nil)
	loginReq2.Header.Set("Accept", "text/html")
	loginResp2, err := noRedir.Do(loginReq2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(loginResp2.Body)
	loginResp2.Body.Close()
	if strings.Contains(string(body2), "Your session expired.") {
		t.Fatalf("second GET /login repeated cleared notice:\n%s", body2)
	}

	// 2. Native HTML form POST (Accept: text/html, no HX-Request) redirects 303 -> /login.
	for _, path := range []string{"/investigate/search", "/errors/list", "/alerts/create", "/admin/sources", "/security/passkeys/remove"} {
		formBody := url.Values{"csrf": {csrf}}.Encode()
		req, _ := http.NewRequest(http.MethodPost, origin+path, strings.NewReader(formBody))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		resp, err := noRedir.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Fatalf("native POST %s after timeout: status=%d location=%q want 303 /login", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// 3. Native POST /logout after session timeout redirects cleanly WITHOUT setting session_expired notice.
	logoutReq, _ := http.NewRequest(http.MethodPost, origin+"/logout", strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
	logoutReq.Header.Set("Origin", origin)
	logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutReq.Header.Set("Accept", "text/html")
	logoutResp, err := noRedir.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusSeeOther || logoutResp.Header.Get("Location") != "/login" {
		t.Fatalf("POST /logout after timeout: status=%d location=%q", logoutResp.StatusCode, logoutResp.Header.Get("Location"))
	}
	for _, c := range logoutResp.Cookies() {
		if c.Name == noticeCookie && c.Value != "" {
			t.Fatalf("POST /logout should not set session_expired notice cookie, got %+v", c)
		}
	}

	// 4. HTMX requests (HX-Request: true) across Investigate, Live, Errors, and Alerts
	//    return 401 with HX-Redirect: /login and the notice cookie.
	hxPaths := []string{
		"/investigate/search",
		"/investigate/detail",
		"/investigate/context",
		"/investigate/live",
		"/errors/list",
		"/errors/detail",
		"/errors/status",
		"/alerts/create",
		"/alerts/toggle",
		"/alerts/delete",
		"/alerts/test",
	}
	for _, path := range hxPaths {
		req, _ := http.NewRequest(http.MethodPost, origin+path, strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		resp, err := noRedir.Do(req)
		if err != nil {
			t.Fatalf("HX POST %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("HX-Redirect") != "/login" {
			t.Fatalf("HX POST %s after timeout: status=%d HX-Redirect=%q want 401 /login", path, resp.StatusCode, resp.Header.Get("HX-Redirect"))
		}
		var sawNotice bool
		for _, c := range resp.Cookies() {
			if c.Name == noticeCookie && c.Value == noticeSessionExpired {
				sawNotice = true
			}
		}
		if !sawNotice {
			t.Fatalf("HX POST %s missing session_expired notice cookie", path)
		}
	}

	// 5. Non-HTML / JSON / programmatic requests and /admin/diagnostics stay 401 JSON without redirect.
	for _, tc := range []struct {
		name   string
		path   string
		accept string
		hx     bool
	}{
		{"no accept", "/investigate", "", false},
		{"wildcard accept", "/investigate", "*/*", false},
		{"json accept", "/investigate", "application/json", false},
		{"zero q html", "/investigate", "text/html;q=0", false},
		{"json preferred over html", "/investigate", "application/json, text/html;q=0.5", false},
		{"diagnostics html accept", "/admin/diagnostics", "text/html,application/xhtml+xml,*/*;q=0.8", false},
		{"diagnostics hx", "/admin/diagnostics", "*/*", true},
	} {
		req, _ := http.NewRequest(http.MethodGet, origin+tc.path, nil)
		if tc.accept != "" {
			req.Header.Set("Accept", tc.accept)
		}
		if tc.hx {
			req.Header.Set("HX-Request", "true")
		}
		resp, err := noRedir.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: status=%d want 401", tc.name, resp.StatusCode)
		}
		if resp.Header.Get("HX-Redirect") != "" || resp.Header.Get("Location") != "" {
			t.Fatalf("%s: unexpected redirect headers Location=%q HX-Redirect=%q", tc.name, resp.Header.Get("Location"), resp.Header.Get("HX-Redirect"))
		}
		if !strings.Contains(string(body), `"unauthenticated"`) {
			t.Fatalf("%s: expected JSON error, got %s", tc.name, body)
		}
	}

	// 6. Tampered notice cookie on /login is never reflected and is cleared.
	tamperReq, _ := http.NewRequest(http.MethodGet, origin+"/login", nil)
	tamperReq.AddCookie(&http.Cookie{Name: noticeCookie, Value: "<script>alert(1)</script>"})
	tamperResp, err := noRedirectClient(t, nil).Do(tamperReq)
	if err != nil {
		t.Fatal(err)
	}
	tamperBody, _ := io.ReadAll(tamperResp.Body)
	tamperResp.Body.Close()
	if strings.Contains(string(tamperBody), "<script>alert(1)</script>") || strings.Contains(string(tamperBody), "login-notice") {
		t.Fatalf("tampered notice cookie must not render notice: %s", tamperBody)
	}

	// 7. Fresh GET / redirects to /login without setting a session_expired notice cookie.
	rootReq, _ := http.NewRequest(http.MethodGet, origin+"/", nil)
	rootReq.Header.Set("Accept", "text/html")
	rootResp, err := noRedirectClient(t, nil).Do(rootReq)
	if err != nil {
		t.Fatal(err)
	}
	rootResp.Body.Close()
	if rootResp.StatusCode != http.StatusSeeOther || rootResp.Header.Get("Location") != "/login" {
		t.Fatalf("GET / status=%d loc=%q", rootResp.StatusCode, rootResp.Header.Get("Location"))
	}
	for _, c := range rootResp.Cookies() {
		if c.Name == noticeCookie {
			t.Fatalf("GET / must not set notice cookie, got %+v", c)
		}
	}
}

func TestHTTPSNoticeCookieAndPasskeyExpiredRedirect(t *testing.T) {
	store := openTempStore(t)
	now := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	origin := "https://logs.example.invalid"
	srv, err := NewWithConfig(store, Config{
		Origin:    origin,
		TLS:       true,
		OwnerAuth: true,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}

	if _, err := store.EnsureOwnerAndCreateSetupLink(context.Background(), "demo_owner", "ws_demo_a", false); err != nil {
		t.Fatalf("EnsureOwnerAndCreateSetupLink: %v", err)
	}

	// Create an active owner session so we can test fresh vs stale (>10m) vs expired (>12h).
	sessTok, err := srv.createSession(context.Background(), "ws_demo_a", sqlite.RoleOperator, "owner", "demo_owner", false)
	if err != nil {
		t.Fatalf("createSession: %v", err)
	}
	sessCk := &http.Cookie{Name: hostSessionCookie, Value: sessTok}

	// 1. Stale (>10m) but still valid (<12h) session on /passkeys/begin -> 403 (re-sign in, not 401 redirect).
	store.SetAuthClock(func() time.Time { return now.Add(11 * time.Minute) })
	reqStale := httptest.NewRequest(http.MethodPost, origin+"/passkeys/begin", strings.NewReader("csrf=dummy"))
	reqStale.Header.Set("Origin", origin)
	reqStale.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqStale.AddCookie(sessCk)
	rrStale := httptest.NewRecorder()
	srv.ServeHTTP(rrStale, reqStale)
	if rrStale.Code != http.StatusForbidden {
		t.Fatalf("stale owner /passkeys/begin = %d want 403 (%s)", rrStale.Code, rrStale.Body.String())
	}

	// 2. Fully expired (>12h) session on /passkeys/begin -> 401 JSON with redirect:/login and __Host-ledge_notice cookie.
	store.SetAuthClock(func() time.Time { return now.Add(ownerSessionTTL + time.Minute) })
	reqExp := httptest.NewRequest(http.MethodPost, origin+"/passkeys/begin", strings.NewReader("csrf=dummy"))
	reqExp.Header.Set("Origin", origin)
	reqExp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqExp.AddCookie(sessCk)
	rrExp := httptest.NewRecorder()
	srv.ServeHTTP(rrExp, reqExp)
	if rrExp.Code != http.StatusUnauthorized {
		t.Fatalf("expired owner /passkeys/begin = %d want 401 (%s)", rrExp.Code, rrExp.Body.String())
	}
	var payload map[string]string
	if err := json.Unmarshal(rrExp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal passkey expired JSON: %v", err)
	}
	if payload["redirect"] != "/login" {
		t.Fatalf("expired /passkeys/begin redirect=%q want /login", payload["redirect"])
	}
	var hostNotice *http.Cookie
	for _, c := range rrExp.Result().Cookies() {
		if c.Name == hostNoticeCookie {
			hostNotice = c
		}
	}
	if hostNotice == nil || !hostNotice.Secure || !hostNotice.HttpOnly || hostNotice.Path != "/" || hostNotice.Domain != "" || hostNotice.Value != noticeSessionExpired {
		t.Fatalf("invalid __Host-ledge_notice cookie: %+v", hostNotice)
	}

	// 3. Browser GET /security after timeout -> 303 -> /login with __Host-ledge_notice cookie.
	reqSec := httptest.NewRequest(http.MethodGet, origin+"/security", nil)
	reqSec.Header.Set("Accept", "text/html")
	reqSec.AddCookie(sessCk)
	rrSec := httptest.NewRecorder()
	srv.ServeHTTP(rrSec, reqSec)
	if rrSec.Code != http.StatusSeeOther || rrSec.Header().Get("Location") != "/login" {
		t.Fatalf("expired GET /security: code=%d loc=%q want 303 /login", rrSec.Code, rrSec.Header().Get("Location"))
	}
}
