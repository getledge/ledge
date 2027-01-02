package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getledge/ledge/internal/storage/sqlite"
	"github.com/getledge/ledge/internal/update"
)

func newUpdateTestApp(t *testing.T, version string, checkFn, applyFn func(context.Context) error) (*sqlite.Store, *httptest.Server, string, string, string) {
	t.Helper()
	store := openTempStore(t)
	dir := t.TempDir()
	cachePath := filepath.Join(dir, update.DefaultCacheFileName)
	statusPath := filepath.Join(dir, update.DefaultStatusFileName)

	readTok := strings.Repeat("a", 64)
	writeTok := strings.Repeat("b", 64)

	ts := httptest.NewUnstartedServer(nil)
	origin := "http://" + ts.Listener.Addr().String()
	srv, err := NewWithConfig(store, Config{
		Origin:           origin,
		ReadToken:        readTok,
		WriteToken:       writeTok,
		Version:          version,
		Commit:           "1234567890ab",
		BuildTime:        "2027-01-02T00:00:00Z",
		UpdateCachePath:  cachePath,
		UpdateStatusPath: statusPath,
		UpdateCheckFunc:  checkFn,
		UpdateApplyFunc:  applyFn,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	ts.Config.Handler = srv
	ts.Start()
	t.Cleanup(ts.Close)
	return store, ts, readTok, cachePath, statusPath
}

func TestTopbarShowsReleaseVersionAcrossPages(t *testing.T) {
	_, ts, readTok, _, _ := newUpdateTestApp(t, "v0.11.0", nil, nil)
	origin := "http://" + ts.Listener.Addr().String()
	client, _ := login(t, ts, readTok)

	for _, path := range []string{"/investigate", "/errors", "/alerts", "/admin/sources", "/admin/updates"} {
		resp, err := client.Get(origin + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d want 200", path, resp.StatusCode)
		}
		html := string(b)
		if !strings.Contains(html, `<span class="brand-version" title="Ledge v0.11.0">v0.11.0</span>`) {
			t.Fatalf("GET %s missing brand-version badge", path)
		}
	}
}

func TestAdminUpdatesCheckApplyModeAndStatus(t *testing.T) {
	var cachePath string
	checkCalled := 0
	applyCalled := 0
	checkErr := error(nil)

	checkFn := func(context.Context) error {
		checkCalled++
		if checkErr != nil {
			return checkErr
		}
		return update.WriteCache(cachePath, update.Cache{
			Available: true,
			Version:   "v0.12.0",
			Asset:     "ledge-v0.12.0-linux-amd64",
			SHA256:    strings.Repeat("f", 64),
			Notes:     "https://github.com/getledge/ledge/releases/tag/v0.12.0",
			CheckedAt: "2027-01-02T03:00:00Z",
		})
	}
	applyFn := func(context.Context) error {
		applyCalled++
		return nil
	}

	_, ts, readTok, cp, statusPath := newUpdateTestApp(t, "v0.11.0", checkFn, applyFn)
	cachePath = cp
	origin := "http://" + ts.Listener.Addr().String()
	client, csrf := login(t, ts, readTok)

	// 1. Initial GET shows v0.11.0, Check now button, and no Update now button yet.
	resp, err := client.Get(origin + "/admin/updates")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /admin/updates: %d", resp.StatusCode)
	}
	html := string(body)
	if !strings.Contains(html, "v0.11.0") || !strings.Contains(html, "1234567") || !strings.Contains(html, "Check now") {
		t.Fatalf("missing version/commit/check button in /admin/updates")
	}
	if strings.Contains(html, `id="btn-update-apply"`) {
		t.Fatalf("should not show Update now button before an update is discovered")
	}

	// 2. Check now failure returns 502 with safe error banner.
	checkErr = errors.New("network timeout")
	code, _, errBody := postForm(t, client, origin, "/admin/updates/check", url.Values{"csrf": {csrf}}, false)
	if code != http.StatusBadGateway || !strings.Contains(string(errBody), "Update check did not finish") {
		t.Fatalf("failed check: status=%d body=%s", code, string(errBody))
	}

	// 3. Successful Check now discovers v0.12.0 and exposes Update now + release notes link + nav badge.
	checkErr = nil
	code, _, okBody := postForm(t, client, origin, "/admin/updates/check", url.Values{"csrf": {csrf}}, false)
	if code != http.StatusOK {
		t.Fatalf("POST /admin/updates/check: status=%d", code)
	}
	okHTML := string(okBody)
	for _, want := range []string{
		"Ledge v0.12.0 is ready.",
		"https://github.com/getledge/ledge/releases/tag/v0.12.0",
		`id="btn-update-apply"`,
		"nav-update-dot",
	} {
		if !strings.Contains(okHTML, want) {
			t.Fatalf("POST /admin/updates/check response missing %q", want)
		}
	}
	if checkCalled != 2 {
		t.Fatalf("checkCalled=%d want 2", checkCalled)
	}

	// 4. GET /admin/updates/status returns JSON with ready=true and rejects query strings.
	stResp, err := client.Get(origin + "/admin/updates/status")
	if err != nil {
		t.Fatal(err)
	}
	var stPayload struct {
		Version  string `json:"version"`
		Updating bool   `json:"updating"`
		Ready    bool   `json:"ready"`
		Offer    string `json:"offer"`
	}
	if err := json.NewDecoder(stResp.Body).Decode(&stPayload); err != nil {
		t.Fatal(err)
	}
	stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK || stPayload.Version != "v0.11.0" || !stPayload.Ready || stPayload.Offer != "v0.12.0" {
		t.Fatalf("unexpected status JSON: %+v", stPayload)
	}

	// 5. POST /admin/updates/apply triggers updater and renders data-update-wait card.
	code, _, applyBody := postForm(t, client, origin, "/admin/updates/apply", url.Values{"csrf": {csrf}}, false)
	if code != http.StatusOK || applyCalled != 1 {
		t.Fatalf("POST /admin/updates/apply: status=%d applyCalled=%d", code, applyCalled)
	}
	if !strings.Contains(string(applyBody), `data-update-wait="true"`) || !strings.Contains(string(applyBody), `data-from-version="v0.11.0"`) {
		t.Fatalf("apply response missing wait card")
	}

	// 6. Status file written by root helper surfaces on /admin/updates.
	if err := update.WriteStatus(statusPath, update.ApplyStatus{
		State:         "rolled_back",
		FromVersion:   "v0.11.0",
		TargetVersion: "v0.12.0",
		BackupName:    "pre-upgrade-20270102",
		Message:       "Update to v0.12.0 failed health check and was rolled back to v0.11.0.",
		UpdatedAt:     "2027-01-02T03:05:00Z",
	}, -1, -1); err != nil {
		t.Fatal(err)
	}
	resp, _ = client.Get(origin + "/admin/updates")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "rolled_back") || !strings.Contains(string(body), "pre-upgrade-20270102") {
		t.Fatalf("expected rollback status and backup name on /admin/updates")
	}

	// 7. POST /admin/updates/mode saves policy and off hides Update now/Check now.
	code, _, modeBody := postForm(t, client, origin, "/admin/updates/mode", url.Values{
		"csrf": {csrf},
		"mode": {"off"},
	}, false)
	if code != http.StatusOK || !strings.Contains(string(modeBody), "Update policy saved.") {
		t.Fatalf("save mode off: status=%d", code)
	}
	if strings.Contains(string(modeBody), `id="btn-update-check"`) || strings.Contains(string(modeBody), `id="btn-update-apply"`) {
		t.Fatalf("mode=off must hide Check now and Update now buttons")
	}

	// 8. Check now and Apply must be rejected when mode is off.
	code, _, _ = postForm(t, client, origin, "/admin/updates/check", url.Values{"csrf": {csrf}}, false)
	if code != http.StatusBadRequest {
		t.Fatalf("check while off: status=%d want 400", code)
	}
	code, _, _ = postForm(t, client, origin, "/admin/updates/apply", url.Values{"csrf": {csrf}}, false)
	if code != http.StatusBadRequest {
		t.Fatalf("apply while off: status=%d want 400", code)
	}

	// 9. Invalid mode rejected with 400.
	code, _, _ = postForm(t, client, origin, "/admin/updates/mode", url.Values{
		"csrf": {csrf},
		"mode": {"bogus"},
	}, false)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid mode: status=%d want 400", code)
	}
}

func TestAdminUpdatesDevBuildRefusesCheckAndApply(t *testing.T) {
	_, ts, readTok, _, _ := newUpdateTestApp(t, "dev", func(context.Context) error { return nil }, func(context.Context) error { return nil })
	origin := "http://" + ts.Listener.Addr().String()
	client, csrf := login(t, ts, readTok)

	resp, err := client.Get(origin + "/admin/updates")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Development build") || strings.Contains(string(body), `id="btn-update-check"`) || strings.Contains(string(body), `id="btn-update-apply"`) {
		t.Fatalf("dev build should show development notice and hide Check/Update buttons")
	}

	code, _, _ := postForm(t, client, origin, "/admin/updates/check", url.Values{"csrf": {csrf}}, false)
	if code != http.StatusBadRequest {
		t.Fatalf("dev check: status=%d want 400", code)
	}
	code, _, _ = postForm(t, client, origin, "/admin/updates/apply", url.Values{"csrf": {csrf}}, false)
	if code != http.StatusBadRequest {
		t.Fatalf("dev apply: status=%d want 400", code)
	}
}

func TestLoginHidesVersionAndUpdatesRoutesEnforceSecurity(t *testing.T) {
	_, ts, readTok, _, _ := newUpdateTestApp(t, "v0.11.0", func(context.Context) error { return nil }, nil)
	origin := "http://" + ts.Listener.Addr().String()

	// Unauthenticated /login must not expose the release version string or brand-version pill.
	loginResp, err := ts.Client().Get(origin + "/login")
	if err != nil {
		t.Fatal(err)
	}
	loginBody, _ := io.ReadAll(loginResp.Body)
	loginResp.Body.Close()
	if strings.Contains(string(loginBody), "v0.11.0") || strings.Contains(string(loginBody), "brand-version") {
		t.Fatalf("/login must not leak server version")
	}

	client, csrf := login(t, ts, readTok)

	// Query string on /admin/updates/status must be rejected with 400.
	qResp, err := client.Get(origin + "/admin/updates/status?from=v0.11.0")
	if err != nil {
		t.Fatal(err)
	}
	qResp.Body.Close()
	if qResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("query string on /admin/updates/status: status=%d want 400", qResp.StatusCode)
	}

	// Bad Origin, missing CSRF, and non-form Content-Type must be rejected on POST /admin/updates/*.
	for _, path := range []string{"/admin/updates/mode", "/admin/updates/check", "/admin/updates/apply"} {
		// Bad Origin -> 403
		req, _ := http.NewRequest(http.MethodPost, origin+path, strings.NewReader("csrf="+csrf+"&mode=prompt"))
		req.Header.Set("Origin", "https://evil.example")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("POST %s bad Origin: status=%d want 403", path, resp.StatusCode)
		}

		// Bad Content-Type -> 415
		req2, _ := http.NewRequest(http.MethodPost, origin+path, strings.NewReader(`{}`))
		req2.Header.Set("Origin", origin)
		req2.Header.Set("Content-Type", "application/json")
		resp2, err := client.Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("POST %s bad Content-Type: status=%d want 415", path, resp2.StatusCode)
		}

		// Bad CSRF -> 403
		code, _, _ := postForm(t, client, origin, path, url.Values{"csrf": {"wrong"}, "mode": {"prompt"}}, false)
		if code != http.StatusForbidden {
			t.Fatalf("POST %s bad CSRF: status=%d want 403", path, code)
		}
	}
}
