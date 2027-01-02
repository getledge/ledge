package server

import (
	"context"
	"encoding/base32"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/storage/sqlite"
)

func TestOwnerAuthTOTPFallbackOnIPOrigin(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	now := time.Date(2027, 1, 2, 15, 0, 0, 0, time.UTC)
	store.SetAuthClock(func() time.Time { return now })

	origin := "https://203.0.113.10"
	srv, err := NewWithConfig(store, Config{
		Origin:        origin,
		TrustTLSProxy: true,
		OwnerAuth:     true,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	if srv.wa != nil {
		t.Fatal("expected WebAuthn to be nil for IP literal origin")
	}

	// 1. Login page indicates authenticator code (TOTP) mode.
	getLogin := httptest.NewRequest(http.MethodGet, origin+"/login", nil)
	getLogin.Host = "203.0.113.10"
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, getLogin)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /login = %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "authenticator") {
		t.Fatalf("expected authenticator copy on IP origin login page")
	}

	// 2. Mint setup link and complete step 1 (password).
	setupTok, err := store.EnsureOwnerAndCreateSetupLink(context.Background(), "owner_ip", "ws_prod", false)
	if err != nil {
		t.Fatalf("EnsureOwnerAndCreateSetupLink: %v", err)
	}
	pwForm := url.Values{
		"password": {"synthetic-owner-pass-2027"},
		"confirm":  {"synthetic-owner-pass-2027"},
	}
	reqSetup := httptest.NewRequest(http.MethodPost, origin+"/setup/"+setupTok, strings.NewReader(pwForm.Encode()))
	reqSetup.Host = "203.0.113.10"
	reqSetup.Header.Set("Origin", origin)
	reqSetup.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, reqSetup)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/setup/totp" {
		t.Fatalf("POST /setup/<tok> = %d loc=%q, want 303 /setup/totp", rr.Code, rr.Header().Get("Location"))
	}
	stagedCookie := findCookie(rr.Result().Cookies(), hostSessionCookie)
	if stagedCookie == nil {
		t.Fatal("missing staged session cookie")
	}

	// 3. Staged session cannot access /investigate before TOTP enrollment.
	reqInvBlocked := httptest.NewRequest(http.MethodGet, origin+"/investigate", nil)
	reqInvBlocked.Host = "203.0.113.10"
	reqInvBlocked.AddCookie(stagedCookie)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, reqInvBlocked)
	if rr.Code != http.StatusUnauthorized && rr.Code != http.StatusSeeOther {
		t.Fatalf("staged session should be denied on /investigate, got %d loc=%q", rr.Code, rr.Header().Get("Location"))
	}

	// 4. GET /setup/totp renders Base32 secret, otpauth URI, and CSRF token.
	reqTOTPGet := httptest.NewRequest(http.MethodGet, origin+"/setup/totp", nil)
	reqTOTPGet.Host = "203.0.113.10"
	reqTOTPGet.AddCookie(stagedCookie)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, reqTOTPGet)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /setup/totp = %d", rr.Code)
	}
	body := rr.Body.String()
	csrf := extractHiddenCSRF(t, body)
	secretB32 := extractTOTPSecret(t, body)
	secretRaw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretB32)
	if err != nil {
		t.Fatalf("decode base32 secret %q: %v", secretB32, err)
	}

	// 5. Reject wrong CSRF on POST /setup/totp.
	code0, _ := sqlite.TOTPCodeAt(secretRaw, now.Unix()/30)
	badCSRF := url.Values{"csrf": {"bad"}, "code": {code0}}
	reqBadCSRF := httptest.NewRequest(http.MethodPost, origin+"/setup/totp", strings.NewReader(badCSRF.Encode()))
	reqBadCSRF.Host = "203.0.113.10"
	reqBadCSRF.Header.Set("Origin", origin)
	reqBadCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBadCSRF.AddCookie(stagedCookie)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, reqBadCSRF)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad CSRF, got %d", rr.Code)
	}

	// 6. Confirm TOTP with valid 6-digit code -> promotes to full session.
	okForm := url.Values{"csrf": {csrf}, "code": {code0}}
	reqConfirm := httptest.NewRequest(http.MethodPost, origin+"/setup/totp", strings.NewReader(okForm.Encode()))
	reqConfirm.Host = "203.0.113.10"
	reqConfirm.Header.Set("Origin", origin)
	reqConfirm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqConfirm.AddCookie(stagedCookie)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, reqConfirm)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/investigate" {
		t.Fatalf("POST /setup/totp = %d loc=%q", rr.Code, rr.Header().Get("Location"))
	}
	fullCookie := findCookie(rr.Result().Cookies(), hostSessionCookie)
	if fullCookie == nil || fullCookie.Value == stagedCookie.Value {
		t.Fatal("expected rotated full session cookie")
	}

	// 6b. A concurrent duplicate POST /setup/totp that passes readStagedOwnerSession
	// right after confirmation must NOT clobber or unconfirm the enrolled TOTP secret.
	raceTok, err := srv.createStagedOwnerSession(context.Background(), "ws_prod", "owner_ip", sqlite.SessionStageTOTPEnroll, stagedEnrollTTL)
	if err != nil {
		t.Fatalf("createStagedOwnerSession: %v", err)
	}
	raceCookie := &http.Cookie{Name: hostSessionCookie, Value: raceTok}
	raceSess, err := store.GetStagedSession(context.Background(), sha256Hex(raceTok), sqlite.SessionStageTOTPEnroll)
	if err != nil {
		t.Fatalf("GetStagedSession: %v", err)
	}
	raceForm := url.Values{"csrf": {raceSess.CSRF}, "code": {code0}}
	reqDup := httptest.NewRequest(http.MethodPost, origin+"/setup/totp", strings.NewReader(raceForm.Encode()))
	reqDup.Host = "203.0.113.10"
	reqDup.Header.Set("Origin", origin)
	reqDup.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDup.AddCookie(raceCookie)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, reqDup)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/login" {
		t.Fatalf("duplicate POST /setup/totp = %d loc=%q, want 303 /login", rr.Code, rr.Header().Get("Location"))
	}
	if has, err := store.HasConfirmedOwnerTOTP(context.Background(), "owner_ip"); err != nil || !has {
		t.Fatalf("expected TOTP to remain confirmed after duplicate POST, got has=%v err=%v", has, err)
	}
	if _, err := store.GetPendingOwnerTOTP(context.Background(), "owner_ip"); err != sqlite.ErrNotFound {
		t.Fatalf("expected GetPendingOwnerTOTP to return ErrNotFound once confirmed, got %v", err)
	}

	// 7. Full session accesses /security and shows TOTP 2FA status.
	reqSec := httptest.NewRequest(http.MethodGet, origin+"/security", nil)
	reqSec.Host = "203.0.113.10"
	reqSec.AddCookie(fullCookie)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, reqSec)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /security = %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "2FA Authenticator Enforced") {
		t.Fatal("expected TOTP enforced badge on /security")
	}

	// 8. Sign in again with password -> redirects to /login/totp -> replay of code0 rejected, code1 succeeds.
	loginForm := url.Values{
		"username": {"owner_ip"},
		"password": {"synthetic-owner-pass-2027"},
	}
	reqLogin := httptest.NewRequest(http.MethodPost, origin+"/login", strings.NewReader(loginForm.Encode()))
	reqLogin.Host = "203.0.113.10"
	reqLogin.Header.Set("Origin", origin)
	reqLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, reqLogin)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/login/totp" {
		t.Fatalf("POST /login = %d loc=%q, want 303 /login/totp", rr.Code, rr.Header().Get("Location"))
	}
	loginStaged := findCookie(rr.Result().Cookies(), hostSessionCookie)
	if loginStaged == nil {
		t.Fatal("missing staged login cookie")
	}

	reqTLoginGet := httptest.NewRequest(http.MethodGet, origin+"/login/totp", nil)
	reqTLoginGet.Host = "203.0.113.10"
	reqTLoginGet.AddCookie(loginStaged)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, reqTLoginGet)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /login/totp = %d", rr.Code)
	}
	loginCSRF := extractHiddenCSRF(t, rr.Body.String())

	// Replay code0 must fail (401).
	replayForm := url.Values{"csrf": {loginCSRF}, "code": {code0}}
	reqReplay := httptest.NewRequest(http.MethodPost, origin+"/login/totp", strings.NewReader(replayForm.Encode()))
	reqReplay.Host = "203.0.113.10"
	reqReplay.Header.Set("Origin", origin)
	reqReplay.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqReplay.AddCookie(loginStaged)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, reqReplay)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for replayed TOTP code, got %d", rr.Code)
	}

	// Advance clock by 30s -> code1 succeeds and issues full session.
	now = now.Add(30 * time.Second)
	code1, _ := sqlite.TOTPCodeAt(secretRaw, now.Unix()/30)
	okLoginForm := url.Values{"csrf": {loginCSRF}, "code": {code1}}
	reqVerify := httptest.NewRequest(http.MethodPost, origin+"/login/totp", strings.NewReader(okLoginForm.Encode()))
	reqVerify.Host = "203.0.113.10"
	reqVerify.Header.Set("Origin", origin)
	reqVerify.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqVerify.AddCookie(loginStaged)
	rr = httptest.NewRecorder()
	srv.ServeHTTP(rr, reqVerify)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/investigate" {
		t.Fatalf("POST /login/totp valid = %d loc=%q", rr.Code, rr.Header().Get("Location"))
	}
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name && c.MaxAge >= 0 {
			return c
		}
	}
	return nil
}

func extractHiddenCSRF(t *testing.T, body string) string {
	t.Helper()
	re := regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`)
	m := re.FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("could not find csrf token in response")
	}
	return m[1]
}

func extractTOTPSecret(t *testing.T, body string) string {
	t.Helper()
	re := regexp.MustCompile(`class="totp-secret">([A-Z2-7 ]+)</code>`)
	m := re.FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("could not find totp secret in response")
	}
	return strings.ReplaceAll(m[1], " ", "")
}
