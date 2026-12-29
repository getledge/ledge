package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scott/ledge/internal/model"
	"github.com/scott/ledge/internal/storage/sqlite"
)

type mockIDP struct {
	srv      *httptest.Server
	rsaKey   *rsa.PrivateKey
	ecKey    *ecdsa.PrivateKey
	mu       sync.Mutex
	codes    map[string]mockAuthCode
	override func(code mockAuthCode) string
	clock    func() time.Time
}

type mockAuthCode struct {
	Sub       string
	Nonce     string
	Challenge string
	Redirect  string
	Alg       string
}

func newMockIDP(t *testing.T) *mockIDP {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockIDP{
		rsaKey: rk,
		ecKey:  ek,
		codes:  map[string]mockAuthCode{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 m.srv.URL,
			"authorization_endpoint": m.srv.URL + "/authorize",
			"token_endpoint":         m.srv.URL + "/token",
			"jwks_uri":               m.srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		eBytes := big.NewInt(int64(m.rsaKey.PublicKey.E)).Bytes()
		xBytes := make([]byte, 32)
		yBytes := make([]byte, 32)
		m.ecKey.PublicKey.X.FillBytes(xBytes)
		m.ecKey.PublicKey.Y.FillBytes(yBytes)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"kid": "rsa1",
					"use": "sig",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(m.rsaKey.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
				{
					"kty": "EC",
					"kid": "ec1",
					"use": "sig",
					"alg": "ES256",
					"crv": "P-256",
					"x":   base64.RawURLEncoding.EncodeToString(xBytes),
					"y":   base64.RawURLEncoding.EncodeToString(yBytes),
				},
			},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		code := r.PostFormValue("code")
		verifier := r.PostFormValue("code_verifier")
		redirect := r.PostFormValue("redirect_uri")
		m.mu.Lock()
		ac, ok := m.codes[code]
		delete(m.codes, code)
		ov := m.override
		m.mu.Unlock()
		if !ok || ac.Redirect != redirect {
			http.Error(w, "invalid grant", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(verifier))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != ac.Challenge {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
		var idToken string
		if ov != nil {
			idToken = ov(ac)
		} else {
			alg := ac.Alg
			if alg == "" {
				alg = "RS256"
			}
			now := time.Now()
			if m.clock != nil {
				now = m.clock()
			}
			idToken = m.signJWT(alg, map[string]any{
				"iss":   m.srv.URL,
				"sub":   ac.Sub,
				"aud":   "demo-client",
				"exp":   now.Add(5 * time.Minute).Unix(),
				"iat":   now.Unix(),
				"nonce": ac.Nonce,
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "unused",
			"token_type":   "Bearer",
			"id_token":     idToken,
		})
	})
	m.srv = httptest.NewTLSServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockIDP) issueCode(sub, nonce, challenge, redirect, alg string) string {
	code := fmt.Sprintf("code-%d", time.Now().UnixNano())
	m.mu.Lock()
	m.codes[code] = mockAuthCode{Sub: sub, Nonce: nonce, Challenge: challenge, Redirect: redirect, Alg: alg}
	m.mu.Unlock()
	return code
}

func (m *mockIDP) signJWT(alg string, claims map[string]any) string {
	kid := "rsa1"
	if alg == "ES256" {
		kid = "ec1"
	}
	hdrJSON, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": kid})
	payJSON, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	digest := sha256.Sum256([]byte(input))
	switch alg {
	case "RS256":
		sig, _ := rsa.SignPKCS1v15(rand.Reader, m.rsaKey, crypto.SHA256, digest[:])
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, m.ecKey, digest[:])
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	default:
		return input + "." + base64.RawURLEncoding.EncodeToString([]byte("forged"))
	}
}

func openTempStore(t *testing.T) *sqlite.Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func TestRemoteModeConfigGuard(t *testing.T) {
	store := openTempStore(t)
	tokA := randHex(t, 32)
	tokB := randHex(t, 32)

	// Non-loopback http must be rejected.
	if _, err := NewWithConfig(store, Config{
		Origin:     "http://logs.example.invalid",
		ReadToken:  tokA,
		WriteToken: tokB,
	}); err == nil {
		t.Fatal("expected rejection for remote http")
	}

	// Non-loopback https without TLS flag must be rejected.
	if _, err := NewWithConfig(store, Config{
		Origin: "https://logs.example.invalid",
		OIDC: &OIDCConfig{
			Issuer:      "https://idp.example.invalid",
			ClientID:    "demo-client",
			RedirectURL: "https://logs.example.invalid/auth/callback",
		},
	}); err == nil {
		t.Fatal("expected rejection for remote without TLS")
	}

	// Non-loopback https+TLS without OIDC must be rejected.
	if _, err := NewWithConfig(store, Config{
		Origin: "https://logs.example.invalid",
		TLS:    true,
	}); err == nil {
		t.Fatal("expected rejection for remote without OIDC")
	}

	// Non-loopback https+TLS+OIDC with synthetic tokens must be rejected.
	if _, err := NewWithConfig(store, Config{
		Origin:     "https://logs.example.invalid",
		TLS:        true,
		ReadToken:  tokA,
		WriteToken: tokB,
		OIDC: &OIDCConfig{
			Issuer:      "https://idp.example.invalid",
			ClientID:    "demo-client",
			RedirectURL: "https://logs.example.invalid/auth/callback",
		},
	}); err == nil {
		t.Fatal("expected rejection for remote with synthetic tokens")
	}

	// Valid remote TLS + OIDC succeeds.
	srv, err := NewWithConfig(store, Config{
		Origin: "https://logs.example.invalid",
		TLS:    true,
		OIDC: &OIDCConfig{
			Issuer:      "https://idp.example.invalid",
			ClientID:    "demo-client",
			RedirectURL: "https://logs.example.invalid/auth/callback",
		},
	})
	if err != nil {
		t.Fatalf("valid remote config failed: %v", err)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://logs.example.invalid/health", nil)
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || rr.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("remote health %d hsts=%q", rr.Code, rr.Header().Get("Strict-Transport-Security"))
	}
}

func startOIDCServer(t *testing.T, store *sqlite.Store, idp *mockIDP, ratePerSec float64, burst int) (*httptest.Server, string) {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("unstarted")
	}))
	origin := "https://" + ts.Listener.Addr().String()
	srv, err := NewWithConfig(store, Config{
		Origin: origin,
		TLS:    true,
		OIDC: &OIDCConfig{
			Issuer:      idp.srv.URL,
			ClientID:    "demo-client",
			RedirectURL: origin + "/auth/callback",
			HTTPClient:  idp.srv.Client(),
		},
		RateLimitPerSec: ratePerSec,
		RateBurst:       burst,
	})
	if err != nil {
		t.Fatalf("new oidc server: %v", err)
	}
	ts.Config.Handler = srv
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts, origin
}

func oidcSignIn(t *testing.T, ts *httptest.Server, origin string, idp *mockIDP, sub, alg string) (*http.Client, string, int) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Transport: ts.Client().Transport,
		Jar:       jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(origin + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("auth/login status %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Fatalf("missing PKCE S256 params: %v", q)
	}
	code := idp.issueCode(sub, q.Get("nonce"), q.Get("code_challenge"), q.Get("redirect_uri"), alg)
	cbURL := origin + "/auth/callback?code=" + url.QueryEscape(code) + "&state=" + url.QueryEscape(q.Get("state"))
	cbResp, err := client.Get(cbURL)
	if err != nil {
		t.Fatal(err)
	}
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusSeeOther {
		return client, "", cbResp.StatusCode
	}
	invResp, err := client.Get(origin + "/investigate")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(invResp.Body)
	invResp.Body.Close()
	if invResp.StatusCode != http.StatusOK {
		t.Fatalf("investigate after oidc: %d", invResp.StatusCode)
	}
	re := regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`)
	m := re.FindSubmatch(body)
	if m == nil {
		t.Fatal("csrf missing after oidc")
	}
	return client, string(m[1]), http.StatusOK
}

func TestOIDCAndAbuseCases(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)
	ts, origin := startOIDCServer(t, store, idp, 50, 100)

	ctx := context.Background()
	if err := store.UpsertMembership(ctx, sqlite.Membership{
		Issuer: idp.srv.URL, Subject: "sub_op_a", WorkspaceID: "ws_demo_a", Role: sqlite.RoleOperator, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertMembership(ctx, sqlite.Membership{
		Issuer: idp.srv.URL, Subject: "sub_reader_a", WorkspaceID: "ws_demo_a", Role: sqlite.RoleReader, Active: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Positive RS256 and ES256 logins.
	opClient, opCSRF, status := oidcSignIn(t, ts, origin, idp, "sub_op_a", "RS256")
	if status != http.StatusOK || opCSRF == "" {
		t.Fatalf("RS256 login failed: %d", status)
	}
	_, _, statusES := oidcSignIn(t, ts, origin, idp, "sub_reader_a", "ES256")
	if statusES != http.StatusOK {
		t.Fatalf("ES256 login failed: %d", statusES)
	}

	// Unlisted OIDC subject must get 403 Forbidden (explicit allowlist).
	_, _, unlistedStatus := oidcSignIn(t, ts, origin, idp, "sub_stranger", "RS256")
	if unlistedStatus != http.StatusForbidden {
		t.Fatalf("unlisted user: got %d want 403", unlistedStatus)
	}

	// Abuse cases: alg=none, wrong issuer, wrong audience, wrong nonce, expired exp.
	abuseCases := []struct {
		name  string
		token func(ac mockAuthCode) string
	}{
		{"alg_none", func(ac mockAuthCode) string {
			return idp.signJWT("none", map[string]any{
				"iss": idp.srv.URL, "sub": ac.Sub, "aud": "demo-client",
				"exp": time.Now().Add(5 * time.Minute).Unix(), "nonce": ac.Nonce,
			})
		}},
		{"alg_hs256", func(ac mockAuthCode) string {
			return idp.signJWT("HS256", map[string]any{
				"iss": idp.srv.URL, "sub": ac.Sub, "aud": "demo-client",
				"exp": time.Now().Add(5 * time.Minute).Unix(), "nonce": ac.Nonce,
			})
		}},
		{"wrong_issuer", func(ac mockAuthCode) string {
			return idp.signJWT("RS256", map[string]any{
				"iss": "https://evil-idp.example.invalid", "sub": ac.Sub, "aud": "demo-client",
				"exp": time.Now().Add(5 * time.Minute).Unix(), "nonce": ac.Nonce,
			})
		}},
		{"wrong_audience", func(ac mockAuthCode) string {
			return idp.signJWT("RS256", map[string]any{
				"iss": idp.srv.URL, "sub": ac.Sub, "aud": "other-client",
				"exp": time.Now().Add(5 * time.Minute).Unix(), "nonce": ac.Nonce,
			})
		}},
		{"multi_aud_missing_azp", func(ac mockAuthCode) string {
			return idp.signJWT("RS256", map[string]any{
				"iss": idp.srv.URL, "sub": ac.Sub, "aud": []string{"demo-client", "second-client"},
				"exp": time.Now().Add(5 * time.Minute).Unix(), "nonce": ac.Nonce,
			})
		}},
		{"wrong_nonce", func(ac mockAuthCode) string {
			return idp.signJWT("RS256", map[string]any{
				"iss": idp.srv.URL, "sub": ac.Sub, "aud": "demo-client",
				"exp": time.Now().Add(5 * time.Minute).Unix(), "nonce": "wrong-nonce",
			})
		}},
		{"expired_exp", func(ac mockAuthCode) string {
			return idp.signJWT("RS256", map[string]any{
				"iss": idp.srv.URL, "sub": ac.Sub, "aud": "demo-client",
				"exp": time.Now().Add(-time.Minute).Unix(), "nonce": ac.Nonce,
			})
		}},
	}
	for _, tc := range abuseCases {
		t.Run(tc.name, func(t *testing.T) {
			idp.mu.Lock()
			idp.override = tc.token
			idp.mu.Unlock()
			t.Cleanup(func() {
				idp.mu.Lock()
				idp.override = nil
				idp.mu.Unlock()
			})
			_, _, st := oidcSignIn(t, ts, origin, idp, "sub_op_a", "RS256")
			if st != http.StatusUnauthorized {
				t.Fatalf("%s: got %d want 401", tc.name, st)
			}
		})
	}

	// State replay / missing cookie rejected.
	jar, _ := cookiejar.New(nil)
	noCookieClient := &http.Client{Transport: ts.Client().Transport, Jar: jar}
	resp, err := noCookieClient.Get(origin + "/auth/callback?code=abc&state=" + strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing state cookie: got %d want 401", resp.StatusCode)
	}

	// Logout revokes session immediately.
	code, _, _ := postForm(t, opClient, origin, "/logout", url.Values{"csrf": {opCSRF}}, false)
	if code != http.StatusSeeOther {
		t.Fatalf("logout status %d", code)
	}
	afterLogout, err := opClient.Get(origin + "/investigate")
	if err != nil {
		t.Fatal(err)
	}
	afterLogout.Body.Close()
	if afterLogout.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after logout: got %d want 401", afterLogout.StatusCode)
	}
}

func TestTwoWorkspaceHTTPMatrixAndSourceLifecycle(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)
	// Tight rate limit (burst=2, rate=0.1/s) to test 429 deterministically.
	ts, origin := startOIDCServer(t, store, idp, 0.1, 2)
	ctx := context.Background()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })
	idp.clock = store.AuthNow

	members := []sqlite.Membership{
		{Issuer: idp.srv.URL, Subject: "op_a", WorkspaceID: "ws_demo_a", Role: sqlite.RoleOperator, Active: true},
		{Issuer: idp.srv.URL, Subject: "rd_a", WorkspaceID: "ws_demo_a", Role: sqlite.RoleReader, Active: true},
		{Issuer: idp.srv.URL, Subject: "op_b", WorkspaceID: "ws_demo_b", Role: sqlite.RoleOperator, Active: true},
		{Issuer: idp.srv.URL, Subject: "rd_b", WorkspaceID: "ws_demo_b", Role: sqlite.RoleReader, Active: true},
	}
	for _, m := range members {
		if err := store.UpsertMembership(ctx, m); err != nil {
			t.Fatal(err)
		}
	}

	opA, csrfOpA, st := oidcSignIn(t, ts, origin, idp, "op_a", "RS256")
	if st != 200 {
		t.Fatalf("op_a login %d", st)
	}
	rdA, csrfRdA, st := oidcSignIn(t, ts, origin, idp, "rd_a", "RS256")
	if st != 200 {
		t.Fatalf("rd_a login %d", st)
	}
	opB, csrfOpB, st := oidcSignIn(t, ts, origin, idp, "op_b", "RS256")
	if st != 200 {
		t.Fatalf("op_b login %d", st)
	}
	rdB, csrfRdB, st := oidcSignIn(t, ts, origin, idp, "rd_b", "RS256")
	if st != 200 {
		t.Fatalf("rd_b login %d", st)
	}

	// Reader cannot access operator endpoints (403); anon gets 401.
	for _, path := range []string{"/admin/sources", "/admin/diagnostics"} {
		resp, err := rdA.Get(origin + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("reader GET %s: got %d want 403", path, resp.StatusCode)
		}
		anonResp, err := ts.Client().Get(origin + path)
		if err != nil {
			t.Fatal(err)
		}
		anonResp.Body.Close()
		if anonResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("anon GET %s: got %d want 401", path, anonResp.StatusCode)
		}
	}

	// Operator A creates source in ws_demo_a and gets one-time plaintext token.
	createVals := url.Values{
		"csrf":        {csrfOpA},
		"action":      {"create_source"},
		"source_id":   {"src_demo_orders"},
		"service":     {"demo-orders"},
		"environment": {"staging"},
		"label":       {"primary"},
	}
	// CSRF failure check on /admin/sources.
	badCSRF := url.Values{"csrf": {"wrong"}, "action": {"create_source"}, "source_id": {"src_x"}, "service": {"s"}, "environment": {"e"}}
	code, _, _ := postForm(t, opA, origin, "/admin/sources", badCSRF, false)
	if code != http.StatusForbidden {
		t.Fatalf("admin bad csrf: got %d want 403", code)
	}

	code, _, body := postForm(t, opA, origin, "/admin/sources", createVals, false)
	if code != http.StatusCreated {
		t.Fatalf("create source A: %d %s", code, body)
	}
	tokRe := regexp.MustCompile(`id="minted-token-value">([0-9a-f]{64})<`)
	m := tokRe.FindSubmatch(body)
	if m == nil {
		t.Fatalf("minted token missing from create response: %s", body)
	}
	tokA1 := string(m[1])

	// Subsequent GET /admin/sources must NOT display plaintext token again.
	getAdmin, err := opA.Get(origin + "/admin/sources")
	if err != nil {
		t.Fatal(err)
	}
	adminHTML, _ := io.ReadAll(getAdmin.Body)
	getAdmin.Body.Close()
	if bytes.Contains(adminHTML, []byte(tokA1)) {
		t.Fatal("plaintext source token re-displayed on subsequent GET")
	}

	// Operator B creates source in ws_demo_b.
	createB := url.Values{
		"csrf":        {csrfOpB},
		"action":      {"create_source"},
		"source_id":   {"src_demo_jobs"},
		"service":     {"demo-jobs"},
		"environment": {"staging"},
	}
	code, _, bodyB := postForm(t, opB, origin, "/admin/sources", createB, false)
	if code != http.StatusCreated {
		t.Fatalf("create source B: %d %s", code, bodyB)
	}
	mB := tokRe.FindSubmatch(bodyB)
	if mB == nil {
		t.Fatal("minted token B missing")
	}
	tokB := string(mB[1])

	// Operator A cannot rotate or revoke ws_demo_b's source (404, no existence leak).
	code, _, _ = postForm(t, opA, origin, "/admin/sources", url.Values{
		"csrf": {csrfOpA}, "action": {"rotate_token"}, "source_id": {"src_demo_jobs"},
	}, false)
	if code != http.StatusNotFound {
		t.Fatalf("cross-ws rotate: got %d want 404", code)
	}
	code, _, _ = postForm(t, opA, origin, "/admin/sources", url.Values{
		"csrf": {csrfOpA}, "action": {"revoke_source"}, "source_id": {"src_demo_jobs"},
	}, false)
	if code != http.StatusNotFound {
		t.Fatalf("cross-ws revoke source: got %d want 404", code)
	}

	// Helper to POST native batch with bearer token.
	postNative := func(tok string, raw []byte) (int, http.Header, []byte) {
		req, _ := http.NewRequest(http.MethodPost, origin+"/api/v1/batches", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, b
	}

	// Same batch_id ingested into A and B must stay completely isolated!
	sharedBatchID := "11111111-0000-4000-8000-000000000001"
	rawA, _ := json.Marshal(map[string]any{
		"version":  1,
		"batch_id": sharedBatchID,
		"events": []map[string]any{{
			"event_id":        "11111111-0000-4000-8000-000000000002",
			"event_time":      now.Format(time.RFC3339Nano),
			"severity_number": 9,
			"severity_text":   "INFO",
			"message":         "isolationmarker workspace_a_payload",
			"attributes":      map[string]any{"env": "a"},
		}},
	})
	rawB, _ := json.Marshal(map[string]any{
		"version":  1,
		"batch_id": sharedBatchID,
		"events": []map[string]any{{
			"event_id":        "22222222-0000-4000-8000-000000000002",
			"event_time":      now.Format(time.RFC3339Nano),
			"severity_number": 9,
			"severity_text":   "INFO",
			"message":         "isolationmarker workspace_b_payload",
			"attributes":      map[string]any{"env": "b"},
		}},
	})

	stA, _, recA := postNative(tokA1, rawA)
	if stA != http.StatusOK {
		t.Fatalf("ingest A: %d %s", stA, recA)
	}
	stB, _, recB := postNative(tokB, rawB)
	if stB != http.StatusOK {
		t.Fatalf("ingest B same batch_id: %d %s", stB, recB)
	}
	if bytes.Equal(recA, recB) {
		t.Fatalf("receipts across workspaces should not match: %s vs %s", recA, recB)
	}

	// Payload trying to spoof workspace_id/source_id/service/environment -> 400.
	spoof, _ := json.Marshal(map[string]any{
		"version":      1,
		"batch_id":     "33333333-0000-4000-8000-000000000001",
		"workspace_id": "ws_demo_b",
		"events": []map[string]any{{
			"event_id":        "33333333-0000-4000-8000-000000000002",
			"event_time":      now.Format(time.RFC3339Nano),
			"severity_number": 9,
			"severity_text":   "INFO",
			"message":         "spoof attempt",
			"attributes":      map[string]any{},
		}},
	})
	stSpoof, _, _ := postNative(tokA1, spoof)
	if stSpoof != http.StatusBadRequest {
		t.Fatalf("spoof payload: got %d want 400", stSpoof)
	}

	// Third request on tokA1 hits per-source rate limit (burst=2) -> 429 with Retry-After,
	// while tokB still has its own bucket!
	stRL, hdrRL, _ := postNative(tokA1, rawA)
	if stRL != http.StatusTooManyRequests || hdrRL.Get("Retry-After") == "" {
		t.Fatalf("rate limit A: got %d retry-after=%q want 429", stRL, hdrRL.Get("Retry-After"))
	}
	stB2, _, _ := postNative(tokB, rawB)
	if stB2 != http.StatusOK {
		t.Fatalf("B affected by A rate limit: %d", stB2)
	}

	// Write token cannot access UI/read routes (401).
	reqUI, _ := http.NewRequest(http.MethodGet, origin+"/investigate", nil)
	reqUI.Header.Set("Authorization", "Bearer "+tokA1)
	respUI, err := ts.Client().Do(reqUI)
	if err != nil {
		t.Fatal(err)
	}
	respUI.Body.Close()
	if respUI.StatusCode != http.StatusUnauthorized {
		t.Fatalf("write token on /investigate: got %d want 401", respUI.StatusCode)
	}

	// Search + FTS + Detail + Live isolation between Reader A and Reader B.
	parsedA, err := model.ParseNativeReceipt(recA)
	if err != nil {
		t.Fatalf("parse receipt A: %v", err)
	}
	parsedB, err := model.ParseNativeReceipt(recB)
	if err != nil {
		t.Fatalf("parse receipt B: %v", err)
	}

	searchVals := func(csrf string) url.Values {
		return url.Values{
			"csrf":       {csrf},
			"preset":     {"custom"},
			"from":       {now.Add(-time.Minute).Format(time.RFC3339Nano)},
			"to":         {now.Add(time.Minute).Format(time.RFC3339Nano)},
			"severity":   {"1"},
			"term":       {"isolationmarker"},
			"generation": {"1"},
			"sequence":   {"1"},
		}
	}
	for _, hx := range []bool{false, true} {
		cA, _, bA := postForm(t, rdA, origin, "/investigate/search", searchVals(csrfRdA), hx)
		if cA != 200 || !bytes.Contains(bA, []byte("workspace_a_payload")) || bytes.Contains(bA, []byte("workspace_b_payload")) {
			t.Fatalf("reader A search hx=%v status=%d leaked/missing", hx, cA)
		}
		cB, _, bB := postForm(t, rdB, origin, "/investigate/search", searchVals(csrfRdB), hx)
		if cB != 200 || !bytes.Contains(bB, []byte("workspace_b_payload")) || bytes.Contains(bB, []byte("workspace_a_payload")) {
			t.Fatalf("reader B search hx=%v status=%d leaked/missing", hx, cB)
		}
	}

	// Own Detail succeeds (200); cross-workspace Detail denied with 404 (no existence disclosure).
	detOwn := searchVals(csrfRdA)
	detOwn.Set("id", parsedA.FirstIngestID)
	if cOwn, _, bOwn := postForm(t, rdA, origin, "/investigate/detail", detOwn, true); cOwn != http.StatusOK || !bytes.Contains(bOwn, []byte("workspace_a_payload")) {
		t.Fatalf("own detail A: %d", cOwn)
	}
	detA := searchVals(csrfRdA)
	detA.Set("id", parsedB.FirstIngestID)
	cDet, _, bDet := postForm(t, rdA, origin, "/investigate/detail", detA, true)
	if cDet != http.StatusNotFound || bytes.Contains(bDet, []byte("workspace_b_payload")) {
		t.Fatalf("cross-ws detail A->B: %d", cDet)
	}

	// Live poll isolation between A and B.
	cLA, _, bLA := postForm(t, rdA, origin, "/investigate/live", liveVals(csrfRdA, "clientwsa01", "poll", "0", "0"), true)
	if cLA != 200 || !bytes.Contains(bLA, []byte("workspace_a_payload")) || bytes.Contains(bLA, []byte("workspace_b_payload")) {
		t.Fatalf("live A isolation failed: %d", cLA)
	}
	cLB, _, bLB := postForm(t, rdB, origin, "/investigate/live", liveVals(csrfRdB, "clientwsb01", "poll", "0", "0"), true)
	if cLB != 200 || !bytes.Contains(bLB, []byte("workspace_b_payload")) || bytes.Contains(bLB, []byte("workspace_a_payload")) {
		t.Fatalf("live B isolation failed: %d", cLB)
	}

	// Rotate tokA1 -> tokA2 with overlap, advance auth clock to refill rate bucket.
	code, _, rotBody := postForm(t, opA, origin, "/admin/sources", url.Values{
		"csrf": {csrfOpA}, "action": {"rotate_token"}, "source_id": {"src_demo_orders"}, "overlap_minutes": {"5"},
	}, false)
	if code != http.StatusOK {
		t.Fatalf("rotate A: %d %s", code, rotBody)
	}
	m2 := tokRe.FindSubmatch(rotBody)
	if m2 == nil {
		t.Fatal("rotated token missing")
	}
	tokA2 := string(m2[1])

	// Refill rate limiter by advancing auth clock 1 minute (still inside 5m overlap).
	store.SetAuthClock(func() time.Time { return now.Add(time.Minute) })
	if st, _, _ := postNative(tokA1, rawA); st != http.StatusOK {
		t.Fatalf("old token during overlap: %d", st)
	}
	if st, _, _ := postNative(tokA2, rawA); st != http.StatusOK {
		t.Fatalf("new token during overlap: %d", st)
	}

	// Advance past 5m overlap: old token returns 401, new token succeeds.
	store.SetAuthClock(func() time.Time { return now.Add(6 * time.Minute) })
	if st, _, _ := postNative(tokA1, rawA); st != http.StatusUnauthorized {
		t.Fatalf("expired old token: got %d want 401", st)
	}
	if st, _, _ := postNative(tokA2, rawA); st != http.StatusOK {
		t.Fatalf("new token after overlap: %d", st)
	}

	// Revoke source immediately invalidates tokA2.
	code, _, _ = postForm(t, opA, origin, "/admin/sources", url.Values{
		"csrf": {csrfOpA}, "action": {"revoke_source"}, "source_id": {"src_demo_orders"},
	}, false)
	if code != http.StatusOK {
		t.Fatalf("revoke source A: %d", code)
	}
	store.SetAuthClock(func() time.Time { return now.Add(7 * time.Minute) })
	if st, _, _ := postNative(tokA2, rawA); st != http.StatusUnauthorized {
		t.Fatalf("revoked source token: got %d want 401", st)
	}

	// Private diagnostics endpoint returns bounded non-secret counters only.
	diagResp, err := opA.Get(origin + "/admin/diagnostics")
	if err != nil {
		t.Fatal(err)
	}
	diagBody, _ := io.ReadAll(diagResp.Body)
	diagResp.Body.Close()
	if diagResp.StatusCode != http.StatusOK {
		t.Fatalf("diagnostics: %d", diagResp.StatusCode)
	}
	for _, secret := range []string{tokA1, tokA2, tokB, "workspace_a_payload", "workspace_b_payload"} {
		if bytes.Contains(diagBody, []byte(secret)) {
			t.Fatalf("diagnostics leaked sensitive data")
		}
	}
	var diagDoc map[string]any
	if err := json.Unmarshal(diagBody, &diagDoc); err != nil {
		t.Fatalf("diagnostics json: %v", err)
	}
	if diagDoc["ingest_rate_limited"].(float64) < 1 || diagDoc["auth_denied"].(float64) < 1 {
		t.Fatalf("expected non-zero rate_limited and auth_denied counters: %v", diagDoc)
	}
}

func TestOIDCAndAbuseCasesLoginFloodAndRateLimit(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	store.SetAuthClock(func() time.Time { return now })
	idp.clock = store.AuthNow
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("unstarted")
	}))
	origin := "https://" + ts.Listener.Addr().String()
	srv, err := NewWithConfig(store, Config{
		Origin: origin,
		TLS:    true,
		OIDC: &OIDCConfig{
			Issuer:      idp.srv.URL,
			ClientID:    "demo-client",
			RedirectURL: origin + "/auth/callback",
			HTTPClient:  idp.srv.Client(),
		},
	})
	if err != nil {
		t.Fatalf("new oidc server: %v", err)
	}
	ts.Config.Handler = srv
	ts.StartTLS()
	t.Cleanup(ts.Close)

	ctx := context.Background()
	if err := store.UpsertMembership(ctx, sqlite.Membership{
		Issuer: idp.srv.URL, Subject: "sub_legit", WorkspaceID: "ws_demo_a", Role: sqlite.RoleOperator, Active: true,
	}); err != nil {
		t.Fatal(err)
	}

	// 300 rapid /auth/login calls from distinct client IPs must all succeed (302),
	// never exhaust SQLite state or return 503.
	var lastState string
	for i := 0; i < 300; i++ {
		req := httptest.NewRequest(http.MethodGet, origin+"/auth/login", nil)
		req.RemoteAddr = fmt.Sprintf("198.51.%d.%d:40000", i/250, (i%250)+1)
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusFound {
			t.Fatalf("distinct-IP login #%d: got %d want 302 (must not exhaust DB or 503)", i, rr.Code)
		}
		if loc, err := url.Parse(rr.Header().Get("Location")); err == nil {
			lastState = loc.Query().Get("state")
		}
	}
	if len(lastState) != 64 {
		t.Fatalf("expected 64-char state, got %q", lastState)
	}
	// Confirm nothing was written to SQLite oidc_states table.
	if _, _, err := store.ConsumeOIDCState(ctx, sha256Hex(lastState)); err != sqlite.ErrUnauthorized {
		t.Fatalf("expected zero SQLite oidc_states writes, got err=%v", err)
	}

	// 300 rapid /auth/login calls from a single client IP hit per-IP rate limit cleanly
	// (20 allowed burst -> 302, remaining 280 -> 429 rate_limited + Retry-After, zero 503s).
	allowedCount := 0
	rateLimitedCount := 0
	for i := 0; i < 300; i++ {
		req := httptest.NewRequest(http.MethodGet, origin+"/auth/login", nil)
		req.RemoteAddr = "203.0.113.55:51234"
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		switch rr.Code {
		case http.StatusFound:
			allowedCount++
		case http.StatusTooManyRequests:
			rateLimitedCount++
			if rr.Header().Get("Retry-After") == "" {
				t.Fatalf("429 missing Retry-After header on call #%d", i)
			}
			if !strings.Contains(rr.Body.String(), `"rate_limited"`) {
				t.Fatalf("429 missing rate_limited code: %s", rr.Body.String())
			}
		default:
			t.Fatalf("single-IP login #%d: unexpected status %d", i, rr.Code)
		}
	}
	if allowedCount != defaultAuthRateBurst || rateLimitedCount != 300-defaultAuthRateBurst {
		t.Fatalf("single-IP login burst=%d limited=%d want %d/%d", allowedCount, rateLimitedCount, defaultAuthRateBurst, 300-defaultAuthRateBurst)
	}

	// /auth/callback also enforces per-IP rate limit (429 rate_limited + Retry-After).
	cbAllowed := 0
	cbLimited := 0
	for i := 0; i < 30; i++ {
		req := httptest.NewRequest(http.MethodGet, origin+"/auth/callback?code=abc&state="+strings.Repeat("a", 64), nil)
		req.RemoteAddr = "203.0.113.77:51234"
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		switch rr.Code {
		case http.StatusUnauthorized:
			cbAllowed++
		case http.StatusTooManyRequests:
			cbLimited++
			if rr.Header().Get("Retry-After") == "" || !strings.Contains(rr.Body.String(), `"rate_limited"`) {
				t.Fatalf("callback 429 missing Retry-After/rate_limited: hdr=%q body=%s", rr.Header().Get("Retry-After"), rr.Body.String())
			}
		default:
			t.Fatalf("callback #%d: unexpected status %d", i, rr.Code)
		}
	}
	if cbAllowed != defaultAuthRateBurst || cbLimited != 30-defaultAuthRateBurst {
		t.Fatalf("callback rate limit: allowed=%d limited=%d want %d/%d", cbAllowed, cbLimited, defaultAuthRateBurst, 30-defaultAuthRateBurst)
	}

	// Legitimate full login from a fresh IP succeeds cleanly after the flood.
	_, csrf, st := oidcSignIn(t, ts, origin, idp, "sub_legit", "RS256")
	if st != http.StatusOK || csrf == "" {
		t.Fatalf("legitimate login after flood failed: status=%d", st)
	}
}

func TestOIDCAndAbuseCasesStateReplayAndTamperedCookie(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	store.SetAuthClock(func() time.Time { return now })
	idp.clock = store.AuthNow

	ts, origin := startOIDCServer(t, store, idp, 50, 100)
	if err := store.UpsertMembership(context.Background(), sqlite.Membership{
		Issuer: idp.srv.URL, Subject: "sub_op_a", WorkspaceID: "ws_demo_a", Role: sqlite.RoleOperator, Active: true,
	}); err != nil {
		t.Fatal(err)
	}

	noRedirect := &http.Client{
		Transport: ts.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Helper to run /auth/login and extract state, params, and raw cookie.
	startLogin := func() (state, nonce, challenge, redirectURI string, ck *http.Cookie) {
		resp, err := noRedirect.Get(origin + "/auth/login")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("login status %d", resp.StatusCode)
		}
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		q := loc.Query()
		for _, c := range resp.Cookies() {
			if c.Name == hostOIDCStateCookie {
				ck = c
			}
		}
		if ck == nil {
			t.Fatalf("missing %s cookie", hostOIDCStateCookie)
		}
		return q.Get("state"), q.Get("nonce"), q.Get("code_challenge"), q.Get("redirect_uri"), ck
	}

	// 1. Tampered cookie must be rejected with 401.
	state1, nonce1, chal1, redir1, ck1 := startLogin()
	tampered := []byte(ck1.Value)
	if tampered[len(tampered)-1] == 'A' {
		tampered[len(tampered)-1] = 'B'
	} else {
		tampered[len(tampered)-1] = 'A'
	}
	code1 := idp.issueCode("sub_op_a", nonce1, chal1, redir1, "RS256")
	reqTamper, _ := http.NewRequest(http.MethodGet, origin+"/auth/callback?code="+url.QueryEscape(code1)+"&state="+url.QueryEscape(state1), nil)
	reqTamper.Header.Set("Cookie", hostOIDCStateCookie+"="+string(tampered))
	respTamper, err := noRedirect.Do(reqTamper)
	if err != nil {
		t.Fatal(err)
	}
	respTamper.Body.Close()
	if respTamper.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered cookie: got %d want 401", respTamper.StatusCode)
	}

	// 2. Valid sealed cookie succeeds once, then immediate replay of exact same state+cookie -> 401.
	reqGood, _ := http.NewRequest(http.MethodGet, origin+"/auth/callback?code="+url.QueryEscape(code1)+"&state="+url.QueryEscape(state1), nil)
	reqGood.Header.Set("Cookie", hostOIDCStateCookie+"="+ck1.Value)
	respGood, err := noRedirect.Do(reqGood)
	if err != nil {
		t.Fatal(err)
	}
	respGood.Body.Close()
	if respGood.StatusCode != http.StatusSeeOther {
		t.Fatalf("first valid callback: got %d want 303", respGood.StatusCode)
	}

	codeReplay := idp.issueCode("sub_op_a", nonce1, chal1, redir1, "RS256")
	reqReplay, _ := http.NewRequest(http.MethodGet, origin+"/auth/callback?code="+url.QueryEscape(codeReplay)+"&state="+url.QueryEscape(state1), nil)
	reqReplay.Header.Set("Cookie", hostOIDCStateCookie+"="+ck1.Value)
	respReplay, err := noRedirect.Do(reqReplay)
	if err != nil {
		t.Fatal(err)
	}
	respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed callback state: got %d want 401", respReplay.StatusCode)
	}

	// 3. Expired sealed cookie rejected with 401.
	stateExp, nonceExp, chalExp, redirExp, ckExp := startLogin()
	store.SetAuthClock(func() time.Time { return now.Add(oidcStateTTL + time.Second) })
	codeExp := idp.issueCode("sub_op_a", nonceExp, chalExp, redirExp, "RS256")
	reqExp, _ := http.NewRequest(http.MethodGet, origin+"/auth/callback?code="+url.QueryEscape(codeExp)+"&state="+url.QueryEscape(stateExp), nil)
	reqExp.Header.Set("Cookie", hostOIDCStateCookie+"="+ckExp.Value)
	respExp, err := noRedirect.Do(reqExp)
	if err != nil {
		t.Fatal(err)
	}
	respExp.Body.Close()
	if respExp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired sealed cookie: got %d want 401", respExp.StatusCode)
	}

	// 4. Prove ZERO SQLite writes/reads during /auth/login and tampered /auth/callback
	// by closing the backing SQLite store before issuing both requests.
	closedStore := openTempStore(t)
	srvClosed, err := NewWithConfig(closedStore, Config{
		Origin: "https://logs.example.invalid",
		TLS:    true,
		OIDC: &OIDCConfig{
			Issuer:                "https://idp.example.invalid",
			ClientID:              "demo-client",
			RedirectURL:           "https://logs.example.invalid/auth/callback",
			AuthorizationEndpoint: "https://idp.example.invalid/authorize",
			TokenEndpoint:         "https://idp.example.invalid/token",
			JWKSURL:               "https://idp.example.invalid/jwks",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := closedStore.Close(); err != nil {
		t.Fatal(err)
	}

	rrLogin := httptest.NewRecorder()
	reqLogin := httptest.NewRequest(http.MethodGet, "https://logs.example.invalid/auth/login", nil)
	reqLogin.RemoteAddr = "198.51.100.1:1234"
	srvClosed.ServeHTTP(rrLogin, reqLogin)
	if rrLogin.Code != http.StatusFound {
		t.Fatalf("login with closed SQLite store: got %d want 302 (must not touch DB)", rrLogin.Code)
	}
	locClosed, _ := url.Parse(rrLogin.Header().Get("Location"))
	stClosed := locClosed.Query().Get("state")

	rrBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodGet, "https://logs.example.invalid/auth/callback?code=abc&state="+stClosed, nil)
	reqBad.RemoteAddr = "198.51.100.1:1234"
	reqBad.Header.Set("Cookie", hostOIDCStateCookie+"=tampered-ciphertext-value")
	srvClosed.ServeHTTP(rrBad, reqBad)
	if rrBad.Code != http.StatusUnauthorized {
		t.Fatalf("tampered callback with closed SQLite store: got %d want 401 (must not touch DB)", rrBad.Code)
	}
}

func TestOIDCAndAbuseCasesHostCookiesAndDuplicateRejection(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)
	ts, origin := startOIDCServer(t, store, idp, 50, 100)

	if err := store.UpsertMembership(context.Background(), sqlite.Membership{
		Issuer: idp.srv.URL, Subject: "sub_op_a", WorkspaceID: "ws_demo_a", Role: sqlite.RoleOperator, Active: true,
	}); err != nil {
		t.Fatal(err)
	}

	noRedirect := &http.Client{
		Transport: ts.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Verify __Host-ledge_oidc_state attributes on HTTPS /auth/login.
	loginResp, err := noRedirect.Get(origin + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusFound {
		t.Fatalf("login status %d", loginResp.StatusCode)
	}
	var stateCk *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == oidcStateCookie {
			t.Fatalf("unexpected unprefixed cookie %q on HTTPS", c.Name)
		}
		if c.Name == hostOIDCStateCookie {
			stateCk = c
		}
	}
	if stateCk == nil {
		t.Fatalf("missing %s cookie on HTTPS", hostOIDCStateCookie)
	}
	if stateCk.Path != "/" || !stateCk.Secure || !stateCk.HttpOnly || stateCk.Domain != "" || stateCk.SameSite != http.SameSiteLaxMode {
		t.Fatalf("invalid __Host- oidc state cookie attributes: %+v", stateCk)
	}

	loc, _ := url.Parse(loginResp.Header.Get("Location"))
	q := loc.Query()
	codeDup := idp.issueCode("sub_op_a", q.Get("nonce"), q.Get("code_challenge"), q.Get("redirect_uri"), "RS256")

	// Duplicate __Host-ledge_oidc_state cookies in Cookie header must be rejected (401).
	for _, hdr := range []string{
		hostOIDCStateCookie + "=" + stateCk.Value + "; " + hostOIDCStateCookie + "=tossed",
		hostOIDCStateCookie + "=tossed; " + hostOIDCStateCookie + "=" + stateCk.Value,
	} {
		reqDup, _ := http.NewRequest(http.MethodGet, origin+"/auth/callback?code="+url.QueryEscape(codeDup)+"&state="+url.QueryEscape(q.Get("state")), nil)
		reqDup.Header.Set("Cookie", hdr)
		respDup, err := noRedirect.Do(reqDup)
		if err != nil {
			t.Fatal(err)
		}
		respDup.Body.Close()
		if respDup.StatusCode != http.StatusUnauthorized {
			t.Fatalf("duplicate oidc state cookie (%s): got %d want 401", hdr, respDup.StatusCode)
		}
	}

	// Single valid state cookie completes login and issues __Host-ledge_session with strict __Host- attributes.
	reqCB, _ := http.NewRequest(http.MethodGet, origin+"/auth/callback?code="+url.QueryEscape(codeDup)+"&state="+url.QueryEscape(q.Get("state")), nil)
	reqCB.Header.Set("Cookie", hostOIDCStateCookie+"="+stateCk.Value)
	cbResp, err := noRedirect.Do(reqCB)
	if err != nil {
		t.Fatal(err)
	}
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("valid callback status %d", cbResp.StatusCode)
	}
	var sessCk, clearStateCk *http.Cookie
	for _, c := range cbResp.Cookies() {
		switch c.Name {
		case sessionCookie:
			t.Fatalf("unexpected unprefixed session cookie %q on HTTPS", c.Name)
		case hostSessionCookie:
			sessCk = c
		case hostOIDCStateCookie:
			clearStateCk = c
		}
	}
	if sessCk == nil {
		t.Fatalf("missing %s cookie on HTTPS", hostSessionCookie)
	}
	if sessCk.Path != "/" || !sessCk.Secure || !sessCk.HttpOnly || sessCk.Domain != "" || sessCk.SameSite != http.SameSiteStrictMode {
		t.Fatalf("invalid __Host- session cookie attributes: %+v", sessCk)
	}
	if clearStateCk == nil || clearStateCk.Path != "/" || !clearStateCk.Secure || !clearStateCk.HttpOnly || clearStateCk.Domain != "" || clearStateCk.MaxAge >= 0 {
		t.Fatalf("invalid clear oidc state cookie: %+v", clearStateCk)
	}

	// Single valid __Host-ledge_session works; unprefixed or duplicated cookies fail closed (401).
	checkInvestigate := func(cookieHdr string, want int) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, origin+"/investigate", nil)
		req.Header.Set("Cookie", cookieHdr)
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("GET /investigate with Cookie %q: got %d want %d", cookieHdr, resp.StatusCode, want)
		}
	}
	otherSess := strings.Repeat("b", 64)
	checkInvestigate(hostSessionCookie+"="+sessCk.Value, http.StatusOK)
	checkInvestigate(sessionCookie+"="+sessCk.Value, http.StatusUnauthorized)
	checkInvestigate(hostSessionCookie+"="+sessCk.Value+"; "+hostSessionCookie+"="+otherSess, http.StatusUnauthorized)
	checkInvestigate(hostSessionCookie+"="+otherSess+"; "+hostSessionCookie+"="+sessCk.Value, http.StatusUnauthorized)

	// Logout clears __Host-ledge_session with __Host- compliant attributes.
	reqPage, _ := http.NewRequest(http.MethodGet, origin+"/investigate", nil)
	reqPage.Header.Set("Cookie", hostSessionCookie+"="+sessCk.Value)
	pageResp, err := noRedirect.Do(reqPage)
	if err != nil {
		t.Fatal(err)
	}
	pageBody, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	csrfMatch := regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`).FindSubmatch(pageBody)
	if csrfMatch == nil {
		t.Fatal("csrf missing on investigate page")
	}
	reqLogout, _ := http.NewRequest(http.MethodPost, origin+"/logout", strings.NewReader(url.Values{"csrf": {string(csrfMatch[1])}}.Encode()))
	reqLogout.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLogout.Header.Set("Origin", origin)
	reqLogout.Header.Set("Cookie", hostSessionCookie+"="+sessCk.Value)
	logoutResp, err := noRedirect.Do(reqLogout)
	if err != nil {
		t.Fatal(err)
	}
	logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout status %d", logoutResp.StatusCode)
	}
	var clearSessCk *http.Cookie
	for _, c := range logoutResp.Cookies() {
		if c.Name == hostSessionCookie {
			clearSessCk = c
		}
	}
	if clearSessCk == nil || clearSessCk.Path != "/" || !clearSessCk.Secure || !clearSessCk.HttpOnly || clearSessCk.Domain != "" || clearSessCk.MaxAge >= 0 {
		t.Fatalf("logout did not clear %s properly: %+v", hostSessionCookie, clearSessCk)
	}

	// Local loopback HTTP uses unprefixed ledge_session and also rejects duplicate cookies.
	_, localTS, readTok, _, _ := newTestApp(t)
	localNoRedir := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	localLoginResp, err := loginPost(localNoRedir, localTS.URL+"/login", "application/x-www-form-urlencoded", strings.NewReader("token="+readTok))
	if err != nil {
		t.Fatal(err)
	}
	localLoginResp.Body.Close()
	var localCk *http.Cookie
	for _, c := range localLoginResp.Cookies() {
		if c.Name == sessionCookie {
			localCk = c
		}
	}
	if localCk == nil || localCk.Secure || localCk.Path != "/" {
		t.Fatalf("expected unprefixed non-secure loopback cookie, got %+v", localCk)
	}
	reqLocalDup, _ := http.NewRequest(http.MethodGet, localTS.URL+"/investigate", nil)
	reqLocalDup.Header.Set("Cookie", sessionCookie+"="+localCk.Value+"; "+sessionCookie+"="+otherSess)
	respLocalDup, err := localNoRedir.Do(reqLocalDup)
	if err != nil {
		t.Fatal(err)
	}
	respLocalDup.Body.Close()
	if respLocalDup.StatusCode != http.StatusUnauthorized {
		t.Fatalf("local duplicate session cookie: got %d want 401", respLocalDup.StatusCode)
	}
}

func TestOIDCAndAbuseCasesLocalSessionRejectedInRemoteMode(t *testing.T) {
	store := openTempStore(t)
	readTok := randHex(t, 32)
	writeTok := randHex(t, 32)

	// Mint a legitimate "local" session in the shared SQLite DB.
	localSrv, err := New(store, readTok, writeTok, "http://127.0.0.1:18080")
	if err != nil {
		t.Fatal(err)
	}
	rrLogin := httptest.NewRecorder()
	reqLogin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/login", strings.NewReader("token="+readTok))
	reqLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLogin.Header.Set("Origin", "http://127.0.0.1:18080")
	localSrv.ServeHTTP(rrLogin, reqLogin)
	if rrLogin.Code != http.StatusSeeOther {
		t.Fatalf("local login status %d", rrLogin.Code)
	}
	var localSessVal string
	for _, c := range rrLogin.Result().Cookies() {
		if c.Name == sessionCookie {
			localSessVal = c.Value
		}
	}
	if len(localSessVal) != 64 {
		t.Fatalf("missing local session cookie")
	}

	// Start remote TLS + OIDC server (hasLocal == false) against the SAME DB.
	remoteSrv, err := NewWithConfig(store, Config{
		Origin: "https://logs.example.invalid",
		TLS:    true,
		OIDC: &OIDCConfig{
			Issuer:                "https://idp.example.invalid",
			ClientID:              "demo-client",
			RedirectURL:           "https://logs.example.invalid/auth/callback",
			AuthorizationEndpoint: "https://idp.example.invalid/authorize",
			TokenEndpoint:         "https://idp.example.invalid/token",
			JWKSURL:               "https://idp.example.invalid/jwks",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Leftover local session MUST be rejected (401) in remote mode.
	rrRemote := httptest.NewRecorder()
	reqRemote := httptest.NewRequest(http.MethodGet, "https://logs.example.invalid/investigate", nil)
	reqRemote.Header.Set("Cookie", hostSessionCookie+"="+localSessVal)
	remoteSrv.ServeHTTP(rrRemote, reqRemote)
	if rrRemote.Code != http.StatusUnauthorized {
		t.Fatalf("leftover local session in remote mode: got %d want 401", rrRemote.Code)
	}
	if remoteSrv.isSessionAlive(context.Background(), sha256Hex(localSessVal)) {
		t.Fatal("isSessionAlive returned true for local session in remote mode")
	}

	// Reverse check: an OIDC session in DB MUST be rejected (401) when server runs in local-only mode (s.oidc == nil).
	ctx := context.Background()
	if err := store.UpsertMembership(ctx, sqlite.Membership{
		Issuer: "https://idp.example.invalid", Subject: "sub_oidc_only", WorkspaceID: "ws_demo_a", Role: sqlite.RoleOperator, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	oidcSessVal, err := remoteSrv.createSession(ctx, "ws_demo_a", sqlite.RoleOperator, "https://idp.example.invalid", "sub_oidc_only", false)
	if err != nil {
		t.Fatal(err)
	}
	rrLocal := httptest.NewRecorder()
	reqLocal := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/investigate", nil)
	reqLocal.Header.Set("Cookie", sessionCookie+"="+oidcSessVal)
	localSrv.ServeHTTP(rrLocal, reqLocal)
	if rrLocal.Code != http.StatusUnauthorized {
		t.Fatalf("leftover OIDC session in local-only mode: got %d want 401", rrLocal.Code)
	}
	if localSrv.isSessionAlive(ctx, sha256Hex(oidcSessVal)) {
		t.Fatal("isSessionAlive returned true for OIDC session in local-only mode")
	}
}

func TestOIDCAndAbuseCasesDiscoveryAndJWKSHardening(t *testing.T) {
	t.Run("validateHTTPSURL_rejects_query_and_fragment", func(t *testing.T) {
		for _, bad := range []string{
			"https://idp.example.invalid/jwks?a=1",
			"https://idp.example.invalid/jwks#frag",
			"http://idp.example.invalid/jwks",
			"https://user:pass@idp.example.invalid/jwks",
		} {
			if err := validateHTTPSURL(bad); err == nil {
				t.Fatalf("validateHTTPSURL(%q) unexpectedly succeeded", bad)
			}
		}
		if err := validateHTTPSURL("https://idp.example.invalid/jwks"); err != nil {
			t.Fatalf("validateHTTPSURL valid url failed: %v", err)
		}
		// Partial explicit endpoint with query must be rejected at config time.
		if _, err := newOIDCClient(OIDCConfig{
			Issuer:        "https://idp.example.invalid",
			ClientID:      "demo-client",
			TokenEndpoint: "https://idp.example.invalid/token?x=1",
		}, "https://logs.example.invalid"); err == nil {
			t.Fatal("expected rejection for explicit token endpoint with query")
		}
	})

	t.Run("discovery_preserves_explicit_endpoints", func(t *testing.T) {
		var discSrv *httptest.Server
		discSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 discSrv.URL,
				"authorization_endpoint": discSrv.URL + "/disc-auth",
				"token_endpoint":         discSrv.URL + "/disc-token",
				"jwks_uri":               discSrv.URL + "/disc-jwks",
			})
		}))
		t.Cleanup(discSrv.Close)

		oc, err := newOIDCClient(OIDCConfig{
			Issuer:        discSrv.URL,
			ClientID:      "demo-client",
			TokenEndpoint: discSrv.URL + "/explicit-token",
			JWKSURL:       discSrv.URL + "/explicit-jwks",
			HTTPClient:    discSrv.Client(),
		}, "https://logs.example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		authURL, tokenURL, jwksURL, err := oc.ensureEndpoints(context.Background())
		if err != nil {
			t.Fatalf("ensureEndpoints: %v", err)
		}
		if authURL != discSrv.URL+"/disc-auth" {
			t.Fatalf("authURL=%q want discovery auth", authURL)
		}
		if tokenURL != discSrv.URL+"/explicit-token" {
			t.Fatalf("tokenURL=%q was overwritten by discovery", tokenURL)
		}
		if jwksURL != discSrv.URL+"/explicit-jwks" {
			t.Fatalf("jwksURL=%q was overwritten by discovery", jwksURL)
		}
	})

	t.Run("jwks_alg_mismatch_rejected", func(t *testing.T) {
		rk, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		var jwksSrv *httptest.Server
		jwksSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			eBytes := big.NewInt(int64(rk.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"kty": "RSA",
						"kid": "rsa-ps256",
						"use": "sig",
						"alg": "PS256",
						"n":   base64.RawURLEncoding.EncodeToString(rk.PublicKey.N.Bytes()),
						"e":   base64.RawURLEncoding.EncodeToString(eBytes),
					},
					{
						"kty": "RSA",
						"kid": "rsa-any",
						"use": "sig",
						"n":   base64.RawURLEncoding.EncodeToString(rk.PublicKey.N.Bytes()),
						"e":   base64.RawURLEncoding.EncodeToString(eBytes),
					},
				},
			})
		}))
		t.Cleanup(jwksSrv.Close)

		oc, err := newOIDCClient(OIDCConfig{
			Issuer:                jwksSrv.URL,
			ClientID:              "demo-client",
			AuthorizationEndpoint: jwksSrv.URL + "/auth",
			TokenEndpoint:         jwksSrv.URL + "/token",
			JWKSURL:               jwksSrv.URL + "/jwks",
			HTTPClient:            jwksSrv.Client(),
		}, "https://logs.example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		signWithKid := func(kid string) string {
			hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
			payJSON, _ := json.Marshal(map[string]any{
				"iss":   jwksSrv.URL,
				"sub":   "sub_test",
				"aud":   "demo-client",
				"exp":   now.Add(5 * time.Minute).Unix(),
				"iat":   now.Unix(),
				"nonce": "n1",
			})
			input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
			digest := sha256.Sum256([]byte(input))
			sig, _ := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, digest[:])
			return input + "." + base64.RawURLEncoding.EncodeToString(sig)
		}

		// JWK declares alg=PS256 while JWT header uses alg=RS256 -> MUST reject.
		if _, err := oc.verifyIDToken(context.Background(), signWithKid("rsa-ps256"), "n1", now); err == nil {
			t.Fatal("expected rejection when JWK alg (PS256) mismatches JWT alg (RS256)")
		}
		// JWK with empty alg still allows RS256.
		if sub, err := oc.verifyIDToken(context.Background(), signWithKid("rsa-any"), "n1", now); err != nil || sub != "sub_test" {
			t.Fatalf("expected JWK with empty alg to succeed, got sub=%q err=%v", sub, err)
		}
	})

	t.Run("jwks_weak_leading_zero_rsa_and_bad_exponent_rejected", func(t *testing.T) {
		weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		goodKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		// Pad 1024-bit modulus with 128 leading zero bytes -> 256 bytes total, but only 1024 significant bits.
		paddedWeakN := append(make([]byte, 128), weakKey.PublicKey.N.Bytes()...)
		if len(paddedWeakN) < 256 {
			t.Fatalf("expected >=256 bytes, got %d", len(paddedWeakN))
		}
		// Oversized 8193-bit modulus (1025 bytes with MSB set).
		hugeN := make([]byte, 1025)
		hugeN[0] = 0x01
		hugeN[len(hugeN)-1] = 0x01

		cases := []struct {
			name string
			jwk  map[string]any
		}{
			{
				name: "leading_zero_1024bit",
				jwk: map[string]any{
					"kty": "RSA", "kid": "weak1", "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(paddedWeakN),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(65537).Bytes()),
				},
			},
			{
				name: "oversized_8193bit",
				jwk: map[string]any{
					"kty": "RSA", "kid": "huge1", "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(hugeN),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(65537).Bytes()),
				},
			},
			{
				name: "even_exponent",
				jwk: map[string]any{
					"kty": "RSA", "kid": "evene", "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(goodKey.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(4).Bytes()),
				},
			},
			{
				name: "huge_exponent",
				jwk: map[string]any{
					"kty": "RSA", "kid": "hugee", "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(goodKey.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(1<<31 + 1).Bytes()),
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				jwksSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{tc.jwk}})
				}))
				t.Cleanup(jwksSrv.Close)
				oc, err := newOIDCClient(OIDCConfig{
					Issuer:                jwksSrv.URL,
					ClientID:              "demo-client",
					AuthorizationEndpoint: jwksSrv.URL + "/auth",
					TokenEndpoint:         jwksSrv.URL + "/token",
					JWKSURL:               jwksSrv.URL + "/jwks",
					HTTPClient:            jwksSrv.Client(),
				}, "https://logs.example.invalid")
				if err != nil {
					t.Fatal(err)
				}
				if err := oc.refreshJWKS(context.Background()); err == nil {
					t.Fatalf("%s: expected refreshJWKS to reject invalid RSA key", tc.name)
				}
			})
		}
	})

	t.Run("jwks_duplicate_kid_rejected", func(t *testing.T) {
		rk1, _ := rsa.GenerateKey(rand.Reader, 2048)
		rk2, _ := rsa.GenerateKey(rand.Reader, 2048)
		eBytes := big.NewInt(65537).Bytes()
		jwksSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"kty": "RSA", "kid": "dup1", "use": "sig", "alg": "RS256",
						"n": base64.RawURLEncoding.EncodeToString(rk1.PublicKey.N.Bytes()),
						"e": base64.RawURLEncoding.EncodeToString(eBytes),
					},
					{
						"kty": "RSA", "kid": "dup1", "use": "sig", "alg": "RS256",
						"n": base64.RawURLEncoding.EncodeToString(rk2.PublicKey.N.Bytes()),
						"e": base64.RawURLEncoding.EncodeToString(eBytes),
					},
				},
			})
		}))
		t.Cleanup(jwksSrv.Close)

		oc, err := newOIDCClient(OIDCConfig{
			Issuer:                jwksSrv.URL,
			ClientID:              "demo-client",
			AuthorizationEndpoint: jwksSrv.URL + "/auth",
			TokenEndpoint:         jwksSrv.URL + "/token",
			JWKSURL:               jwksSrv.URL + "/jwks",
			HTTPClient:            jwksSrv.Client(),
		}, "https://logs.example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		if err := oc.refreshJWKS(context.Background()); err == nil {
			t.Fatal("expected refreshJWKS to reject duplicate non-empty kid")
		}
	})

	t.Run("jwks_failure_backoff_and_singleflight", func(t *testing.T) {
		rk, _ := rsa.GenerateKey(rand.Reader, 2048)
		eBytes := big.NewInt(int64(rk.PublicKey.E)).Bytes()

		var hits atomic.Int32
		var failMode atomic.Bool
		failMode.Store(true)
		started := make(chan struct{}, 1)
		release := make(chan struct{})

		jwksSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hits.Add(1)
			if n == 1 {
				started <- struct{}{}
				<-release
			}
			if failMode.Load() {
				http.Error(w, "upstream down", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"kty": "RSA", "kid": "rsa1", "use": "sig", "alg": "RS256",
						"n": base64.RawURLEncoding.EncodeToString(rk.PublicKey.N.Bytes()),
						"e": base64.RawURLEncoding.EncodeToString(eBytes),
					},
				},
			})
		}))
		t.Cleanup(jwksSrv.Close)

		var clkMu sync.Mutex
		cur := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
		oc, err := newOIDCClient(OIDCConfig{
			Issuer:                jwksSrv.URL,
			ClientID:              "demo-client",
			AuthorizationEndpoint: jwksSrv.URL + "/auth",
			TokenEndpoint:         jwksSrv.URL + "/token",
			JWKSURL:               jwksSrv.URL + "/jwks",
			HTTPClient:            jwksSrv.Client(),
		}, "https://logs.example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		oc.now = func() time.Time {
			clkMu.Lock()
			defer clkMu.Unlock()
			return cur
		}

		// Launch 10 concurrent callers against a failing JWKS endpoint; single-flight must issue only 1 HTTP call.
		var wg sync.WaitGroup
		wg.Add(10)
		for i := 0; i < 10; i++ {
			go func() {
				defer wg.Done()
				if _, err := oc.keyFor(context.Background(), "unknown"); err == nil {
					t.Errorf("expected error from failing JWKS")
				}
			}()
		}
		<-started
		// Give sibling goroutines a brief moment to join the in-flight call.
		time.Sleep(25 * time.Millisecond)
		close(release)
		wg.Wait()

		if got := hits.Load(); got != 1 {
			t.Fatalf("single-flight concurrent JWKS calls: got %d HTTP hits want 1", got)
		}

		// Subsequent calls within oidcJWKSMinGap (5s) after a failure must NOT hit /jwks again.
		for _, delta := range []time.Duration{time.Second, 4 * time.Second} {
			clkMu.Lock()
			cur = cur.Add(delta)
			clkMu.Unlock()
			if _, err := oc.keyFor(context.Background(), "unknown"); err == nil {
				t.Fatal("expected error during failure backoff")
			}
		}
		// Wait: 1s + 4s = 5s! Let's keep total delta < 5s before checking backoff.
		if got := hits.Load(); got != 2 {
			t.Fatalf("expected second hit only once >=5s elapsed, got %d", got)
		}

		// Verify strict <5s backoff after the second failure.
		clkMu.Lock()
		cur = cur.Add(3 * time.Second)
		clkMu.Unlock()
		if _, err := oc.keyFor(context.Background(), "unknown"); err == nil {
			t.Fatal("expected error during 3s failure backoff")
		}
		if got := hits.Load(); got != 2 {
			t.Fatalf("failure backoff violated at +3s: got %d HTTP hits want 2", got)
		}

		// Once JWKS recovers and >=5s passes, refresh succeeds.
		failMode.Store(false)
		clkMu.Lock()
		cur = cur.Add(3 * time.Second) // total 6s since last attempt
		clkMu.Unlock()
		if _, err := oc.keyFor(context.Background(), "rsa1"); err != nil {
			t.Fatalf("expected recovery after backoff: %v", err)
		}
		if got := hits.Load(); got != 3 {
			t.Fatalf("expected 3 total HTTP hits after recovery, got %d", got)
		}
	})
}
