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
	"testing"
	"time"

	"example.invalid/hearthlog/internal/model"
	"example.invalid/hearthlog/internal/storage/sqlite"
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
	store, err := sqlite.Open(filepath.Join(dir, "hearthlog.db"))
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
