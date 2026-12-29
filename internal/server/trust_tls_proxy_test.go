package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTrustTLSProxyConfigGuardsAndHeaders(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)

	validOIDC := &OIDCConfig{
		Issuer:                idp.srv.URL,
		ClientID:              "ledge-proxy-client",
		RedirectURL:           "https://logs.example.invalid/auth/callback",
		AuthorizationEndpoint: idp.srv.URL + "/authorize",
		TokenEndpoint:         idp.srv.URL + "/token",
		JWKSURL:               idp.srv.URL + "/jwks",
		HTTPClient:            idp.srv.Client(),
	}

	// Reject TrustTLSProxy without https origin.
	if _, err := NewWithConfig(store, Config{
		Origin:        "http://logs.example.invalid",
		TrustTLSProxy: true,
		OIDC:          validOIDC,
	}); err == nil {
		t.Fatal("expected error for http origin with TrustTLSProxy")
	}

	// Reject TrustTLSProxy combined with direct TLS.
	if _, err := NewWithConfig(store, Config{
		Origin:        "https://logs.example.invalid",
		TLS:           true,
		TrustTLSProxy: true,
		OIDC:          validOIDC,
	}); err == nil {
		t.Fatal("expected error for TLS + TrustTLSProxy")
	}

	// Reject TrustTLSProxy without OIDC.
	if _, err := NewWithConfig(store, Config{
		Origin:        "https://logs.example.invalid",
		TrustTLSProxy: true,
	}); err == nil {
		t.Fatal("expected error for TrustTLSProxy without OIDC")
	}

	// Reject TrustTLSProxy with synthetic loopback tokens.
	if _, err := NewWithConfig(store, Config{
		Origin:        "https://logs.example.invalid",
		TrustTLSProxy: true,
		OIDC:          validOIDC,
		ReadToken:     strings.Repeat("a", 64),
		WriteToken:    strings.Repeat("b", 64),
	}); err == nil {
		t.Fatal("expected error for synthetic tokens with TrustTLSProxy")
	}

	// Valid TrustTLSProxy server accepts matching Host, emits HSTS and __Host- Secure OIDC state cookie.
	srv, err := NewWithConfig(store, Config{
		Origin:        "https://logs.example.invalid",
		TrustTLSProxy: true,
		OIDC:          validOIDC,
	})
	if err != nil {
		t.Fatalf("valid TrustTLSProxy server: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://logs.example.invalid/health", nil)
	req.Host = "logs.example.invalid"
	req.RemoteAddr = "127.0.0.1:41234"
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || rr.Body.String() != "ok" {
		t.Fatalf("/health status=%d body=%q", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Fatalf("missing HSTS header: %q", rr.Header().Get("Strict-Transport-Security"))
	}

	// Mismatched Host header is still rejected.
	badHost := httptest.NewRequest(http.MethodGet, "http://evil.example.invalid/health", nil)
	badHost.Host = "evil.example.invalid"
	badRR := httptest.NewRecorder()
	srv.ServeHTTP(badRR, badHost)
	if badRR.Code != http.StatusForbidden {
		t.Fatalf("mismatched Host status=%d want 403", badRR.Code)
	}

	// /auth/login issues __Host- Secure OIDC state cookie.
	authReq := httptest.NewRequest(http.MethodGet, "http://logs.example.invalid/auth/login", nil)
	authReq.Host = "logs.example.invalid"
	authReq.RemoteAddr = "127.0.0.1:41235"
	authReq.Header.Set("X-Real-IP", "203.0.113.42")
	authRR := httptest.NewRecorder()
	srv.ServeHTTP(authRR, authReq)
	if authRR.Code != http.StatusFound {
		t.Fatalf("/auth/login status=%d want 302", authRR.Code)
	}
	cookies := authRR.Result().Cookies()
	foundHostCookie := false
	for _, c := range cookies {
		if strings.HasPrefix(c.Name, "__Host-") && c.Secure && c.HttpOnly {
			foundHostCookie = true
		}
	}
	if !foundHostCookie {
		t.Fatalf("expected __Host- Secure HttpOnly OIDC state cookie, got %+v", cookies)
	}

	// clientIPKeyForRequest trusts valid X-Real-IP ONLY when TrustTLSProxy=true and peer is loopback.
	rLoop := httptest.NewRequest(http.MethodGet, "/", nil)
	rLoop.RemoteAddr = "127.0.0.1:50000"
	rLoop.Header.Set("X-Real-IP", "198.51.100.7")
	if got := srv.clientIPKeyForRequest(rLoop); got != "198.51.100.7" {
		t.Fatalf("loopback + TrustTLSProxy client IP = %q want 198.51.100.7", got)
	}

	rBadXRI := httptest.NewRequest(http.MethodGet, "/", nil)
	rBadXRI.RemoteAddr = "127.0.0.1:50001"
	rBadXRI.Header.Set("X-Real-IP", "not-an-ip")
	if got := srv.clientIPKeyForRequest(rBadXRI); got != "127.0.0.1" {
		t.Fatalf("invalid X-Real-IP fallback = %q want 127.0.0.1", got)
	}

	rNonLoop := httptest.NewRequest(http.MethodGet, "/", nil)
	rNonLoop.RemoteAddr = "203.0.113.9:50002"
	rNonLoop.Header.Set("X-Real-IP", "198.51.100.8")
	if got := srv.clientIPKeyForRequest(rNonLoop); got != "203.0.113.9" {
		t.Fatalf("non-loopback peer must ignore X-Real-IP, got %q", got)
	}

	// Direct-TLS server (TrustTLSProxy=false) always ignores X-Real-IP even from loopback.
	directSrv, err := NewWithConfig(store, Config{
		Origin: "https://logs.example.invalid",
		TLS:    true,
		OIDC:   validOIDC,
	})
	if err != nil {
		t.Fatalf("direct TLS server: %v", err)
	}
	if got := directSrv.clientIPKeyForRequest(rLoop); got != "127.0.0.1" {
		t.Fatalf("direct TLS server must ignore X-Real-IP, got %q", got)
	}
}
