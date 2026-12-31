package server

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/getledge/ledge/internal/storage/sqlite"
)

const (
	oidcStateCookie     = "ledge_oidc_state"
	hostOIDCStateCookie = "__Host-ledge_oidc_state"
	oidcStateTTL        = 5 * time.Minute
	oidcMaxRespBytes    = 256 * 1024
	oidcMaxSkew         = 5 * time.Minute
	oidcJWKSMinGap      = 5 * time.Second
	maxUsedOIDCStates   = 4096
	maxSealedCookieLen  = 1024
)

type jwkEntry struct {
	pub crypto.PublicKey
	alg string
}

type jwksRefreshCall struct {
	done chan struct{}
	err  error
}

type sealedOIDCState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Exp      int64  `json:"e"`
}

type oidcClient struct {
	issuer       string
	clientID     string
	clientSecret string
	audience     string
	redirectURL  string
	authURL      string
	tokenURL     string
	jwksURL      string
	discoveryURL string
	httpClient   *http.Client
	stateAEAD    cipher.AEAD
	now          func() time.Time

	usedMu     sync.Mutex
	usedStates map[string]int64

	mu           sync.Mutex
	keys         map[string]jwkEntry
	jwksAttempt  time.Time
	jwksInFlight *jwksRefreshCall
}

func newOIDCClient(cfg OIDCConfig, origin string) (*oidcClient, error) {
	if err := validateHTTPSURL(cfg.Issuer); err != nil {
		return nil, errors.New("oidc issuer must be https URL")
	}
	if cfg.ClientID == "" {
		return nil, errors.New("oidc client_id required")
	}
	wantRedirect := origin + "/auth/callback"
	if cfg.RedirectURL == "" {
		cfg.RedirectURL = wantRedirect
	}
	if cfg.RedirectURL != wantRedirect {
		return nil, errors.New("oidc redirect_url must match origin /auth/callback")
	}
	aud := cfg.Audience
	if aud == "" {
		aud = cfg.ClientID
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		cp := *hc
		if cp.Timeout <= 0 || cp.Timeout > 10*time.Second {
			cp.Timeout = 5 * time.Second
		}
		cp.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		hc = &cp
	}

	var stateKey [32]byte
	if _, err := rand.Read(stateKey[:]); err != nil {
		return nil, errors.New("failed to generate oidc state key")
	}
	block, err := aes.NewCipher(stateKey[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	oc := &oidcClient{
		issuer:       cfg.Issuer,
		clientID:     cfg.ClientID,
		clientSecret: cfg.ClientSecret,
		audience:     aud,
		redirectURL:  cfg.RedirectURL,
		authURL:      cfg.AuthorizationEndpoint,
		tokenURL:     cfg.TokenEndpoint,
		jwksURL:      cfg.JWKSURL,
		discoveryURL: cfg.DiscoveryURL,
		httpClient:   hc,
		stateAEAD:    aead,
		now:          time.Now,
		usedStates:   map[string]int64{},
		keys:         map[string]jwkEntry{},
	}
	for _, u := range []string{oc.authURL, oc.tokenURL, oc.jwksURL} {
		if u != "" {
			if err := validateHTTPSURL(u); err != nil {
				return nil, errors.New("oidc endpoints must be https")
			}
		}
	}
	if oc.authURL == "" || oc.tokenURL == "" || oc.jwksURL == "" {
		if oc.discoveryURL == "" {
			oc.discoveryURL = strings.TrimRight(oc.issuer, "/") + "/.well-known/openid-configuration"
		}
		if err := validateHTTPSURL(oc.discoveryURL); err != nil {
			return nil, errors.New("oidc discovery url must be https")
		}
	}
	return oc, nil
}

func validateHTTPSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must be https")
	}
	return nil
}

func (c *oidcClient) currentTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *oidcClient) stateAAD(cookieName string) []byte {
	return []byte("ledge-oidc-state-v1|" + cookieName + "|" + c.issuer)
}

func (c *oidcClient) sealState(cookieName, state, nonce, verifier string, exp int64) (string, error) {
	plain, err := json.Marshal(sealedOIDCState{
		State:    state,
		Nonce:    nonce,
		Verifier: verifier,
		Exp:      exp,
	})
	if err != nil {
		return "", err
	}
	iv := make([]byte, c.stateAEAD.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := c.stateAEAD.Seal(iv, iv, plain, c.stateAAD(cookieName))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (c *oidcClient) openState(cookieName, rawCookie, wantState string, now time.Time) (nonce, verifier string, exp int64, ok bool) {
	if len(rawCookie) == 0 || len(rawCookie) > maxSealedCookieLen {
		return "", "", 0, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(rawCookie)
	if err != nil {
		return "", "", 0, false
	}
	ns := c.stateAEAD.NonceSize()
	if len(raw) < ns+c.stateAEAD.Overhead() {
		return "", "", 0, false
	}
	plain, err := c.stateAEAD.Open(nil, raw[:ns], raw[ns:], c.stateAAD(cookieName))
	if err != nil {
		return "", "", 0, false
	}
	var st sealedOIDCState
	if err := json.Unmarshal(plain, &st); err != nil {
		return "", "", 0, false
	}
	if len(st.State) != 64 || st.Nonce == "" || st.Verifier == "" || st.Exp <= 0 {
		return "", "", 0, false
	}
	if subtle.ConstantTimeCompare([]byte(st.State), []byte(wantState)) != 1 {
		return "", "", 0, false
	}
	if now.UTC().UnixMicro() >= st.Exp {
		return "", "", 0, false
	}
	return st.Nonce, st.Verifier, st.Exp, true
}

func (c *oidcClient) consumeState(state string, exp int64, now time.Time) bool {
	key := sha256Hex(state)
	nowMicro := now.UTC().UnixMicro()

	c.usedMu.Lock()
	defer c.usedMu.Unlock()

	for k, e := range c.usedStates {
		if e <= nowMicro {
			delete(c.usedStates, k)
		}
	}
	if _, seen := c.usedStates[key]; seen {
		return false
	}
	if len(c.usedStates) >= maxUsedOIDCStates {
		return false
	}
	c.usedStates[key] = exp
	return true
}

func (c *oidcClient) ensureEndpoints(ctx context.Context) (authURL, tokenURL, jwksURL string, err error) {
	c.mu.Lock()
	if c.authURL != "" && c.tokenURL != "" && c.jwksURL != "" {
		authURL, tokenURL, jwksURL = c.authURL, c.tokenURL, c.jwksURL
		c.mu.Unlock()
		return authURL, tokenURL, jwksURL, nil
	}
	needAuth := c.authURL == ""
	needToken := c.tokenURL == ""
	needJWKS := c.jwksURL == ""
	discURL := c.discoveryURL
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return "", "", "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", "", errors.New("oidc discovery failed")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxRespBytes+1))
	if err != nil || len(raw) > oidcMaxRespBytes {
		return "", "", "", errors.New("oidc discovery unreadable")
	}
	var doc struct {
		Issuer                string `json:"issuer"`
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		JWKSURI               string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", "", "", err
	}
	if doc.Issuer != c.issuer {
		return "", "", "", errors.New("oidc discovery issuer mismatch")
	}
	if needAuth {
		if err := validateHTTPSURL(doc.AuthorizationEndpoint); err != nil {
			return "", "", "", errors.New("oidc discovery endpoint invalid")
		}
	}
	if needToken {
		if err := validateHTTPSURL(doc.TokenEndpoint); err != nil {
			return "", "", "", errors.New("oidc discovery endpoint invalid")
		}
	}
	if needJWKS {
		if err := validateHTTPSURL(doc.JWKSURI); err != nil {
			return "", "", "", errors.New("oidc discovery endpoint invalid")
		}
	}
	c.mu.Lock()
	if c.authURL == "" {
		c.authURL = doc.AuthorizationEndpoint
	}
	if c.tokenURL == "" {
		c.tokenURL = doc.TokenEndpoint
	}
	if c.jwksURL == "" {
		c.jwksURL = doc.JWKSURI
	}
	authURL, tokenURL, jwksURL = c.authURL, c.tokenURL, c.jwksURL
	c.mu.Unlock()
	return authURL, tokenURL, jwksURL, nil
}

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if allowed, waitSec := s.authLimiter.allow("login:"+s.clientIPKeyForRequest(r), s.store.AuthNow()); !allowed {
		s.diag.authDenied.Add(1)
		w.Header().Set("Retry-After", strconv.Itoa(waitSec))
		safeError(w, http.StatusTooManyRequests, "rate_limited", "Rate limit exceeded", true)
		return
	}
	authURL, _, _, err := s.oidc.ensureEndpoints(r.Context())
	if err != nil {
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Identity provider unavailable", true)
		return
	}
	stateRaw, err := randHexString(32)
	if err != nil {
		safeError(w, http.StatusInternalServerError, "internal", "Internal error", false)
		return
	}
	nonce, err := randHexString(32)
	if err != nil {
		safeError(w, http.StatusInternalServerError, "internal", "Internal error", false)
		return
	}
	verifierBytes := make([]byte, 32)
	if _, err := rand.Read(verifierBytes); err != nil {
		safeError(w, http.StatusInternalServerError, "internal", "Internal error", false)
		return
	}
	verifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	cookieName := s.oidcStateCookieName()
	exp := s.store.AuthNow().UTC().Add(oidcStateTTL).UnixMicro()
	sealed, err := s.oidc.sealState(cookieName, stateRaw, nonce, verifier, exp)
	if err != nil {
		safeError(w, http.StatusInternalServerError, "internal", "Internal error", false)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    sealed,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(oidcStateTTL.Seconds()),
	})

	u, err := url.Parse(authURL)
	if err != nil {
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Identity provider unavailable", true)
		return
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", s.oidc.clientID)
	q.Set("redirect_uri", s.oidc.redirectURL)
	q.Set("scope", "openid")
	q.Set("state", stateRaw)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()

	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if allowed, waitSec := s.authLimiter.allow("callback:"+s.clientIPKeyForRequest(r), s.store.AuthNow()); !allowed {
		s.diag.authDenied.Add(1)
		w.Header().Set("Retry-After", strconv.Itoa(waitSec))
		safeError(w, http.StatusTooManyRequests, "rate_limited", "Rate limit exceeded", true)
		return
	}
	if len(r.URL.RawQuery) > 2048 {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid callback", false)
		return
	}
	q := r.URL.Query()
	for k := range q {
		switch k {
		case "code", "state", "error", "error_description", "iss", "session_state":
		default:
			s.diag.authDenied.Add(1)
			safeError(w, http.StatusBadRequest, "invalid_query", "Invalid callback", false)
			return
		}
	}
	if q.Get("error") != "" {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return
	}
	code := q.Get("code")
	state := q.Get("state")
	if code == "" || len(state) != 64 || len(code) > 1024 {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return
	}
	if issParam := q.Get("iss"); issParam != "" && issParam != s.oidc.issuer {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return
	}

	cookieName := s.oidcStateCookieName()
	stateCookie, err := uniqueCookie(r, cookieName)
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	if err != nil {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return
	}

	now := s.store.AuthNow().UTC()
	nonce, verifier, exp, ok := s.oidc.openState(cookieName, stateCookie.Value, state, now)
	if !ok || !s.oidc.consumeState(state, exp, now) {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return
	}

	idToken, err := s.oidc.exchangeCode(r.Context(), code, verifier)
	if err != nil {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return
	}
	sub, err := s.oidc.verifyIDToken(r.Context(), idToken, nonce, s.store.AuthNow().UTC())
	if err != nil {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return
	}

	member, err := s.store.LookupMembership(r.Context(), s.oidc.issuer, sub)
	if err != nil {
		s.diag.authDenied.Add(1)
		if errors.Is(err, sqlite.ErrForbidden) {
			safeError(w, http.StatusForbidden, "forbidden", "Forbidden", false)
			return
		}
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		return
	}

	rawSess, err := s.createSession(r.Context(), member.WorkspaceID, member.Role, member.Issuer, member.Subject, false)
	if err != nil {
		if errors.Is(err, sqlite.ErrBusy) {
			w.Header().Set("Retry-After", "5")
			safeError(w, http.StatusServiceUnavailable, "busy", "Service busy", true)
			return
		}
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		return
	}

	s.setSessionCookie(w, rawSess)
	http.Redirect(w, r, "/investigate", http.StatusSeeOther)
}

func (c *oidcClient) exchangeCode(ctx context.Context, code, verifier string) (string, error) {
	_, tokenURL, _, err := c.ensureEndpoints(ctx)
	if err != nil {
		return "", err
	}
	vals := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {c.redirectURL},
		"client_id":     {c.clientID},
		"code_verifier": {verifier},
	}
	if c.clientSecret != "" {
		vals.Set("client_secret", c.clientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(vals.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("token exchange failed")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxRespBytes+1))
	if err != nil || len(raw) > oidcMaxRespBytes {
		return "", errors.New("token response too large")
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil || tok.IDToken == "" {
		return "", errors.New("missing id_token")
	}
	return tok.IDToken, nil
}

func (c *oidcClient) verifyIDToken(ctx context.Context, rawJWT, wantNonce string, now time.Time) (string, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed jwt")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", errors.New("bad jwt header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return "", errors.New("bad jwt header json")
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return "", errors.New("unsupported jwt alg")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("bad jwt sig")
	}

	entry, err := c.keyFor(ctx, hdr.Kid)
	if err != nil {
		return "", err
	}
	if entry.alg != "" && entry.alg != hdr.Alg {
		return "", errors.New("jwk alg mismatch")
	}
	key := entry.pub
	signingInput := []byte(parts[0] + "." + parts[1])
	digest := sha256.Sum256(signingInput)
	switch hdr.Alg {
	case "RS256":
		rk, ok := key.(*rsa.PublicKey)
		if !ok {
			return "", errors.New("key type mismatch")
		}
		if err := rsa.VerifyPKCS1v15(rk, crypto.SHA256, digest[:], sig); err != nil {
			return "", errors.New("invalid rsa signature")
		}
	case "ES256":
		ek, ok := key.(*ecdsa.PublicKey)
		if !ok || ek.Curve != elliptic.P256() {
			return "", errors.New("key type mismatch")
		}
		if len(sig) != 64 {
			return "", errors.New("invalid ecdsa signature length")
		}
		rInt := new(big.Int).SetBytes(sig[:32])
		sInt := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(ek, digest[:], rInt, sInt) {
			return "", errors.New("invalid ecdsa signature")
		}
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("bad jwt payload")
	}
	var claims struct {
		Iss   string          `json:"iss"`
		Sub   string          `json:"sub"`
		Aud   json.RawMessage `json:"aud"`
		Azp   string          `json:"azp"`
		Exp   *int64          `json:"exp"`
		Iat   *int64          `json:"iat"`
		Nbf   *int64          `json:"nbf"`
		Nonce string          `json:"nonce"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return "", errors.New("bad jwt claims")
	}
	if claims.Iss != c.issuer {
		return "", errors.New("issuer mismatch")
	}
	if claims.Sub == "" || len(claims.Sub) > 255 {
		return "", errors.New("invalid subject")
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(wantNonce)) != 1 {
		return "", errors.New("nonce mismatch")
	}
	if !verifyAudience(claims.Aud, c.audience, c.clientID, claims.Azp) {
		return "", errors.New("audience mismatch")
	}
	if claims.Exp == nil {
		return "", errors.New("missing exp")
	}
	nowSec := now.Unix()
	if nowSec >= *claims.Exp {
		return "", errors.New("token expired")
	}
	if claims.Nbf != nil && nowSec+int64(oidcMaxSkew.Seconds()) < *claims.Nbf {
		return "", errors.New("token not yet valid")
	}
	if claims.Iat != nil && *claims.Iat > nowSec+int64(oidcMaxSkew.Seconds()) {
		return "", errors.New("token issued in future")
	}
	return claims.Sub, nil
}

func verifyAudience(raw json.RawMessage, wantAud, clientID, azp string) bool {
	if len(raw) == 0 {
		return false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		if single != wantAud {
			return false
		}
		if azp != "" && azp != clientID {
			return false
		}
		return true
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil || len(list) == 0 {
		return false
	}
	found := false
	for _, a := range list {
		if a == wantAud {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	if len(list) > 1 && azp != clientID {
		return false
	}
	if azp != "" && azp != clientID {
		return false
	}
	return true
}

func (c *oidcClient) lookupKeyLocked(kid string) (jwkEntry, bool) {
	if entry, ok := c.keys[kid]; ok {
		return entry, true
	}
	if kid == "" && len(c.keys) == 1 {
		for _, entry := range c.keys {
			return entry, true
		}
	}
	return jwkEntry{}, false
}

func (c *oidcClient) keyFor(ctx context.Context, kid string) (jwkEntry, error) {
	c.mu.Lock()
	if entry, ok := c.lookupKeyLocked(kid); ok {
		c.mu.Unlock()
		return entry, nil
	}
	c.mu.Unlock()

	if err := c.refreshJWKS(ctx); err != nil {
		return jwkEntry{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.lookupKeyLocked(kid); ok {
		return entry, nil
	}
	return jwkEntry{}, errors.New("unknown jwk kid")
}

func (c *oidcClient) refreshJWKS(ctx context.Context) error {
	c.mu.Lock()
	if call := c.jwksInFlight; call != nil {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if !c.jwksAttempt.IsZero() && c.currentTime().Sub(c.jwksAttempt) < oidcJWKSMinGap {
		c.mu.Unlock()
		return errors.New("unknown jwk kid")
	}
	call := &jwksRefreshCall{done: make(chan struct{})}
	c.jwksInFlight = call
	c.mu.Unlock()

	var parsed map[string]jwkEntry
	var err error
	defer func() {
		c.mu.Lock()
		c.jwksAttempt = c.currentTime()
		if err == nil && parsed != nil {
			c.keys = parsed
		}
		call.err = err
		c.jwksInFlight = nil
		close(call.done)
		c.mu.Unlock()
	}()

	parsed, err = c.fetchJWKS(ctx)
	return err
}

func (c *oidcClient) fetchJWKS(ctx context.Context) (map[string]jwkEntry, error) {
	_, _, jwksURL, err := c.ensureEndpoints(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("jwks fetch failed")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxRespBytes+1))
	if err != nil || len(raw) > oidcMaxRespBytes {
		return nil, errors.New("jwks too large")
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, err
	}
	seenKids := make(map[string]struct{}, len(set.Keys))
	parsed := make(map[string]jwkEntry, len(set.Keys))
	for _, jwk := range set.Keys {
		if jwk.Use != "" && jwk.Use != "sig" {
			continue
		}
		if jwk.Kid != "" {
			if _, dup := seenKids[jwk.Kid]; dup {
				return nil, errors.New("duplicate jwk kid")
			}
			seenKids[jwk.Kid] = struct{}{}
		}
		switch jwk.Kty {
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(jwk.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(jwk.E)
			if err1 != nil || err2 != nil || len(nb) == 0 || len(nb) > 2048 || len(eb) == 0 || len(eb) > 8 {
				continue
			}
			nInt := new(big.Int).SetBytes(nb)
			if nInt.BitLen() < 2048 || nInt.BitLen() > 8192 {
				continue
			}
			eVal := new(big.Int).SetBytes(eb)
			if !eVal.IsInt64() || eVal.Bit(0) != 1 || eVal.Int64() < 3 || eVal.Int64() > 1<<31-1 {
				continue
			}
			parsed[jwk.Kid] = jwkEntry{
				pub: &rsa.PublicKey{
					N: nInt,
					E: int(eVal.Int64()),
				},
				alg: jwk.Alg,
			}
		case "EC":
			if jwk.Crv != "P-256" {
				continue
			}
			xb, err1 := base64.RawURLEncoding.DecodeString(jwk.X)
			yb, err2 := base64.RawURLEncoding.DecodeString(jwk.Y)
			if err1 != nil || err2 != nil || len(xb) != 32 || len(yb) != 32 {
				continue
			}
			xInt := new(big.Int).SetBytes(xb)
			yInt := new(big.Int).SetBytes(yb)
			if !elliptic.P256().IsOnCurve(xInt, yInt) {
				continue
			}
			parsed[jwk.Kid] = jwkEntry{
				pub: &ecdsa.PublicKey{
					Curve: elliptic.P256(),
					X:     xInt,
					Y:     yInt,
				},
				alg: jwk.Alg,
			}
		}
	}
	if len(parsed) == 0 {
		return nil, errors.New("no valid jwks keys")
	}
	return parsed, nil
}

func randHexString(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
