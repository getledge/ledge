package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// softWebAuthnKey is a minimal software P-256 WebAuthn authenticator ("none"
// attestation) for end-to-end passkey registration and login tests.
type softWebAuthnKey struct {
	t      *testing.T
	rpID   string
	origin string
	key    *ecdsa.PrivateKey
	credID []byte
	count  uint32
	noUV   bool
}

func newSoftWebAuthnKey(t *testing.T, rpID, origin string) *softWebAuthnKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return &softWebAuthnKey{t: t, rpID: rpID, origin: origin, key: k, credID: id}
}

func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	default:
		return []byte{major<<5 | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

func cborInt(v int) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}

func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }
func cborMap(n int) []byte      { return cborHead(5, uint64(n)) }
func cborCat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func (k *softWebAuthnKey) coseKey() []byte {
	x, y := make([]byte, 32), make([]byte, 32)
	k.key.PublicKey.X.FillBytes(x)
	k.key.PublicKey.Y.FillBytes(y)
	return cborCat(cborMap(5), cborInt(1), cborInt(2), cborInt(3), cborInt(-7), cborInt(-1), cborInt(1), cborInt(-2), cborBytes(x), cborInt(-3), cborBytes(y))
}

func (k *softWebAuthnKey) authData(attested bool) []byte {
	h := sha256.Sum256([]byte(k.rpID))
	flags := byte(0x01) // UP
	if !k.noUV {
		flags |= 0x04 // UV
	}
	if attested {
		flags |= 0x40 // AT
	}
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], k.count)
	out := cborCat(h[:], []byte{flags}, cnt[:])
	if attested {
		aaguid := make([]byte, 16)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(k.credID)))
		out = cborCat(out, aaguid, l[:], k.credID, k.coseKey())
	}
	return out
}

func (k *softWebAuthnKey) registerJSON(challenge string) string {
	b64u := base64.RawURLEncoding
	clientData, _ := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challenge,
		"origin":    k.origin,
	})
	attObj := cborCat(
		cborMap(3),
		cborText("fmt"), cborText("none"),
		cborText("attStmt"), cborMap(0),
		cborText("authData"), cborBytes(k.authData(true)),
	)
	resp, _ := json.Marshal(map[string]any{
		"id":    b64u.EncodeToString(k.credID),
		"rawId": b64u.EncodeToString(k.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64u.EncodeToString(clientData),
			"attestationObject": b64u.EncodeToString(attObj),
			"transports":        []string{"internal"},
		},
	})
	return string(resp)
}

func (k *softWebAuthnKey) assertJSON(challenge string) string {
	b64u := base64.RawURLEncoding
	k.count++
	clientData, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challenge,
		"origin":    k.origin,
	})
	ad := k.authData(false)
	cdHash := sha256.Sum256(clientData)
	sigHash := sha256.Sum256(append(append([]byte(nil), ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, sigHash[:])
	if err != nil {
		k.t.Fatal(err)
	}
	resp, _ := json.Marshal(map[string]any{
		"id":    b64u.EncodeToString(k.credID),
		"rawId": b64u.EncodeToString(k.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64u.EncodeToString(clientData),
			"authenticatorData": b64u.EncodeToString(ad),
			"signature":         b64u.EncodeToString(sig),
		},
	})
	return string(resp)
}

func TestOwnerAuthSetupPasskeyLoginAndSecurityManagement(t *testing.T) {
	store := openTempStore(t)
	now := time.Date(2026, 12, 29, 15, 30, 0, 0, time.UTC)
	store.SetAuthClock(func() time.Time { return now })

	const (
		rpID   = "logs.example.invalid"
		origin = "https://logs.example.invalid"
	)

	srv, err := NewWithConfig(store, Config{
		Origin:        origin,
		TrustTLSProxy: true,
		OwnerAuth:     true,
	})
	if err != nil {
		t.Fatalf("NewWithConfig owner auth: %v", err)
	}

	extractCookie := func(rr *httptest.ResponseRecorder, name string) *http.Cookie {
		for _, c := range rr.Result().Cookies() {
			if c.Name == name && c.MaxAge >= 0 && c.Value != "" {
				return c
			}
		}
		return nil
	}
	doReq := func(method, path string, form url.Values, ip string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		var body *strings.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		} else {
			body = strings.NewReader("")
		}
		req := httptest.NewRequest(method, "http://"+rpID+path, body)
		req.Host = rpID
		req.RemoteAddr = "127.0.0.1:41234"
		if ip != "" {
			req.Header.Set("X-Real-IP", ip)
		}
		if method == http.MethodPost {
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for _, c := range cookies {
			if c != nil {
				req.AddCookie(c)
			}
		}
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		return rr
	}
	csrfRe := regexp.MustCompile(`data-csrf="([0-9a-f]{64})"`)
	hiddenCSRFRe := regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`)

	// 1. GET / unauth -> /login
	if rr := doReq(http.MethodGet, "/", nil, ""); rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/login" {
		t.Fatalf("GET / unauth: code=%d loc=%q", rr.Code, rr.Header().Get("Location"))
	}

	// 2. Mint setup link via store (same as `ledge setup-owner`), set password, verify single-use.
	setupTok, err := store.EnsureOwnerAndCreateSetupLink(context.Background(), "scott", "ws_prod", false)
	if err != nil {
		t.Fatal(err)
	}
	if rr := doReq(http.MethodGet, "/setup/"+setupTok, nil, ""); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Set your owner password") {
		t.Fatalf("GET /setup: code=%d body=%s", rr.Code, rr.Body.String())
	}
	pass := "correct-horse-battery-staple-99"
	setupPost := doReq(http.MethodPost, "/setup/"+setupTok, url.Values{"password": {pass}, "confirm": {pass}}, "203.0.113.10")
	if setupPost.Code != http.StatusSeeOther || setupPost.Header().Get("Location") != "/setup/passkey" {
		t.Fatalf("POST /setup: code=%d loc=%q body=%s", setupPost.Code, setupPost.Header().Get("Location"), setupPost.Body.String())
	}
	enrollCookie := extractCookie(setupPost, hostSessionCookie)
	if enrollCookie == nil || !enrollCookie.Secure || !enrollCookie.HttpOnly {
		t.Fatalf("missing secure enroll cookie: %+v", enrollCookie)
	}

	// Reusing setup link fails.
	if rr := doReq(http.MethodGet, "/setup/"+setupTok, nil, ""); rr.Code != http.StatusNotFound {
		t.Fatalf("replayed setup link: code=%d want 404", rr.Code)
	}

	// Staged enroll session CANNOT access /investigate!
	if rr := doReq(http.MethodGet, "/investigate", nil, "", enrollCookie); rr.Code != http.StatusUnauthorized {
		t.Fatalf("enroll session must not access /investigate, got %d", rr.Code)
	}

	// Password-only login BEFORE passkey enrolled must be rejected (403).
	if rr := doReq(http.MethodPost, "/login", url.Values{"username": {"scott"}, "password": {pass}}, "203.0.113.11"); rr.Code != http.StatusForbidden {
		t.Fatalf("login before passkey enrolled must be 403, got %d", rr.Code)
	}

	// 3. Complete Step 2 of 2 setup: enroll first passkey via WebAuthn!
	setupPKPage := doReq(http.MethodGet, "/setup/passkey", nil, "", enrollCookie)
	if setupPKPage.Code != http.StatusOK {
		t.Fatalf("GET /setup/passkey: %d", setupPKPage.Code)
	}
	m := csrfRe.FindStringSubmatch(setupPKPage.Body.String())
	if len(m) != 2 {
		t.Fatalf("missing data-csrf on /setup/passkey")
	}
	enrollCSRF := m[1]

	regBegin := doReq(http.MethodPost, "/passkeys/begin", url.Values{"csrf": {enrollCSRF}}, "203.0.113.10", enrollCookie)
	if regBegin.Code != http.StatusOK {
		t.Fatalf("POST /passkeys/begin: %d %s", regBegin.Code, regBegin.Body.String())
	}
	ceremCookie := extractCookie(regBegin, hostCeremonyCookie)
	var regOpts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(regBegin.Body.Bytes(), &regOpts); err != nil || regOpts.PublicKey.Challenge == "" {
		t.Fatalf("decode reg options: %v %s", err, regBegin.Body.String())
	}

	key1 := newSoftWebAuthnKey(t, rpID, origin)
	regFinish := doReq(http.MethodPost, "/passkeys/finish", url.Values{
		"csrf":       {enrollCSRF},
		"name":       {"MacBook Touch ID"},
		"credential": {key1.registerJSON(regOpts.PublicKey.Challenge)},
	}, "203.0.113.10", enrollCookie, ceremCookie)
	if regFinish.Code != http.StatusOK || !strings.Contains(regFinish.Body.String(), `"/investigate"`) {
		t.Fatalf("POST /passkeys/finish: %d %s", regFinish.Code, regFinish.Body.String())
	}
	fullCookie := extractCookie(regFinish, hostSessionCookie)
	if fullCookie == nil || fullCookie.Value == enrollCookie.Value {
		t.Fatalf("expected rotated full session cookie after enrollment")
	}

	// Old enroll cookie is revoked; new full cookie accesses /investigate, /admin/sources (with Passkeys in rail), and /security!
	if rr := doReq(http.MethodGet, "/investigate", nil, "", enrollCookie); rr.Code != http.StatusUnauthorized {
		t.Fatalf("old enroll cookie must be revoked, got %d", rr.Code)
	}
	if rr := doReq(http.MethodGet, "/investigate", nil, "", fullCookie); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `href="/admin/sources">Admin</a>`) || strings.Contains(rr.Body.String(), `href="/security"`) {
		t.Fatalf("GET /investigate with full owner cookie: %d", rr.Code)
	}
	if rr := doReq(http.MethodGet, "/admin/sources", nil, "", fullCookie); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `href="/security"`) {
		t.Fatalf("GET /admin/sources with full owner cookie missing Passkeys rail link: %d", rr.Code)
	}

	// 4. Add a second backup passkey on /security, verify remove guard + removal!
	secPage := doReq(http.MethodGet, "/security", nil, "", fullCookie)
	if secPage.Code != http.StatusOK || !strings.Contains(secPage.Body.String(), "MacBook Touch ID") || !strings.Contains(secPage.Body.String(), "only passkey") || !strings.Contains(secPage.Body.String(), `class="admin-rail"`) {
		t.Fatalf("GET /security: %d %s", secPage.Code, secPage.Body.String())
	}
	secCSRF := csrfRe.FindStringSubmatch(secPage.Body.String())[1]

	reg2Begin := doReq(http.MethodPost, "/passkeys/begin", url.Values{"csrf": {secCSRF}}, "203.0.113.10", fullCookie)
	if reg2Begin.Code != http.StatusOK {
		t.Fatalf("second passkey begin: %d %s", reg2Begin.Code, reg2Begin.Body.String())
	}
	cerem2 := extractCookie(reg2Begin, hostCeremonyCookie)
	var reg2Opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(reg2Begin.Body.Bytes(), &reg2Opts)
	key2 := newSoftWebAuthnKey(t, rpID, origin)
	reg2Finish := doReq(http.MethodPost, "/passkeys/finish", url.Values{
		"csrf":       {secCSRF},
		"name":       {"iPhone Face ID"},
		"credential": {key2.registerJSON(reg2Opts.PublicKey.Challenge)},
	}, "203.0.113.10", fullCookie, cerem2)
	if reg2Finish.Code != http.StatusOK || !strings.Contains(reg2Finish.Body.String(), `"/security"`) {
		t.Fatalf("second passkey finish: %d %s", reg2Finish.Code, reg2Finish.Body.String())
	}

	keys, err := store.ListOwnerPasskeys(context.Background(), "scott")
	if err != nil || len(keys) != 2 {
		t.Fatalf("expected 2 passkeys, got %d err=%v", len(keys), err)
	}
	// Remove key2 -> succeeds; trying to remove last remaining key1 -> 409 Conflict!
	secPage2 := doReq(http.MethodGet, "/security", nil, "", fullCookie)
	rmCSRF := hiddenCSRFRe.FindStringSubmatch(secPage2.Body.String())[1]
	rm2 := doReq(http.MethodPost, "/security/passkeys/remove", url.Values{"csrf": {rmCSRF}, "id": {strconv.FormatInt(keys[1].ID, 10)}}, "203.0.113.10", fullCookie)
	if rm2.Code != http.StatusOK || !strings.Contains(rm2.Body.String(), "Passkey removed.") {
		t.Fatalf("remove key2: %d %s", rm2.Code, rm2.Body.String())
	}
	rm1 := doReq(http.MethodPost, "/security/passkeys/remove", url.Values{"csrf": {rmCSRF}, "id": {strconv.FormatInt(keys[0].ID, 10)}}, "203.0.113.10", fullCookie)
	if rm1.Code != http.StatusConflict {
		t.Fatalf("removing last passkey must be 409, got %d", rm1.Code)
	}

	// 5. Normal two-step sign-in: Step 1 (password) -> Step 2 (passkey assertion)!
	step1 := doReq(http.MethodPost, "/login", url.Values{"username": {"scott"}, "password": {pass}}, "203.0.113.20")
	if step1.Code != http.StatusSeeOther || step1.Header().Get("Location") != "/login/passkey" {
		t.Fatalf("step 1 login: %d loc=%q", step1.Code, step1.Header().Get("Location"))
	}
	stageLoginCookie := extractCookie(step1, hostSessionCookie)
	// Staged passkey_login session CANNOT access /investigate!
	if rr := doReq(http.MethodGet, "/investigate", nil, "", stageLoginCookie); rr.Code != http.StatusUnauthorized {
		t.Fatalf("staged login session must not access /investigate, got %d", rr.Code)
	}

	pkPage := doReq(http.MethodGet, "/login/passkey", nil, "", stageLoginCookie)
	if pkPage.Code != http.StatusOK {
		t.Fatalf("GET /login/passkey: %d", pkPage.Code)
	}
	loginCSRF := csrfRe.FindStringSubmatch(pkPage.Body.String())[1]

	loginBegin := doReq(http.MethodPost, "/login/passkey/begin", url.Values{"csrf": {loginCSRF}}, "203.0.113.20", stageLoginCookie)
	if loginBegin.Code != http.StatusOK {
		t.Fatalf("POST /login/passkey/begin: %d %s", loginBegin.Code, loginBegin.Body.String())
	}
	loginCerem := extractCookie(loginBegin, hostCeremonyCookie)
	var loginOpts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(loginBegin.Body.Bytes(), &loginOpts)

	loginFinish := doReq(http.MethodPost, "/login/passkey/finish", url.Values{
		"csrf":       {loginCSRF},
		"credential": {key1.assertJSON(loginOpts.PublicKey.Challenge)},
	}, "203.0.113.20", stageLoginCookie, loginCerem)
	if loginFinish.Code != http.StatusOK || !strings.Contains(loginFinish.Body.String(), `"/investigate"`) {
		t.Fatalf("POST /login/passkey/finish: %d %s", loginFinish.Code, loginFinish.Body.String())
	}
	finalCookie := extractCookie(loginFinish, hostSessionCookie)
	if finalCookie == nil || finalCookie.Value == stageLoginCookie.Value {
		t.Fatalf("expected rotated full session after passkey login")
	}
	if rr := doReq(http.MethodGet, "/investigate", nil, "", finalCookie); rr.Code != http.StatusOK {
		t.Fatalf("GET /investigate after 2FA passkey login: %d", rr.Code)
	}

	// 6. Rate limiting on password brute-force behind TrustTLSProxy.
	got429 := false
	for i := 0; i < 8; i++ {
		if rr := doReq(http.MethodPost, "/login", url.Values{"username": {"scott"}, "password": {"wrong-pass"}}, "203.0.113.99"); rr.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 rate limit on repeated bad password logins")
	}
}
