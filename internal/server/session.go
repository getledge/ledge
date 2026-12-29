package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/scott/ledge/internal/model"
	"github.com/scott/ledge/internal/storage/sqlite"
)

const (
	sessionCookie     = "ledge_session"
	hostSessionCookie = "__Host-ledge_session"
	sessionTTL        = 15 * time.Minute
	ownerSessionTTL   = 12 * time.Hour
)

func (s *Server) sessionIssuerAllowed(issuer string) bool {
	switch issuer {
	case "local":
		return s.hasLocal
	case "owner":
		return s.hasOwnerAuth
	default:
		return s.oidc != nil
	}
}

func (s *Server) sessionCookieName() string {
	if s.isHTTPS {
		return hostSessionCookie
	}
	return sessionCookie
}

func (s *Server) oidcStateCookieName() string {
	if s.isHTTPS {
		return hostOIDCStateCookie
	}
	return oidcStateCookie
}

// uniqueCookie returns the single cookie matching name, or ErrUnauthorized if
// absent or duplicated (preventing subdomain cookie tossing).
func uniqueCookie(r *http.Request, name string) (*http.Cookie, error) {
	var found *http.Cookie
	for _, c := range r.Cookies() {
		if c.Name != name {
			continue
		}
		if found != nil {
			return nil, sqlite.ErrUnauthorized
		}
		found = c
	}
	if found == nil {
		return nil, sqlite.ErrUnauthorized
	}
	return found, nil
}

func (s *Server) readSession(r *http.Request) (sqlite.Session, error) {
	c, err := uniqueCookie(r, s.sessionCookieName())
	if err != nil {
		return sqlite.Session{}, sqlite.ErrUnauthorized
	}
	if len(c.Value) != 64 {
		return sqlite.Session{}, sqlite.ErrUnauthorized
	}
	if _, err := hex.DecodeString(c.Value); err != nil {
		return sqlite.Session{}, sqlite.ErrUnauthorized
	}
	sess, err := s.store.GetSession(r.Context(), sha256Hex(c.Value))
	if err != nil {
		return sqlite.Session{}, err
	}
	if !s.sessionIssuerAllowed(sess.Issuer) {
		return sqlite.Session{}, sqlite.ErrUnauthorized
	}
	return sess, nil
}

func (s *Server) writeSessionErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, sqlite.ErrUnauthorized):
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
	case errors.Is(err, sqlite.ErrQueryTimeout):
		if r != nil && (r.URL.Path == "/investigate/search" || r.URL.Path == "/investigate/detail" || r.URL.Path == "/investigate/context") {
			v := view{
				Status:          copyTimeout,
				Code:            "query_timeout",
				Focus:           "status",
				SuppressResults: true,
			}
			if r.Header.Get("HX-Request") == "true" {
				writeStatusFragment(w, v, http.StatusGatewayTimeout)
				return
			}
			w.Header().Set("X-Notice", "query_timeout")
			s.render(w, r, "page", v, http.StatusGatewayTimeout)
			return
		}
		safeError(w, http.StatusGatewayTimeout, "query_timeout", "Query timed out", true)
	case errors.Is(err, sqlite.ErrBusy):
		w.Header().Set("Retry-After", "5")
		safeError(w, http.StatusServiceUnavailable, "busy", "Service busy", true)
	default:
		w.Header().Set("Retry-After", "5")
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
	}
}

// checkSessionAlive returns (true, nil) if the session is live and allowed in
// the current server mode, (false, sqlite.ErrUnauthorized) if confirmed
// missing/revoked/expired/disallowed, or (false, err) on transient storage or
// timeout errors.
func (s *Server) checkSessionAlive(ctx context.Context, sessionHash string) (bool, error) {
	sess, err := s.store.GetSession(ctx, sessionHash)
	if err != nil {
		return false, err
	}
	if !s.sessionIssuerAllowed(sess.Issuer) {
		return false, sqlite.ErrUnauthorized
	}
	return true, nil
}

func (s *Server) isSessionAlive(ctx context.Context, sessionHash string) bool {
	alive, err := s.checkSessionAlive(ctx, sessionHash)
	return err == nil && alive
}

func (s *Server) createSession(ctx context.Context, workspaceID, role, issuer, subject string, revokePrev bool) (string, error) {
	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", err
	}
	raw := hex.EncodeToString(rawBytes)

	csrfBytes := make([]byte, 32)
	if _, err := rand.Read(csrfBytes); err != nil {
		return "", err
	}
	csrf := hex.EncodeToString(csrfBytes)

	now := s.store.AuthNow().UTC()
	ttl := sessionTTL
	if issuer == "owner" {
		ttl = ownerSessionTTL
	}
	sess := sqlite.Session{
		SessionHash: sha256Hex(raw),
		WorkspaceID: workspaceID,
		Role:        role,
		Issuer:      issuer,
		Subject:     subject,
		CSRF:        csrf,
		CreatedAt:   now.UnixMicro(),
		ExpiresAt:   now.Add(ttl).UnixMicro(),
	}
	if err := s.store.CreateSession(ctx, sess, revokePrev); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Server) setSessionCookie(w http.ResponseWriter, raw string) {
	s.setSessionCookieTTL(w, raw, sessionTTL)
}

func (s *Server) setSessionCookieTTL(w http.ResponseWriter, raw string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.sessionCookieName(),
		Value:    raw,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(ttl.Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.sessionCookieName(),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (s *Server) verifyWrite(token string) bool {
	if !s.hasLocal {
		return false
	}
	if len(token) != 64 {
		return false
	}
	if _, err := hex.DecodeString(token); err != nil {
		return false
	}
	tokenHash := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(tokenHash[:], s.writeHash[:]) == 1
}

// authenticateWrite resolves a write-only Bearer token to its bound
// (workspace_id, source_id). DB-stored hashed source tokens are checked first;
// synthetic loopback write.token is only honored when local mode is enabled.
// Missing, malformed, unknown, revoked, or expired tokens return
// sqlite.ErrUnauthorized; transient reader/storage/timeout errors are returned
// directly so callers map them to retryable HTTP 503 instead of 401.
func (s *Server) authenticateWrite(r *http.Request) (model.Scope, string, error) {
	auth := r.Header.Get("Authorization")
	if len(auth) < 8 || auth[:7] != "Bearer " {
		return model.Scope{}, "", sqlite.ErrUnauthorized
	}
	tok := auth[7:]
	if len(tok) != 64 {
		return model.Scope{}, "", sqlite.ErrUnauthorized
	}
	if _, err := hex.DecodeString(tok); err != nil {
		return model.Scope{}, "", sqlite.ErrUnauthorized
	}
	hash := sha256Hex(tok)
	scope, err := s.store.AuthenticateSourceToken(r.Context(), hash)
	if err == nil {
		return scope, hash, nil
	}
	if !errors.Is(err, sqlite.ErrUnauthorized) {
		return model.Scope{}, "", err
	}
	if s.verifyWrite(tok) {
		return model.Scope{WorkspaceID: demoWorkspace, SourceID: demoSource}, "", nil
	}
	return model.Scope{}, "", sqlite.ErrUnauthorized
}

func (s *Server) writeIngestAuthErr(w http.ResponseWriter, err error, skeleton bool) {
	writeErr := safeError
	if skeleton {
		writeErr = skeletonError
	}
	if errors.Is(err, sqlite.ErrUnauthorized) {
		s.diag.authDenied.Add(1)
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return
	}
	if errors.Is(err, sqlite.ErrDiskGuard) || errors.Is(err, sqlite.ErrStoragePressure) {
		s.diag.storagePressureRejected.Add(1)
	}
	w.Header().Set("Retry-After", "5")
	writeErr(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
}
