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
)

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
	if sess.Issuer == "local" && !s.hasLocal {
		return sqlite.Session{}, sqlite.ErrUnauthorized
	}
	if sess.Issuer != "local" && s.oidc == nil {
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
		if r != nil && (r.URL.Path == "/investigate/search" || r.URL.Path == "/investigate/detail") {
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

func (s *Server) isSessionAlive(ctx context.Context, sessionHash string) bool {
	sess, err := s.store.GetSession(ctx, sessionHash)
	if err != nil {
		return false
	}
	if sess.Issuer == "local" && !s.hasLocal {
		return false
	}
	if sess.Issuer != "local" && s.oidc == nil {
		return false
	}
	return true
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
	sess := sqlite.Session{
		SessionHash: sha256Hex(raw),
		WorkspaceID: workspaceID,
		Role:        role,
		Issuer:      issuer,
		Subject:     subject,
		CSRF:        csrf,
		CreatedAt:   now.UnixMicro(),
		ExpiresAt:   now.Add(sessionTTL).UnixMicro(),
	}
	if err := s.store.CreateSession(ctx, sess, revokePrev); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Server) setSessionCookie(w http.ResponseWriter, raw string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.sessionCookieName(),
		Value:    raw,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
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
func (s *Server) authenticateWrite(r *http.Request) (model.Scope, string, bool) {
	auth := r.Header.Get("Authorization")
	if len(auth) < 8 || auth[:7] != "Bearer " {
		return model.Scope{}, "", false
	}
	tok := auth[7:]
	if len(tok) != 64 {
		return model.Scope{}, "", false
	}
	if _, err := hex.DecodeString(tok); err != nil {
		return model.Scope{}, "", false
	}
	hash := sha256Hex(tok)
	if scope, err := s.store.AuthenticateSourceToken(r.Context(), hash); err == nil {
		return scope, hash, true
	}
	if s.verifyWrite(tok) {
		return model.Scope{WorkspaceID: demoWorkspace, SourceID: demoSource}, "", true
	}
	return model.Scope{}, "", false
}
