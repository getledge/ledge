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

	"example.invalid/hearthlog/internal/model"
	"example.invalid/hearthlog/internal/storage/sqlite"
)

const sessionCookie = "hl_session"
const sessionTTL = 15 * time.Minute

func (s *Server) readSession(r *http.Request) (sqlite.Session, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c == nil {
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
	_, err := s.store.GetSession(ctx, sessionHash)
	return err == nil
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
		Name:     sessionCookie,
		Value:    raw,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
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
