package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"example.invalid/hearthlog/internal/storage/sqlite"
)

type adminView struct {
	CSRF        string
	WorkspaceID string
	Subject     string
	Sources     []sqlite.SourceRecord
	Tokens      []sqlite.SourceToken
	Notice      string
	MintedToken string
	MintedID    string
	MintedSrc   string
}

func (s *Server) requireOperator(w http.ResponseWriter, r *http.Request) (sqlite.Session, bool) {
	sess, ok := s.readSession(r)
	if !ok {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return sqlite.Session{}, false
	}
	if sess.Role != sqlite.RoleOperator {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusForbidden, "forbidden", "Forbidden", false)
		return sqlite.Session{}, false
	}
	return sess, true
}

func (s *Server) adminSourcesGET(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	s.renderAdminSources(w, r, sess, "", "", "", "", http.StatusOK)
}

func (s *Server) adminSourcesPOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	if r.Header.Get("Origin") != s.origin {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusForbidden, "forbidden", "Forbidden", false)
		return
	}
	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		safeError(w, http.StatusUnsupportedMediaType, "unsupported_media", "Unsupported media type", false)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid form", false)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusForbidden, "forbidden", "Forbidden", false)
		return
	}

	action := r.PostFormValue("action")
	switch action {
	case "create_source":
		srcID := r.PostFormValue("source_id")
		service, ok1 := sqlite.SanitizeLabel(r.PostFormValue("service"))
		env, ok2 := sqlite.SanitizeLabel(r.PostFormValue("environment"))
		label := r.PostFormValue("label")
		if label != "" {
			var ok3 bool
			label, ok3 = sqlite.SanitizeLabel(label)
			if !ok3 {
				safeError(w, http.StatusBadRequest, "invalid_query", "Invalid label", false)
				return
			}
		}
		if !sqlite.IsValidIdentifier(srcID) || !ok1 || !ok2 {
			safeError(w, http.StatusBadRequest, "invalid_query", "Invalid source fields", false)
			return
		}
		tokPlain, tokID, err := mintSourceToken()
		if err != nil {
			safeError(w, http.StatusInternalServerError, "internal", "Internal error", false)
			return
		}
		err = s.store.CreateSourceWithToken(r.Context(), sess.WorkspaceID, srcID, service, env, tokID, sha256Hex(tokPlain), label)
		if err != nil {
			s.writeAdminStoreErr(w, err)
			return
		}
		s.renderAdminSources(w, r, sess, "Source created. Copy the token now; it will not be shown again.", tokPlain, tokID, srcID, http.StatusCreated)

	case "rotate_token":
		srcID := r.PostFormValue("source_id")
		if !sqlite.IsValidIdentifier(srcID) {
			safeError(w, http.StatusBadRequest, "invalid_query", "Invalid source id", false)
			return
		}
		label := r.PostFormValue("label")
		if label != "" {
			var ok3 bool
			label, ok3 = sqlite.SanitizeLabel(label)
			if !ok3 {
				safeError(w, http.StatusBadRequest, "invalid_query", "Invalid label", false)
				return
			}
		}
		var overlapExpiry *int64
		if rawOverlap := r.PostFormValue("overlap_minutes"); rawOverlap != "" {
			mins, err := strconv.Atoi(rawOverlap)
			if err != nil || mins < 0 || mins > 10080 {
				safeError(w, http.StatusBadRequest, "invalid_query", "Invalid overlap", false)
				return
			}
			exp := s.store.AuthNow().UTC().Add(time.Duration(mins) * time.Minute).UnixMicro()
			overlapExpiry = &exp
		}
		tokPlain, tokID, err := mintSourceToken()
		if err != nil {
			safeError(w, http.StatusInternalServerError, "internal", "Internal error", false)
			return
		}
		err = s.store.RotateSourceToken(r.Context(), sess.WorkspaceID, srcID, tokID, sha256Hex(tokPlain), label, overlapExpiry)
		if err != nil {
			s.writeAdminStoreErr(w, err)
			return
		}
		s.renderAdminSources(w, r, sess, "Token rotated. Copy the new token now; it will not be shown again.", tokPlain, tokID, srcID, http.StatusOK)

	case "revoke_token":
		tokID := r.PostFormValue("token_id")
		if !sqlite.IsValidIdentifier(tokID) {
			safeError(w, http.StatusBadRequest, "invalid_query", "Invalid token id", false)
			return
		}
		if err := s.store.RevokeSourceToken(r.Context(), sess.WorkspaceID, tokID); err != nil {
			s.writeAdminStoreErr(w, err)
			return
		}
		s.renderAdminSources(w, r, sess, "Token revoked.", "", "", "", http.StatusOK)

	case "revoke_source":
		srcID := r.PostFormValue("source_id")
		if !sqlite.IsValidIdentifier(srcID) {
			safeError(w, http.StatusBadRequest, "invalid_query", "Invalid source id", false)
			return
		}
		if err := s.store.RevokeSource(r.Context(), sess.WorkspaceID, srcID); err != nil {
			s.writeAdminStoreErr(w, err)
			return
		}
		s.renderAdminSources(w, r, sess, "Source revoked.", "", "", "", http.StatusOK)

	default:
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid action", false)
	}
}

func (s *Server) writeAdminStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sqlite.ErrNotFound):
		safeError(w, http.StatusNotFound, "not_found", "Not found", false)
	case errors.Is(err, sqlite.ErrSourceExists):
		safeError(w, http.StatusConflict, "batch_conflict", "Source already exists", false)
	case errors.Is(err, sqlite.ErrBusy):
		w.Header().Set("Retry-After", "5")
		safeError(w, http.StatusServiceUnavailable, "busy", "Service busy", true)
	default:
		w.Header().Set("Retry-After", "5")
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
	}
}

func (s *Server) renderAdminSources(w http.ResponseWriter, r *http.Request, sess sqlite.Session, notice, minted, mintedID, mintedSrc string, status int) {
	sources, err := s.store.ListWorkspaceSources(r.Context(), sess.WorkspaceID)
	if err != nil {
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		return
	}
	tokens, err := s.store.ListSourceTokens(r.Context(), sess.WorkspaceID)
	if err != nil {
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		return
	}
	v := adminView{
		CSRF:        sess.CSRF,
		WorkspaceID: sess.WorkspaceID,
		Subject:     sess.Subject,
		Sources:     sources,
		Tokens:      tokens,
		Notice:      notice,
		MintedToken: minted,
		MintedID:    mintedID,
		MintedSrc:   mintedSrc,
	}
	var bw boundedWriter
	if err := tmpl.ExecuteTemplate(&bw, "admin-sources", v); err != nil || bw.overflow {
		safeError(w, http.StatusInternalServerError, "internal", "Render failed", false)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(bw.Bytes())
}

func (s *Server) adminDiagnosticsGET(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireOperator(w, r); !ok {
		return
	}
	sd, err := s.store.Diagnostics(r.Context())
	if err != nil {
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ingest_accepted":     s.diag.ingestAccepted.Load(),
		"ingest_rejected":     s.diag.ingestRejected.Load(),
		"ingest_deduped":      s.diag.ingestDeduped.Load(),
		"ingest_rate_limited": s.diag.ingestRateLimited.Load(),
		"auth_denied":         s.diag.authDenied.Load(),
		"store":               sd,
	})
}

func (s *Server) logoutPOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.readSession(r)
	if !ok {
		safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return
	}
	if r.Header.Get("Origin") != s.origin {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusForbidden, "forbidden", "Forbidden", false)
		return
	}
	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		safeError(w, http.StatusUnsupportedMediaType, "unsupported_media", "Unsupported media type", false)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid form", false)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusForbidden, "forbidden", "Forbidden", false)
		return
	}
	if err := s.store.RevokeSession(r.Context(), sess.WorkspaceID, sess.SessionHash); err != nil {
		w.Header().Set("Retry-After", "5")
		safeError(w, http.StatusServiceUnavailable, "busy", "Service busy", true)
		return
	}
	s.live.dropSession(sess.WorkspaceID, sess.SessionHash)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func mintSourceToken() (plaintext, tokenID string, err error) {
	plaintext, err = randHexString(32)
	if err != nil {
		return "", "", err
	}
	suffix, err := randHexString(8)
	if err != nil {
		return "", "", err
	}
	return plaintext, "tok_" + suffix, nil
}
