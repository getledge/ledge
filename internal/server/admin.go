package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/scott/ledge/internal/storage/sqlite"
)

const (
	maxAdminRenderedSources = 256
	maxAdminRenderedTokens  = 200
)

type adminView struct {
	CSRF             string
	WorkspaceID      string
	Subject          string
	Sources          []sqlite.SourceRecord
	Tokens           []sqlite.SourceToken
	TotalSources     int
	TotalTokens      int
	SourcesTruncated bool
	TokensTruncated  bool
	Notice           string
	MintedToken      string
	MintedID         string
	MintedSrc        string
}

func (s *Server) requireOperator(w http.ResponseWriter, r *http.Request) (sqlite.Session, bool) {
	sess, err := s.readSession(r)
	if err != nil {
		s.writeSessionErr(w, r, err)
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
	case errors.Is(err, sqlite.ErrSourceLimit):
		safeError(w, http.StatusConflict, "source_limit", "Source limit reached for workspace", false)
	case errors.Is(err, sqlite.ErrTokenLimit):
		safeError(w, http.StatusConflict, "token_limit", "Token limit reached for source", false)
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
	totalSources := len(sources)
	sourcesTruncated := false
	if len(sources) > maxAdminRenderedSources {
		sources = sources[:maxAdminRenderedSources]
		sourcesTruncated = true
	}
	totalTokens := len(tokens)
	tokensTruncated := false
	if len(tokens) > maxAdminRenderedTokens {
		tokens = tokens[:maxAdminRenderedTokens]
		tokensTruncated = true
	}
	v := adminView{
		CSRF:             sess.CSRF,
		WorkspaceID:      sess.WorkspaceID,
		Subject:          sess.Subject,
		Sources:          sources,
		Tokens:           tokens,
		TotalSources:     totalSources,
		TotalTokens:      totalTokens,
		SourcesTruncated: sourcesTruncated,
		TokensTruncated:  tokensTruncated,
		Notice:           notice,
		MintedToken:      minted,
		MintedID:         mintedID,
		MintedSrc:        mintedSrc,
	}
	var bw boundedWriter
	if err := tmpl.ExecuteTemplate(&bw, "admin-sources", v); err != nil || bw.overflow {
		// Preserve the one-time minted token banner if list rendering ever overflows.
		if minted != "" {
			v.Sources = nil
			v.Tokens = nil
			v.SourcesTruncated = totalSources > 0
			v.TokensTruncated = totalTokens > 0
			bw = boundedWriter{}
			if err2 := tmpl.ExecuteTemplate(&bw, "admin-sources", v); err2 == nil && !bw.overflow {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(status)
				_, _ = w.Write(bw.Bytes())
				return
			}
		}
		safeError(w, http.StatusInternalServerError, "internal", "Render failed", false)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(bw.Bytes())
}

func (s *Server) adminDiagnosticsGET(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	sd, err := s.store.Diagnostics(r.Context())
	if err != nil {
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		return
	}
	wd := s.wsDiag(sess.WorkspaceID)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"workspace_id":              sess.WorkspaceID,
		"ingest_accepted":           wd.ingestAccepted.Load(),
		"ingest_rejected":           wd.ingestRejected.Load(),
		"ingest_deduped":            wd.ingestDeduped.Load(),
		"ingest_rate_limited":       wd.ingestRateLimited.Load(),
		"storage_pressure_rejected": wd.storagePressureRejected.Load(),
		"auth_denied":               s.diag.authDenied.Load(),
		"store":                     sd,
	})
}

func (s *Server) logoutPOST(w http.ResponseWriter, r *http.Request) {
	sess, err := s.readSession(r)
	if err != nil {
		s.writeSessionErr(w, r, err)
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
	s.clearSessionCookie(w)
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
