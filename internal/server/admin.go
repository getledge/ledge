package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/scott/ledge/internal/alerts"
	"github.com/scott/ledge/internal/model"
	"github.com/scott/ledge/internal/storage/sqlite"
)

const (
	maxAdminRenderedSources = 256
	maxAdminRenderedTokens  = 200
)

type apiTokenView struct {
	TokenID   string
	Name      string
	Scope     string
	CreatedAt string
	ExpiresAt string
	Status    string
	Revoked   bool
}

type adminView struct {
	ActiveNav               string
	CSRF                    string
	Role                    string
	WorkspaceID             string
	Subject                 string
	IsOperator              bool
	IsOwner                 bool
	Sources                 []sqlite.SourceRecord
	Tokens                  []sqlite.SourceToken
	APITokens               []apiTokenView
	TotalSources            int
	ActiveSources           int
	RevokedSources          int
	TotalTokens             int
	ActiveTokens            int
	SourcesTruncated        bool
	TokensTruncated         bool
	Diag                    *sqlite.StoreDiagnostics
	IngestAccepted          int64
	IngestRejected          int64
	IngestDeduped           int64
	IngestRateLimited       int64
	StoragePressureRejected int64
	Notice                  string
	MintedToken             string
	MintedID                string
	MintedSrc               string
	MintedAPIToken          string
	MintedAPITokenID        string
	MintedAPITokenName      string
	MintedAPITokenScope     string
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
	case errors.Is(err, sqlite.ErrAPITokenLimit):
		safeError(w, http.StatusConflict, "token_limit", "API token limit reached", false)
	case errors.Is(err, model.ErrValidation):
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid request", false)
	case errors.Is(err, sqlite.ErrBusy):
		w.Header().Set("Retry-After", "5")
		safeError(w, http.StatusServiceUnavailable, "busy", "Service busy", true)
	default:
		w.Header().Set("Retry-After", "5")
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
	}
}

func (s *Server) requireOperatorPostForm(w http.ResponseWriter, r *http.Request) (sqlite.Session, bool) {
	return s.requireOperatorPostFormLimit(w, r, 4096)
}

func (s *Server) requireOperatorPostFormLimit(w http.ResponseWriter, r *http.Request, maxBytes int64) (sqlite.Session, bool) {
	sess, ok := s.requireOperator(w, r)
	if !ok {
		return sqlite.Session{}, false
	}
	if r.Header.Get("Origin") != s.origin {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusForbidden, "forbidden", "Forbidden", false)
		return sqlite.Session{}, false
	}
	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		safeError(w, http.StatusUnsupportedMediaType, "unsupported_media", "Unsupported media type", false)
		return sqlite.Session{}, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	if err := r.ParseForm(); err != nil {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid form", false)
		return sqlite.Session{}, false
	}
	if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusForbidden, "forbidden", "Forbidden", false)
		return sqlite.Session{}, false
	}
	return sess, true
}

func (s *Server) adminAPITokenCreatePOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperatorPostForm(w, r)
	if !ok {
		return
	}
	name, okName := sqlite.SanitizeLabel(r.PostFormValue("name"))
	scope := strings.TrimSpace(r.PostFormValue("scope"))
	if !okName || (scope != sqlite.APIScopeRead && scope != sqlite.APIScopeOperatorRead) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid API token parameters", false)
		return
	}
	var ttl time.Duration
	if rawDays := strings.TrimSpace(r.PostFormValue("expiry_days")); rawDays != "" {
		days, err := strconv.Atoi(rawDays)
		if err != nil || days < 1 || days > 3650 {
			safeError(w, http.StatusBadRequest, "invalid_query", "Invalid expiry days", false)
			return
		}
		ttl = time.Duration(days) * 24 * time.Hour
	}
	tok, plaintext, err := s.store.CreateAPIToken(r.Context(), sess.WorkspaceID, name, scope, sess.Subject, ttl)
	if err != nil {
		s.writeAdminStoreErr(w, err)
		return
	}
	s.renderAdminSourcesWithAPIToken(w, r, sess,
		"API token created. Copy the token now; it will not be shown again.",
		plaintext, tok.TokenID, tok.Name, tok.Scope, http.StatusCreated)
}

func (s *Server) adminAPITokenRevokePOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperatorPostForm(w, r)
	if !ok {
		return
	}
	tokID := r.PostFormValue("token_id")
	if !sqlite.IsValidIdentifier(tokID) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid token id", false)
		return
	}
	if err := s.store.RevokeAPIToken(r.Context(), sess.WorkspaceID, tokID); err != nil {
		s.writeAdminStoreErr(w, err)
		return
	}
	s.renderAdminSources(w, r, sess, "API token revoked.", "", "", "", http.StatusOK)
}

func formatMicroTime(micro int64) string {
	return time.UnixMicro(micro).UTC().Format("2006-01-02 15:04:05 UTC")
}

func buildAPITokenViews(tokens []sqlite.APIToken, nowMicro int64) []apiTokenView {
	out := make([]apiTokenView, 0, len(tokens))
	for _, tok := range tokens {
		av := apiTokenView{
			TokenID:   tok.TokenID,
			Name:      tok.Name,
			Scope:     tok.Scope,
			CreatedAt: formatMicroTime(tok.CreatedAt),
			ExpiresAt: "never",
			Status:    "active",
		}
		if tok.ExpiresAt != nil {
			av.ExpiresAt = formatMicroTime(*tok.ExpiresAt)
		}
		switch {
		case tok.RevokedAt != nil:
			av.Status = "revoked"
			av.Revoked = true
		case tok.ExpiresAt != nil && *tok.ExpiresAt <= nowMicro:
			av.Status = "expired"
		}
		out = append(out, av)
	}
	return out
}

func (s *Server) renderAdminSources(w http.ResponseWriter, r *http.Request, sess sqlite.Session, notice, minted, mintedID, mintedSrc string, status int) {
	s.renderAdminPage(w, r, sess, adminView{
		Notice:      notice,
		MintedToken: minted,
		MintedID:    mintedID,
		MintedSrc:   mintedSrc,
	}, status)
}

func (s *Server) renderAdminSourcesWithAPIToken(w http.ResponseWriter, r *http.Request, sess sqlite.Session, notice, minted, mintedID, mintedName, mintedScope string, status int) {
	s.renderAdminPage(w, r, sess, adminView{
		Notice:              notice,
		MintedAPIToken:      minted,
		MintedAPITokenID:    mintedID,
		MintedAPITokenName:  mintedName,
		MintedAPITokenScope: mintedScope,
	}, status)
}

func (s *Server) renderAdminPage(w http.ResponseWriter, r *http.Request, sess sqlite.Session, v adminView, status int) {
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
	apiTokens, err := s.store.ListAPITokens(r.Context(), sess.WorkspaceID)
	if err != nil {
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		return
	}
	totalSources := len(sources)
	activeSources := 0
	revokedSources := 0
	for _, src := range sources {
		if src.RevokedAt != nil {
			revokedSources++
		} else {
			activeSources++
		}
	}
	sourcesTruncated := false
	if len(sources) > maxAdminRenderedSources {
		sources = sources[:maxAdminRenderedSources]
		sourcesTruncated = true
	}
	totalTokens := len(tokens)
	activeTokens := 0
	for _, tok := range tokens {
		if tok.RevokedAt == nil {
			activeTokens++
		}
	}
	tokensTruncated := false
	if len(tokens) > maxAdminRenderedTokens {
		tokens = tokens[:maxAdminRenderedTokens]
		tokensTruncated = true
	}
	v.ActiveNav = "sources"
	v.CSRF = sess.CSRF
	v.Role = sess.Role
	v.WorkspaceID = sess.WorkspaceID
	v.Subject = sess.Subject
	v.IsOperator = sess.Role == sqlite.RoleOperator
	v.IsOwner = sess.Issuer == "owner"
	v.Sources = sources
	v.Tokens = tokens
	v.TotalSources = totalSources
	v.ActiveSources = activeSources
	v.RevokedSources = revokedSources
	v.TotalTokens = totalTokens
	v.ActiveTokens = activeTokens
	v.SourcesTruncated = sourcesTruncated
	v.TokensTruncated = tokensTruncated
	v.APITokens = buildAPITokenViews(apiTokens, s.store.AuthNow().UTC().UnixMicro())
	if sd, derr := s.store.Diagnostics(r.Context()); derr == nil {
		sdCopy := sd
		v.Diag = &sdCopy
	}
	wd := s.wsDiag(sess.WorkspaceID)
	v.IngestAccepted = wd.ingestAccepted.Load()
	v.IngestRejected = wd.ingestRejected.Load()
	v.IngestDeduped = wd.ingestDeduped.Load()
	v.IngestRateLimited = wd.ingestRateLimited.Load()
	v.StoragePressureRejected = wd.storagePressureRejected.Load()
	var bw boundedWriter
	if err := tmpl.ExecuteTemplate(&bw, "admin-sources", v); err != nil || bw.overflow {
		// Preserve the one-time minted token banner if list rendering ever overflows.
		if v.MintedToken != "" || v.MintedAPIToken != "" {
			v.Sources = nil
			v.Tokens = nil
			v.APITokens = nil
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

func (s *Server) diagnosticsPayload(ctx context.Context, workspaceID string) (map[string]any, error) {
	sd, err := s.store.Diagnostics(ctx)
	if err != nil {
		return nil, err
	}
	wd := s.wsDiag(workspaceID)
	var alertStats alerts.Counters
	if s.alerts != nil {
		alertStats = s.alerts.WorkspaceStats(workspaceID)
	}
	return map[string]any{
		"workspace_id":              workspaceID,
		"ingest_accepted":           wd.ingestAccepted.Load(),
		"ingest_rejected":           wd.ingestRejected.Load(),
		"ingest_deduped":            wd.ingestDeduped.Load(),
		"ingest_rate_limited":       wd.ingestRateLimited.Load(),
		"storage_pressure_rejected": wd.storagePressureRejected.Load(),
		"auth_denied":               s.diag.authDenied.Load(),
		"alerts_sent":               alertStats.AlertsSent,
		"alerts_failed":             alertStats.AlertsFailed,
		"alerts_dropped":            alertStats.AlertsDropped,
		"store":                     sd,
	}, nil
}

func (s *Server) adminDiagnosticsGET(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	payload, err := s.diagnosticsPayload(r.Context(), sess.WorkspaceID)
	if err != nil {
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) logoutPOST(w http.ResponseWriter, r *http.Request) {
	sess, err := s.readSession(r)
	if err != nil {
		// Allow "Start over" on staged passkey login/enrollment screens.
		if stSess, err2 := s.readStagedOwnerSession(r, sqlite.SessionStagePasskeyLogin); err2 == nil {
			sess, err = stSess, nil
		} else if stSess, err3 := s.readStagedOwnerSession(r, sqlite.SessionStagePasskeyEnroll); err3 == nil {
			sess, err = stSess, nil
		}
	}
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
