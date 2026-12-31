package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

const (
	defaultAPIRatePerSec = 20.0
	defaultAPIRateBurst  = 40
	maxAPIRequestBytes   = 64 * 1024
)

var (
	errAPIPayloadTooLarge = errors.New("api payload too large")
	errAPIInvalidJSON     = errors.New("api invalid json")
)

type apiErrorEnvelope struct {
	Error apiErrorBody `json:"error"`
}

type apiErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type apiQueryRequest struct {
	Q                string            `json:"q"`
	From             string            `json:"from"`
	To               string            `json:"to"`
	Preset           string            `json:"preset"`
	View             string            `json:"view"`
	Sources          []string          `json:"sources"`
	MinSeverity      int               `json:"min_severity"`
	Severities       []int             `json:"severities"`
	Terms            []string          `json:"terms"`
	ExcludeTerms     []string          `json:"exclude_terms"`
	Predicates       []model.Predicate `json:"predicates"`
	TraceID          string            `json:"trace_id"`
	Limit            int               `json:"limit"`
	Cursor           string            `json:"cursor"`
	IncludeHistogram bool              `json:"include_histogram"`
}

type apiQueryResponse struct {
	Rows       []model.Record          `json:"rows"`
	NextCursor string                  `json:"next_cursor"`
	HasMore    bool                    `json:"has_more"`
	Watermark  int64                   `json:"watermark"`
	Histogram  *sqlite.HistogramResult `json:"histogram,omitempty"`
}

type apiEventResponse struct {
	Event model.Record `json:"event"`
}

type apiLiveTailRequest struct {
	Q            string            `json:"q"`
	Sources      []string          `json:"sources"`
	MinSeverity  int               `json:"min_severity"`
	Severities   []int             `json:"severities"`
	Terms        []string          `json:"terms"`
	ExcludeTerms []string          `json:"exclude_terms"`
	Predicates   []model.Predicate `json:"predicates"`
	TraceID      string            `json:"trace_id"`
	Limit        int               `json:"limit"`
}

type apiLivePollRequest struct {
	AfterID      int64             `json:"after_id"`
	Q            string            `json:"q"`
	Sources      []string          `json:"sources"`
	MinSeverity  int               `json:"min_severity"`
	Severities   []int             `json:"severities"`
	Terms        []string          `json:"terms"`
	ExcludeTerms []string          `json:"exclude_terms"`
	Predicates   []model.Predicate `json:"predicates"`
	TraceID      string            `json:"trace_id"`
	Limit        int               `json:"limit"`
}

type apiLiveResponse struct {
	Rows      []model.Record `json:"rows"`
	Watermark int64          `json:"watermark"`
	Gap       bool           `json:"gap"`
}

type apiSource struct {
	SourceID    string `json:"source_id"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
	Revoked     bool   `json:"revoked"`
}

type apiSourcesResponse struct {
	Sources []apiSource `json:"sources"`
}

type apiSavedView struct {
	Name         string            `json:"name"`
	Preset       string            `json:"preset"`
	MinSeverity  int               `json:"min_severity"`
	Severities   []int             `json:"severities,omitempty"`
	TraceID      string            `json:"trace_id,omitempty"`
	Sources      []string          `json:"sources"`
	Terms        []string          `json:"terms"`
	ExcludeTerms []string          `json:"exclude_terms,omitempty"`
	Predicates   []model.Predicate `json:"predicates,omitempty"`
}

type apiViewsResponse struct {
	Views []apiSavedView `json:"views"`
}

func setAPIHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	setAPIHeaders(w)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(apiErrorEnvelope{
		Error: apiErrorBody{
			Code:    code,
			Message: message,
		},
	})
}

func writeAPIJSON(w http.ResponseWriter, status int, payload any) {
	var bw boundedWriter
	if err := json.NewEncoder(&bw).Encode(payload); err != nil || bw.overflow {
		if bw.overflow {
			writeAPIError(w, http.StatusUnprocessableEntity, "query_too_broad", "Response size limit exceeded")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "internal", "Internal error")
		return
	}
	setAPIHeaders(w)
	w.WriteHeader(status)
	_, _ = w.Write(bw.Bytes())
}

func decodeAPIJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if !jsonMedia(r.Header.Get("Content-Type")) {
		return errUnsupportedMedia
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			return errAPIPayloadTooLarge
		}
		return errAPIInvalidJSON
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			return errAPIPayloadTooLarge
		}
		return errAPIInvalidJSON
	}
	return nil
}

func writeDecodeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errUnsupportedMedia):
		writeAPIError(w, http.StatusUnsupportedMediaType, "unsupported_media", "Content-Type must be application/json")
	case errors.Is(err, errAPIPayloadTooLarge):
		writeAPIError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Request body exceeds limit")
	default:
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "Invalid JSON request body")
	}
}

// authenticateAPI validates a Bearer token for headless JSON read endpoints.
// Write source_tokens and WriteToken are strictly rejected. Transient storage
// errors are propagated intact so callers return 503 rather than 401.
func (s *Server) authenticateAPI(r *http.Request) (sqlite.APITokenPrincipal, error) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return sqlite.APITokenPrincipal{}, sqlite.ErrUnauthorized
	}
	tok := auth[len("Bearer "):]
	if tok == "" {
		return sqlite.APITokenPrincipal{}, sqlite.ErrUnauthorized
	}
	if strings.HasPrefix(tok, "ledge_ro_") {
		return s.store.AuthenticateAPIToken(r.Context(), tok)
	}
	if s.hasLocal {
		sum := sha256.Sum256([]byte(tok))
		if subtle.ConstantTimeCompare(sum[:], s.readHash[:]) == 1 {
			return sqlite.APITokenPrincipal{
				TokenID:     "local_read",
				WorkspaceID: demoWorkspace,
				Name:        "local",
				Scope:       sqlite.APIScopeOperatorRead,
			}, nil
		}
	}
	return sqlite.APITokenPrincipal{}, sqlite.ErrUnauthorized
}

func (s *Server) requireAPIPrincipal(w http.ResponseWriter, r *http.Request, requireOperator bool) (sqlite.APITokenPrincipal, bool) {
	principal, err := s.authenticateAPI(r)
	if err != nil {
		if errors.Is(err, sqlite.ErrUnauthorized) {
			s.diag.authDenied.Add(1)
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
			return sqlite.APITokenPrincipal{}, false
		}
		w.Header().Set("Retry-After", "5")
		writeAPIError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable")
		return sqlite.APITokenPrincipal{}, false
	}

	rateKey := principal.WorkspaceID + "/" + principal.TokenID
	if allowed, waitSec := s.apiLimiter.allow(rateKey, s.store.AuthNow()); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(waitSec))
		writeAPIError(w, http.StatusTooManyRequests, "rate_limited", "Rate limit exceeded")
		return sqlite.APITokenPrincipal{}, false
	}

	if requireOperator && principal.Scope != sqlite.APIScopeOperatorRead {
		s.diag.authDenied.Add(1)
		writeAPIError(w, http.StatusForbidden, "forbidden", "Operator read scope required")
		return sqlite.APITokenPrincipal{}, false
	}
	return principal, true
}

func (s *Server) writeAPIStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, model.ErrUnsupportedPath):
		writeAPIError(w, http.StatusBadRequest, "unsupported_path", "Attribute path not supported")
	case errors.Is(err, model.ErrValidation):
		writeAPIError(w, http.StatusBadRequest, "invalid_query", "Query validation failed")
	case errors.Is(err, sqlite.ErrCursorInvalid):
		writeAPIError(w, http.StatusBadRequest, "cursor_invalid", "Invalid pagination cursor")
	case errors.Is(err, sqlite.ErrCursorScope):
		s.diag.authDenied.Add(1)
		writeAPIError(w, http.StatusForbidden, "forbidden", "Cursor does not belong to workspace")
	case errors.Is(err, sqlite.ErrCursorExpired):
		writeAPIError(w, http.StatusGone, "cursor_expired", "Pagination cursor expired")
	case errors.Is(err, sqlite.ErrTooBroad):
		writeAPIError(w, http.StatusUnprocessableEntity, "query_too_broad", "Query too broad")
	case errors.Is(err, sqlite.ErrQueryTimeout):
		writeAPIError(w, http.StatusGatewayTimeout, "query_timeout", "Query timed out")
	case errors.Is(err, sqlite.ErrBusy):
		w.Header().Set("Retry-After", "5")
		writeAPIError(w, http.StatusServiceUnavailable, "busy", "Service busy")
	default:
		w.Header().Set("Retry-After", "5")
		writeAPIError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable")
	}
}

func (req apiQueryRequest) cursorOnly() bool {
	return req.Cursor != "" &&
		req.Q == "" &&
		req.From == "" && req.To == "" && req.Preset == "" && req.View == "" &&
		len(req.Sources) == 0 && req.MinSeverity == 0 && len(req.Severities) == 0 &&
		len(req.Terms) == 0 && len(req.ExcludeTerms) == 0 && len(req.Predicates) == 0 &&
		req.TraceID == "" && req.Limit == 0
}

func (s *Server) apiQueryPOST(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	var req apiQueryRequest
	if err := decodeAPIJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	scope := model.Scope{WorkspaceID: principal.WorkspaceID}
	var q model.Query

	if req.cursorOnly() {
		var err error
		q, err = s.store.FiltersFromCursor(r.Context(), scope, req.Cursor)
		if err != nil {
			s.writeAPIStoreError(w, err)
			return
		}
	} else {
		preset := req.Preset
		sources := req.Sources
		minSev := req.MinSeverity
		severities := req.Severities
		terms := req.Terms
		excludeTerms := req.ExcludeTerms
		preds := req.Predicates
		traceID := req.TraceID

		if req.View != "" {
			views, err := s.store.ListViews(r.Context(), principal.WorkspaceID)
			if err != nil {
				s.writeAPIStoreError(w, err)
				return
			}
			var found *sqlite.SavedView
			for i := range views {
				if views[i].Name == req.View {
					found = &views[i]
					break
				}
			}
			if found == nil {
				writeAPIError(w, http.StatusNotFound, "not_found", "Saved view not found")
				return
			}
			if len(sources) == 0 {
				sources = append([]string(nil), found.Sources...)
			}
			if minSev == 0 {
				minSev = found.MinSeverity
			}
			if len(severities) == 0 {
				severities = append([]int(nil), found.Severities...)
			}
			if len(terms) == 0 {
				terms = append([]string(nil), found.Terms...)
			}
			if len(excludeTerms) == 0 {
				excludeTerms = append([]string(nil), found.ExcludeTerms...)
			}
			if len(preds) == 0 {
				preds = append([]model.Predicate(nil), found.Predicates...)
			}
			if traceID == "" {
				traceID = found.TraceID
			}
			if req.From == "" && req.To == "" && preset == "" {
				preset = found.Preset
			}
		}

		from, to := req.From, req.To
		if from != "" || to != "" {
			if req.Preset != "" && req.Preset != "custom" {
				writeAPIError(w, http.StatusBadRequest, "invalid_query", "Cannot combine preset with explicit from/to")
				return
			}
		} else {
			if preset == "" {
				preset = "15m"
			}
			d, validPreset := relativePresets[preset]
			if !validPreset {
				writeAPIError(w, http.StatusBadRequest, "invalid_query", "Invalid preset")
				return
			}
			now := s.now()
			from = now.Add(-d).Format(time.RFC3339Nano)
			to = now.Add(time.Second).Format(time.RFC3339Nano)
		}

		if minSev == 0 {
			minSev = 1
		}
		limit := req.Limit
		if limit == 0 {
			limit = 200
		}

		normSevs, err := model.NormalizeSeverities(severities)
		if err != nil {
			s.writeAPIStoreError(w, err)
			return
		}

		q = model.Query{
			Sources:      sources,
			From:         from,
			To:           to,
			MinSeverity:  minSev,
			Severities:   normSevs,
			TraceID:      traceID,
			Terms:        terms,
			ExcludeTerms: excludeTerms,
			Predicates:   preds,
			Limit:        limit,
			Cursor:       req.Cursor,
		}
		if strings.TrimSpace(req.Q) != "" {
			q, err = model.MergeQueryBar(q, req.Q)
			if err != nil {
				s.writeAPIStoreError(w, err)
				return
			}
		}
	}

	page, err := s.store.ReadPage(r.Context(), scope, q)
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	wm, err := s.store.Watermark(r.Context())
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	rows := page.Rows
	if rows == nil {
		rows = []model.Record{}
	}
	resp := apiQueryResponse{
		Rows:       rows,
		NextCursor: page.Next,
		HasMore:    page.Next != "",
		Watermark:  wm,
	}
	if req.IncludeHistogram {
		hist, err := s.store.Histogram(r.Context(), scope, q, defaultHistogramCount)
		if err != nil {
			s.writeAPIStoreError(w, err)
			return
		}
		resp.Histogram = &hist
	}
	writeAPIJSON(w, http.StatusOK, resp)
}

func (s *Server) apiEventGET(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/events/")
	if idStr == "" || strings.Contains(idStr, "/") {
		writeAPIError(w, http.StatusBadRequest, "invalid_event_id", "Invalid event ID")
		return
	}
	idInt, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || idInt <= 0 || strconv.FormatInt(idInt, 10) != idStr {
		writeAPIError(w, http.StatusBadRequest, "invalid_event_id", "Invalid event ID")
		return
	}

	rec, err := s.store.Detail(r.Context(), model.Scope{WorkspaceID: principal.WorkspaceID}, idStr)
	if err != nil {
		switch {
		case errors.Is(err, sqlite.ErrNotFound), errors.Is(err, sqlite.ErrRowExpired):
			writeAPIError(w, http.StatusNotFound, "not_found", "Event not found")
		case errors.Is(err, sqlite.ErrQueryTimeout):
			writeAPIError(w, http.StatusGatewayTimeout, "query_timeout", "Query timed out")
		default:
			w.Header().Set("Retry-After", "5")
			writeAPIError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable")
		}
		return
	}
	writeAPIJSON(w, http.StatusOK, apiEventResponse{Event: rec})
}

func buildAPILiveFilter(qExpr string, sources []string, minSeverity int, severities []int, terms, excludeTerms []string, predicates []model.Predicate, traceID string) (sqlite.LiveFilter, error) {
	if minSeverity == 0 {
		minSeverity = 1
	}
	normSevs, err := model.NormalizeSeverities(severities)
	if err != nil {
		return sqlite.LiveFilter{}, err
	}
	check := model.Query{
		Sources:      sources,
		From:         "2026-01-01T00:00:00Z",
		To:           "2026-01-01T00:01:00Z",
		MinSeverity:  minSeverity,
		Severities:   normSevs,
		TraceID:      traceID,
		Terms:        terms,
		ExcludeTerms: excludeTerms,
		Predicates:   predicates,
		Limit:        1,
	}
	if strings.TrimSpace(qExpr) != "" {
		check, err = model.MergeQueryBar(check, qExpr)
		if err != nil {
			return sqlite.LiveFilter{}, err
		}
	}
	if err := model.ValidateQuery(check); err != nil {
		return sqlite.LiveFilter{}, err
	}
	return sqlite.LiveFilter{
		Sources:      check.Sources,
		MinSeverity:  check.MinSeverity,
		Severities:   check.Severities,
		TraceID:      check.TraceID,
		Terms:        check.Terms,
		ExcludeTerms: check.ExcludeTerms,
		Predicates:   check.Predicates,
	}, nil
}

func clampLiveLimit(limit int) int {
	if limit == 0 {
		return 50
	}
	if limit < 1 {
		return 1
	}
	if limit > 200 {
		return 200
	}
	return limit
}

func (s *Server) apiLiveTailPOST(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	var req apiLiveTailRequest
	if err := decodeAPIJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	filter, err := buildAPILiveFilter(req.Q, req.Sources, req.MinSeverity, req.Severities, req.Terms, req.ExcludeTerms, req.Predicates, req.TraceID)
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	limit := clampLiveLimit(req.Limit)
	rows, wm, gap, err := s.store.HeadlessTail(r.Context(), model.Scope{WorkspaceID: principal.WorkspaceID}, filter, limit)
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	if rows == nil {
		rows = []model.Record{}
	}
	writeAPIJSON(w, http.StatusOK, apiLiveResponse{
		Rows:      rows,
		Watermark: wm,
		Gap:       gap,
	})
}

func (s *Server) apiLivePollPOST(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	var req apiLivePollRequest
	if err := decodeAPIJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if req.AfterID < 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_query", "after_id must be >= 0")
		return
	}
	filter, err := buildAPILiveFilter(req.Q, req.Sources, req.MinSeverity, req.Severities, req.Terms, req.ExcludeTerms, req.Predicates, req.TraceID)
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	limit := clampLiveLimit(req.Limit)
	rows, wm, gap, err := s.store.HeadlessPoll(r.Context(), model.Scope{WorkspaceID: principal.WorkspaceID}, req.AfterID, filter, limit)
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	if rows == nil {
		rows = []model.Record{}
	}
	writeAPIJSON(w, http.StatusOK, apiLiveResponse{
		Rows:      rows,
		Watermark: wm,
		Gap:       gap,
	})
}

func (s *Server) apiSourcesGET(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	sources, err := s.store.ListWorkspaceSources(r.Context(), principal.WorkspaceID)
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	out := make([]apiSource, 0, len(sources))
	for _, src := range sources {
		out = append(out, apiSource{
			SourceID:    src.ID,
			Service:     src.Service,
			Environment: src.Environment,
			Revoked:     src.RevokedAt != nil,
		})
	}
	writeAPIJSON(w, http.StatusOK, apiSourcesResponse{Sources: out})
}

func (s *Server) apiViewsGET(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	views, err := s.store.ListViews(r.Context(), principal.WorkspaceID)
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	out := make([]apiSavedView, 0, len(views))
	for _, sv := range views {
		srcs := sv.Sources
		if srcs == nil {
			srcs = []string{}
		}
		terms := sv.Terms
		if terms == nil {
			terms = []string{}
		}
		out = append(out, apiSavedView{
			Name:         sv.Name,
			Preset:       sv.Preset,
			MinSeverity:  sv.MinSeverity,
			Severities:   sv.Severities,
			TraceID:      sv.TraceID,
			Sources:      srcs,
			Terms:        terms,
			ExcludeTerms: sv.ExcludeTerms,
			Predicates:   sv.Predicates,
		})
	}
	writeAPIJSON(w, http.StatusOK, apiViewsResponse{Views: out})
}

func (s *Server) apiDiagnosticsGET(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, true)
	if !ok {
		return
	}
	payload, err := s.diagnosticsPayload(r.Context(), principal.WorkspaceID)
	if err != nil {
		w.Header().Set("Retry-After", "5")
		writeAPIError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable")
		return
	}
	writeAPIJSON(w, http.StatusOK, payload)
}
