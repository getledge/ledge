package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/mcp"
	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

// maxMCPResponseBytes caps a serialized JSON-RPC response on POST /mcp at
// 2 MiB (model.MaxResultBytes). Declared as a var so package tests can
// deterministically exercise the overflow path.
var maxMCPResponseBytes = model.MaxResultBytes

// mcpHTTP implements the MCP Streamable HTTP endpoint at /mcp.
//
// Security model:
//   - Only POST is accepted; GET/DELETE/other methods return 405 with Allow: POST
//     (stateless server without an unsolicited SSE stream).
//   - Browser cross-origin requests (Origin header present and != s.origin) are
//     rejected 403 to prevent DNS rebinding / CSRF; server-to-server MCP hosts
//     omit Origin and authenticate via Bearer read API tokens.
//   - Reuses requireAPIPrincipal for strict read-only API token authentication
//     (write tokens rejected 401), per-token rate limiting (429), and workspace
//     isolation.
//   - Request bodies are capped at 64 KiB (maxAPIRequestBytes) and responses are
//     capped at 2 MiB (model.MaxResultBytes).
//   - Read-only by default: ledge_update_error_status is only enabled when
//     Config.MCPAllowTriage is true and still requires an operator_read token.
func (s *Server) mcpHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only POST is supported on /mcp")
		return
	}

	if origins := r.Header.Values("Origin"); len(origins) > 0 && (len(origins) != 1 || origins[0] != s.origin) {
		s.diag.authDenied.Add(1)
		writeAPIError(w, http.StatusForbidden, "forbidden", "Cross-origin MCP requests are forbidden")
		return
	}

	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	rawToken := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")

	if !jsonMedia(r.Header.Get("Content-Type")) {
		writeDecodeError(w, errUnsupportedMedia)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			writeDecodeError(w, errAPIPayloadTooLarge)
			return
		}
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "Invalid request body")
		return
	}

	mcpSrv, err := mcp.NewServer(mcp.Config{
		Backend: &serverMCPBackend{
			srv:       s,
			principal: principal,
		},
		Version:     s.version,
		AllowTriage: s.mcpAllowTriage,
		Secret:      rawToken,
	})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal", "Internal error")
		return
	}

	resp, isNotification, err := mcpSrv.HandleMessage(r.Context(), body)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal", "Internal error")
		return
	}
	if isNotification {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if len(resp) > maxMCPResponseBytes {
		// Return a bounded JSON-RPC tool error so MCP hosts keep the session
		// alive and receive an actionable message to narrow query bounds.
		var reqID struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(bytes.TrimSpace(body), &reqID)
		id := json.RawMessage(bytes.TrimSpace(reqID.ID))
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		resp, _ = json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"result": map[string]any{
				"content": []map[string]string{{
					"type": "text",
					"text": "Response size limit exceeded; narrow filters or reduce limit",
				}},
				"isError": true,
			},
		})
	}

	if rawToken != "" && bytes.Contains(resp, []byte(rawToken)) {
		resp = bytes.ReplaceAll(resp, []byte(rawToken), []byte("[REDACTED]"))
	}

	setAPIHeaders(w)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(resp)
}

type serverMCPBackend struct {
	srv       *Server
	principal sqlite.APITokenPrincipal
}

func (b *serverMCPBackend) storeErrToAPI(err error) error {
	switch {
	case errors.Is(err, model.ErrUnsupportedPath):
		return &mcp.APIError{Status: http.StatusBadRequest, Code: "unsupported_path", Message: "Attribute path not supported"}
	case errors.Is(err, model.ErrValidation):
		return &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_query", Message: "Query validation failed"}
	case errors.Is(err, sqlite.ErrCursorInvalid):
		return &mcp.APIError{Status: http.StatusBadRequest, Code: "cursor_invalid", Message: "Invalid pagination cursor"}
	case errors.Is(err, sqlite.ErrCursorScope):
		b.srv.diag.authDenied.Add(1)
		return &mcp.APIError{Status: http.StatusForbidden, Code: "forbidden", Message: "Cursor does not belong to workspace"}
	case errors.Is(err, sqlite.ErrCursorExpired):
		return &mcp.APIError{Status: http.StatusGone, Code: "cursor_expired", Message: "Pagination cursor expired"}
	case errors.Is(err, sqlite.ErrTooBroad):
		return &mcp.APIError{Status: http.StatusUnprocessableEntity, Code: "query_too_broad", Message: "Query too broad"}
	case errors.Is(err, sqlite.ErrQueryTimeout):
		return &mcp.APIError{Status: http.StatusGatewayTimeout, Code: "query_timeout", Message: "Query timed out"}
	case errors.Is(err, sqlite.ErrBusy):
		return &mcp.APIError{Status: http.StatusServiceUnavailable, Code: "busy", Message: "Service busy", RetryAfter: 5}
	default:
		return &mcp.APIError{Status: http.StatusServiceUnavailable, Code: "storage_unavailable", Message: "Storage unavailable", RetryAfter: 5}
	}
}

func (b *serverMCPBackend) QueryLogs(ctx context.Context, req mcp.QueryRequest) (any, error) {
	apiReq := apiQueryRequest{
		From:             req.From,
		To:               req.To,
		Preset:           req.Preset,
		View:             req.View,
		Sources:          req.Sources,
		MinSeverity:      req.MinSeverity,
		Terms:            req.Terms,
		Predicates:       req.Predicates,
		TraceID:          req.TraceID,
		Limit:            req.Limit,
		Cursor:           req.Cursor,
		IncludeHistogram: req.IncludeHistogram,
	}

	scope := model.Scope{WorkspaceID: b.principal.WorkspaceID}
	var q model.Query

	if apiReq.cursorOnly() {
		var err error
		q, err = b.srv.store.FiltersFromCursor(ctx, scope, apiReq.Cursor)
		if err != nil {
			return nil, b.storeErrToAPI(err)
		}
	} else {
		preset := apiReq.Preset
		sources := apiReq.Sources
		minSev := apiReq.MinSeverity
		severities := apiReq.Severities
		terms := apiReq.Terms
		excludeTerms := apiReq.ExcludeTerms
		preds := apiReq.Predicates
		traceID := apiReq.TraceID

		if apiReq.View != "" {
			views, err := b.srv.store.ListViews(ctx, b.principal.WorkspaceID)
			if err != nil {
				return nil, b.storeErrToAPI(err)
			}
			var found *sqlite.SavedView
			for i := range views {
				if views[i].Name == apiReq.View {
					found = &views[i]
					break
				}
			}
			if found == nil {
				return nil, &mcp.APIError{Status: http.StatusNotFound, Code: "not_found", Message: "Saved view not found"}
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
			if apiReq.From == "" && apiReq.To == "" && preset == "" {
				preset = found.Preset
			}
		}

		from, to := apiReq.From, apiReq.To
		if from != "" || to != "" {
			if apiReq.Preset != "" && apiReq.Preset != "custom" {
				return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_query", Message: "Cannot combine preset with explicit from/to"}
			}
		} else {
			if preset == "" {
				preset = "15m"
			}
			d, validPreset := relativePresets[preset]
			if !validPreset {
				return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_query", Message: "Invalid preset"}
			}
			now := b.srv.now()
			from = now.Add(-d).Format(time.RFC3339Nano)
			to = now.Add(time.Second).Format(time.RFC3339Nano)
		}

		if minSev == 0 {
			minSev = 1
		}
		limit := apiReq.Limit
		if limit == 0 {
			limit = 200
		}

		normSevs, err := model.NormalizeSeverities(severities)
		if err != nil {
			return nil, b.storeErrToAPI(err)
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
			Cursor:       apiReq.Cursor,
		}
	}

	page, err := b.srv.store.ReadPage(ctx, scope, q)
	if err != nil {
		return nil, b.storeErrToAPI(err)
	}
	wm, err := b.srv.store.Watermark(ctx)
	if err != nil {
		return nil, b.storeErrToAPI(err)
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
	if apiReq.IncludeHistogram {
		hist, err := b.srv.store.Histogram(ctx, scope, q, defaultHistogramCount)
		if err != nil {
			return nil, b.storeErrToAPI(err)
		}
		resp.Histogram = &hist
	}
	return resp, nil
}

func (b *serverMCPBackend) GetEvent(ctx context.Context, ingestID string) (any, error) {
	if ingestID == "" || strings.Contains(ingestID, "/") {
		return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_event_id", Message: "Invalid event ID"}
	}
	idInt, err := strconv.ParseInt(ingestID, 10, 64)
	if err != nil || idInt <= 0 || strconv.FormatInt(idInt, 10) != ingestID {
		return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_event_id", Message: "Invalid event ID"}
	}
	rec, err := b.srv.store.Detail(ctx, model.Scope{WorkspaceID: b.principal.WorkspaceID}, ingestID)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) || errors.Is(err, sqlite.ErrRowExpired) {
			return nil, &mcp.APIError{Status: http.StatusNotFound, Code: "not_found", Message: "Event not found"}
		}
		return nil, b.storeErrToAPI(err)
	}
	return apiEventResponse{Event: rec}, nil
}

func (b *serverMCPBackend) GetEventContext(ctx context.Context, ingestID string, before, after int) (any, error) {
	if ingestID == "" || strings.Contains(ingestID, "/") {
		return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_event_id", Message: "Invalid event ID"}
	}
	idInt, err := strconv.ParseInt(ingestID, 10, 64)
	if err != nil || idInt <= 0 || strconv.FormatInt(idInt, 10) != ingestID {
		return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_event_id", Message: "Invalid event ID"}
	}
	res, err := b.srv.store.Surrounding(ctx, model.Scope{WorkspaceID: b.principal.WorkspaceID}, idInt, clampContextArg(before), clampContextArg(after))
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return nil, &mcp.APIError{Status: http.StatusNotFound, Code: "not_found", Message: "Event not found"}
		}
		return nil, b.storeErrToAPI(err)
	}
	return res, nil
}

func (b *serverMCPBackend) TailLogs(ctx context.Context, req mcp.LiveTailRequest) (any, error) {
	filter, err := buildAPILiveFilter("", req.Sources, req.MinSeverity, nil, req.Terms, nil, req.Predicates, req.TraceID)
	if err != nil {
		return nil, b.storeErrToAPI(err)
	}
	limit := clampLiveLimit(req.Limit)
	rows, wm, gap, err := b.srv.store.HeadlessTail(ctx, model.Scope{WorkspaceID: b.principal.WorkspaceID}, filter, limit)
	if err != nil {
		return nil, b.storeErrToAPI(err)
	}
	if rows == nil {
		rows = []model.Record{}
	}
	return apiLiveResponse{
		Rows:      rows,
		Watermark: wm,
		Gap:       gap,
	}, nil
}

func (b *serverMCPBackend) ListSources(ctx context.Context) (any, error) {
	sources, err := b.srv.store.ListWorkspaceSources(ctx, b.principal.WorkspaceID)
	if err != nil {
		return nil, b.storeErrToAPI(err)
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
	return apiSourcesResponse{Sources: out}, nil
}

func (b *serverMCPBackend) ListViews(ctx context.Context) (any, error) {
	views, err := b.srv.store.ListViews(ctx, b.principal.WorkspaceID)
	if err != nil {
		return nil, b.storeErrToAPI(err)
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
	return apiViewsResponse{Views: out}, nil
}

func (b *serverMCPBackend) ListErrors(ctx context.Context, req mcp.ErrorIssuesQueryRequest) (any, error) {
	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = sqlite.ErrorStatusOpen
	}
	if status != "all" && !sqlite.IsValidErrorStatus(status) {
		return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_query", Message: "status must be open, resolved, ignored, or all"}
	}
	sourceID := strings.TrimSpace(req.SourceID)
	if sourceID != "" && !sqlite.IsValidIdentifier(sourceID) {
		return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_query", Message: "Invalid source_id"}
	}
	limit := req.Limit
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 200 {
		return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_query", Message: "limit must be between 1 and 200"}
	}
	issues, err := b.srv.store.ListErrorIssues(ctx, b.principal.WorkspaceID, sqlite.ErrorIssueFilter{
		Status:   status,
		SourceID: sourceID,
		Limit:    limit,
	})
	if err != nil {
		return nil, b.storeErrToAPI(err)
	}
	if issues == nil {
		issues = []sqlite.ErrorIssue{}
	}
	return apiErrorIssuesResponse{Issues: issues}, nil
}

func (b *serverMCPBackend) GetError(ctx context.Context, issueID string) (any, error) {
	if issueID == "" || strings.Contains(issueID, "/") || !sqlite.IsValidErrorIssueID(issueID) {
		return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_issue_id", Message: "Invalid error issue ID"}
	}
	detail, err := b.srv.store.GetErrorIssue(ctx, b.principal.WorkspaceID, issueID)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return nil, &mcp.APIError{Status: http.StatusNotFound, Code: "not_found", Message: "Error issue not found"}
		}
		return nil, b.storeErrToAPI(err)
	}
	return detail, nil
}

func (b *serverMCPBackend) GetDiagnostics(ctx context.Context) (json.RawMessage, error) {
	if b.principal.Scope != sqlite.APIScopeOperatorRead {
		b.srv.diag.authDenied.Add(1)
		return nil, &mcp.APIError{Status: http.StatusForbidden, Code: "forbidden", Message: "Operator read scope required"}
	}
	payload, err := b.srv.diagnosticsPayload(ctx, b.principal.WorkspaceID)
	if err != nil {
		return nil, &mcp.APIError{Status: http.StatusServiceUnavailable, Code: "storage_unavailable", Message: "Storage unavailable", RetryAfter: 5}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, &mcp.APIError{Status: http.StatusInternalServerError, Code: "internal", Message: "Internal error"}
	}
	return json.RawMessage(raw), nil
}

func (b *serverMCPBackend) UpdateErrorStatus(ctx context.Context, issueID, status string) (any, error) {
	if b.principal.Scope != sqlite.APIScopeOperatorRead {
		b.srv.diag.authDenied.Add(1)
		return nil, &mcp.APIError{Status: http.StatusForbidden, Code: "forbidden", Message: "Operator read scope required"}
	}
	if issueID == "" || strings.Contains(issueID, "/") || !sqlite.IsValidErrorIssueID(issueID) {
		return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_issue_id", Message: "Invalid error issue ID"}
	}
	status = strings.TrimSpace(status)
	if !sqlite.IsValidErrorStatus(status) {
		return nil, &mcp.APIError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "status must be open, resolved, or ignored"}
	}
	issue, err := b.srv.store.UpdateErrorIssueStatus(ctx, b.principal.WorkspaceID, issueID, status)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return nil, &mcp.APIError{Status: http.StatusNotFound, Code: "not_found", Message: "Error issue not found"}
		}
		return nil, b.storeErrToAPI(err)
	}
	return apiErrorIssueResponse{Issue: issue}, nil
}
