package server

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

type errorIssueRow struct {
	sqlite.ErrorIssue
	SeverityLabel string
}

type errorsView struct {
	ActiveNav       string
	AppVersion      string
	UpdateAvailable bool
	CSRF            string
	Role            string
	WorkspaceID     string
	Subject         string
	IsOperator      bool
	IsOwner         bool
	Sources         []sourceInfo
	StatusFilter    string
	SourceFilter    string
	Issues          []errorIssueRow
	Detail          *sqlite.ErrorIssueDetail
	DetailSevLabel  string
	Attrs           []attrNode
	CorrelateFrom   string
	CorrelateTo     string
	Notice          string
}

func severityLabel(n int) string {
	switch {
	case n >= 21:
		return "FATAL"
	case n >= 17:
		return "ERROR"
	case n >= 13:
		return "WARN"
	case n >= 9:
		return "INFO"
	case n >= 5:
		return "DEBUG"
	default:
		return "TRACE"
	}
}

func normalizeErrorStatusFilter(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return sqlite.ErrorStatusOpen, true
	}
	if s == "all" || sqlite.IsValidErrorStatus(s) {
		return s, true
	}
	return "", false
}

func correlateWindow(issue sqlite.ErrorIssue, now time.Time) (string, string) {
	lastT, err := time.Parse(time.RFC3339Nano, issue.LastSeen)
	if err != nil {
		lastT = now.UTC()
	}
	firstT, err := time.Parse(time.RFC3339Nano, issue.FirstSeen)
	if err != nil || firstT.After(lastT) {
		firstT = lastT
	}
	toT := lastT.UTC().Truncate(time.Microsecond).Add(5 * time.Minute)
	fromT := firstT.UTC().Truncate(time.Microsecond).Add(-5 * time.Minute)
	const maxCorrelateSpan = 6 * 24 * time.Hour
	if toT.Sub(fromT) > maxCorrelateSpan {
		fromT = toT.Add(-maxCorrelateSpan)
	}
	if !fromT.Before(toT) {
		fromT = toT.Add(-15 * time.Minute)
	}
	return fromT.Format(time.RFC3339Nano), toT.Format(time.RFC3339Nano)
}

func (s *Server) requireErrorsPostForm(w http.ResponseWriter, r *http.Request) (sqlite.Session, bool) {
	sess, err := s.readSession(r)
	if err != nil {
		s.writeSessionErr(w, r, err)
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
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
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

func (s *Server) errorsListGET(w http.ResponseWriter, r *http.Request, statusFilter string) {
	sess, err := s.readSession(r)
	if err != nil {
		s.writeSessionErr(w, r, err)
		return
	}
	s.renderErrorsView(w, r, sess, statusFilter, "", nil, "", "errors-page", http.StatusOK)
}

func (s *Server) errorsListPOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireErrorsPostForm(w, r)
	if !ok {
		return
	}
	statusFilter, okStatus := normalizeErrorStatusFilter(r.PostFormValue("status_filter"))
	if !okStatus {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid status filter", false)
		return
	}
	sourceID := strings.TrimSpace(r.PostFormValue("source_id"))
	if sourceID != "" && !sqlite.IsValidIdentifier(sourceID) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid source filter", false)
		return
	}
	tplName := "errors-page"
	if r.Header.Get("HX-Request") == "true" {
		tplName = "errors-main"
	}
	s.renderErrorsView(w, r, sess, statusFilter, sourceID, nil, "", tplName, http.StatusOK)
}

func (s *Server) errorsDetailPOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireErrorsPostForm(w, r)
	if !ok {
		return
	}
	issueID := strings.TrimSpace(r.PostFormValue("issue_id"))
	if !sqlite.IsValidErrorIssueID(issueID) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid issue id", false)
		return
	}
	statusFilter, okStatus := normalizeErrorStatusFilter(r.PostFormValue("status_filter"))
	if !okStatus {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid status filter", false)
		return
	}
	sourceID := strings.TrimSpace(r.PostFormValue("source_id"))
	if sourceID != "" && !sqlite.IsValidIdentifier(sourceID) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid source filter", false)
		return
	}

	detail, err := s.store.GetErrorIssue(r.Context(), sess.WorkspaceID, issueID)
	if err != nil {
		s.writeErrorsUIStoreErr(w, err)
		return
	}

	if r.Header.Get("HX-Request") == "true" {
		v := s.buildErrorsViewBase(r, sess, statusFilter, sourceID, &detail, "")
		s.writeErrorsTemplate(w, "error-detail-fragment", v, http.StatusOK)
		return
	}
	s.renderErrorsView(w, r, sess, statusFilter, sourceID, &detail, "", "errors-page", http.StatusOK)
}

func (s *Server) errorsStatusPOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperatorPostForm(w, r)
	if !ok {
		return
	}
	issueID := strings.TrimSpace(r.PostFormValue("issue_id"))
	if !sqlite.IsValidErrorIssueID(issueID) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid issue id", false)
		return
	}
	newStatus := strings.TrimSpace(r.PostFormValue("status"))
	if !sqlite.IsValidErrorStatus(newStatus) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid status", false)
		return
	}
	statusFilter, okStatus := normalizeErrorStatusFilter(r.PostFormValue("status_filter"))
	if !okStatus {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid status filter", false)
		return
	}
	sourceID := strings.TrimSpace(r.PostFormValue("source_id"))
	if sourceID != "" && !sqlite.IsValidIdentifier(sourceID) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid source filter", false)
		return
	}

	if _, err := s.store.UpdateErrorIssueStatus(r.Context(), sess.WorkspaceID, issueID, newStatus); err != nil {
		s.writeErrorsUIStoreErr(w, err)
		return
	}
	detail, err := s.store.GetErrorIssue(r.Context(), sess.WorkspaceID, issueID)
	if err != nil {
		s.writeErrorsUIStoreErr(w, err)
		return
	}

	tplName := "errors-page"
	if r.Header.Get("HX-Request") == "true" {
		tplName = "errors-main"
	}
	s.renderErrorsView(w, r, sess, statusFilter, sourceID, &detail, "Issue marked as "+newStatus+".", tplName, http.StatusOK)
}

func (s *Server) writeErrorsUIStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sqlite.ErrNotFound):
		safeError(w, http.StatusNotFound, "not_found", "Error issue not found", false)
	case errors.Is(err, model.ErrValidation):
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid request", false)
	case errors.Is(err, sqlite.ErrTooBroad):
		safeError(w, http.StatusUnprocessableEntity, "query_too_broad", "Query too broad", false)
	case errors.Is(err, sqlite.ErrQueryTimeout):
		safeError(w, http.StatusGatewayTimeout, "query_timeout", "Query timed out", true)
	case errors.Is(err, sqlite.ErrBusy):
		w.Header().Set("Retry-After", "5")
		safeError(w, http.StatusServiceUnavailable, "busy", "Service busy", true)
	default:
		w.Header().Set("Retry-After", "5")
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
	}
}

func (s *Server) buildErrorsViewBase(r *http.Request, sess sqlite.Session, statusFilter, sourceFilter string, detail *sqlite.ErrorIssueDetail, notice string) errorsView {
	isOp := sess.Role == sqlite.RoleOperator
	v := errorsView{
		ActiveNav:       "errors",
		AppVersion:      s.appVersion(),
		UpdateAvailable: s.hasAvailableUpdate(r.Context(), isOp),
		CSRF:            sess.CSRF,
		Role:            sess.Role,
		WorkspaceID:     sess.WorkspaceID,
		Subject:         sess.Subject,
		IsOperator:      isOp,
		IsOwner:         sess.Issuer == "owner",
		StatusFilter:    statusFilter,
		SourceFilter:    sourceFilter,
		Detail:          detail,
		Notice:          notice,
	}
	if srcs, err := s.store.ListSources(r.Context(), sess.WorkspaceID); err == nil {
		for _, src := range srcs {
			v.Sources = append(v.Sources, sourceInfo{
				ID:          src.ID,
				Service:     src.Service,
				Environment: src.Environment,
			})
		}
	}
	if detail != nil {
		v.DetailSevLabel = severityLabel(detail.Issue.Severity)
		v.CorrelateFrom, v.CorrelateTo = correlateWindow(detail.Issue, s.now())
		if detail.SampleEvent != nil {
			v.Attrs = walkAttrs(detail.SampleEvent.Attributes)
		}
	}
	return v
}

func (s *Server) renderErrorsView(w http.ResponseWriter, r *http.Request, sess sqlite.Session, statusFilter, sourceFilter string, detail *sqlite.ErrorIssueDetail, notice, tplName string, status int) {
	issues, err := s.store.ListErrorIssues(r.Context(), sess.WorkspaceID, sqlite.ErrorIssueFilter{
		Status:   statusFilter,
		SourceID: sourceFilter,
		Limit:    200,
	})
	if err != nil {
		s.writeErrorsUIStoreErr(w, err)
		return
	}
	v := s.buildErrorsViewBase(r, sess, statusFilter, sourceFilter, detail, notice)
	v.Issues = make([]errorIssueRow, 0, len(issues))
	for _, iss := range issues {
		v.Issues = append(v.Issues, errorIssueRow{
			ErrorIssue:    iss,
			SeverityLabel: severityLabel(iss.Severity),
		})
	}
	s.writeErrorsTemplate(w, tplName, v, status)
}

func (s *Server) writeErrorsTemplate(w http.ResponseWriter, tplName string, v errorsView, status int) {
	var bw boundedWriter
	if err := tmpl.ExecuteTemplate(&bw, tplName, v); err != nil {
		if bw.overflow {
			safeError(w, http.StatusUnprocessableEntity, "query_too_broad", "Result too large", false)
		} else {
			safeError(w, http.StatusInternalServerError, "internal", "Render failed", false)
		}
		return
	}
	if bw.overflow {
		safeError(w, http.StatusUnprocessableEntity, "query_too_broad", "Result too large", false)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Fragment-Kind", tplName)
	w.WriteHeader(status)
	_, _ = w.Write(bw.Bytes())
}
