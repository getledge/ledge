package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/getledge/ledge/internal/storage/sqlite"
)

type apiErrorIssuesResponse struct {
	Issues []sqlite.ErrorIssue `json:"issues"`
}

type apiErrorQueryRequest struct {
	Status   string `json:"status"`
	SourceID string `json:"source_id"`
	Limit    int    `json:"limit"`
}

type apiErrorStatusRequest struct {
	Status string `json:"status"`
}

type apiErrorIssueResponse struct {
	Issue sqlite.ErrorIssue `json:"issue"`
}

func (s *Server) apiErrorsListGET(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	issues, err := s.store.ListErrorIssues(r.Context(), principal.WorkspaceID, sqlite.ErrorIssueFilter{
		Status: sqlite.ErrorStatusOpen,
		Limit:  200,
	})
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	if issues == nil {
		issues = []sqlite.ErrorIssue{}
	}
	writeAPIJSON(w, http.StatusOK, apiErrorIssuesResponse{Issues: issues})
}

func (s *Server) apiErrorsQueryPOST(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	var req apiErrorQueryRequest
	if err := decodeAPIJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = sqlite.ErrorStatusOpen
	}
	if status != "all" && !sqlite.IsValidErrorStatus(status) {
		writeAPIError(w, http.StatusBadRequest, "invalid_query", "status must be open, resolved, ignored, or all")
		return
	}
	sourceID := strings.TrimSpace(req.SourceID)
	if sourceID != "" && !sqlite.IsValidIdentifier(sourceID) {
		writeAPIError(w, http.StatusBadRequest, "invalid_query", "Invalid source_id")
		return
	}
	limit := req.Limit
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 200 {
		writeAPIError(w, http.StatusBadRequest, "invalid_query", "limit must be between 1 and 200")
		return
	}
	issues, err := s.store.ListErrorIssues(r.Context(), principal.WorkspaceID, sqlite.ErrorIssueFilter{
		Status:   status,
		SourceID: sourceID,
		Limit:    limit,
	})
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	if issues == nil {
		issues = []sqlite.ErrorIssue{}
	}
	writeAPIJSON(w, http.StatusOK, apiErrorIssuesResponse{Issues: issues})
}

func (s *Server) apiErrorDetailGET(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	issueID := strings.TrimPrefix(r.URL.Path, "/api/v1/errors/")
	if issueID == "" || strings.Contains(issueID, "/") || !sqlite.IsValidErrorIssueID(issueID) {
		writeAPIError(w, http.StatusBadRequest, "invalid_issue_id", "Invalid error issue ID")
		return
	}
	detail, err := s.store.GetErrorIssue(r.Context(), principal.WorkspaceID, issueID)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "not_found", "Error issue not found")
			return
		}
		s.writeAPIStoreError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, detail)
}

func (s *Server) apiErrorStatusPOST(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, true)
	if !ok {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/errors/")
	issueID := strings.TrimSuffix(rest, "/status")
	if issueID == "" || strings.Contains(issueID, "/") || !sqlite.IsValidErrorIssueID(issueID) {
		writeAPIError(w, http.StatusBadRequest, "invalid_issue_id", "Invalid error issue ID")
		return
	}
	var req apiErrorStatusRequest
	if err := decodeAPIJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	status := strings.TrimSpace(req.Status)
	if !sqlite.IsValidErrorStatus(status) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "status must be open, resolved, or ignored")
		return
	}
	issue, err := s.store.UpdateErrorIssueStatus(r.Context(), principal.WorkspaceID, issueID, status)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "not_found", "Error issue not found")
			return
		}
		s.writeAPIStoreError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, apiErrorIssueResponse{Issue: issue})
}
