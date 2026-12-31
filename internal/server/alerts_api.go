package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/getledge/ledge/internal/alerts"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

type apiAlertsListResponse struct {
	Rules []sqlite.AlertRule `json:"rules"`
}

type apiAlertDeliveriesResponse struct {
	Deliveries []sqlite.AlertDelivery `json:"deliveries"`
}

type apiAlertTestRequest struct{}

type apiAlertTestResponse struct {
	Delivery sqlite.AlertDelivery `json:"delivery"`
}

func (s *Server) apiAlertsListGET(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	rules, err := s.store.ListAlertRules(r.Context(), principal.WorkspaceID)
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	if rules == nil {
		rules = []sqlite.AlertRule{}
	}
	if principal.Scope != sqlite.APIScopeOperatorRead {
		for i := range rules {
			rules[i].WebhookURL = alerts.MaskWebhookURL(rules[i].WebhookURL)
		}
	}
	writeAPIJSON(w, http.StatusOK, apiAlertsListResponse{Rules: rules})
}

func (s *Server) apiAlertDeliveriesGET(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	deliveries, err := s.store.ListAlertDeliveries(r.Context(), principal.WorkspaceID, "", 100)
	if err != nil {
		s.writeAPIStoreError(w, err)
		return
	}
	if deliveries == nil {
		deliveries = []sqlite.AlertDelivery{}
	}
	writeAPIJSON(w, http.StatusOK, apiAlertDeliveriesResponse{Deliveries: deliveries})
}

func (s *Server) apiAlertTestPOST(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, true)
	if !ok {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/alerts/")
	ruleID := strings.TrimSuffix(rest, "/test")
	if ruleID == "" || strings.Contains(ruleID, "/") || !sqlite.IsValidAlertRuleID(ruleID) {
		writeAPIError(w, http.StatusBadRequest, "invalid_rule_id", "Invalid alert rule ID")
		return
	}
	// Accept either an empty body or strict JSON "{}" when Content-Type/body is provided.
	if r.ContentLength > 0 || r.Header.Get("Content-Type") != "" {
		var req apiAlertTestRequest
		if err := decodeAPIJSON(w, r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
	}

	deliv, err := s.sendTestAlert(r.Context(), principal.WorkspaceID, ruleID)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "not_found", "Alert rule not found")
			return
		}
		s.writeAPIStoreError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, apiAlertTestResponse{Delivery: deliv})
}
