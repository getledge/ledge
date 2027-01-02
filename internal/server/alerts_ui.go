package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/getledge/ledge/internal/alerts"
	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

type alertRuleRow struct {
	sqlite.AlertRule
	MinSeverityLabel string
}

type alertsView struct {
	ActiveNav         string
	AppVersion        string
	UpdateAvailable   bool
	CSRF              string
	Role              string
	WorkspaceID       string
	Subject           string
	IsOperator        bool
	IsOwner           bool
	AllowLoopbackHTTP bool
	Rules             []alertRuleRow
	Deliveries        []sqlite.AlertDelivery
	Sources           []sourceInfo
	SavedViews        []savedInfo
	Notice            string
}

func (s *Server) sendTestAlert(ctx context.Context, workspaceID, ruleID string) (sqlite.AlertDelivery, error) {
	if s.alerts != nil {
		return s.alerts.SendTest(ctx, workspaceID, ruleID)
	}
	return alerts.SendTestOnce(ctx, s.store, workspaceID, ruleID, s.allowLoopbackWebhooks())
}

func (s *Server) alertsGET(w http.ResponseWriter, r *http.Request) {
	sess, err := s.readSession(r)
	if err != nil {
		s.writeSessionErr(w, r, err)
		return
	}
	s.renderAlertsView(w, r, sess, "", "alerts-page", http.StatusOK)
}

const maxAlertCreateFormBytes = 16 * 1024

func (s *Server) alertsCreatePOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperatorPostFormLimit(w, r, maxAlertCreateFormBytes)
	if !ok {
		return
	}

	name := strings.TrimSpace(r.PostFormValue("name"))
	kind := strings.TrimSpace(r.PostFormValue("kind"))
	sourceID := strings.TrimSpace(r.PostFormValue("source_id"))
	viewName := strings.TrimSpace(r.PostFormValue("view_name"))
	webhookURL := strings.TrimSpace(r.PostFormValue("webhook_url"))
	webhookFormat := strings.TrimSpace(r.PostFormValue("webhook_format"))
	signingSecret := r.PostFormValue("signing_secret")

	minSeverity := sqlite.DefaultAlertMinSeverity
	if rawSev := strings.TrimSpace(r.PostFormValue("min_severity")); rawSev != "" {
		v, err := strconv.Atoi(rawSev)
		if err != nil || v < 1 || v > 24 {
			safeError(w, http.StatusBadRequest, "invalid_query", "Invalid min_severity", false)
			return
		}
		minSeverity = v
	}

	threshold := 1
	if rawThresh := strings.TrimSpace(r.PostFormValue("threshold")); rawThresh != "" {
		v, err := strconv.Atoi(rawThresh)
		if err != nil || v < sqlite.MinAlertThreshold || v > sqlite.MaxAlertThreshold {
			safeError(w, http.StatusBadRequest, "invalid_query", "Invalid threshold", false)
			return
		}
		threshold = v
	}

	windowMinutes := sqlite.DefaultAlertWindowMinutes
	if rawWin := strings.TrimSpace(r.PostFormValue("window_minutes")); rawWin != "" {
		v, err := strconv.Atoi(rawWin)
		if err != nil || v < sqlite.MinAlertWindowMinutes || v > sqlite.MaxAlertWindowMinutes {
			safeError(w, http.StatusBadRequest, "invalid_query", "Invalid window_minutes", false)
			return
		}
		windowMinutes = v
	}

	cooldownSeconds := sqlite.DefaultAlertCooldownSeconds
	if rawCD := strings.TrimSpace(r.PostFormValue("cooldown_seconds")); rawCD != "" {
		v, err := strconv.Atoi(rawCD)
		if err != nil || v < sqlite.MinAlertCooldownSeconds || v > sqlite.MaxAlertCooldownSeconds {
			safeError(w, http.StatusBadRequest, "invalid_query", "Invalid cooldown_seconds", false)
			return
		}
		cooldownSeconds = v
	}

	if _, err := alerts.ValidateWebhookURL(webhookURL, s.allowLoopbackWebhooks()); err != nil {
		if errors.Is(err, alerts.ErrBlockedDestination) {
			safeError(w, http.StatusBadRequest, "blocked_destination", "Webhook URL blocked by destination policy", false)
			return
		}
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid webhook URL", false)
		return
	}

	_, err := s.store.CreateAlertRule(r.Context(), sess.WorkspaceID, sqlite.CreateAlertRuleInput{
		Name:            name,
		Kind:            kind,
		Enabled:         true,
		SourceID:        sourceID,
		MinSeverity:     minSeverity,
		ViewName:        viewName,
		Threshold:       threshold,
		WindowMinutes:   windowMinutes,
		CooldownSeconds: cooldownSeconds,
		WebhookURL:      webhookURL,
		WebhookFormat:   webhookFormat,
		SigningSecret:   signingSecret,
	})
	if err != nil {
		s.writeAlertsUIStoreErr(w, err)
		return
	}

	tplName := "alerts-page"
	if r.Header.Get("HX-Request") == "true" {
		tplName = "alerts-main"
	}
	s.renderAlertsView(w, r, sess, "Alert rule created.", tplName, http.StatusCreated)
}

func (s *Server) alertsTogglePOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperatorPostForm(w, r)
	if !ok {
		return
	}

	ruleID := strings.TrimSpace(r.PostFormValue("rule_id"))
	if !sqlite.IsValidAlertRuleID(ruleID) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid rule id", false)
		return
	}
	rawEnabled := strings.TrimSpace(r.PostFormValue("enabled"))
	var enabled bool
	switch rawEnabled {
	case "1", "true":
		enabled = true
	case "0", "false":
		enabled = false
	default:
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid enabled value", false)
		return
	}

	if _, err := s.store.SetAlertRuleEnabled(r.Context(), sess.WorkspaceID, ruleID, enabled); err != nil {
		s.writeAlertsUIStoreErr(w, err)
		return
	}
	if !enabled && s.alerts != nil {
		s.alerts.ClearRuleCooldown(sess.WorkspaceID, ruleID)
	}

	notice := "Alert rule disabled."
	if enabled {
		notice = "Alert rule enabled."
	}
	tplName := "alerts-page"
	if r.Header.Get("HX-Request") == "true" {
		tplName = "alerts-main"
	}
	s.renderAlertsView(w, r, sess, notice, tplName, http.StatusOK)
}

func (s *Server) alertsDeletePOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperatorPostForm(w, r)
	if !ok {
		return
	}

	ruleID := strings.TrimSpace(r.PostFormValue("rule_id"))
	if !sqlite.IsValidAlertRuleID(ruleID) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid rule id", false)
		return
	}
	if err := s.store.DeleteAlertRule(r.Context(), sess.WorkspaceID, ruleID); err != nil {
		s.writeAlertsUIStoreErr(w, err)
		return
	}
	if s.alerts != nil {
		s.alerts.ClearRuleCooldown(sess.WorkspaceID, ruleID)
	}

	tplName := "alerts-page"
	if r.Header.Get("HX-Request") == "true" {
		tplName = "alerts-main"
	}
	s.renderAlertsView(w, r, sess, "Alert rule deleted.", tplName, http.StatusOK)
}

func (s *Server) alertsTestPOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperatorPostForm(w, r)
	if !ok {
		return
	}

	ruleID := strings.TrimSpace(r.PostFormValue("rule_id"))
	if !sqlite.IsValidAlertRuleID(ruleID) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid rule id", false)
		return
	}

	deliv, err := s.sendTestAlert(r.Context(), sess.WorkspaceID, ruleID)
	if err != nil {
		s.writeAlertsUIStoreErr(w, err)
		return
	}

	notice := fmt.Sprintf("Test webhook delivered (HTTP %d).", deliv.HTTPStatus)
	if deliv.Status != sqlite.AlertDeliverySent {
		if deliv.ErrorSummary != "" {
			notice = fmt.Sprintf("Test webhook failed: %s.", deliv.ErrorSummary)
		} else {
			notice = "Test webhook failed."
		}
	}

	tplName := "alerts-page"
	if r.Header.Get("HX-Request") == "true" {
		tplName = "alerts-main"
	}
	s.renderAlertsView(w, r, sess, notice, tplName, http.StatusOK)
}

func (s *Server) writeAlertsUIStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sqlite.ErrNotFound):
		safeError(w, http.StatusNotFound, "not_found", "Alert rule not found", false)
	case errors.Is(err, sqlite.ErrAlertRuleExists):
		safeError(w, http.StatusConflict, "alert_exists", "Alert rule name already exists", false)
	case errors.Is(err, sqlite.ErrAlertRuleLimit):
		safeError(w, http.StatusConflict, "alert_limit", "Alert rule limit reached for workspace", false)
	case errors.Is(err, model.ErrValidation):
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid alert rule parameters", false)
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

func (s *Server) renderAlertsView(w http.ResponseWriter, r *http.Request, sess sqlite.Session, notice, tplName string, status int) {
	rules, err := s.store.ListAlertRules(r.Context(), sess.WorkspaceID)
	if err != nil {
		s.writeAlertsUIStoreErr(w, err)
		return
	}
	deliveries, err := s.store.ListAlertDeliveries(r.Context(), sess.WorkspaceID, "", 100)
	if err != nil {
		s.writeAlertsUIStoreErr(w, err)
		return
	}

	isOp := sess.Role == sqlite.RoleOperator
	v := alertsView{
		ActiveNav:         "alerts",
		AppVersion:        s.appVersion(),
		UpdateAvailable:   s.hasAvailableUpdate(r.Context(), isOp),
		CSRF:              sess.CSRF,
		Role:              sess.Role,
		WorkspaceID:       sess.WorkspaceID,
		Subject:           sess.Subject,
		IsOperator:        isOp,
		IsOwner:           sess.Issuer == "owner",
		AllowLoopbackHTTP: s.allowLoopbackWebhooks(),
		Deliveries:        deliveries,
		Notice:            notice,
	}
	v.Rules = make([]alertRuleRow, 0, len(rules))
	for _, rule := range rules {
		if !v.IsOperator {
			rule.WebhookURL = alerts.MaskWebhookURL(rule.WebhookURL)
		}
		v.Rules = append(v.Rules, alertRuleRow{
			AlertRule:        rule,
			MinSeverityLabel: severityLabel(rule.MinSeverity),
		})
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
	if views, err := s.store.ListViews(r.Context(), sess.WorkspaceID); err == nil {
		for _, sv := range views {
			v.SavedViews = append(v.SavedViews, savedInfo{
				Name:   sv.Name,
				Preset: sv.Preset,
			})
		}
	}

	var bw boundedWriter
	if err := tmpl.ExecuteTemplate(&bw, tplName, v); err != nil || bw.overflow {
		if bw.overflow {
			safeError(w, http.StatusUnprocessableEntity, "query_too_broad", "Result too large", false)
		} else {
			safeError(w, http.StatusInternalServerError, "internal", "Render failed", false)
		}
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Fragment-Kind", tplName)
	w.WriteHeader(status)
	_, _ = w.Write(bw.Bytes())
}
