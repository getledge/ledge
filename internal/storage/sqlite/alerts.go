package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/getledge/ledge/internal/model"
	"github.com/mattn/go-sqlite3"
)

const (
	AlertKindErrorNew           = "error_new"
	AlertKindErrorRegression    = "error_regression"
	AlertKindSavedViewThreshold = "saved_view_threshold"
	AlertKindSavedViewAbsence   = "saved_view_absence"

	AlertFormatJSON    = "json"
	AlertFormatSlack   = "slack"
	AlertFormatDiscord = "discord"

	AlertDeliverySent            = "sent"
	AlertDeliveryFailed          = "failed"
	AlertDeliverySkippedCooldown = "skipped_cooldown"

	MaxAlertRulesPerWorkspace      = 32
	MaxAlertDeliveriesPerWorkspace = 500
	defaultAlertDeliveryLimit      = 50
	maxAlertDeliveryLimit          = 200
	maxEnabledSavedViewRules       = 2048

	DefaultAlertMinSeverity     = 17
	DefaultAlertWindowMinutes   = 5
	MinAlertWindowMinutes       = 1
	MaxAlertWindowMinutes       = 60
	DefaultAlertCooldownSeconds = 300
	MinAlertCooldownSeconds     = 60
	MaxAlertCooldownSeconds     = 86400
	MinAlertThreshold           = 1
	MaxAlertThreshold           = 200
	MaxAlertWebhookURLBytes     = 2048
	MaxAlertSigningSecretBytes  = 256
	MaxAlertErrorSummaryBytes   = 256
	MaxAlertPayloadSummaryBytes = 512
)

var (
	ErrAlertRuleLimit  = errors.New("alert rule limit reached")
	ErrAlertRuleExists = errors.New("alert rule already exists")

	alertRuleIDRe     = regexp.MustCompile(`^alr_[0-9a-f]{16}$`)
	alertDeliveryIDRe = regexp.MustCompile(`^ald_[0-9a-f]{16}$`)
	alertRuleNameRe   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	alertViewNameRe   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
)

const createAlertRulesTableSQL = `CREATE TABLE IF NOT EXISTS alert_rules (
	workspace_id TEXT NOT NULL,
	rule_id TEXT NOT NULL,
	name TEXT NOT NULL,
	kind TEXT NOT NULL CHECK(kind IN ('error_new','error_regression','saved_view_threshold','saved_view_absence')),
	enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
	source_id TEXT NOT NULL DEFAULT '',
	min_severity INTEGER NOT NULL DEFAULT 17 CHECK(min_severity >= 1 AND min_severity <= 24),
	view_name TEXT NOT NULL DEFAULT '',
	threshold INTEGER NOT NULL DEFAULT 1 CHECK(threshold >= 1),
	window_minutes INTEGER NOT NULL DEFAULT 5 CHECK(window_minutes >= 1 AND window_minutes <= 60),
	cooldown_seconds INTEGER NOT NULL DEFAULT 300 CHECK(cooldown_seconds >= 60 AND cooldown_seconds <= 86400),
	webhook_url TEXT NOT NULL,
	webhook_format TEXT NOT NULL DEFAULT 'json' CHECK(webhook_format IN ('json','slack','discord')),
	signing_secret TEXT NOT NULL DEFAULT '',
	last_fired_at INTEGER,
	last_eval_at INTEGER,
	last_status TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (workspace_id, rule_id),
	UNIQUE (workspace_id, name)
)`

const createAlertRulesKindEnabledIndexSQL = `CREATE INDEX IF NOT EXISTS idx_alert_rules_kind_enabled ON alert_rules(kind, enabled, workspace_id)`

const createAlertDeliveriesTableSQL = `CREATE TABLE IF NOT EXISTS alert_deliveries (
	workspace_id TEXT NOT NULL,
	delivery_id TEXT NOT NULL,
	rule_id TEXT NOT NULL,
	event_kind TEXT NOT NULL,
	dedup_key TEXT NOT NULL,
	status TEXT NOT NULL CHECK(status IN ('sent','failed','skipped_cooldown')),
	http_status INTEGER NOT NULL DEFAULT 0,
	error_summary TEXT NOT NULL DEFAULT '',
	payload_summary TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	PRIMARY KEY (workspace_id, delivery_id)
)`

const createAlertDeliveriesWSCreatedIndexSQL = `CREATE INDEX IF NOT EXISTS idx_alert_deliveries_ws_created ON alert_deliveries(workspace_id, created_at DESC, delivery_id ASC)`

const createAlertDeliveriesWSRuleDedupIndexSQL = `CREATE INDEX IF NOT EXISTS idx_alert_deliveries_ws_rule_dedup ON alert_deliveries(workspace_id, rule_id, dedup_key, created_at DESC)`

const createAlertDeliveriesCreatedIndexSQL = `CREATE INDEX IF NOT EXISTS idx_alert_deliveries_created ON alert_deliveries(created_at ASC)`

const createAlertCooldownsTableSQL = `CREATE TABLE IF NOT EXISTS alert_cooldowns (
	workspace_id TEXT NOT NULL,
	rule_id TEXT NOT NULL,
	dedup_key TEXT NOT NULL,
	last_sent_at INTEGER NOT NULL,
	PRIMARY KEY (workspace_id, rule_id, dedup_key)
)`

const createAlertCooldownsSentAtIndexSQL = `CREATE INDEX IF NOT EXISTS idx_alert_cooldowns_sent_at ON alert_cooldowns(last_sent_at ASC)`

// AlertRule is the public metadata representation of a workspace-scoped alert
// rule. The write-only signing_secret is never included on this struct.
type AlertRule struct {
	WorkspaceID      string `json:"workspace_id"`
	RuleID           string `json:"rule_id"`
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	Enabled          bool   `json:"enabled"`
	SourceID         string `json:"source_id,omitempty"`
	MinSeverity      int    `json:"min_severity"`
	ViewName         string `json:"view_name,omitempty"`
	Threshold        int    `json:"threshold"`
	WindowMinutes    int    `json:"window_minutes"`
	CooldownSeconds  int    `json:"cooldown_seconds"`
	WebhookURL       string `json:"webhook_url"`
	WebhookFormat    string `json:"webhook_format"`
	HasSigningSecret bool   `json:"has_signing_secret"`
	LastFiredAt      string `json:"last_fired_at,omitempty"`
	LastEvalAt       string `json:"last_eval_at,omitempty"`
	LastStatus       string `json:"last_status,omitempty"`
	LastError        string `json:"last_error,omitempty"`
	CreatedAt        string `json:"created_at"`
	UpdatedAt        string `json:"updated_at"`
}

// CreateAlertRuleInput holds validated write-only input for creating an alert rule.
type CreateAlertRuleInput struct {
	Name            string
	Kind            string
	Enabled         bool
	SourceID        string
	MinSeverity     int
	ViewName        string
	Threshold       int
	WindowMinutes   int
	CooldownSeconds int
	WebhookURL      string
	WebhookFormat   string
	SigningSecret   string `json:"-"`
}

// AlertRuleDispatch pairs public rule metadata with the write-only signing
// secret strictly for internal webhook dispatch. SigningSecret is json:"-".
type AlertRuleDispatch struct {
	Rule          AlertRule
	SigningSecret string `json:"-"`
}

// AlertDelivery records one recent alert dispatch attempt or cooldown skip.
type AlertDelivery struct {
	WorkspaceID    string `json:"workspace_id"`
	DeliveryID     string `json:"delivery_id"`
	RuleID         string `json:"rule_id"`
	EventKind      string `json:"event_kind"`
	DedupKey       string `json:"dedup_key"`
	Status         string `json:"status"`
	HTTPStatus     int    `json:"http_status"`
	ErrorSummary   string `json:"error_summary,omitempty"`
	PayloadSummary string `json:"payload_summary,omitempty"`
	CreatedAt      string `json:"created_at"`
}

// ErrorTransition describes a newly created or regressed (resolved -> open)
// error issue emitted after a SQLite ingest transaction commits.
type ErrorTransition struct {
	Kind            string
	WorkspaceID     string
	SourceID        string
	IssueID         string
	Fingerprint     string
	ExceptionType   string
	Title           string
	Culprit         string
	Severity        int
	OccurrenceCount int64
	RegressionCount int64
	SampleIngestID  int64
	SampleTraceID   string
	SeenAtMicros    int64
}

// IsValidAlertRuleID reports whether id matches alr_<16-hex>.
func IsValidAlertRuleID(id string) bool {
	return alertRuleIDRe.MatchString(id)
}

// IsValidAlertRuleName reports whether name matches ^[a-z][a-z0-9_-]{0,63}$.
func IsValidAlertRuleName(name string) bool {
	return alertRuleNameRe.MatchString(name)
}

// IsValidAlertKind reports whether kind is a supported alert rule kind.
func IsValidAlertKind(kind string) bool {
	switch kind {
	case AlertKindErrorNew, AlertKindErrorRegression, AlertKindSavedViewThreshold, AlertKindSavedViewAbsence:
		return true
	default:
		return false
	}
}

// IsValidAlertFormat reports whether format is a supported webhook format.
func IsValidAlertFormat(format string) bool {
	switch format {
	case AlertFormatJSON, AlertFormatSlack, AlertFormatDiscord:
		return true
	default:
		return false
	}
}

// IsValidAlertDeliveryStatus reports whether status is a valid delivery status.
func IsValidAlertDeliveryStatus(status string) bool {
	switch status {
	case AlertDeliverySent, AlertDeliveryFailed, AlertDeliverySkippedCooldown:
		return true
	default:
		return false
	}
}

func (s *Store) ensureAlertsSchema(ctx context.Context) error {
	stmts := []string{
		createAlertRulesTableSQL,
		createAlertRulesKindEnabledIndexSQL,
		createAlertDeliveriesTableSQL,
		createAlertDeliveriesWSCreatedIndexSQL,
		createAlertDeliveriesWSRuleDedupIndexSQL,
		createAlertDeliveriesCreatedIndexSQL,
		createAlertCooldownsTableSQL,
		createAlertCooldownsSentAtIndexSQL,
	}
	for _, stmt := range stmts {
		if _, err := s.writer.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// SetErrorTransitionHook registers an optional non-blocking callback invoked
// after an ingest transaction commits with one or more created/regressed error
// issues. Passing nil clears the hook.
func (s *Store) SetErrorTransitionHook(fn func([]ErrorTransition)) {
	s.errHookMu.Lock()
	s.errHook = fn
	s.errHookMu.Unlock()
}

func (s *Store) emitErrorTransitions(transitions []ErrorTransition) {
	if len(transitions) == 0 {
		return
	}
	s.errHookMu.RLock()
	fn := s.errHook
	s.errHookMu.RUnlock()
	if fn != nil {
		cp := make([]ErrorTransition, len(transitions))
		copy(cp, transitions)
		fn(cp)
	}
}

func validateBasicWebhookURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > MaxAlertWebhookURLBytes || !utf8.ValidString(raw) {
		return "", model.ErrValidation
	}
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", model.ErrValidation
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", model.ErrValidation
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", model.ErrValidation
	}
	if u.User != nil || u.Host == "" || u.Hostname() == "" {
		return "", model.ErrValidation
	}
	return u.String(), nil
}

func validateCreateAlertRuleInput(in CreateAlertRuleInput) (CreateAlertRuleInput, error) {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	out.Kind = strings.TrimSpace(in.Kind)
	out.SourceID = strings.TrimSpace(in.SourceID)
	out.ViewName = strings.TrimSpace(in.ViewName)
	out.WebhookFormat = strings.TrimSpace(in.WebhookFormat)

	if !IsValidAlertRuleName(out.Name) {
		return out, model.ErrValidation
	}
	if !IsValidAlertKind(out.Kind) {
		return out, model.ErrValidation
	}

	if out.WebhookFormat == "" {
		out.WebhookFormat = AlertFormatJSON
	}
	if !IsValidAlertFormat(out.WebhookFormat) {
		return out, model.ErrValidation
	}

	u, err := validateBasicWebhookURL(in.WebhookURL)
	if err != nil {
		return out, model.ErrValidation
	}
	out.WebhookURL = u

	if len(out.SigningSecret) > MaxAlertSigningSecretBytes || !utf8.ValidString(out.SigningSecret) || strings.ContainsAny(out.SigningSecret, "\r\n\x00") {
		return out, model.ErrValidation
	}

	if out.WindowMinutes == 0 {
		out.WindowMinutes = DefaultAlertWindowMinutes
	}
	if out.WindowMinutes < MinAlertWindowMinutes || out.WindowMinutes > MaxAlertWindowMinutes {
		return out, model.ErrValidation
	}

	if out.CooldownSeconds == 0 {
		out.CooldownSeconds = DefaultAlertCooldownSeconds
	}
	if out.CooldownSeconds < MinAlertCooldownSeconds || out.CooldownSeconds > MaxAlertCooldownSeconds {
		return out, model.ErrValidation
	}

	switch out.Kind {
	case AlertKindErrorNew, AlertKindErrorRegression:
		if out.SourceID != "" && !idRe.MatchString(out.SourceID) {
			return out, model.ErrValidation
		}
		if out.MinSeverity == 0 {
			out.MinSeverity = DefaultAlertMinSeverity
		}
		if out.MinSeverity < 1 || out.MinSeverity > 24 {
			return out, model.ErrValidation
		}
		out.ViewName = ""
		out.Threshold = 1
	case AlertKindSavedViewThreshold:
		if !alertViewNameRe.MatchString(out.ViewName) {
			return out, model.ErrValidation
		}
		if out.Threshold < MinAlertThreshold || out.Threshold > MaxAlertThreshold {
			return out, model.ErrValidation
		}
		out.SourceID = ""
		out.MinSeverity = 1
	case AlertKindSavedViewAbsence:
		if !alertViewNameRe.MatchString(out.ViewName) {
			return out, model.ErrValidation
		}
		out.SourceID = ""
		out.MinSeverity = 1
		out.Threshold = 1
	}
	return out, nil
}

func generateAlertID(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

const alertRuleCols = `workspace_id, rule_id, name, kind, enabled, source_id, min_severity, view_name, threshold, window_minutes, cooldown_seconds, webhook_url, webhook_format, signing_secret != '', last_fired_at, last_eval_at, last_status, last_error, created_at, updated_at`

const alertRuleDispatchCols = `workspace_id, rule_id, name, kind, enabled, source_id, min_severity, view_name, threshold, window_minutes, cooldown_seconds, webhook_url, webhook_format, signing_secret, last_fired_at, last_eval_at, last_status, last_error, created_at, updated_at`

func scanAlertRule(scanner interface{ Scan(...any) error }) (AlertRule, error) {
	var r AlertRule
	var enabledInt, hasSecretInt int
	var lastFired, lastEval sql.NullInt64
	var createdAt, updatedAt int64
	if err := scanner.Scan(
		&r.WorkspaceID,
		&r.RuleID,
		&r.Name,
		&r.Kind,
		&enabledInt,
		&r.SourceID,
		&r.MinSeverity,
		&r.ViewName,
		&r.Threshold,
		&r.WindowMinutes,
		&r.CooldownSeconds,
		&r.WebhookURL,
		&r.WebhookFormat,
		&hasSecretInt,
		&lastFired,
		&lastEval,
		&r.LastStatus,
		&r.LastError,
		&createdAt,
		&updatedAt,
	); err != nil {
		return AlertRule{}, err
	}
	r.Enabled = enabledInt == 1
	r.HasSigningSecret = hasSecretInt != 0
	if lastFired.Valid {
		r.LastFiredAt = time.UnixMicro(lastFired.Int64).UTC().Format(time.RFC3339Nano)
	}
	if lastEval.Valid {
		r.LastEvalAt = time.UnixMicro(lastEval.Int64).UTC().Format(time.RFC3339Nano)
	}
	r.CreatedAt = time.UnixMicro(createdAt).UTC().Format(time.RFC3339Nano)
	r.UpdatedAt = time.UnixMicro(updatedAt).UTC().Format(time.RFC3339Nano)
	return r, nil
}

func scanAlertRuleDispatch(scanner interface{ Scan(...any) error }) (AlertRuleDispatch, error) {
	var d AlertRuleDispatch
	var enabledInt int
	var lastFired, lastEval sql.NullInt64
	var createdAt, updatedAt int64
	if err := scanner.Scan(
		&d.Rule.WorkspaceID,
		&d.Rule.RuleID,
		&d.Rule.Name,
		&d.Rule.Kind,
		&enabledInt,
		&d.Rule.SourceID,
		&d.Rule.MinSeverity,
		&d.Rule.ViewName,
		&d.Rule.Threshold,
		&d.Rule.WindowMinutes,
		&d.Rule.CooldownSeconds,
		&d.Rule.WebhookURL,
		&d.Rule.WebhookFormat,
		&d.SigningSecret,
		&lastFired,
		&lastEval,
		&d.Rule.LastStatus,
		&d.Rule.LastError,
		&createdAt,
		&updatedAt,
	); err != nil {
		return AlertRuleDispatch{}, err
	}
	d.Rule.Enabled = enabledInt == 1
	d.Rule.HasSigningSecret = d.SigningSecret != ""
	if lastFired.Valid {
		d.Rule.LastFiredAt = time.UnixMicro(lastFired.Int64).UTC().Format(time.RFC3339Nano)
	}
	if lastEval.Valid {
		d.Rule.LastEvalAt = time.UnixMicro(lastEval.Int64).UTC().Format(time.RFC3339Nano)
	}
	d.Rule.CreatedAt = time.UnixMicro(createdAt).UTC().Format(time.RFC3339Nano)
	d.Rule.UpdatedAt = time.UnixMicro(updatedAt).UTC().Format(time.RFC3339Nano)
	return d, nil
}

func scanAlertDelivery(scanner interface{ Scan(...any) error }) (AlertDelivery, error) {
	var d AlertDelivery
	var createdAt int64
	if err := scanner.Scan(
		&d.WorkspaceID,
		&d.DeliveryID,
		&d.RuleID,
		&d.EventKind,
		&d.DedupKey,
		&d.Status,
		&d.HTTPStatus,
		&d.ErrorSummary,
		&d.PayloadSummary,
		&createdAt,
	); err != nil {
		return AlertDelivery{}, err
	}
	d.CreatedAt = time.UnixMicro(createdAt).UTC().Format(time.RFC3339Nano)
	return d, nil
}

func isUniqueConstraintErr(err error) bool {
	var se sqlite3.Error
	if errors.As(err, &se) {
		return se.ExtendedCode == sqlite3.ErrConstraintUnique || se.ExtendedCode == sqlite3.ErrConstraintPrimaryKey || se.Code == sqlite3.ErrConstraint
	}
	return false
}

// CreateAlertRule inserts a workspace-scoped alert rule through the single-writer
// maintenance queue, enforcing the 32-rule cap per workspace and unique name.
func (s *Store) CreateAlertRule(ctx context.Context, workspaceID string, in CreateAlertRuleInput) (AlertRule, error) {
	if workspaceID == "" || !idRe.MatchString(workspaceID) {
		return AlertRule{}, model.ErrValidation
	}
	val, err := validateCreateAlertRuleInput(in)
	if err != nil {
		return AlertRule{}, err
	}
	ruleID, err := generateAlertID("alr_")
	if err != nil {
		return AlertRule{}, ErrStorage
	}
	enabledInt := 0
	if val.Enabled {
		enabledInt = 1
	}

	var created AlertRule
	payloadBytes := len(val.Name) + len(val.WebhookURL) + len(val.SigningSecret) + 128
	err = s.SubmitMaintenance(ctx, payloadBytes, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		var count int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM alert_rules WHERE workspace_id = ?`,
			workspaceID,
		).Scan(&count); err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		if count >= MaxAlertRulesPerWorkspace {
			return ErrAlertRuleLimit
		}

		nowMicro := s.now().UTC().Truncate(time.Microsecond).UnixMicro()
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO alert_rules (
				workspace_id, rule_id, name, kind, enabled,
				source_id, min_severity, view_name, threshold,
				window_minutes, cooldown_seconds, webhook_url, webhook_format,
				signing_secret, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			workspaceID, ruleID, val.Name, val.Kind, enabledInt,
			val.SourceID, val.MinSeverity, val.ViewName, val.Threshold,
			val.WindowMinutes, val.CooldownSeconds, val.WebhookURL, val.WebhookFormat,
			val.SigningSecret, nowMicro, nowMicro,
		); err != nil {
			if isUniqueConstraintErr(err) {
				return ErrAlertRuleExists
			}
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		rule, err := scanAlertRule(tx.QueryRowContext(ctx,
			`SELECT `+alertRuleCols+` FROM alert_rules WHERE workspace_id = ? AND rule_id = ?`,
			workspaceID, ruleID,
		))
		if err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		created = rule
		return nil
	})
	if err != nil {
		return AlertRule{}, err
	}
	s.noteWriteCommit()
	return created, nil
}

// ListAlertRules returns all alert rules for workspaceID without signing secrets.
func (s *Store) ListAlertRules(ctx context.Context, workspaceID string) ([]AlertRule, error) {
	if workspaceID == "" || !idRe.MatchString(workspaceID) {
		return nil, model.ErrValidation
	}
	var rules []AlertRule
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		budget.arm(stepLimit(ctx))
		rows, err := conn.QueryContext(ctx,
			`SELECT `+alertRuleCols+` FROM alert_rules WHERE workspace_id = ? ORDER BY created_at DESC, rule_id ASC LIMIT ?`,
			workspaceID, MaxAlertRulesPerWorkspace,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanAlertRule(rows)
			if err != nil {
				return err
			}
			rules = append(rules, r)
		}
		return rows.Err()
	})
	if err != nil {
		if errors.Is(err, ErrQueryTimeout) || errors.Is(err, context.DeadlineExceeded) {
			return nil, ErrQueryTimeout
		}
		return nil, ErrStorage
	}
	return rules, nil
}

// GetAlertRule loads one workspace-scoped alert rule without its signing secret.
func (s *Store) GetAlertRule(ctx context.Context, workspaceID, ruleID string) (AlertRule, error) {
	if workspaceID == "" || !idRe.MatchString(workspaceID) || !IsValidAlertRuleID(ruleID) {
		return AlertRule{}, ErrNotFound
	}
	var rule AlertRule
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		budget.arm(stepLimit(ctx))
		r, err := scanAlertRule(conn.QueryRowContext(ctx,
			`SELECT `+alertRuleCols+` FROM alert_rules WHERE workspace_id = ? AND rule_id = ?`,
			workspaceID, ruleID,
		))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rule = r
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AlertRule{}, ErrNotFound
		}
		if errors.Is(err, ErrQueryTimeout) || errors.Is(err, context.DeadlineExceeded) {
			return AlertRule{}, ErrQueryTimeout
		}
		return AlertRule{}, ErrStorage
	}
	return rule, nil
}

// GetAlertRuleDispatch loads one workspace-scoped alert rule with its signing
// secret for internal webhook delivery only.
func (s *Store) GetAlertRuleDispatch(ctx context.Context, workspaceID, ruleID string) (AlertRuleDispatch, error) {
	if workspaceID == "" || !idRe.MatchString(workspaceID) || !IsValidAlertRuleID(ruleID) {
		return AlertRuleDispatch{}, ErrNotFound
	}
	var d AlertRuleDispatch
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		budget.arm(stepLimit(ctx))
		got, err := scanAlertRuleDispatch(conn.QueryRowContext(ctx,
			`SELECT `+alertRuleDispatchCols+` FROM alert_rules WHERE workspace_id = ? AND rule_id = ?`,
			workspaceID, ruleID,
		))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		d = got
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AlertRuleDispatch{}, ErrNotFound
		}
		return AlertRuleDispatch{}, ErrStorage
	}
	return d, nil
}

// ListEnabledErrorAlertRules returns enabled error rules for a specific
// workspace and transition kind ('error_new' or 'error_regression').
func (s *Store) ListEnabledErrorAlertRules(ctx context.Context, workspaceID, kind string) ([]AlertRuleDispatch, error) {
	if workspaceID == "" || !idRe.MatchString(workspaceID) {
		return nil, model.ErrValidation
	}
	if kind != AlertKindErrorNew && kind != AlertKindErrorRegression {
		return nil, model.ErrValidation
	}
	var out []AlertRuleDispatch
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		budget.arm(stepLimit(ctx))
		rows, err := conn.QueryContext(ctx,
			`SELECT `+alertRuleDispatchCols+` FROM alert_rules
			 WHERE workspace_id = ? AND kind = ? AND enabled = 1
			 ORDER BY created_at ASC, rule_id ASC
			 LIMIT ?`,
			workspaceID, kind, MaxAlertRulesPerWorkspace,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanAlertRuleDispatch(rows)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, ErrStorage
	}
	return out, nil
}

// ListEnabledSavedViewAlertRules returns enabled saved-view alert rules across
// workspaces for the background evaluator. Each returned rule carries its own
// WorkspaceID and must be evaluated strictly within that workspace.
func (s *Store) ListEnabledSavedViewAlertRules(ctx context.Context) ([]AlertRuleDispatch, error) {
	var out []AlertRuleDispatch
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		budget.arm(stepLimit(ctx))
		rows, err := conn.QueryContext(ctx,
			`SELECT `+alertRuleDispatchCols+` FROM alert_rules
			 WHERE enabled = 1 AND kind IN ('saved_view_threshold', 'saved_view_absence')
			 ORDER BY workspace_id ASC, rule_id ASC
			 LIMIT ?`,
			maxEnabledSavedViewRules,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanAlertRuleDispatch(rows)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, ErrStorage
	}
	return out, nil
}

// SetAlertRuleEnabled enables or disables one workspace-scoped alert rule.
func (s *Store) SetAlertRuleEnabled(ctx context.Context, workspaceID, ruleID string, enabled bool) (AlertRule, error) {
	if workspaceID == "" || !idRe.MatchString(workspaceID) || !IsValidAlertRuleID(ruleID) {
		return AlertRule{}, ErrNotFound
	}
	enabledInt := 0
	if enabled {
		enabledInt = 1
	}
	var updated AlertRule
	err := s.SubmitMaintenance(ctx, 128, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		nowMicro := s.now().UTC().Truncate(time.Microsecond).UnixMicro()
		res, err := tx.ExecContext(ctx,
			`UPDATE alert_rules SET enabled = ?, updated_at = ? WHERE workspace_id = ? AND rule_id = ?`,
			enabledInt, nowMicro, workspaceID, ruleID,
		)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		rule, err := scanAlertRule(tx.QueryRowContext(ctx,
			`SELECT `+alertRuleCols+` FROM alert_rules WHERE workspace_id = ? AND rule_id = ?`,
			workspaceID, ruleID,
		))
		if err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		updated = rule
		return nil
	})
	if err != nil {
		return AlertRule{}, err
	}
	s.noteWriteCommit()
	return updated, nil
}

// DeleteAlertRule removes a workspace-scoped alert rule and its delivery history.
func (s *Store) DeleteAlertRule(ctx context.Context, workspaceID, ruleID string) error {
	if workspaceID == "" || !idRe.MatchString(workspaceID) || !IsValidAlertRuleID(ruleID) {
		return ErrNotFound
	}
	err := s.SubmitMaintenance(ctx, 128, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		res, err := tx.ExecContext(ctx,
			`DELETE FROM alert_rules WHERE workspace_id = ? AND rule_id = ?`,
			workspaceID, ruleID,
		)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM alert_deliveries WHERE workspace_id = ? AND rule_id = ?`,
			workspaceID, ruleID,
		); err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM alert_cooldowns WHERE workspace_id = ? AND rule_id = ?`,
			workspaceID, ruleID,
		); err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		if err := tx.Commit(); err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.noteWriteCommit()
	return nil
}

// RecordAlertDelivery inserts one delivery history row, updates the rule's
// last evaluation/fire metadata, and bounds alert_deliveries to 500 rows per
// workspace.
func (s *Store) RecordAlertDelivery(ctx context.Context, d AlertDelivery) (AlertDelivery, error) {
	if d.WorkspaceID == "" || !idRe.MatchString(d.WorkspaceID) || !IsValidAlertRuleID(d.RuleID) {
		return AlertDelivery{}, model.ErrValidation
	}
	if !IsValidAlertDeliveryStatus(d.Status) {
		return AlertDelivery{}, model.ErrValidation
	}
	if d.DeliveryID == "" {
		id, err := generateAlertID("ald_")
		if err != nil {
			return AlertDelivery{}, ErrStorage
		}
		d.DeliveryID = id
	} else if !alertDeliveryIDRe.MatchString(d.DeliveryID) {
		return AlertDelivery{}, model.ErrValidation
	}
	d.EventKind = truncateUTF8(sanitizeInline(d.EventKind), 64)
	d.DedupKey = truncateUTF8(sanitizeInline(d.DedupKey), 256)
	d.ErrorSummary = truncateUTF8(sanitizeInline(d.ErrorSummary), MaxAlertErrorSummaryBytes)
	d.PayloadSummary = truncateUTF8(sanitizeInline(d.PayloadSummary), MaxAlertPayloadSummaryBytes)

	nowMicro := s.now().UTC().Truncate(time.Microsecond).UnixMicro()
	d.CreatedAt = time.UnixMicro(nowMicro).UTC().Format(time.RFC3339Nano)

	payloadBytes := len(d.DedupKey) + len(d.ErrorSummary) + len(d.PayloadSummary) + 128
	err := s.SubmitMaintenance(ctx, payloadBytes, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO alert_deliveries (
				workspace_id, delivery_id, rule_id, event_kind, dedup_key,
				status, http_status, error_summary, payload_summary, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.WorkspaceID, d.DeliveryID, d.RuleID, d.EventKind, d.DedupKey,
			d.Status, d.HTTPStatus, d.ErrorSummary, d.PayloadSummary, nowMicro,
		); err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}

		switch d.Status {
		case AlertDeliverySent:
			if _, err := tx.ExecContext(ctx,
				`UPDATE alert_rules
				 SET last_fired_at = ?, last_eval_at = ?, last_status = ?, last_error = '', updated_at = ?
				 WHERE workspace_id = ? AND rule_id = ?`,
				nowMicro, nowMicro, d.Status, nowMicro, d.WorkspaceID, d.RuleID,
			); err != nil {
				if isBusy(err) {
					return ErrBusy
				}
				return err
			}
			if d.DedupKey != "" && !strings.HasPrefix(d.DedupKey, "test:") {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO alert_cooldowns (workspace_id, rule_id, dedup_key, last_sent_at)
					 VALUES (?, ?, ?, ?)
					 ON CONFLICT(workspace_id, rule_id, dedup_key) DO UPDATE SET
					   last_sent_at = MAX(last_sent_at, excluded.last_sent_at)`,
					d.WorkspaceID, d.RuleID, d.DedupKey, nowMicro,
				); err != nil {
					if isBusy(err) {
						return ErrBusy
					}
					return err
				}
			}
		case AlertDeliverySkippedCooldown:
			// Preserve last real delivery outcome (last_status / last_error); only update eval time.
			if _, err := tx.ExecContext(ctx,
				`UPDATE alert_rules
				 SET last_eval_at = ?, updated_at = ?
				 WHERE workspace_id = ? AND rule_id = ?`,
				nowMicro, nowMicro, d.WorkspaceID, d.RuleID,
			); err != nil {
				if isBusy(err) {
					return ErrBusy
				}
				return err
			}
		default:
			if _, err := tx.ExecContext(ctx,
				`UPDATE alert_rules
				 SET last_eval_at = ?, last_status = ?, last_error = ?, updated_at = ?
				 WHERE workspace_id = ? AND rule_id = ?`,
				nowMicro, d.Status, d.ErrorSummary, nowMicro, d.WorkspaceID, d.RuleID,
			); err != nil {
				if isBusy(err) {
					return ErrBusy
				}
				return err
			}
		}

		if _, err := tx.ExecContext(ctx,
			`DELETE FROM alert_deliveries
			 WHERE workspace_id = ? AND delivery_id NOT IN (
				SELECT delivery_id FROM alert_deliveries
				WHERE workspace_id = ?
				ORDER BY created_at DESC, delivery_id ASC
				LIMIT ?
			 )`,
			d.WorkspaceID, d.WorkspaceID, MaxAlertDeliveriesPerWorkspace,
		); err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}

		if err := tx.Commit(); err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		return nil
	})
	if err != nil {
		return AlertDelivery{}, err
	}
	s.noteWriteCommit()
	return d, nil
}

// RecordAlertEval updates a rule's last evaluation metadata without inserting
// a delivery row (used when a scheduled evaluation succeeds with no trigger or
// encounters a non-delivery evaluation error).
func (s *Store) RecordAlertEval(ctx context.Context, workspaceID, ruleID, status, errSummary string) error {
	if workspaceID == "" || !idRe.MatchString(workspaceID) || !IsValidAlertRuleID(ruleID) {
		return model.ErrValidation
	}
	status = truncateUTF8(sanitizeInline(status), 64)
	errSummary = truncateUTF8(sanitizeInline(errSummary), MaxAlertErrorSummaryBytes)

	err := s.SubmitMaintenance(ctx, len(status)+len(errSummary)+64, func(ctx context.Context) error {
		nowMicro := s.now().UTC().Truncate(time.Microsecond).UnixMicro()
		_, err := s.writer.ExecContext(ctx,
			`UPDATE alert_rules
			 SET last_eval_at = ?, last_status = ?, last_error = ?, updated_at = ?
			 WHERE workspace_id = ? AND rule_id = ?`,
			nowMicro, status, errSummary, nowMicro, workspaceID, ruleID,
		)
		if err != nil && isBusy(err) {
			return ErrBusy
		}
		return err
	})
	if err == nil {
		s.noteWriteCommit()
	}
	return err
}

// LastAlertSentAt returns the timestamp of the most recent 'sent' delivery for
// (workspaceID, ruleID, dedupKey), backed by the dedicated alert_cooldowns table
// (falling back to alert_deliveries) so delivery history pruning never drops
// active cooldown state across restarts.
func (s *Store) LastAlertSentAt(ctx context.Context, workspaceID, ruleID, dedupKey string) (time.Time, bool, error) {
	if workspaceID == "" || !idRe.MatchString(workspaceID) || !IsValidAlertRuleID(ruleID) {
		return time.Time{}, false, model.ErrValidation
	}
	var lastSent int64
	var found bool
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		budget.arm(stepLimit(ctx))
		err := conn.QueryRowContext(ctx,
			`SELECT last_sent_at FROM alert_cooldowns
			 WHERE workspace_id = ? AND rule_id = ? AND dedup_key = ?`,
			workspaceID, ruleID, dedupKey,
		).Scan(&lastSent)
		if err == nil {
			found = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		err = conn.QueryRowContext(ctx,
			`SELECT created_at FROM alert_deliveries
			 WHERE workspace_id = ? AND rule_id = ? AND dedup_key = ? AND status = 'sent'
			 ORDER BY created_at DESC
			 LIMIT 1`,
			workspaceID, ruleID, dedupKey,
		).Scan(&lastSent)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return time.Time{}, false, ErrStorage
	}
	if !found {
		return time.Time{}, false, nil
	}
	return time.UnixMicro(lastSent).UTC(), true, nil
}

// ListAlertDeliveries lists recent alert deliveries for workspaceID (optionally
// filtered by ruleID) ordered newest first.
func (s *Store) ListAlertDeliveries(ctx context.Context, workspaceID, ruleID string, limit int) ([]AlertDelivery, error) {
	if workspaceID == "" || !idRe.MatchString(workspaceID) {
		return nil, model.ErrValidation
	}
	if ruleID != "" && !IsValidAlertRuleID(ruleID) {
		return nil, model.ErrValidation
	}
	if limit == 0 {
		limit = defaultAlertDeliveryLimit
	}
	if limit < 1 || limit > maxAlertDeliveryLimit {
		return nil, model.ErrValidation
	}

	var b strings.Builder
	b.WriteString(`SELECT workspace_id, delivery_id, rule_id, event_kind, dedup_key, status, http_status, error_summary, payload_summary, created_at FROM alert_deliveries WHERE workspace_id = ?`)
	args := []any{workspaceID}
	if ruleID != "" {
		b.WriteString(` AND rule_id = ?`)
		args = append(args, ruleID)
	}
	b.WriteString(` ORDER BY created_at DESC, delivery_id ASC LIMIT ?`)
	args = append(args, limit)

	var out []AlertDelivery
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		budget.arm(stepLimit(ctx))
		rows, err := conn.QueryContext(ctx, b.String(), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanAlertDelivery(rows)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		if errors.Is(err, ErrQueryTimeout) || errors.Is(err, context.DeadlineExceeded) {
			return nil, ErrQueryTimeout
		}
		return nil, ErrStorage
	}
	return out, nil
}

// GetSavedView loads one workspace-scoped saved view by name.
func (s *Store) GetSavedView(ctx context.Context, workspaceID, name string) (SavedView, error) {
	if workspaceID == "" || !idRe.MatchString(workspaceID) || name == "" {
		return SavedView{}, ErrNotFound
	}
	var v SavedView
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		var sources, terms, preds, excludeTerms, severities string
		err := conn.QueryRowContext(ctx,
			`SELECT name, preset, min_severity, sources, terms, predicates, trace_id, exclude_terms, severities
			 FROM saved_views WHERE workspace_id = ? AND name = ?`,
			workspaceID, name,
		).Scan(&v.Name, &v.Preset, &v.MinSeverity, &sources, &terms, &preds, &v.TraceID, &excludeTerms, &severities)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(sources), &v.Sources); err != nil {
			return ErrStorage
		}
		if err := json.Unmarshal([]byte(terms), &v.Terms); err != nil {
			return ErrStorage
		}
		if preds != "" && preds != "null" {
			if err := json.Unmarshal([]byte(preds), &v.Predicates); err != nil {
				return ErrStorage
			}
		}
		if excludeTerms != "" && excludeTerms != "null" {
			if err := json.Unmarshal([]byte(excludeTerms), &v.ExcludeTerms); err != nil {
				return ErrStorage
			}
		}
		if severities != "" && severities != "null" {
			if err := json.Unmarshal([]byte(severities), &v.Severities); err != nil {
				return ErrStorage
			}
		}
		return nil
	})
	if err != nil {
		return SavedView{}, err
	}
	return v, nil
}
