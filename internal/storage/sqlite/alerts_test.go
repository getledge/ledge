package sqlite

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
)

func openAlertTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "ledge.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dbPath
}

func TestAlertRulesCRUDCapsAndIsolation(t *testing.T) {
	s, _ := openAlertTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })

	canaryVal := strings.Join([]string{"synthetic", "hmac", "check", "value"}, "-")

	r1, err := s.CreateAlertRule(ctx, "ws_demo_a", CreateAlertRuleInput{
		Name:            "new_errors_prod",
		Kind:            AlertKindErrorNew,
		Enabled:         true,
		SourceID:        "src_demo_api",
		MinSeverity:     17,
		CooldownSeconds: 300,
		WebhookURL:      "https://hooks.example.com/ledge/errors",
		WebhookFormat:   AlertFormatJSON,
		SigningSecret:   canaryVal,
	})
	if err != nil {
		t.Fatalf("create rule 1: %v", err)
	}
	if !IsValidAlertRuleID(r1.RuleID) {
		t.Fatalf("invalid rule_id: %q", r1.RuleID)
	}
	if !r1.HasSigningSecret {
		t.Fatal("expected has_signing_secret=true")
	}

	// Ensure public AlertRule JSON never leaks signing_secret.
	rawJSON, err := json.Marshal(r1)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), canaryVal) || strings.Contains(string(rawJSON), `"signing_secret"`) {
		t.Fatalf("AlertRule JSON leaked signing secret: %s", string(rawJSON))
	}

	// Duplicate name in same workspace fails with ErrAlertRuleExists.
	if _, err := s.CreateAlertRule(ctx, "ws_demo_a", CreateAlertRuleInput{
		Name:       "new_errors_prod",
		Kind:       AlertKindErrorRegression,
		Enabled:    true,
		WebhookURL: "https://hooks.example.com/ledge/dup",
	}); !errors.Is(err, ErrAlertRuleExists) {
		t.Fatalf("expected ErrAlertRuleExists, got %v", err)
	}

	// Same name in workspace B succeeds (strict workspace scoping).
	rB, err := s.CreateAlertRule(ctx, "ws_demo_b", CreateAlertRuleInput{
		Name:          "new_errors_prod",
		Kind:          AlertKindSavedViewThreshold,
		Enabled:       true,
		ViewName:      "recent_errors",
		Threshold:     5,
		WindowMinutes: 10,
		WebhookURL:    "https://hooks.example.com/ledge/wsb",
		WebhookFormat: AlertFormatSlack,
	})
	if err != nil {
		t.Fatalf("create rule in ws_demo_b: %v", err)
	}
	if rB.HasSigningSecret {
		t.Fatal("expected has_signing_secret=false when unset")
	}

	// Cross-workspace get/toggle/delete must fail with ErrNotFound.
	if _, err := s.GetAlertRule(ctx, "ws_demo_b", r1.RuleID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-workspace GetAlertRule: got %v, want ErrNotFound", err)
	}
	if _, err := s.SetAlertRuleEnabled(ctx, "ws_demo_b", r1.RuleID, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-workspace SetAlertRuleEnabled: got %v, want ErrNotFound", err)
	}
	if err := s.DeleteAlertRule(ctx, "ws_demo_b", r1.RuleID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-workspace DeleteAlertRule: got %v, want ErrNotFound", err)
	}

	// Toggle and verify.
	disabled, err := s.SetAlertRuleEnabled(ctx, "ws_demo_a", r1.RuleID, false)
	if err != nil || disabled.Enabled {
		t.Fatalf("disable rule: err=%v enabled=%v", err, disabled.Enabled)
	}
	enabled, err := s.SetAlertRuleEnabled(ctx, "ws_demo_a", r1.RuleID, true)
	if err != nil || !enabled.Enabled {
		t.Fatalf("enable rule: err=%v enabled=%v", err, enabled.Enabled)
	}

	// Validation checks.
	invalidCases := []CreateAlertRuleInput{
		{Name: "BadName!", Kind: AlertKindErrorNew, WebhookURL: "https://hooks.example.com/a"},
		{Name: "ok_kind_bad", Kind: "unknown_kind", WebhookURL: "https://hooks.example.com/a"},
		{Name: "ok_fmt_bad", Kind: AlertKindErrorNew, WebhookURL: "https://hooks.example.com/a", WebhookFormat: "xml"},
		{Name: "ok_url_user", Kind: AlertKindErrorNew, WebhookURL: "https://user:pass@hooks.example.com/a"},
		{Name: "ok_url_ftp", Kind: AlertKindErrorNew, WebhookURL: "ftp://hooks.example.com/a"},
		{Name: "ok_cd_low", Kind: AlertKindErrorNew, WebhookURL: "https://hooks.example.com/a", CooldownSeconds: 10},
		{Name: "ok_win_hi", Kind: AlertKindSavedViewAbsence, ViewName: "v1", WindowMinutes: 61, WebhookURL: "https://hooks.example.com/a"},
		{Name: "ok_sv_missing", Kind: AlertKindSavedViewThreshold, Threshold: 5, WebhookURL: "https://hooks.example.com/a"},
		{Name: "ok_thresh_zero", Kind: AlertKindSavedViewThreshold, ViewName: "v1", Threshold: 0, WebhookURL: "https://hooks.example.com/a"},
	}
	for _, tc := range invalidCases {
		if _, err := s.CreateAlertRule(ctx, "ws_demo_a", tc); !errors.Is(err, model.ErrValidation) {
			t.Fatalf("expected ErrValidation for %+v, got %v", tc.Name, err)
		}
	}

	// Enforce 32-rule cap per workspace.
	for i := 2; i <= MaxAlertRulesPerWorkspace; i++ {
		_, err := s.CreateAlertRule(ctx, "ws_demo_a", CreateAlertRuleInput{
			Name:          fmt.Sprintf("rule_%02d", i),
			Kind:          AlertKindSavedViewAbsence,
			Enabled:       true,
			ViewName:      "heartbeat",
			WindowMinutes: 5,
			WebhookURL:    "https://hooks.example.com/ledge/cap",
			WebhookFormat: AlertFormatDiscord,
		})
		if err != nil {
			t.Fatalf("create rule %d: %v", i, err)
		}
	}
	if _, err := s.CreateAlertRule(ctx, "ws_demo_a", CreateAlertRuleInput{
		Name:       "rule_33_over_cap",
		Kind:       AlertKindErrorNew,
		Enabled:    true,
		WebhookURL: "https://hooks.example.com/ledge/over",
	}); !errors.Is(err, ErrAlertRuleLimit) {
		t.Fatalf("expected ErrAlertRuleLimit on 33rd rule, got %v", err)
	}

	// Delete rule 1 and verify list shrinks to 31.
	if err := s.DeleteAlertRule(ctx, "ws_demo_a", r1.RuleID); err != nil {
		t.Fatalf("delete rule 1: %v", err)
	}
	rulesA, err := s.ListAlertRules(ctx, "ws_demo_a")
	if err != nil || len(rulesA) != MaxAlertRulesPerWorkspace-1 {
		t.Fatalf("list ws_demo_a: err=%v len=%d", err, len(rulesA))
	}
	rulesB, err := s.ListAlertRules(ctx, "ws_demo_b")
	if err != nil || len(rulesB) != 1 || rulesB[0].RuleID != rB.RuleID {
		t.Fatalf("list ws_demo_b: err=%v rules=%+v", err, rulesB)
	}
}

func TestAlertDeliveriesCapAndRetention(t *testing.T) {
	s, _ := openAlertTestStore(t)
	ctx := context.Background()
	base := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	now := base
	s.SetClock(func() time.Time { return now })

	rule, err := s.CreateAlertRule(ctx, "ws_demo_a", CreateAlertRuleInput{
		Name:       "cap_rule",
		Kind:       AlertKindErrorNew,
		Enabled:    true,
		WebhookURL: "https://hooks.example.com/ledge",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Insert 505 deliveries; workspace must remain capped at 500.
	for i := 0; i < 505; i++ {
		now = base.Add(time.Duration(i) * time.Second)
		_, err := s.RecordAlertDelivery(ctx, AlertDelivery{
			WorkspaceID:    "ws_demo_a",
			RuleID:         rule.RuleID,
			EventKind:      AlertKindErrorNew,
			DedupKey:       fmt.Sprintf("issue:err_%016x", i),
			Status:         AlertDeliverySent,
			HTTPStatus:     200,
			PayloadSummary: fmt.Sprintf("delivery %d", i),
		})
		if err != nil {
			t.Fatalf("record delivery %d: %v", i, err)
		}
	}

	var count int
	if err := s.writer.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_deliveries WHERE workspace_id = 'ws_demo_a'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != MaxAlertDeliveriesPerWorkspace {
		t.Fatalf("delivery cap: got %d, want %d", count, MaxAlertDeliveriesPerWorkspace)
	}

	// Advance clock by 8 days, insert 2 fresh deliveries, run RetainOnce, verify old 500 are pruned.
	now = base.Add(8 * 24 * time.Hour)
	for i := 0; i < 2; i++ {
		now = now.Add(time.Second)
		if _, err := s.RecordAlertDelivery(ctx, AlertDelivery{
			WorkspaceID:    "ws_demo_a",
			RuleID:         rule.RuleID,
			EventKind:      AlertKindErrorNew,
			DedupKey:       fmt.Sprintf("fresh_%d", i),
			Status:         AlertDeliverySent,
			HTTPStatus:     200,
			PayloadSummary: "fresh",
		}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := s.RetainOnce(ctx)
	if err != nil {
		t.Fatalf("RetainOnce: %v", err)
	}
	if res.DeletedAlertDeliveries < 498 {
		t.Fatalf("expected >=498 pruned deliveries, got %d", res.DeletedAlertDeliveries)
	}
	remaining, err := s.ListAlertDeliveries(ctx, "ws_demo_a", "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 2 {
		t.Fatalf("expected 2 fresh deliveries remaining, got %d", len(remaining))
	}
}

func TestErrorTransitionHooksNativeOTLPAndIgnored(t *testing.T) {
	s, _ := openAlertTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })

	var mu sync.Mutex
	var got []ErrorTransition
	s.SetErrorTransitionHook(func(trs []ErrorTransition) {
		mu.Lock()
		got = append(got, trs...)
		mu.Unlock()
	})
	pop := func() []ErrorTransition {
		mu.Lock()
		defer mu.Unlock()
		out := append([]ErrorTransition(nil), got...)
		got = nil
		return out
	}

	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	commitNativeErr := func(batchID, eventID, msg string) {
		t.Helper()
		raw, err := json.Marshal(model.Batch{
			Version: model.NativeVersion,
			BatchID: batchID,
			Events: []model.Event{{
				EventID:        eventID,
				EventTime:      now.Format(time.RFC3339Nano),
				SeverityNumber: 17,
				SeverityText:   "ERROR",
				Message:        msg,
				Attributes:     json.RawMessage(`{"exception":{"type":"RuntimeError"}}`),
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		b, err := model.ValidateNative(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitNative(ctx, scope, b, len(raw)); err != nil {
			t.Fatal(err)
		}
	}

	// 1. New error -> triggers error_new.
	commitNativeErr("50000000-0000-4000-8000-000000000001", "50000000-0000-4000-8000-000000000011", "payment timeout")
	trs := pop()
	if len(trs) != 1 || trs[0].Kind != AlertKindErrorNew {
		t.Fatalf("expected 1 error_new transition, got %+v", trs)
	}
	issueID := trs[0].IssueID

	// 2. Replay exact same batch -> deduped -> NO transition.
	commitNativeErr("50000000-0000-4000-8000-000000000001", "50000000-0000-4000-8000-000000000011", "payment timeout")
	if trs := pop(); len(trs) != 0 {
		t.Fatalf("expected 0 transitions on dedup replay, got %+v", trs)
	}

	// 3. Recurrence while open -> NO transition.
	commitNativeErr("50000000-0000-4000-8000-000000000002", "50000000-0000-4000-8000-000000000012", "payment timeout")
	if trs := pop(); len(trs) != 0 {
		t.Fatalf("expected 0 transitions on open recurrence, got %+v", trs)
	}

	// 4. Mark ignored -> recur -> NEVER triggers.
	if _, err := s.UpdateErrorIssueStatus(ctx, "ws_demo_a", issueID, ErrorStatusIgnored); err != nil {
		t.Fatal(err)
	}
	commitNativeErr("50000000-0000-4000-8000-000000000003", "50000000-0000-4000-8000-000000000013", "payment timeout")
	if trs := pop(); len(trs) != 0 {
		t.Fatalf("expected 0 transitions on ignored recurrence, got %+v", trs)
	}

	// 5. Mark resolved -> recur via native -> triggers error_regression.
	if _, err := s.UpdateErrorIssueStatus(ctx, "ws_demo_a", issueID, ErrorStatusResolved); err != nil {
		t.Fatal(err)
	}
	commitNativeErr("50000000-0000-4000-8000-000000000004", "50000000-0000-4000-8000-000000000014", "payment timeout")
	trs = pop()
	if len(trs) != 1 || trs[0].Kind != AlertKindErrorRegression || trs[0].IssueID != issueID || trs[0].RegressionCount != 1 {
		t.Fatalf("expected 1 error_regression transition, got %+v", trs)
	}

	// 6. Mark resolved -> recur via OTLP -> triggers error_regression, and new OTLP error triggers error_new.
	if _, err := s.UpdateErrorIssueStatus(ctx, "ws_demo_a", issueID, ErrorStatusResolved); err != nil {
		t.Fatal(err)
	}
	otlpEvents := []model.Event{
		{
			EventID:         "50000000-0000-4000-8000-000000000021",
			EventTime:       now.Format(time.RFC3339Nano),
			EventTimeMicros: now.UnixMicro(),
			SeverityNumber:  17,
			SeverityText:    "ERROR",
			Message:         "payment timeout",
			Attributes:      json.RawMessage(`{"exception":{"type":"RuntimeError"}}`),
		},
		{
			EventID:         "50000000-0000-4000-8000-000000000022",
			EventTime:       now.Format(time.RFC3339Nano),
			EventTimeMicros: now.UnixMicro(),
			SeverityNumber:  21,
			SeverityText:    "FATAL",
			Message:         "otlp fatal crash",
			Attributes:      json.RawMessage(`{}`),
		},
	}
	if _, err := s.CommitOTLP(ctx, scope, "", otlpEvents, 256); err != nil {
		t.Fatal(err)
	}
	trs = pop()
	if len(trs) != 2 || trs[0].Kind != AlertKindErrorRegression || trs[1].Kind != AlertKindErrorNew {
		t.Fatalf("expected [error_regression, error_new] from OTLP, got %+v", trs)
	}
}

func TestAlertRulesBackupAndRestore(t *testing.T) {
	s, _ := openAlertTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })

	backupKeyVal := strings.Join([]string{"synthetic", "backup", "hmac", "val"}, "-")
	rule, err := s.CreateAlertRule(ctx, "ws_demo_a", CreateAlertRuleInput{
		Name:          "backup_rule",
		Kind:          AlertKindErrorNew,
		Enabled:       true,
		WebhookURL:    "https://hooks.example.com/ledge/backup",
		WebhookFormat: AlertFormatJSON,
		SigningSecret: backupKeyVal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordAlertDelivery(ctx, AlertDelivery{
		WorkspaceID:    "ws_demo_a",
		RuleID:         rule.RuleID,
		EventKind:      AlertKindErrorNew,
		DedupKey:       "issue:err_0000000000000001",
		Status:         AlertDeliverySent,
		HTTPStatus:     200,
		PayloadSummary: "ok",
	}); err != nil {
		t.Fatal(err)
	}

	destDir := filepath.Join(t.TempDir(), "backups")
	restoreDir := filepath.Join(t.TempDir(), "restored")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	man, err := s.OnlineBackup(ctx, BackupConfig{
		DestDir: destDir,
		Key:     key,
	})
	if err != nil {
		t.Fatalf("OnlineBackup: %v", err)
	}
	if man.Sentinels.AlertRules != 1 {
		t.Fatalf("expected sentinel AlertRules=1, got %d", man.Sentinels.AlertRules)
	}

	rep, err := RestoreFromBackup(ctx, RestoreConfig{
		ManifestPath: filepath.Join(destDir, man.ManifestFile),
		TargetDir:    restoreDir,
		Key:          key,
	})
	if err != nil {
		t.Fatalf("RestoreFromBackup: %v", err)
	}
	if rep.Sentinels.AlertRules != 1 || !rep.IntegrityOK || !rep.ForeignKeysOK || !rep.FTSOK {
		t.Fatalf("unexpected restore report: %+v", rep)
	}

	restored, err := Open(rep.TargetDBPath)
	if err != nil {
		t.Fatalf("open restored: %v", err)
	}
	defer restored.Close()

	rules, err := restored.ListAlertRules(ctx, "ws_demo_a")
	if err != nil || len(rules) != 1 || rules[0].RuleID != rule.RuleID || !rules[0].HasSigningSecret {
		t.Fatalf("restored alert rules mismatch: err=%v rules=%+v", err, rules)
	}
	disp, err := restored.GetAlertRuleDispatch(ctx, "ws_demo_a", rule.RuleID)
	if err != nil || disp.SigningSecret != backupKeyVal {
		t.Fatalf("restored signing secret mismatch: err=%v", err)
	}
	deliveries, err := restored.ListAlertDeliveries(ctx, "ws_demo_a", rule.RuleID, 10)
	if err != nil || len(deliveries) != 1 {
		t.Fatalf("restored deliveries mismatch: err=%v len=%d", err, len(deliveries))
	}
}
