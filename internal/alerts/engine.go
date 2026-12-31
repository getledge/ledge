package alerts

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

const (
	// QueueCapacity is the bounded non-blocking notification buffer size.
	QueueCapacity = 128

	// DefaultEvalInterval is the background saved-view evaluation period.
	DefaultEvalInterval = 30 * time.Second

	persistTimeout          = 3 * time.Second
	testDeliveryTimeout     = 3 * time.Second
	perRuleEvalQueryTimeout = 5 * time.Second
	perRuleDeliveryTimeout  = 15 * time.Second

	maxCooldownEntries = 4096
	maxDiagWorkspaces  = 1024
)

// Config configures the Ledge alert engine.
type Config struct {
	AllowLoopbackHTTP bool
	EvalInterval      time.Duration
	RetryBaseDelay    time.Duration
	TestTimeout       time.Duration // optional override for tests (defaults to 3s)
	lookupIP          ipLookupFunc  // optional override for tests
}

// Counters reports bounded operational alert delivery metrics.
type Counters struct {
	AlertsSent    int64 `json:"alerts_sent"`
	AlertsFailed  int64 `json:"alerts_failed"`
	AlertsDropped int64 `json:"alerts_dropped"`
}

type wsCounters struct {
	sent    atomic.Int64
	failed  atomic.Int64
	dropped atomic.Int64
}

// Engine evaluates error transitions and saved-view schedules and delivers
// signed webhook notifications off the ingest critical path.
type Engine struct {
	store             *sqlite.Store
	allowLoopbackHTTP bool
	evalInterval      time.Duration
	testTimeout       time.Duration
	transport         *webhookTransport

	queue chan sqlite.ErrorTransition

	baseCtx    context.Context
	baseCancel context.CancelFunc
	stopCh     chan struct{}
	closeOnce  sync.Once
	wg         sync.WaitGroup

	cooldownMu    sync.Mutex
	cooldowns     map[string]time.Time
	cooldownNoted map[string]time.Time

	total    wsCounters
	wsMu     sync.Mutex
	wsMap    map[string]*wsCounters
	overflow wsCounters
}

// NewEngine creates and starts an alert Engine wired to store's post-commit
// error transition hook and background saved-view evaluator.
func NewEngine(store *sqlite.Store, cfg Config) *Engine {
	interval := cfg.EvalInterval
	if interval <= 0 {
		interval = DefaultEvalInterval
	}
	testTO := cfg.TestTimeout
	if testTO <= 0 {
		testTO = testDeliveryTimeout
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	e := &Engine{
		store:             store,
		allowLoopbackHTTP: cfg.AllowLoopbackHTTP,
		evalInterval:      interval,
		testTimeout:       testTO,
		transport:         newWebhookTransport(cfg.AllowLoopbackHTTP, cfg.RetryBaseDelay, cfg.lookupIP),
		queue:             make(chan sqlite.ErrorTransition, QueueCapacity),
		baseCtx:           baseCtx,
		baseCancel:        baseCancel,
		stopCh:            make(chan struct{}),
		cooldowns:         make(map[string]time.Time),
		cooldownNoted:     make(map[string]time.Time),
		wsMap:             make(map[string]*wsCounters),
	}

	store.SetErrorTransitionHook(e.EnqueueErrorTransitions)

	e.wg.Add(2)
	go e.workerLoop()
	go e.evalLoop()
	return e
}

// AllowLoopbackHTTP reports whether loopback http:// webhook targets are allowed.
func (e *Engine) AllowLoopbackHTTP() bool {
	return e.allowLoopbackHTTP
}

// ValidateWebhookURL validates raw against this engine's SSRF policy.
func (e *Engine) ValidateWebhookURL(raw string) error {
	_, err := ValidateWebhookURL(raw, e.allowLoopbackHTTP)
	return err
}

// EnqueueErrorTransitions non-blockingly enqueues post-commit error transitions.
// On queue overflow, newest items are dropped and AlertsDropped is incremented.
func (e *Engine) EnqueueErrorTransitions(transitions []sqlite.ErrorTransition) {
	for _, tr := range transitions {
		select {
		case <-e.stopCh:
			return
		default:
		}
		select {
		case e.queue <- tr:
		default:
			e.recordDropped(tr.WorkspaceID)
		}
	}
}

// Stats returns total operational counters across all workspaces.
func (e *Engine) Stats() Counters {
	return Counters{
		AlertsSent:    e.total.sent.Load(),
		AlertsFailed:  e.total.failed.Load(),
		AlertsDropped: e.total.dropped.Load(),
	}
}

// WorkspaceStats returns operational counters scoped to workspaceID.
func (e *Engine) WorkspaceStats(workspaceID string) Counters {
	c := e.wsCounter(workspaceID)
	return Counters{
		AlertsSent:    c.sent.Load(),
		AlertsFailed:  c.failed.Load(),
		AlertsDropped: c.dropped.Load(),
	}
}

func (e *Engine) wsCounter(workspaceID string) *wsCounters {
	if workspaceID == "" {
		return &e.total
	}
	e.wsMu.Lock()
	defer e.wsMu.Unlock()
	if c, ok := e.wsMap[workspaceID]; ok {
		return c
	}
	if len(e.wsMap) >= maxDiagWorkspaces {
		return &e.overflow
	}
	c := &wsCounters{}
	e.wsMap[workspaceID] = c
	return c
}

func (e *Engine) recordSent(workspaceID string) {
	e.total.sent.Add(1)
	if workspaceID != "" {
		e.wsCounter(workspaceID).sent.Add(1)
	}
}

func (e *Engine) recordFailed(workspaceID string) {
	e.total.failed.Add(1)
	if workspaceID != "" {
		e.wsCounter(workspaceID).failed.Add(1)
	}
}

func (e *Engine) recordDropped(workspaceID string) {
	e.total.dropped.Add(1)
	if workspaceID != "" {
		e.wsCounter(workspaceID).dropped.Add(1)
	}
}

// Close gracefully stops background workers, cancels any in-flight webhook
// deliveries immediately, detaches the store hook, and closes idle HTTP
// connections. Safe to call multiple times.
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		if e.store != nil {
			e.store.SetErrorTransitionHook(nil)
		}
		if e.baseCancel != nil {
			e.baseCancel()
		}
		close(e.stopCh)
		e.wg.Wait()
		if e.transport != nil {
			e.transport.close()
		}
	})
}

func (e *Engine) workerLoop() {
	defer e.wg.Done()
	for {
		select {
		case <-e.stopCh:
			return
		case tr := <-e.queue:
			e.handleErrorTransition(tr)
		}
	}
}

func (e *Engine) evalLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(e.evalInterval)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			// Pass e.baseCtx directly so each rule gets its own isolated
			// query and delivery timeouts, while Close() cancels everything
			// immediately.
			e.EvaluateSavedViewsOnce(e.baseCtx)
		}
	}
}

func (e *Engine) handleErrorTransition(tr sqlite.ErrorTransition) {
	listCtx, listCancel := context.WithTimeout(e.baseCtx, perRuleEvalQueryTimeout)
	rules, err := e.store.ListEnabledErrorAlertRules(listCtx, tr.WorkspaceID, tr.Kind)
	listCancel()
	if err != nil || len(rules) == 0 {
		return
	}

	dedupKey := "issue:" + tr.IssueID
	for _, disp := range rules {
		if e.baseCtx.Err() != nil {
			return
		}
		if disp.Rule.SourceID != "" && disp.Rule.SourceID != tr.SourceID {
			continue
		}
		if tr.Severity < disp.Rule.MinSeverity {
			continue
		}
		ev := alertEvent{
			EventKind:   tr.Kind,
			WorkspaceID: tr.WorkspaceID,
			Rule:        disp.Rule,
			FiredAt:     e.store.Now().UTC(),
			ErrorDetail: &jsonErrorPayload{
				IssueID:         tr.IssueID,
				SourceID:        tr.SourceID,
				ExceptionType:   cleanText(tr.ExceptionType, 128),
				Title:           cleanText(tr.Title, maxPayloadTitleBytes),
				Culprit:         cleanText(tr.Culprit, maxPayloadTitleBytes),
				Severity:        tr.Severity,
				SeverityText:    severityText(tr.Severity),
				OccurrenceCount: tr.OccurrenceCount,
				RegressionCount: tr.RegressionCount,
				SampleTraceID:   tr.SampleTraceID,
			},
		}
		delivCtx, delivCancel := context.WithTimeout(e.baseCtx, perRuleDeliveryTimeout)
		_, _ = e.dispatchWithCooldown(delivCtx, disp, dedupKey, ev, true, webhookMaxRetries, webhookRequestTimeout)
		delivCancel()
	}
}

// EvaluateSavedViewsOnce runs one bounded evaluation pass over all enabled
// saved_view_threshold and saved_view_absence rules across workspaces. Each
// rule receives its own isolated query and delivery timeouts so one slow
// webhook cannot starve other rules or workspaces.
func (e *Engine) EvaluateSavedViewsOnce(ctx context.Context) {
	listCtx, listCancel := context.WithTimeout(ctx, perRuleEvalQueryTimeout)
	rules, err := e.store.ListEnabledSavedViewAlertRules(listCtx)
	listCancel()
	if err != nil || len(rules) == 0 {
		return
	}
	for _, disp := range rules {
		select {
		case <-e.stopCh:
			return
		case <-ctx.Done():
			return
		default:
		}
		e.evaluateSavedViewRule(ctx, disp)
	}
}

func (e *Engine) persistEval(workspaceID, ruleID, status, errSummary string) {
	pCtx, pCancel := context.WithTimeout(context.Background(), persistTimeout)
	defer pCancel()
	_ = e.store.RecordAlertEval(pCtx, workspaceID, ruleID, status, errSummary)
}

func (e *Engine) persistDelivery(d sqlite.AlertDelivery) (sqlite.AlertDelivery, error) {
	pCtx, pCancel := context.WithTimeout(context.Background(), persistTimeout)
	defer pCancel()
	return e.store.RecordAlertDelivery(pCtx, d)
}

func (e *Engine) evaluateSavedViewRule(ctx context.Context, disp sqlite.AlertRuleDispatch) {
	rule := disp.Rule
	evalCtx, cancel := context.WithTimeout(ctx, perRuleEvalQueryTimeout)
	defer cancel()

	sv, err := e.store.GetSavedView(evalCtx, rule.WorkspaceID, rule.ViewName)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		errMsg := "saved view lookup failed"
		if errors.Is(err, sqlite.ErrNotFound) {
			errMsg = "saved view not found"
		}
		e.persistEval(rule.WorkspaceID, rule.RuleID, "eval_error", errMsg)
		return
	}

	now := e.store.Now().UTC().Truncate(time.Microsecond)
	from := now.Add(-time.Duration(rule.WindowMinutes) * time.Minute)
	to := now.Add(time.Second)

	minSev := sv.MinSeverity
	if minSev < 1 || minSev > 24 {
		minSev = 1
	}
	limit := 1
	if rule.Kind == sqlite.AlertKindSavedViewThreshold {
		limit = rule.Threshold
		if limit < 1 {
			limit = 1
		}
		if limit > sqlite.MaxAlertThreshold {
			limit = sqlite.MaxAlertThreshold
		}
	}

	q := model.Query{
		Sources:      append([]string(nil), sv.Sources...),
		From:         from.Format(time.RFC3339Nano),
		To:           to.Format(time.RFC3339Nano),
		MinSeverity:  minSev,
		Severities:   append([]int(nil), sv.Severities...),
		TraceID:      sv.TraceID,
		Terms:        append([]string(nil), sv.Terms...),
		ExcludeTerms: append([]string(nil), sv.ExcludeTerms...),
		Predicates:   append([]model.Predicate(nil), sv.Predicates...),
		Limit:        limit,
	}

	page, err := e.store.ReadPage(evalCtx, model.Scope{WorkspaceID: rule.WorkspaceID}, q)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		errMsg := "query failed"
		switch {
		case errors.Is(err, sqlite.ErrTooBroad):
			errMsg = "query too broad"
		case errors.Is(err, sqlite.ErrQueryTimeout):
			errMsg = "query timeout"
		}
		e.persistEval(rule.WorkspaceID, rule.RuleID, "eval_error", errMsg)
		return
	}

	count := len(page.Rows)
	triggered := false
	switch rule.Kind {
	case sqlite.AlertKindSavedViewThreshold:
		triggered = count >= rule.Threshold
	case sqlite.AlertKindSavedViewAbsence:
		triggered = count == 0
	}

	if !triggered {
		e.persistEval(rule.WorkspaceID, rule.RuleID, "ok", "")
		return
	}

	svState := &jsonSavedViewPayload{
		ViewName:      rule.ViewName,
		MatchedCount:  count,
		WindowMinutes: rule.WindowMinutes,
	}
	if rule.Kind == sqlite.AlertKindSavedViewThreshold {
		svState.Threshold = rule.Threshold
	}

	ev := alertEvent{
		EventKind:      rule.Kind,
		WorkspaceID:    rule.WorkspaceID,
		Rule:           rule,
		FiredAt:        now,
		SavedViewState: svState,
	}
	dedupKey := "view:" + rule.ViewName
	delivCtx, delivCancel := context.WithTimeout(ctx, perRuleDeliveryTimeout)
	defer delivCancel()
	_, _ = e.dispatchWithCooldown(delivCtx, disp, dedupKey, ev, true, webhookMaxRetries, webhookRequestTimeout)
}

// SendTest dispatches a single synthetic test webhook for one workspace-scoped
// alert rule without applying or modifying normal rule cooldown state. It runs
// a single bounded attempt (3s timeout, no retries) so synchronous HTTP callers
// receive a clean delivery result well within the 5s server request timeout.
func (e *Engine) SendTest(ctx context.Context, workspaceID, ruleID string) (sqlite.AlertDelivery, error) {
	disp, err := e.store.GetAlertRuleDispatch(ctx, workspaceID, ruleID)
	if err != nil {
		return sqlite.AlertDelivery{}, err
	}
	ev := alertEvent{
		EventKind:   AlertEventTest,
		WorkspaceID: workspaceID,
		Rule:        disp.Rule,
		FiredAt:     e.store.Now().UTC(),
		IsTest:      true,
	}
	testCtx, cancel := context.WithTimeout(ctx, e.testTimeout)
	defer cancel()
	return e.dispatchWithCooldown(testCtx, disp, "test:"+ruleID, ev, false, 0, e.testTimeout)
}

// SendTestOnce dispatches a single synthetic test webhook without starting
// background workers (useful when an Engine is not attached).
func SendTestOnce(ctx context.Context, store *sqlite.Store, workspaceID, ruleID string, allowLoopbackHTTP bool) (sqlite.AlertDelivery, error) {
	disp, err := store.GetAlertRuleDispatch(ctx, workspaceID, ruleID)
	if err != nil {
		return sqlite.AlertDelivery{}, err
	}
	wt := newWebhookTransport(allowLoopbackHTTP, 0, nil)
	defer wt.close()

	deliveryID := newDeliveryID()
	ev := alertEvent{
		EventKind:   AlertEventTest,
		WorkspaceID: workspaceID,
		Rule:        disp.Rule,
		DeliveryID:  deliveryID,
		FiredAt:     store.Now().UTC(),
		IsTest:      true,
	}
	body, summary, err := formatWebhookPayload(disp.Rule.WebhookFormat, ev)
	if err != nil {
		pCtx, pCancel := context.WithTimeout(context.Background(), persistTimeout)
		defer pCancel()
		return store.RecordAlertDelivery(pCtx, sqlite.AlertDelivery{
			WorkspaceID:    workspaceID,
			DeliveryID:     deliveryID,
			RuleID:         disp.Rule.RuleID,
			EventKind:      AlertEventTest,
			DedupKey:       "test:" + ruleID,
			Status:         sqlite.AlertDeliveryFailed,
			ErrorSummary:   "payload format failed",
			PayloadSummary: summary,
		})
	}
	testCtx, cancel := context.WithTimeout(ctx, testDeliveryTimeout)
	res := wt.sendWithOptions(testCtx, disp.Rule.WebhookURL, AlertEventTest, deliveryID, disp.SigningSecret, body, 0, testDeliveryTimeout)
	cancel()

	status := sqlite.AlertDeliveryFailed
	if res.OK {
		status = sqlite.AlertDeliverySent
	}
	pCtx, pCancel := context.WithTimeout(context.Background(), persistTimeout)
	defer pCancel()
	return store.RecordAlertDelivery(pCtx, sqlite.AlertDelivery{
		WorkspaceID:    workspaceID,
		DeliveryID:     deliveryID,
		RuleID:         disp.Rule.RuleID,
		EventKind:      AlertEventTest,
		DedupKey:       "test:" + ruleID,
		Status:         status,
		HTTPStatus:     res.HTTPStatus,
		ErrorSummary:   res.ErrorSummary,
		PayloadSummary: summary,
	})
}

func cooldownKey(workspaceID, ruleID, dedupKey string) string {
	return workspaceID + "\x00" + ruleID + "\x00" + dedupKey
}

func (e *Engine) inCooldown(ctx context.Context, workspaceID, ruleID, dedupKey string, cooldown time.Duration, now time.Time) (bool, time.Time) {
	if cooldown <= 0 {
		return false, time.Time{}
	}
	key := cooldownKey(workspaceID, ruleID, dedupKey)

	e.cooldownMu.Lock()
	if last, ok := e.cooldowns[key]; ok {
		elapsed := now.Sub(last)
		if elapsed >= 0 && elapsed < cooldown {
			e.cooldownMu.Unlock()
			return true, last
		}
	}
	e.cooldownMu.Unlock()

	lastDB, found, err := e.store.LastAlertSentAt(ctx, workspaceID, ruleID, dedupKey)
	if err != nil || !found {
		return false, time.Time{}
	}
	elapsed := now.Sub(lastDB)
	if elapsed >= 0 && elapsed < cooldown {
		e.setCooldown(key, lastDB)
		return true, lastDB
	}
	return false, time.Time{}
}

func (e *Engine) setCooldown(key string, at time.Time) {
	e.cooldownMu.Lock()
	defer e.cooldownMu.Unlock()
	if len(e.cooldowns) >= maxCooldownEntries {
		// Evict entries older than max cooldown (24h), or reset if still full.
		cutoff := at.Add(-time.Duration(sqlite.MaxAlertCooldownSeconds) * time.Second)
		for k, v := range e.cooldowns {
			if v.Before(cutoff) {
				delete(e.cooldowns, k)
				delete(e.cooldownNoted, k)
			}
		}
		if len(e.cooldowns) >= maxCooldownEntries {
			clear(e.cooldowns)
			clear(e.cooldownNoted)
		}
	}
	e.cooldowns[key] = at
	delete(e.cooldownNoted, key)
}

// shouldRecordCooldownSkip returns true at most once per active cooldown window
// (identified by lastSentAt) so periodic saved-view ticks never flood
// alert_deliveries with redundant skipped_cooldown rows.
func (e *Engine) shouldRecordCooldownSkip(key string, lastSentAt time.Time) bool {
	e.cooldownMu.Lock()
	defer e.cooldownMu.Unlock()
	if noted, ok := e.cooldownNoted[key]; ok && noted.Equal(lastSentAt) {
		return false
	}
	if len(e.cooldownNoted) >= maxCooldownEntries {
		clear(e.cooldownNoted)
	}
	e.cooldownNoted[key] = lastSentAt
	return true
}

// ClearRuleCooldown removes in-memory cooldown entries for a deleted/disabled rule.
func (e *Engine) ClearRuleCooldown(workspaceID, ruleID string) {
	prefix := workspaceID + "\x00" + ruleID + "\x00"
	e.cooldownMu.Lock()
	for k := range e.cooldowns {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(e.cooldowns, k)
		}
	}
	for k := range e.cooldownNoted {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(e.cooldownNoted, k)
		}
	}
	e.cooldownMu.Unlock()
}

func newDeliveryID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "ald_" + hex.EncodeToString(b[:])
}

func (e *Engine) dispatchWithCooldown(ctx context.Context, disp sqlite.AlertRuleDispatch, dedupKey string, ev alertEvent, enforceCooldown bool, maxRetries int, reqTimeout time.Duration) (sqlite.AlertDelivery, error) {
	rule := disp.Rule
	now := e.store.Now().UTC()
	deliveryID := newDeliveryID()
	ev.DeliveryID = deliveryID

	if enforceCooldown {
		cd := time.Duration(rule.CooldownSeconds) * time.Second
		if active, lastSentAt := e.inCooldown(ctx, rule.WorkspaceID, rule.RuleID, dedupKey, cd, now); active {
			summary := buildSummary(ev)
			cdKey := cooldownKey(rule.WorkspaceID, rule.RuleID, dedupKey)
			if !e.shouldRecordCooldownSkip(cdKey, lastSentAt) {
				// Already recorded skipped_cooldown for this active window;
				// do not flood alert_deliveries or overwrite last_status.
				return sqlite.AlertDelivery{
					WorkspaceID:    rule.WorkspaceID,
					DeliveryID:     deliveryID,
					RuleID:         rule.RuleID,
					EventKind:      ev.EventKind,
					DedupKey:       dedupKey,
					Status:         sqlite.AlertDeliverySkippedCooldown,
					ErrorSummary:   "suppressed by cooldown",
					PayloadSummary: summary,
				}, nil
			}
			return e.persistDelivery(sqlite.AlertDelivery{
				WorkspaceID:    rule.WorkspaceID,
				DeliveryID:     deliveryID,
				RuleID:         rule.RuleID,
				EventKind:      ev.EventKind,
				DedupKey:       dedupKey,
				Status:         sqlite.AlertDeliverySkippedCooldown,
				HTTPStatus:     0,
				ErrorSummary:   "suppressed by cooldown",
				PayloadSummary: summary,
			})
		}
	}

	body, summary, err := formatWebhookPayload(rule.WebhookFormat, ev)
	if err != nil {
		e.recordFailed(rule.WorkspaceID)
		rec, recErr := e.persistDelivery(sqlite.AlertDelivery{
			WorkspaceID:    rule.WorkspaceID,
			DeliveryID:     deliveryID,
			RuleID:         rule.RuleID,
			EventKind:      ev.EventKind,
			DedupKey:       dedupKey,
			Status:         sqlite.AlertDeliveryFailed,
			HTTPStatus:     0,
			ErrorSummary:   "payload format failed",
			PayloadSummary: summary,
		})
		if recErr != nil {
			return sqlite.AlertDelivery{}, recErr
		}
		return rec, nil
	}

	res := e.transport.sendWithOptions(ctx, rule.WebhookURL, ev.EventKind, deliveryID, disp.SigningSecret, body, maxRetries, reqTimeout)
	status := sqlite.AlertDeliveryFailed
	if res.OK {
		status = sqlite.AlertDeliverySent
		e.recordSent(rule.WorkspaceID)
		if enforceCooldown {
			e.setCooldown(cooldownKey(rule.WorkspaceID, rule.RuleID, dedupKey), e.store.Now().UTC())
		}
	} else {
		e.recordFailed(rule.WorkspaceID)
	}

	// Always persist using a fresh bounded context so an expired delivery
	// context never drops the failed delivery audit row.
	rec, recErr := e.persistDelivery(sqlite.AlertDelivery{
		WorkspaceID:    rule.WorkspaceID,
		DeliveryID:     deliveryID,
		RuleID:         rule.RuleID,
		EventKind:      ev.EventKind,
		DedupKey:       dedupKey,
		Status:         status,
		HTTPStatus:     res.HTTPStatus,
		ErrorSummary:   res.ErrorSummary,
		PayloadSummary: summary,
	})
	if recErr != nil {
		return sqlite.AlertDelivery{}, recErr
	}
	return rec, nil
}
