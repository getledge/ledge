package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

func openEngineTestStore(t *testing.T) *sqlite.Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

type capturedWebhook struct {
	Headers http.Header
	Body    []byte
}

func waitForCount(t *testing.T, timeout time.Duration, fn func() int, want int) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() >= want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for count >= %d (got %d)", want, fn())
}

func TestSSRFURLValidationAndDNSRebindingDefense(t *testing.T) {
	// Default (AllowLoopbackHTTP=false): only public https:// allowed.
	blockedDefault := []string{
		"http://127.0.0.1:8080/hook",
		"http://[::1]:8080/hook",
		"https://127.0.0.1/hook",
		"https://[::1]/hook",
		"https://10.0.0.1/hook",
		"https://172.16.0.5/hook",
		"https://192.168.1.10/hook",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::ffff:169.254.169.254]/hook",
		"https://[::ffff:127.0.0.1]/hook",
		"https://[fe80::1]/hook",
		"https://[fe80::1%25eth0]/hook",
		"https://[fc00::1]/hook",
		"https://[64:ff9b::1.2.3.4]/hook",
		"https://[64:ff9b:1::1]/hook",
		"https://0.0.0.0/hook",
		"https://224.0.0.1/hook",
		"https://100.64.0.1/hook",
		"https://user:pass@hooks.example.com/hook",
		"ftp://hooks.example.com/hook",
		"file:///etc/passwd",
		"http://hooks.example.com/hook",
	}
	for _, raw := range blockedDefault {
		if _, err := ValidateWebhookURL(raw, false); err == nil {
			t.Fatalf("expected %q to be blocked when allowLoopbackHTTP=false", raw)
		}
	}
	if _, err := ValidateWebhookURL("https://hooks.example.com/ledge", false); err != nil {
		t.Fatalf("expected public https URL allowed, got %v", err)
	}

	// Dev mode (AllowLoopbackHTTP=true): allows literal 127.0.0.1:<port> and [::1]:<port> only.
	for _, raw := range []string{"http://127.0.0.1:9000/hook", "http://[::1]:9000/hook"} {
		if _, err := ValidateWebhookURL(raw, true); err != nil {
			t.Fatalf("expected loopback %q allowed when allowLoopbackHTTP=true, got %v", raw, err)
		}
	}
	for _, raw := range []string{
		"http://127.0.0.1/hook",      // missing port
		"http://127.0.0.2:9000/hook", // non-canonical loopback
		"http://192.168.1.5:9000/a",  // private LAN still blocked
		"https://169.254.169.254/a",  // link-local metadata still blocked
		"https://10.0.0.1/a",         // RFC1918 still blocked
		"http://user:pw@127.0.0.1:9000/a",
	} {
		if _, err := ValidateWebhookURL(raw, true); err == nil {
			t.Fatalf("expected %q blocked even when allowLoopbackHTTP=true", raw)
		}
	}

	// DNS rebinding / dual-record SSRF defense via custom DialContext.
	rebindCases := []struct {
		name string
		ips  []net.IPAddr
	}{
		{"loopback", []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}},
		{"metadata_link_local", []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}},
		{"rfc1918", []net.IPAddr{{IP: net.ParseIP("10.1.2.3")}}},
		{"ula_ipv6", []net.IPAddr{{IP: net.ParseIP("fd00::1")}}},
		{"nat64_well_known", []net.IPAddr{{IP: net.ParseIP("64:ff9b::93.184.216.34")}}},
		{"nat64_local", []net.IPAddr{{IP: net.ParseIP("64:ff9b:1::1")}}},
		{"zoned_ipv6", []net.IPAddr{{IP: net.ParseIP("fe80::1"), Zone: "eth0"}}},
		{"dual_record_public_and_private", []net.IPAddr{
			{IP: net.ParseIP("93.184.216.34")},
			{IP: net.ParseIP("192.168.0.10")},
		}},
	}
	for _, tc := range rebindCases {
		wt := newWebhookTransport(false, time.Millisecond, func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return tc.ips, nil
		})
		res := wt.send(context.Background(), "https://rebind.example.com/hook", sqlite.AlertKindErrorNew, "ald_0123456789abcdef", "", []byte(`{"ok":true}`))
		wt.close()
		if res.OK || res.ErrorSummary != "blocked destination" {
			t.Fatalf("rebind case %s: expected blocked destination, got %+v", tc.name, res)
		}
	}
}

func TestTransportRedirectsRetriesAndNoLeak(t *testing.T) {
	// 1. Redirects must fail immediately and never follow.
	var targetHits atomic.Int32
	var redirHits atomic.Int32
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/final" {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		redirHits.Add(1)
		http.Redirect(w, r, "/final", http.StatusFound)
	}))
	defer redirSrv.Close()

	wt := newWebhookTransport(true, 5*time.Millisecond, nil)
	defer wt.close()

	res := wt.send(context.Background(), redirSrv.URL+"/start", AlertEventTest, "ald_0000000000000001", "", []byte(`{}`))
	if res.OK || res.ErrorSummary != "redirect blocked" || res.HTTPStatus != http.StatusFound {
		t.Fatalf("expected redirect blocked with HTTP 302, got %+v", res)
	}
	if targetHits.Load() != 0 || redirHits.Load() != 1 {
		t.Fatalf("redirect should not be followed or retried: redir=%d target=%d", redirHits.Load(), targetHits.Load())
	}

	// 2. 4xx must NOT retry and must NOT leak response body into ErrorSummary.
	var attempts4xx atomic.Int32
	srv4xx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts4xx.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("REMOTE_SECRET_BODY_SHOULD_NEVER_BE_LOGGED"))
	}))
	defer srv4xx.Close()

	res4 := wt.send(context.Background(), srv4xx.URL+"/hook", AlertEventTest, "ald_0000000000000002", "", []byte(`{}`))
	if res4.OK || res4.HTTPStatus != 400 || attempts4xx.Load() != 1 {
		t.Fatalf("4xx expected 1 attempt and status 400, got res=%+v attempts=%d", res4, attempts4xx.Load())
	}
	if strings.Contains(res4.ErrorSummary, "REMOTE_SECRET_BODY") {
		t.Fatalf("response body leaked into ErrorSummary: %q", res4.ErrorSummary)
	}

	// 3. 5xx retries up to 2 times (3 total attempts) and succeeds if 3rd returns 200.
	var attempts5xx atomic.Int32
	srv5xx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts5xx.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv5xx.Close()

	res5 := wt.send(context.Background(), srv5xx.URL+"/hook", AlertEventTest, "ald_0000000000000003", "", []byte(`{}`))
	if !res5.OK || res5.HTTPStatus != 204 || attempts5xx.Load() != 3 {
		t.Fatalf("5xx retry expected success on 3rd attempt, got res=%+v attempts=%d", res5, attempts5xx.Load())
	}
}

func TestPayloadFormatsAndHMACSignature(t *testing.T) {
	store := openEngineTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	var mu sync.Mutex
	var received []capturedWebhook
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, capturedWebhook{Headers: r.Header.Clone(), Body: body})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	eng := NewEngine(store, Config{
		AllowLoopbackHTTP: true,
		EvalInterval:      time.Hour,
		RetryBaseDelay:    5 * time.Millisecond,
	})
	defer eng.Close()

	hmacVal := strings.Join([]string{"synthetic", "hmac", "sign", "val"}, "-")
	for _, format := range []string{sqlite.AlertFormatJSON, sqlite.AlertFormatSlack, sqlite.AlertFormatDiscord} {
		rule, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
			Name:          "fmt_" + format,
			Kind:          sqlite.AlertKindErrorNew,
			Enabled:       true,
			WebhookURL:    srv.URL + "/" + format,
			WebhookFormat: format,
			SigningSecret: hmacVal,
		})
		if err != nil {
			t.Fatalf("create %s rule: %v", format, err)
		}
		deliv, err := eng.SendTest(ctx, "ws_demo_a", rule.RuleID)
		if err != nil || deliv.Status != sqlite.AlertDeliverySent {
			t.Fatalf("SendTest %s: err=%v deliv=%+v", format, err, deliv)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 3 {
		t.Fatalf("expected 3 webhooks, got %d", len(received))
	}

	for i, format := range []string{sqlite.AlertFormatJSON, sqlite.AlertFormatSlack, sqlite.AlertFormatDiscord} {
		w := received[i]
		if w.Headers.Get("X-Ledge-Event") != AlertEventTest {
			t.Fatalf("%s missing X-Ledge-Event: %q", format, w.Headers.Get("X-Ledge-Event"))
		}
		if !strings.HasPrefix(w.Headers.Get("X-Ledge-Delivery"), "ald_") {
			t.Fatalf("%s invalid X-Ledge-Delivery: %q", format, w.Headers.Get("X-Ledge-Delivery"))
		}
		wantSig := ComputeSignature(hmacVal, w.Body)
		if gotSig := w.Headers.Get("X-Ledge-Signature-256"); gotSig != wantSig {
			t.Fatalf("%s signature mismatch: got %q want %q", format, gotSig, wantSig)
		}
		if strings.Contains(string(w.Body), hmacVal) {
			t.Fatalf("%s payload leaked signing secret!", format)
		}
		var parsed map[string]any
		if err := json.Unmarshal(w.Body, &parsed); err != nil {
			t.Fatalf("%s invalid json: %v", format, err)
		}
		switch format {
		case sqlite.AlertFormatJSON:
			if parsed["event"] != AlertEventTest || parsed["workspace_id"] != "ws_demo_a" {
				t.Fatalf("unexpected json payload: %s", string(w.Body))
			}
		case sqlite.AlertFormatSlack:
			if _, ok := parsed["text"]; !ok {
				t.Fatalf("slack payload missing text: %s", string(w.Body))
			}
			if _, ok := parsed["blocks"]; !ok {
				t.Fatalf("slack payload missing blocks: %s", string(w.Body))
			}
		case sqlite.AlertFormatDiscord:
			if _, ok := parsed["content"]; !ok {
				t.Fatalf("discord payload missing content: %s", string(w.Body))
			}
			if _, ok := parsed["embeds"]; !ok {
				t.Fatalf("discord payload missing embeds: %s", string(w.Body))
			}
		}
	}
}

func TestErrorNewRegressionIgnoredAndCooldown(t *testing.T) {
	store := openEngineTestStore(t)
	ctx := context.Background()

	var clockMu sync.Mutex
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	})
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var mu sync.Mutex
	var got []capturedWebhook
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, capturedWebhook{Headers: r.Header.Clone(), Body: body})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	eng := NewEngine(store, Config{
		AllowLoopbackHTTP: true,
		EvalInterval:      time.Hour,
		RetryBaseDelay:    5 * time.Millisecond,
	})
	defer eng.Close()

	if _, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:            "on_new_err",
		Kind:            sqlite.AlertKindErrorNew,
		Enabled:         true,
		SourceID:        "src_demo_api",
		MinSeverity:     17,
		CooldownSeconds: 120,
		WebhookURL:      srv.URL + "/new",
		WebhookFormat:   sqlite.AlertFormatJSON,
	}); err != nil {
		t.Fatal(err)
	}
	regRule, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:            "on_regression",
		Kind:            sqlite.AlertKindErrorRegression,
		Enabled:         true,
		SourceID:        "src_demo_api",
		MinSeverity:     17,
		CooldownSeconds: 120,
		WebhookURL:      srv.URL + "/reg",
		WebhookFormat:   sqlite.AlertFormatJSON,
	})
	if err != nil {
		t.Fatal(err)
	}

	commitErr := func(batchID, eventID, msg string) {
		t.Helper()
		clockMu.Lock()
		ts := now
		clockMu.Unlock()
		raw, _ := json.Marshal(model.Batch{
			Version: model.NativeVersion,
			BatchID: batchID,
			Events: []model.Event{{
				EventID:        eventID,
				EventTime:      ts.Format(time.RFC3339Nano),
				SeverityNumber: 17,
				SeverityText:   "ERROR",
				Message:        msg,
				Attributes:     json.RawMessage(`{"exception":{"type":"DBError"}}`),
			}},
		})
		b, err := model.ValidateNative(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}, b, len(raw)); err != nil {
			t.Fatal(err)
		}
	}

	countGot := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(got)
	}

	// 1. First error fires error_new.
	commitErr("60000000-0000-4000-8000-000000000001", "60000000-0000-4000-8000-000000000011", "connection refused")
	waitForCount(t, 3*time.Second, countGot, 1)

	issues, err := store.ListErrorIssues(ctx, "ws_demo_a", sqlite.ErrorIssueFilter{Status: sqlite.ErrorStatusOpen})
	if err != nil || len(issues) != 1 {
		t.Fatalf("expected 1 issue, got %v len=%d", err, len(issues))
	}
	issueID := issues[0].IssueID

	// 2. Mark ignored and recur -> must NOT fire.
	if _, err := store.UpdateErrorIssueStatus(ctx, "ws_demo_a", issueID, sqlite.ErrorStatusIgnored); err != nil {
		t.Fatal(err)
	}
	advance(5 * time.Second)
	commitErr("60000000-0000-4000-8000-000000000002", "60000000-0000-4000-8000-000000000012", "connection refused")
	time.Sleep(100 * time.Millisecond)
	if countGot() != 1 {
		t.Fatalf("ignored error should not trigger webhook, got count=%d", countGot())
	}

	// 3. Mark resolved and recur -> triggers error_regression (count becomes 2).
	if _, err := store.UpdateErrorIssueStatus(ctx, "ws_demo_a", issueID, sqlite.ErrorStatusResolved); err != nil {
		t.Fatal(err)
	}
	advance(5 * time.Second)
	commitErr("60000000-0000-4000-8000-000000000003", "60000000-0000-4000-8000-000000000013", "connection refused")
	waitForCount(t, 3*time.Second, countGot, 2)

	// 4. Mark resolved again and recur within 120s cooldown -> suppressed (skipped_cooldown).
	if _, err := store.UpdateErrorIssueStatus(ctx, "ws_demo_a", issueID, sqlite.ErrorStatusResolved); err != nil {
		t.Fatal(err)
	}
	advance(30 * time.Second)
	commitErr("60000000-0000-4000-8000-000000000004", "60000000-0000-4000-8000-000000000014", "connection refused")

	// Wait until skipped_cooldown delivery is persisted for regRule.
	waitForCount(t, 3*time.Second, func() int {
		ds, err := store.ListAlertDeliveries(ctx, "ws_demo_a", regRule.RuleID, 10)
		if err != nil {
			return 0
		}
		return len(ds)
	}, 2)
	if countGot() != 2 {
		t.Fatalf("cooldown should suppress HTTP delivery, got count=%d", countGot())
	}
	ds, _ := store.ListAlertDeliveries(ctx, "ws_demo_a", regRule.RuleID, 10)
	if ds[0].Status != sqlite.AlertDeliverySkippedCooldown {
		t.Fatalf("expected skipped_cooldown status, got %+v", ds[0])
	}

	// 5. Advance past 120s cooldown -> resolve -> recur -> fires again (count becomes 3).
	if _, err := store.UpdateErrorIssueStatus(ctx, "ws_demo_a", issueID, sqlite.ErrorStatusResolved); err != nil {
		t.Fatal(err)
	}
	advance(130 * time.Second)
	commitErr("60000000-0000-4000-8000-000000000005", "60000000-0000-4000-8000-000000000015", "connection refused")
	waitForCount(t, 3*time.Second, countGot, 3)

	stats := eng.WorkspaceStats("ws_demo_a")
	if stats.AlertsSent != 3 || stats.AlertsFailed != 0 || stats.AlertsDropped != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestSavedViewThresholdAndAbsenceEvaluator(t *testing.T) {
	store := openEngineTestStore(t)
	ctx := context.Background()

	var clockMu sync.Mutex
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	})
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var mu sync.Mutex
	var events []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		events = append(events, r.Header.Get("X-Ledge-Event"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Create saved views in ws_demo_a.
	if err := store.SaveView(ctx, "ws_demo_a", sqlite.SavedView{
		Name:        "api_warns",
		Preset:      "15m",
		MinSeverity: 13,
		Sources:     []string{"src_demo_api"},
		Terms:       []string{"slow"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveView(ctx, "ws_demo_a", sqlite.SavedView{
		Name:        "heartbeat_ok",
		Preset:      "5m",
		MinSeverity: 9,
		Sources:     []string{"src_demo_api"},
		Terms:       []string{"heartbeat"},
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:            "thresh_rule",
		Kind:            sqlite.AlertKindSavedViewThreshold,
		Enabled:         true,
		ViewName:        "api_warns",
		Threshold:       2,
		WindowMinutes:   5,
		CooldownSeconds: 300,
		WebhookURL:      srv.URL + "/thresh",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:            "absence_rule",
		Kind:            sqlite.AlertKindSavedViewAbsence,
		Enabled:         true,
		ViewName:        "heartbeat_ok",
		WindowMinutes:   5,
		CooldownSeconds: 300,
		WebhookURL:      srv.URL + "/absence",
	}); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(store, Config{
		AllowLoopbackHTTP: true,
		EvalInterval:      time.Hour,
		RetryBaseDelay:    5 * time.Millisecond,
	})
	defer eng.Close()

	// Pass 1: 0 events -> absence_rule fires, thresh_rule does NOT.
	eng.EvaluateSavedViewsOnce(ctx)
	mu.Lock()
	if len(events) != 1 || events[0] != sqlite.AlertKindSavedViewAbsence {
		t.Fatalf("pass 1 expected [saved_view_absence], got %+v", events)
	}
	mu.Unlock()

	// Ingest 1 matching slow warning + 1 heartbeat -> neither should fire now.
	ingest := func(batchID, evID string, sev int, sevTxt, msg string) {
		clockMu.Lock()
		ts := now
		clockMu.Unlock()
		raw, _ := json.Marshal(model.Batch{
			Version: model.NativeVersion,
			BatchID: batchID,
			Events: []model.Event{{
				EventID:        evID,
				EventTime:      ts.Format(time.RFC3339Nano),
				SeverityNumber: sev,
				SeverityText:   sevTxt,
				Message:        msg,
				Attributes:     json.RawMessage(`{}`),
			}},
		})
		b, err := model.ValidateNative(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}, b, len(raw)); err != nil {
			t.Fatal(err)
		}
	}
	ingest("70000000-0000-4000-8000-000000000001", "70000000-0000-4000-8000-000000000011", 13, "WARN", "slow query 1")
	ingest("70000000-0000-4000-8000-000000000002", "70000000-0000-4000-8000-000000000012", 9, "INFO", "heartbeat ok")

	advance(10 * time.Second)
	eng.EvaluateSavedViewsOnce(ctx)
	mu.Lock()
	if len(events) != 1 {
		t.Fatalf("pass 2 expected still 1 total event (below threshold & heartbeat present), got %+v", events)
	}
	mu.Unlock()

	// Ingest 2nd slow warning -> threshold (2) reached -> saved_view_threshold fires!
	ingest("70000000-0000-4000-8000-000000000003", "70000000-0000-4000-8000-000000000013", 13, "WARN", "slow query 2")
	advance(10 * time.Second)
	eng.EvaluateSavedViewsOnce(ctx)
	mu.Lock()
	if len(events) != 2 || events[1] != sqlite.AlertKindSavedViewThreshold {
		t.Fatalf("pass 3 expected saved_view_threshold, got %+v", events)
	}
	mu.Unlock()

	// Pass 4 within cooldown -> suppressed.
	advance(10 * time.Second)
	eng.EvaluateSavedViewsOnce(ctx)
	mu.Lock()
	if len(events) != 2 {
		t.Fatalf("pass 4 expected cooldown suppression, got %+v", events)
	}
	mu.Unlock()
}

func TestQueueOverflowDropsNewestAndCounts(t *testing.T) {
	// Construct Engine without starting worker so queue fills deterministically.
	e := &Engine{
		queue:  make(chan sqlite.ErrorTransition, QueueCapacity),
		stopCh: make(chan struct{}),
		wsMap:  make(map[string]*wsCounters),
	}

	batch := make([]sqlite.ErrorTransition, QueueCapacity+15)
	for i := range batch {
		batch[i] = sqlite.ErrorTransition{
			Kind:        sqlite.AlertKindErrorNew,
			WorkspaceID: "ws_demo_a",
			SourceID:    "src_demo_api",
			IssueID:     "err_0123456789abcdef",
		}
	}
	e.EnqueueErrorTransitions(batch)

	if len(e.queue) != QueueCapacity {
		t.Fatalf("queue len: got %d want %d", len(e.queue), QueueCapacity)
	}
	stats := e.WorkspaceStats("ws_demo_a")
	if stats.AlertsDropped != 15 {
		t.Fatalf("expected 15 dropped, got %d", stats.AlertsDropped)
	}
	total := e.Stats()
	if total.AlertsDropped != 15 {
		t.Fatalf("expected total 15 dropped, got %d", total.AlertsDropped)
	}
}

func TestValidateWebhookURLErrorSentinels(t *testing.T) {
	if _, err := ValidateWebhookURL("not-a-url", false); !errors.Is(err, ErrInvalidWebhookURL) {
		t.Fatalf("expected ErrInvalidWebhookURL, got %v", err)
	}
	if _, err := ValidateWebhookURL("https://10.0.0.1/x", false); !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("expected ErrBlockedDestination, got %v", err)
	}
}

func TestBackgroundSavedViewTickerAndGracefulClose(t *testing.T) {
	store := openEngineTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if err := store.SaveView(ctx, "ws_demo_a", sqlite.SavedView{
		Name:        "bg_absence",
		Preset:      "5m",
		MinSeverity: 9,
		Sources:     []string{"src_demo_api"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:            "bg_ticker_rule",
		Kind:            sqlite.AlertKindSavedViewAbsence,
		Enabled:         true,
		ViewName:        "bg_absence",
		WindowMinutes:   5,
		CooldownSeconds: 300,
		WebhookURL:      srv.URL + "/bg",
	}); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(store, Config{
		AllowLoopbackHTTP: true,
		EvalInterval:      40 * time.Millisecond,
		RetryBaseDelay:    5 * time.Millisecond,
	})
	waitForCount(t, 2*time.Second, func() int { return int(hits.Load()) }, 1)
	eng.Close()
	// Calling Close twice must be idempotent.
	eng.Close()
}

func TestCloseCancelsInFlightDeliveryPromptly(t *testing.T) {
	store := openEngineTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	inHandler := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-inHandler:
		default:
			close(inHandler)
		}
		select {
		case <-r.Context().Done():
		case <-release:
		case <-time.After(10 * time.Second):
		}
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	if _, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:       "slow_hook_rule",
		Kind:       sqlite.AlertKindErrorNew,
		Enabled:    true,
		WebhookURL: srv.URL + "/hang",
	}); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(store, Config{
		AllowLoopbackHTTP: true,
		EvalInterval:      time.Hour,
		RetryBaseDelay:    5 * time.Millisecond,
	})

	eng.EnqueueErrorTransitions([]sqlite.ErrorTransition{{
		Kind:        sqlite.AlertKindErrorNew,
		WorkspaceID: "ws_demo_a",
		SourceID:    "src_demo_api",
		IssueID:     "err_0123456789abcdef",
		Severity:    17,
		Title:       "slow test",
	}})

	select {
	case <-inHandler:
	case <-time.After(3 * time.Second):
		t.Fatal("webhook handler was not called")
	}

	start := time.Now()
	eng.Close()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Engine.Close() blocked too long on in-flight delivery: %s", elapsed)
	}
}

func TestSendTestTimeoutRecordsFailedAuditRow(t *testing.T) {
	store := openEngineTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	var attempts atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		case <-time.After(10 * time.Second):
		}
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	rule, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:       "timeout_test_rule",
		Kind:       sqlite.AlertKindErrorNew,
		Enabled:    true,
		WebhookURL: srv.URL + "/slow",
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(store, Config{
		AllowLoopbackHTTP: true,
		EvalInterval:      time.Hour,
		TestTimeout:       150 * time.Millisecond,
	})
	defer eng.Close()

	// Use an expiring caller ctx matching the timeout to verify persistence uses
	// a fresh bounded context and does NOT drop the failed delivery audit row.
	callCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()

	deliv, err := eng.SendTest(callCtx, "ws_demo_a", rule.RuleID)
	if err != nil {
		t.Fatalf("SendTest returned error instead of failed delivery record: %v", err)
	}
	if deliv.Status != sqlite.AlertDeliveryFailed || deliv.ErrorSummary != "request timeout" {
		t.Fatalf("expected failed request timeout delivery, got %+v", deliv)
	}
	if attempts.Load() != 1 {
		t.Fatalf("SendTest should perform a single attempt (no retries), got %d", attempts.Load())
	}

	ds, err := store.ListAlertDeliveries(ctx, "ws_demo_a", rule.RuleID, 10)
	if err != nil || len(ds) != 1 || ds[0].Status != sqlite.AlertDeliveryFailed {
		t.Fatalf("expected persisted failed delivery row, err=%v ds=%+v", err, ds)
	}
	updatedRule, err := store.GetAlertRule(ctx, "ws_demo_a", rule.RuleID)
	if err != nil || updatedRule.LastStatus != sqlite.AlertDeliveryFailed || updatedRule.LastError != "request timeout" {
		t.Fatalf("expected updated rule last_status/last_error, err=%v rule=%+v", err, updatedRule)
	}
}

func TestCooldownPersistsAcrossRestartAndDoesNotFloodOrClobberStatus(t *testing.T) {
	store := openEngineTestStore(t)
	ctx := context.Background()

	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if err := store.SaveView(ctx, "ws_demo_a", sqlite.SavedView{
		Name:        "cooldown_absence",
		Preset:      "5m",
		MinSeverity: 9,
		Sources:     []string{"src_demo_api"},
	}); err != nil {
		t.Fatal(err)
	}
	rule, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:            "sv_cooldown_rule",
		Kind:            sqlite.AlertKindSavedViewAbsence,
		Enabled:         true,
		ViewName:        "cooldown_absence",
		WindowMinutes:   5,
		CooldownSeconds: 300,
		WebhookURL:      srv.URL + "/sv",
	})
	if err != nil {
		t.Fatal(err)
	}
	otherRule, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:       "noise_rule",
		Kind:       sqlite.AlertKindErrorNew,
		Enabled:    true,
		WebhookURL: srv.URL + "/noise",
	})
	if err != nil {
		t.Fatal(err)
	}

	eng1 := NewEngine(store, Config{AllowLoopbackHTTP: true, EvalInterval: time.Hour})
	// Pass 1 fires once; subsequent 15 passes inside cooldown must neither re-fire
	// nor flood alert_deliveries nor overwrite last_status="sent".
	for i := 0; i < 16; i++ {
		eng1.EvaluateSavedViewsOnce(ctx)
		now = now.Add(5 * time.Second)
	}
	eng1.Close()

	if hits.Load() != 1 {
		t.Fatalf("expected 1 webhook hit during cooldown, got %d", hits.Load())
	}
	ds, err := store.ListAlertDeliveries(ctx, "ws_demo_a", rule.RuleID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 2 {
		t.Fatalf("expected exactly 2 deliveries (1 sent + 1 skipped_cooldown), got %d", len(ds))
	}
	gotRule, err := store.GetAlertRule(ctx, "ws_demo_a", rule.RuleID)
	if err != nil || gotRule.LastStatus != sqlite.AlertDeliverySent {
		t.Fatalf("skipped_cooldown must not overwrite last_status='sent': err=%v status=%q", err, gotRule.LastStatus)
	}

	// Evict all of rule's alert_deliveries rows by inserting 505 deliveries for otherRule.
	for i := 0; i < 505; i++ {
		if _, err := store.RecordAlertDelivery(ctx, sqlite.AlertDelivery{
			WorkspaceID: "ws_demo_a",
			RuleID:      otherRule.RuleID,
			EventKind:   sqlite.AlertKindErrorNew,
			DedupKey:    "other",
			Status:      sqlite.AlertDeliverySent,
			HTTPStatus:  200,
		}); err != nil {
			t.Fatal(err)
		}
	}
	dsAfterEvict, _ := store.ListAlertDeliveries(ctx, "ws_demo_a", rule.RuleID, 10)
	if len(dsAfterEvict) != 0 {
		t.Fatalf("expected rule's delivery history evicted by 500-row cap, got %d", len(dsAfterEvict))
	}

	// Simulate restart with a brand-new Engine: cooldown MUST still be enforced
	// via alert_cooldowns even though the original 'sent' delivery row was evicted!
	eng2 := NewEngine(store, Config{AllowLoopbackHTTP: true, EvalInterval: time.Hour})
	defer eng2.Close()
	eng2.EvaluateSavedViewsOnce(ctx)
	if hits.Load() != 1 {
		t.Fatalf("cooldown failed across restart after delivery eviction: got %d hits", hits.Load())
	}
}

func TestSavedViewAlertHonorsExcludeTermsAndExactSeverities(t *testing.T) {
	store := openEngineTestStore(t)
	ctx := context.Background()

	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Saved view matches ONLY WARN band (13..16), excludes "healthcheck", and requires http.status >= 400.
	if err := store.SaveView(ctx, "ws_demo_a", sqlite.SavedView{
		Name:         "warn_non_health",
		Preset:       "5m",
		MinSeverity:  1,
		Severities:   []int{13},
		Sources:      []string{"src_demo_api"},
		Terms:        []string{"payment"},
		ExcludeTerms: []string{"healthcheck"},
		Predicates: []model.Predicate{
			{Path: []string{"http", "status"}, Op: "gte", Type: "integer", Value: json.RawMessage(`400`)},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateAlertRule(ctx, "ws_demo_a", sqlite.CreateAlertRuleInput{
		Name:            "warn_threshold",
		Kind:            sqlite.AlertKindSavedViewThreshold,
		Enabled:         true,
		ViewName:        "warn_non_health",
		Threshold:       1,
		WindowMinutes:   5,
		CooldownSeconds: 300,
		WebhookURL:      srv.URL + "/warn",
	}); err != nil {
		t.Fatal(err)
	}

	ingest := func(batchID, eventID string, sev int, sevText, msg, attrs string) {
		t.Helper()
		raw, err := json.Marshal(model.Batch{
			Version: model.NativeVersion,
			BatchID: batchID,
			Events: []model.Event{{
				EventID:        eventID,
				EventTime:      now.Format(time.RFC3339Nano),
				SeverityNumber: sev,
				SeverityText:   sevText,
				Message:        msg,
				Attributes:     json.RawMessage(attrs),
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		b, err := model.ValidateNative(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}, b, len(raw)); err != nil {
			t.Fatal(err)
		}
	}

	eng := NewEngine(store, Config{AllowLoopbackHTTP: true, EvalInterval: time.Hour})
	defer eng.Close()

	// ERROR (17) is outside exact WARN band (13..16), and WARN with "healthcheck" is excluded.
	ingest("80000000-0000-4000-8000-000000000001", "80000000-0000-4000-8000-000000000011", 17, "ERROR", "payment timeout", `{"http":{"status":503}}`)
	ingest("80000000-0000-4000-8000-000000000002", "80000000-0000-4000-8000-000000000012", 13, "WARN", "payment healthcheck slow", `{"http":{"status":429}}`)
	now = now.Add(5 * time.Second)
	eng.EvaluateSavedViewsOnce(ctx)
	if hits.Load() != 0 {
		t.Fatalf("alert must not fire for out-of-band ERROR or excluded healthcheck WARN, got %d hits", hits.Load())
	}

	// Matching WARN event without "healthcheck" and status >= 400 fires the alert.
	ingest("80000000-0000-4000-8000-000000000003", "80000000-0000-4000-8000-000000000013", 13, "WARN", "payment upstream slow", `{"http":{"status":429}}`)
	now = now.Add(5 * time.Second)
	eng.EvaluateSavedViewsOnce(ctx)
	if hits.Load() != 1 {
		t.Fatalf("expected 1 webhook hit for matching WARN event, got %d", hits.Load())
	}
}

func TestMaskWebhookURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://hooks.example.com/services/T000/B000/bearer-token", "https://hooks.example.com/***"},
		{"https://hooks.example.com:8443/api/webhooks/123/abc?wait=true", "https://hooks.example.com:8443/***"},
		{"http://127.0.0.1:9000/hook/path", "http://127.0.0.1:9000/***"},
		{"https://hooks.example.com", "https://hooks.example.com"},
		{"https://hooks.example.com/", "https://hooks.example.com"},
	}
	for _, tc := range cases {
		if got := MaskWebhookURL(tc.in); got != tc.want {
			t.Fatalf("MaskWebhookURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
