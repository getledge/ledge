package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

const (
	httpTraceA = "4bf92f3577b34da6a3ce929d0e0e4736"
	httpTraceB = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	httpSpanA1 = "00f067aa0ba902b7"
	httpSpanA2 = "1122334455667788"
	httpSpanB1 = "99aabbccddeeff00"
)

func oneEventWithTrace(t *testing.T, n int, when time.Time, sev int, sevText, message, traceID, spanID string) model.Batch {
	t.Helper()
	ev := model.Event{
		EventID:        fmt.Sprintf("%08x-0000-4000-8000-%012d", n+300, n),
		EventTime:      when.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
		SeverityNumber: sev,
		SeverityText:   sevText,
		Message:        message,
		Attributes:     json.RawMessage(`{"step":"demo"}`),
	}
	if traceID != "" {
		ev.TraceID = &traceID
	}
	if spanID != "" {
		ev.SpanID = &spanID
	}
	b := model.Batch{
		Version: model.NativeVersion,
		BatchID: fmt.Sprintf("%08x-0000-4000-8000-%012d", n, n),
		Events:  []model.Event{ev},
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	out, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	return out
}

func extractFormByButtonID(t *testing.T, htmlBody, buttonID string) url.Values {
	t.Helper()
	idx := strings.Index(htmlBody, `id="`+buttonID+`"`)
	if idx < 0 {
		t.Fatalf("button %q not found in HTML:\n%s", buttonID, htmlBody)
	}
	start := strings.LastIndex(htmlBody[:idx], "<form")
	end := strings.Index(htmlBody[idx:], "</form>")
	if start < 0 || end < 0 {
		t.Fatalf("enclosing form for %q not found", buttonID)
	}
	frag := htmlBody[start : idx+end]
	vals := url.Values{}
	re := regexp.MustCompile(`<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"`)
	for _, m := range re.FindAllStringSubmatch(frag, -1) {
		vals.Add(m[1], m[2])
	}
	return vals
}

func TestDetailTraceFilterAndSavedView(t *testing.T) {
	store, ts, readTok, writeTok, _ := newTestApp(t)
	origin := "http://" + ts.Listener.Addr().String()
	now := time.Date(2026, 6, 15, 12, 0, 30, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}

	// Seed trace A native ERROR event, trace A OTLP INFO event (via HTTP /v1/logs),
	// trace B event, untraced event, and cross-workspace trace A event.
	b1 := oneEventWithTrace(t, 1, now.Add(-2*time.Minute), 17, "ERROR", "synthetic checkout error traceA", httpTraceA, httpSpanA1)
	if _, err := store.CommitNative(context.Background(), scopeA, b1, 256); err != nil {
		t.Fatal(err)
	}

	tb, _ := hex.DecodeString(httpTraceA)
	sb, _ := hex.DecodeString(httpSpanA2)
	otlpPayload, err := proto.Marshal(&collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			ScopeLogs: []*logspb.ScopeLogs{{
				LogRecords: []*logspb.LogRecord{{
					TimeUnixNano:   uint64(now.Add(-time.Minute).UnixNano()),
					SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
					Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "synthetic otlp sibling traceA"}},
					TraceId:        tb,
					SpanId:         sb,
				}},
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	otlpReq, _ := http.NewRequest(http.MethodPost, origin+"/v1/logs", bytes.NewReader(otlpPayload))
	otlpReq.Header.Set("Authorization", "Bearer "+writeTok)
	otlpReq.Header.Set("Content-Type", "application/x-protobuf")
	otlpResp, err := ts.Client().Do(otlpReq)
	if err != nil {
		t.Fatal(err)
	}
	otlpResp.Body.Close()
	if otlpResp.StatusCode != http.StatusOK {
		t.Fatalf("otlp ingest status %d", otlpResp.StatusCode)
	}

	b3 := oneEventWithTrace(t, 3, now.Add(-30*time.Second), 17, "ERROR", "synthetic unrelated traceB", httpTraceB, httpSpanB1)
	if _, err := store.CommitNative(context.Background(), scopeA, b3, 256); err != nil {
		t.Fatal(err)
	}
	b4 := oneEventWithTrace(t, 4, now.Add(-20*time.Second), 9, "INFO", "synthetic untraced log", "", "")
	if _, err := store.CommitNative(context.Background(), scopeA, b4, 256); err != nil {
		t.Fatal(err)
	}
	bCross := oneEventWithTrace(t, 5, now.Add(-10*time.Second), 9, "INFO", "synthetic ws_demo_b traceA private", httpTraceA, httpSpanA1)
	if _, err := store.CommitNative(context.Background(), scopeB, bCross, 256); err != nil {
		t.Fatal(err)
	}

	client, csrf := login(t, ts, readTok)

	// 1. Open detail for the traced native event (ingest_id=1) — verify Trace ID, Span ID, and "Filter by trace" button.
	baseQ := model.Query{
		Sources:     []string{"src_demo_api"},
		From:        now.Add(-15 * time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(time.Second).Format(time.RFC3339Nano),
		MinSeverity: 17,
		Terms:       []string{"checkout"},
		Limit:       200,
	}
	dvals := resultForm(csrf, baseQ)
	dvals.Set("id", "1")
	code, _, detBody := postForm(t, client, origin, "/investigate/detail", dvals, true)
	if code != http.StatusOK {
		t.Fatalf("detail status %d: %s", code, detBody)
	}
	detHTML := string(detBody)
	for _, want := range []string{"Trace ID", httpTraceA, "Span ID", httpSpanA1, `id="btn-filter-trace"`, "Filter by trace"} {
		if !strings.Contains(detHTML, want) {
			t.Fatalf("detail missing %q in:\n%s", want, detHTML)
		}
	}

	// Verify untraced event detail (ingest_id=4) omits Trace ID, Span ID, and Filter by trace.
	uvals := resultForm(csrf, baseQ)
	uvals.Set("id", "4")
	code, _, uBody := postForm(t, client, origin, "/investigate/detail", uvals, true)
	if code != http.StatusOK {
		t.Fatalf("untraced detail %d", code)
	}
	if strings.Contains(string(uBody), "btn-filter-trace") || strings.Contains(string(uBody), "<dt>Trace ID</dt>") {
		t.Fatalf("untraced detail rendered trace controls:\n%s", uBody)
	}

	// 2. Submit the exact form rendered for "Filter by trace" (both htmx and no-JS).
	filterForm := extractFormByButtonID(t, detHTML, "btn-filter-trace")
	if filterForm.Get("trace_id") != httpTraceA {
		t.Fatalf("filter form trace_id=%q want %q", filterForm.Get("trace_id"), httpTraceA)
	}
	for _, hx := range []bool{true, false} {
		code, _, resBody := postForm(t, client, origin, "/investigate/search", filterForm, hx)
		if code != http.StatusOK {
			t.Fatalf("filter-by-trace hx=%v status=%d body=%s", hx, code, resBody)
		}
		resText := string(resBody)
		if !strings.Contains(resText, "synthetic checkout error traceA") || !strings.Contains(resText, "synthetic otlp sibling traceA") {
			t.Fatalf("hx=%v missing trace A rows:\n%s", hx, resText)
		}
		if strings.Contains(resText, "synthetic unrelated traceB") || strings.Contains(resText, "synthetic untraced log") || strings.Contains(resText, "ws_demo_b") {
			t.Fatalf("hx=%v leaked non-matching or cross-workspace rows:\n%s", hx, resText)
		}
		if !strings.Contains(resText, `id="f-trace-id"`) || !strings.Contains(resText, `value="`+httpTraceA+`"`) {
			t.Fatalf("hx=%v did not preserve trace_id in #f-trace-id:\n%s", hx, resText)
		}
	}

	// Clicking detail while ALREADY filtered by trace A and submitting Filter by trace again must not send duplicate trace_id.
	filteredQ := baseQ
	filteredQ.MinSeverity = 1
	filteredQ.Terms = nil
	filteredQ.TraceID = httpTraceA
	dvals2 := resultForm(csrf, filteredQ)
	dvals2.Set("id", "2") // OTLP row
	code, _, detBody2 := postForm(t, client, origin, "/investigate/detail", dvals2, true)
	if code != http.StatusOK || !strings.Contains(string(detBody2), httpSpanA2) {
		t.Fatalf("otlp detail %d: %s", code, detBody2)
	}
	filterForm2 := extractFormByButtonID(t, string(detBody2), "btn-filter-trace")
	if len(filterForm2["trace_id"]) != 1 {
		t.Fatalf("expected single trace_id input, got %v", filterForm2["trace_id"])
	}
	code, _, _ = postForm(t, client, origin, "/investigate/search", filterForm2, true)
	if code != http.StatusOK {
		t.Fatalf("re-filter by trace status %d", code)
	}

	// 3. Invalid trace_id rejected with 400 on /investigate/search.
	for _, bad := range []string{"not-hex", "00000000000000000000000000000000", " " + httpTraceA, strings.Repeat("a", 129), httpTraceA + "\n"} {
		badVals := resultForm(csrf, baseQ)
		badVals.Set("trace_id", bad)
		code, hdr, _ := postForm(t, client, origin, "/investigate/search", badVals, true)
		if code != http.StatusBadRequest || hdr.Get("X-Notice") != "invalid_query" {
			t.Fatalf("bad trace_id %q: status=%d notice=%q", bad, code, hdr.Get("X-Notice"))
		}
	}

	// 4. Saved views persist and restore trace_id.
	saveVals := url.Values{}
	saveVals.Set("csrf", csrf)
	saveVals.Set("preset", "15m")
	saveVals.Set("severity", "1")
	saveVals.Set("source", "src_demo_api")
	saveVals.Set("trace_id", httpTraceA)
	saveVals.Set("view", "trace_a_view")
	saveVals.Set("intent", "save_view")
	saveVals.Set("generation", "1")
	saveVals.Set("sequence", "1")
	code, _, body := postForm(t, client, origin, "/investigate/search", saveVals, false)
	if code != http.StatusOK || !strings.Contains(string(body), "View saved") {
		t.Fatalf("save view %d %s", code, body)
	}

	openVals := url.Values{}
	openVals.Set("csrf", csrf)
	openVals.Set("view", "trace_a_view")
	openVals.Set("intent", "open_view")
	openVals.Set("generation", "1")
	openVals.Set("sequence", "1")
	code, _, body = postForm(t, client, origin, "/investigate/search", openVals, false)
	text := string(body)
	if code != http.StatusOK {
		t.Fatalf("open view %d %s", code, text)
	}
	if !strings.Contains(text, `value="`+httpTraceA+`"`) {
		t.Fatalf("opened view lost trace_id input value")
	}
	if !strings.Contains(text, "synthetic checkout error traceA") || !strings.Contains(text, "synthetic otlp sibling traceA") {
		t.Fatalf("opened view missing trace A events")
	}
	if strings.Contains(text, "synthetic unrelated traceB") || strings.Contains(text, "synthetic untraced log") {
		t.Fatalf("opened view did not filter by saved trace_id")
	}
}

func TestLivePollTraceIDFilter(t *testing.T) {
	store, ts, readTok, _, _ := newTestApp(t)
	origin := "http://" + ts.Listener.Addr().String()
	now := time.Date(2026, 6, 15, 12, 0, 30, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}

	if _, err := store.CommitNative(context.Background(), scopeA, oneEventWithTrace(t, 50, now, 9, "INFO", "live traceA hit", httpTraceA, httpSpanA1), 128); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitNative(context.Background(), scopeA, oneEventWithTrace(t, 51, now, 9, "INFO", "live traceB skip", httpTraceB, httpSpanB1), 128); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitNative(context.Background(), scopeB, oneEventWithTrace(t, 52, now, 9, "INFO", "live wsB traceA private", httpTraceA, httpSpanA1), 128); err != nil {
		t.Fatal(err)
	}

	client, csrf := login(t, ts, readTok)

	vals := liveVals(csrf, "livetrace01", "poll", "0", "0")
	vals.Set("trace_id", httpTraceA)
	code, _, body := postForm(t, client, origin, "/investigate/live", vals, true)
	if code != http.StatusOK {
		t.Fatalf("live trace poll %d %s", code, body)
	}
	text := string(body)
	if !strings.Contains(text, "live traceA hit") {
		t.Fatalf("live poll missing matching trace event:\n%s", text)
	}
	if strings.Contains(text, "live traceB skip") || strings.Contains(text, "live wsB traceA private") {
		t.Fatalf("live poll leaked non-matching or cross-workspace event:\n%s", text)
	}

	// Invalid trace_id rejected with 400 on /investigate/live.
	bad := liveVals(csrf, "livetrace02", "poll", "0", "0")
	bad.Set("trace_id", "bad-trace-id")
	code, _, _ = postForm(t, client, origin, "/investigate/live", bad, true)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid live trace_id status %d want 400", code)
	}
}
