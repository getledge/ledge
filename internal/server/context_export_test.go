package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

func commitServerNativeBatch(t *testing.T, store *sqlite.Store, scope model.Scope, batchNum int, events []model.Event) {
	t.Helper()
	b := model.Batch{
		Version: model.NativeVersion,
		BatchID: fmt.Sprintf("9%07x-0000-4000-8000-%012x", batchNum, 1),
		Events:  events,
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	valid, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatalf("validate batch: %v", err)
	}
	if _, err := store.CommitNative(context.Background(), scope, valid, len(raw)); err != nil {
		t.Fatalf("commit batch: %v", err)
	}
}

func TestInvestigateContextHTMLAndHTMX(t *testing.T) {
	store, ts, readTok, _, _ := newTestApp(t)
	origin := "http://" + ts.Listener.Addr().String()
	base := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return base.Add(5 * time.Minute) })

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}

	evs := []model.Event{
		{
			EventID:        "a0000000-0000-4000-8000-000000000001",
			EventTime:      base.Add(1 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 9, SeverityText: "INFO",
			Message:    "before-one <script>alert('before')</script>",
			Attributes: json.RawMessage(`{"pos":"before1"}`),
		},
		{
			EventID:        "a0000000-0000-4000-8000-000000000002",
			EventTime:      base.Add(2 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 17, SeverityText: "ERROR",
			Message:    "anchor-event <b>bold</b>",
			Attributes: json.RawMessage(`{"pos":"anchor"}`),
		},
		{
			EventID:        "a0000000-0000-4000-8000-000000000003",
			EventTime:      base.Add(3 * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 13, SeverityText: "WARN",
			Message:    "after-one <img src=x onerror=alert(1)>",
			Attributes: json.RawMessage(`{"pos":"after1"}`),
		},
	}
	commitServerNativeBatch(t, store, scopeA, 1, evs)
	commitServerNativeBatch(t, store, scopeB, 2, []model.Event{{
		EventID:        "b0000000-0000-4000-8000-000000000001",
		EventTime:      base.Add(2 * time.Second).Format(time.RFC3339Nano),
		SeverityNumber: 17, SeverityText: "ERROR",
		Message:    "other-workspace-event",
		Attributes: json.RawMessage(`{}`),
	}})

	client, csrf := login(t, ts, readTok)

	// Open detail view for anchor (ingest_id=2) and extract the Surrounding logs (±10) form.
	dVals := url.Values{
		"csrf":       {csrf},
		"preset":     {"custom"},
		"source":     {"src_demo_api"},
		"from":       {base.Format(time.RFC3339Nano)},
		"to":         {base.Add(10 * time.Minute).Format(time.RFC3339Nano)},
		"severity":   {"1"},
		"id":         {"2"},
		"generation": {"2"},
		"sequence":   {"2"},
	}
	code, _, detBody := postForm(t, client, origin, "/investigate/detail", dVals, true)
	if code != http.StatusOK {
		t.Fatalf("detail status=%d body=%s", code, detBody)
	}
	detHTML := string(detBody)
	if !strings.Contains(detHTML, `id="btn-surrounding"`) || !strings.Contains(detHTML, `Surrounding logs (±10)`) {
		t.Fatalf("detail missing surrounding button:\n%s", detHTML)
	}
	ctxForm := extractFormByButtonID(t, detHTML, "btn-surrounding")

	// Verify both htmx fragment and no-JS full-page POST work and escape hostile payloads.
	for _, hx := range []bool{true, false} {
		cCode, hdr, cBody := postForm(t, client, origin, "/investigate/context", ctxForm, hx)
		if cCode != http.StatusOK {
			t.Fatalf("context hx=%v status=%d body=%s", hx, cCode, cBody)
		}
		if hx && hdr.Get("X-Fragment-Kind") != "surrounding" {
			t.Fatalf("hx X-Fragment-Kind = %q, want surrounding", hdr.Get("X-Fragment-Kind"))
		}
		html := string(cBody)
		for _, want := range []string{
			`id="surrounding-region"`,
			`class="log-row surrounding-anchor" aria-current="true"`,
			`before-one &lt;script&gt;alert(&#39;before&#39;)&lt;/script&gt;`,
			`anchor-event &lt;b&gt;bold&lt;/b&gt;`,
			`after-one &lt;img src=x onerror=alert(1)&gt;`,
		} {
			if !strings.Contains(html, want) {
				t.Fatalf("context hx=%v missing %q in:\n%s", hx, want, html)
			}
		}
		for _, forbid := range []string{`<script>alert`, `<img src=x onerror=alert`, `other-workspace-event`, ` style="`} {
			if strings.Contains(html, forbid) {
				t.Fatalf("context hx=%v contains forbidden %q", hx, forbid)
			}
		}
		// Verify chronological order: before-one < anchor-event < after-one.
		iBefore := strings.Index(html, "before-one")
		iAnchor := strings.Index(html, "anchor-event")
		iAfter := strings.Index(html, "after-one")
		if !(iBefore < iAnchor && iAnchor < iAfter) {
			t.Fatalf("surrounding order wrong: before=%d anchor=%d after=%d", iBefore, iAnchor, iAfter)
		}
		if !hx && !strings.Contains(html, "Event details") {
			t.Fatalf("no-JS context response missing Event details")
		}
	}

	// Cross-workspace event (ingest_id=4) returns 404.
	crossVals := url.Values{"csrf": {csrf}, "id": {"4"}}
	xCode, _, _ := postForm(t, client, origin, "/investigate/context", crossVals, true)
	if xCode != http.StatusNotFound {
		t.Fatalf("cross-workspace context status=%d, want 404", xCode)
	}

	// Missing/bad CSRF rejected with 403.
	badCSRF := url.Values{"csrf": {"wrong"}, "id": {"2"}}
	bCode, _, _ := postForm(t, client, origin, "/investigate/context", badCSRF, true)
	if bCode != http.StatusForbidden {
		t.Fatalf("bad csrf context status=%d, want 403", bCode)
	}
}

func TestAPIEventContextGETAndPOST(t *testing.T) {
	store, ts, _, writeTok, _ := newTestApp(t)
	ctx := context.Background()
	base := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return base.Add(5 * time.Minute) })

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}

	evs := make([]model.Event, 30)
	for i := range evs {
		evs[i] = model.Event{
			EventID:        fmt.Sprintf("c0000000-0000-4000-8000-%012d", i+1),
			EventTime:      base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 9, SeverityText: "INFO",
			Message:    fmt.Sprintf("ctx-ev-%02d", i),
			Attributes: json.RawMessage(`{}`),
		}
	}
	commitServerNativeBatch(t, store, scopeA, 10, evs)
	commitServerNativeBatch(t, store, scopeB, 11, []model.Event{{
		EventID:        "d0000000-0000-4000-8000-000000000001",
		EventTime:      base.Add(15 * time.Second).Format(time.RFC3339Nano),
		SeverityNumber: 17, SeverityText: "ERROR",
		Message:    "ws-b-only",
		Attributes: json.RawMessage(`{}`),
	}})

	_, roTok, err := store.CreateAPIToken(ctx, "ws_demo_a", "ctx-ro", sqlite.APIScopeRead, "op", 0)
	if err != nil {
		t.Fatalf("create ro token: %v", err)
	}

	doAPI := func(method, path, token, body string) *http.Response {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Write token rejected (401).
	resp := doAPI(http.MethodGet, "/api/v1/events/15/context", writeTok, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("write token GET context = %d, want 401", resp.StatusCode)
	}

	// Query string rejected (400) preserving routes.go no-query-string invariant.
	resp = doAPI(http.MethodGet, "/api/v1/events/15/context?before=5", roTok, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("query string GET context = %d, want 400", resp.StatusCode)
	}

	// GET /api/v1/events/15/context defaults to before=10, after=10.
	resp = doAPI(http.MethodGet, "/api/v1/events/15/context", roTok, "")
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET context status=%d body=%s", resp.StatusCode, bodyBytes)
	}
	var got sqlite.SurroundingResult
	if err := json.Unmarshal(bodyBytes, &got); err != nil {
		t.Fatalf("decode GET context: %v", err)
	}
	if got.Anchor.IngestID != "15" || got.Anchor.Message != "ctx-ev-14" {
		t.Fatalf("unexpected anchor: %+v", got.Anchor)
	}
	if len(got.Before) != 10 || len(got.After) != 10 {
		t.Fatalf("GET default counts = (%d, %d), want (10, 10)", len(got.Before), len(got.After))
	}
	if got.Before[0].Message != "ctx-ev-04" || got.After[9].Message != "ctx-ev-24" {
		t.Fatalf("unexpected GET window: before[0]=%s after[9]=%s", got.Before[0].Message, got.After[9].Message)
	}

	// POST /api/v1/events/15/context with explicit before=0, after=3.
	resp = doAPI(http.MethodPost, "/api/v1/events/15/context", roTok, `{"before":0,"after":3}`)
	bodyBytes, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST context status=%d body=%s", resp.StatusCode, bodyBytes)
	}
	var gotPost sqlite.SurroundingResult
	if err := json.Unmarshal(bodyBytes, &gotPost); err != nil {
		t.Fatalf("decode POST context: %v", err)
	}
	if len(gotPost.Before) != 0 || len(gotPost.After) != 3 {
		t.Fatalf("POST counts = (%d, %d), want (0, 3)", len(gotPost.Before), len(gotPost.After))
	}

	// POST clamps >25 down to 25 (anchor at 15 has 14 before and 15 after; anchor at 26 has 25 before).
	resp = doAPI(http.MethodPost, "/api/v1/events/26/context", roTok, `{"before":99,"after":99}`)
	bodyBytes, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST clamp status=%d body=%s", resp.StatusCode, bodyBytes)
	}
	var gotClamp sqlite.SurroundingResult
	if err := json.Unmarshal(bodyBytes, &gotClamp); err != nil {
		t.Fatalf("decode clamp: %v", err)
	}
	if len(gotClamp.Before) != 25 || len(gotClamp.After) != 4 {
		t.Fatalf("POST clamp counts = (%d, %d), want (25, 4)", len(gotClamp.Before), len(gotClamp.After))
	}

	// Cross-workspace event (ingest_id=31) returns 404.
	resp = doAPI(http.MethodGet, "/api/v1/events/31/context", roTok, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-workspace API context = %d, want 404", resp.StatusCode)
	}
}

func TestBoundedExportJSONLCSVFormulaNeutralizationAndCopyCLI(t *testing.T) {
	store, ts, readTok, _, _ := newTestApp(t)
	origin := "http://" + ts.Listener.Addr().String()
	base := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return base.Add(5 * time.Minute) })

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}

	// Craft formula-injection payloads for CSV neutralization.
	formulaMsgs := []string{
		`=CMD|' /C calc'!A0`,
		`+1+1`,
		`-2+3`,
		`@SUM(1+1)*cmd|' /C calc'!A0`,
		"\t=1+2",
		"\r=2+3",
		`normal safe message`,
	}
	evs := make([]model.Event, 0, len(formulaMsgs))
	for i, msg := range formulaMsgs {
		evs = append(evs, model.Event{
			EventID:        fmt.Sprintf("e0000000-0000-4000-8000-%012d", i+1),
			EventTime:      base.Add(time.Duration(i+1) * time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 17, SeverityText: "ERROR",
			Message:    msg,
			Attributes: json.RawMessage(`{"formula":"=HYPERLINK(\"http://example.invalid\")"}`),
		})
	}
	commitServerNativeBatch(t, store, scopeA, 20, evs)
	commitServerNativeBatch(t, store, scopeB, 21, []model.Event{{
		EventID:        "f0000000-0000-4000-8000-000000000001",
		EventTime:      base.Add(2 * time.Second).Format(time.RFC3339Nano),
		SeverityNumber: 17, SeverityText: "ERROR",
		Message:    "ws-b-must-not-export",
		Attributes: json.RawMessage(`{}`),
	}})

	client, csrf := login(t, ts, readTok)

	// Run search and inspect results HTML for export forms and Copy CLI command.
	sVals := url.Values{
		"csrf":       {csrf},
		"preset":     {"custom"},
		"source":     {"src_demo_api"},
		"from":       {base.Format(time.RFC3339Nano)},
		"to":         {base.Add(10 * time.Minute).Format(time.RFC3339Nano)},
		"severity":   {"17"},
		"generation": {"2"},
		"sequence":   {"2"},
	}
	code, _, sBody := postForm(t, client, origin, "/investigate/search", sVals, false)
	if code != http.StatusOK {
		t.Fatalf("search status=%d body=%s", code, sBody)
	}
	sHTML := string(sBody)
	for _, want := range []string{
		`id="btn-export-jsonl"`,
		`id="btn-export-csv"`,
		`id="btn-copy-cli"`,
		`data-cli-cmd="ledge query --url &#39;https://&lt;PUBLIC_HOST&gt;&#39; --token-file /path/to/read.token`,
		`--severity ERROR`,
	} {
		if !strings.Contains(sHTML, want) {
			t.Fatalf("results HTML missing %q", want)
		}
	}
	// Copy CLI command must NEVER contain read token, CSRF token, or actual host port.
	cliIdx := strings.Index(sHTML, `id="cli-command"`)
	if cliIdx < 0 {
		t.Fatal("missing #cli-command element")
	}
	cliSnippet := sHTML[cliIdx : cliIdx+400]
	for _, secret := range []string{readTok, csrf, ts.Listener.Addr().String()} {
		if strings.Contains(cliSnippet, secret) {
			t.Fatalf("CLI snippet leaked %q: %s", secret, cliSnippet)
		}
	}

	// 1. Export JSONL via extracted form.
	jsonlForm := extractFormByButtonID(t, sHTML, "btn-export-jsonl")
	jCode, jHdr, jBody := postForm(t, client, origin, "/investigate/export", jsonlForm, false)
	if jCode != http.StatusOK {
		t.Fatalf("export jsonl status=%d body=%s", jCode, jBody)
	}
	if jHdr.Get("Cache-Control") != "no-store" || jHdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("export jsonl headers: cc=%q xcto=%q", jHdr.Get("Cache-Control"), jHdr.Get("X-Content-Type-Options"))
	}
	if jHdr.Get("Content-Disposition") != `attachment; filename="ledge-export.jsonl"` {
		t.Fatalf("export jsonl disposition = %q", jHdr.Get("Content-Disposition"))
	}
	if bytes.Contains(jBody, []byte("ws-b-must-not-export")) {
		t.Fatal("export jsonl leaked cross-workspace row")
	}
	lines := strings.Split(strings.TrimSpace(string(jBody)), "\n")
	if len(lines) != len(formulaMsgs) {
		t.Fatalf("export jsonl lines = %d, want %d", len(lines), len(formulaMsgs))
	}
	for i, ln := range lines {
		var rec model.Record
		if err := json.Unmarshal([]byte(ln), &rec); err != nil {
			t.Fatalf("jsonl line %d invalid JSON: %v", i, err)
		}
	}

	// 2. Export CSV via extracted form and verify headers + formula neutralization.
	csvForm := extractFormByButtonID(t, sHTML, "btn-export-csv")
	cCode, cHdr, cBody := postForm(t, client, origin, "/investigate/export", csvForm, false)
	if cCode != http.StatusOK {
		t.Fatalf("export csv status=%d body=%s", cCode, cBody)
	}
	if cHdr.Get("Cache-Control") != "no-store" || cHdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("export csv headers: cc=%q xcto=%q", cHdr.Get("Cache-Control"), cHdr.Get("X-Content-Type-Options"))
	}
	if cHdr.Get("Content-Disposition") != `attachment; filename="ledge-export.csv"` {
		t.Fatalf("export csv disposition = %q", cHdr.Get("Content-Disposition"))
	}
	if bytes.Contains(cBody, []byte("ws-b-must-not-export")) {
		t.Fatal("export csv leaked cross-workspace row")
	}

	records, err := csv.NewReader(bytes.NewReader(cBody)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	wantHeader := []string{"timestamp", "received_at", "severity", "source_id", "trace_id", "span_id", "ingest_id", "event_id", "message", "attributes"}
	if len(records) != len(formulaMsgs)+1 {
		t.Fatalf("csv rows = %d, want %d", len(records), len(formulaMsgs)+1)
	}
	if strings.Join(records[0], ",") != strings.Join(wantHeader, ",") {
		t.Fatalf("csv header = %v, want %v", records[0], wantHeader)
	}
	seenMsg := map[string]bool{}
	for _, row := range records[1:] {
		msg := row[8]
		seenMsg[msg] = true
		if len(msg) > 0 {
			switch msg[0] {
			case '=', '+', '-', '@', '\t', '\r':
				t.Fatalf("CSV message cell not neutralized: %q", msg)
			}
		}
	}
	for _, wantNeutralized := range []string{
		`'=CMD|' /C calc'!A0`,
		`'+1+1`,
		`'-2+3`,
		`'@SUM(1+1)*cmd|' /C calc'!A0`,
		"'\t=1+2",
		"'\r=2+3",
		`normal safe message`,
	} {
		if !seenMsg[wantNeutralized] {
			t.Fatalf("CSV missing expected neutralized message %q; got %v", wantNeutralized, seenMsg)
		}
	}

	// 3. Invalid export format rejected (400).
	badFmt := url.Values{
		"csrf":     {csrf},
		"preset":   {"15m"},
		"severity": {"1"},
		"format":   {"xml"},
	}
	bfCode, _, _ := postForm(t, client, origin, "/investigate/export", badFmt, false)
	if bfCode != http.StatusBadRequest {
		t.Fatalf("bad export format status=%d, want 400", bfCode)
	}
}

func TestExportExceeds2MiBCapReturns413(t *testing.T) {
	store, ts, readTok, _, _ := newTestApp(t)
	origin := "http://" + ts.Listener.Addr().String()
	base := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return base.Add(5 * time.Minute) })

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	// Each event has a ~14 KiB message full of double-quotes which stays under
	// ReadPage's 2 MiB rowBytes budget (110 * ~15 KiB ≈ 1.65 MiB) but doubles
	// during CSV quoting to exceed the 2 MiB export body cap.
	quotedMsg := strings.Repeat(`"`, 14000)
	for batch := 0; batch < 22; batch++ {
		evs := make([]model.Event, 5)
		for i := 0; i < 5; i++ {
			idx := batch*5 + i
			evs[i] = model.Event{
				EventID:        fmt.Sprintf("15000000-0000-4000-8000-%012d", idx+1),
				EventTime:      base.Add(time.Duration(idx+1) * time.Second).Format(time.RFC3339Nano),
				SeverityNumber: 9, SeverityText: "INFO",
				Message:    quotedMsg,
				Attributes: json.RawMessage(`{}`),
			}
		}
		commitServerNativeBatch(t, store, scopeA, 200+batch, evs)
	}

	client, csrf := login(t, ts, readTok)
	vals := url.Values{
		"csrf":     {csrf},
		"preset":   {"custom"},
		"source":   {"src_demo_api"},
		"from":     {base.Format(time.RFC3339Nano)},
		"to":       {base.Add(10 * time.Minute).Format(time.RFC3339Nano)},
		"severity": {"1"},
		"format":   {"csv"},
	}
	code, _, body := postForm(t, client, origin, "/investigate/export", vals, false)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized CSV export status=%d, want 413 (body len=%d)", code, len(body))
	}
	if !strings.Contains(string(body), "export_too_large") {
		t.Fatalf("oversized CSV export body = %s, want export_too_large", body)
	}
}

func TestHistogramSVGZeroInlineStylesBucketZoomAndAPI(t *testing.T) {
	store, ts, readTok, _, _ := newTestApp(t)
	origin := "http://" + ts.Listener.Addr().String()
	ctx := context.Background()
	base := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return base.Add(25 * time.Minute) })

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	commitServerNativeBatch(t, store, scopeA, 30, []model.Event{
		{
			EventID:        "11000000-0000-4000-8000-000000000001",
			EventTime:      base.Add(2*time.Minute + 10*time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 9, SeverityText: "INFO",
			Message:    "early info event",
			Attributes: json.RawMessage(`{}`),
		},
		{
			EventID:        "11000000-0000-4000-8000-000000000002",
			EventTime:      base.Add(2*time.Minute + 20*time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 17, SeverityText: "ERROR",
			Message:    "early error event",
			Attributes: json.RawMessage(`{}`),
		},
		{
			EventID:        "11000000-0000-4000-8000-000000000003",
			EventTime:      base.Add(18*time.Minute + 5*time.Second).Format(time.RFC3339Nano),
			SeverityNumber: 21, SeverityText: "FATAL",
			Message:    "late fatal event",
			Attributes: json.RawMessage(`{}`),
		},
	})

	client, csrf := login(t, ts, readTok)
	sVals := url.Values{
		"csrf":       {csrf},
		"preset":     {"custom"},
		"source":     {"src_demo_api"},
		"from":       {base.Format(time.RFC3339Nano)},
		"to":         {base.Add(24 * time.Minute).Format(time.RFC3339Nano)},
		"severity":   {"1"},
		"generation": {"2"},
		"sequence":   {"2"},
	}
	code, _, body := postForm(t, client, origin, "/investigate/search", sVals, true)
	if code != http.StatusOK {
		t.Fatalf("search status=%d body=%s", code, body)
	}
	html := string(body)

	// Verify CSP-safe SVG histogram with clickable bars, stacked rects, and ZERO inline style="" or <script>.
	for _, want := range []string{
		`id="histogram-region"`,
		`<svg class="hist-svg" viewBox="0 0 720 120"`,
		`<g class="hist-bar" data-bucket-index="2" role="button" tabindex="0"`,
		`<g class="hist-bar" data-bucket-index="18" role="button" tabindex="0"`,
		`<rect class="hist-bar-hit"`,
		`<rect class="hist-info"`,
		`<rect class="hist-error"`,
		`<rect class="hist-fatal"`,
		`id="hist-bucket-2"`,
		`id="hist-bucket-18"`,
		`id="f-from" class="mono-input"`,
		`id="f-to" class="mono-input"`,
		`class="mono-input" id="f-trace-id"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("results histogram missing %q in:\n%s", want, html)
		}
	}
	for _, forbid := range []string{` style="`, ` style='`, `<script`, `onclick=`} {
		if strings.Contains(html, forbid) {
			t.Fatalf("results HTML contains forbidden CSP pattern %q", forbid)
		}
	}

	// Verify auto_search intent runs search and omits autofocus on #results-heading so sidebar focus is preserved.
	autoVals := url.Values{
		"csrf":       {csrf},
		"preset":     {"custom"},
		"source":     {"src_demo_api"},
		"from":       {base.Format(time.RFC3339Nano)},
		"to":         {base.Add(24 * time.Minute).Format(time.RFC3339Nano)},
		"severity":   {"17"},
		"intent":     {"auto_search"},
		"generation": {"3"},
		"sequence":   {"3"},
	}
	aCode, aHdr, aBody := postForm(t, client, origin, "/investigate/search", autoVals, true)
	if aCode != http.StatusOK || aHdr.Get("X-Fragment-Kind") != "results" {
		t.Fatalf("auto_search status=%d kind=%q body=%s", aCode, aHdr.Get("X-Fragment-Kind"), aBody)
	}
	aHTML := string(aBody)
	if !strings.Contains(aHTML, "early error event") || !strings.Contains(aHTML, "late fatal event") || strings.Contains(aHTML, "early info event") {
		t.Fatalf("auto_search returned unexpected rows:\n%s", aHTML)
	}
	if strings.Contains(aHTML, `id="results-heading" tabindex="-1" autofocus`) {
		t.Fatalf("auto_search must not emit autofocus on #results-heading")
	}

	// Click bucket 18 zoom form and verify it narrows window to [12:18, 12:19) and syncs #filters OOB.
	zoomForm := extractFormByButtonID(t, html, "hist-bucket-18")
	zCode, _, zBody := postForm(t, client, origin, "/investigate/search", zoomForm, true)
	if zCode != http.StatusOK {
		t.Fatalf("bucket zoom status=%d body=%s", zCode, zBody)
	}
	zHTML := string(zBody)
	if !strings.Contains(zHTML, "late fatal event") || strings.Contains(zHTML, "early info event") {
		t.Fatalf("bucket zoom did not narrow results:\n%s", zHTML)
	}
	if !strings.Contains(zHTML, `<form id="filters" hx-swap-oob="outerHTML"`) {
		t.Fatalf("bucket zoom did not OOB-sync #filters")
	}

	// Verify Omitted histogram view renders honest notice without inline styles.
	var omitBuf strings.Builder
	if err := tmpl.ExecuteTemplate(&omitBuf, "results", view{
		Histogram: &histogramView{Omitted: true},
		Status:    copyResults,
		Code:      "results",
	}); err != nil {
		t.Fatalf("render omitted histogram: %v", err)
	}
	if !strings.Contains(omitBuf.String(), "Histogram omitted (query range too broad)") {
		t.Fatalf("omitted histogram notice missing: %s", omitBuf.String())
	}
	if strings.Contains(omitBuf.String(), ` style="`) {
		t.Fatal("omitted histogram contains inline style")
	}

	// Headless API: POST /api/v1/query with include_histogram:true returns histogram.
	_, roTok, err := store.CreateAPIToken(ctx, "ws_demo_a", "hist-ro", sqlite.APIScopeRead, "op", 0)
	if err != nil {
		t.Fatalf("create ro token: %v", err)
	}
	reqBody := fmt.Sprintf(`{"from":%q,"to":%q,"sources":["src_demo_api"],"min_severity":1,"include_histogram":true}`,
		base.Format(time.RFC3339Nano), base.Add(24*time.Minute).Format(time.RFC3339Nano))
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/query", strings.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+roTok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rawResp, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("api query include_histogram status=%d body=%s", resp.StatusCode, rawResp)
	}
	var qResp apiQueryResponse
	if err := json.Unmarshal(rawResp, &qResp); err != nil {
		t.Fatalf("decode apiQueryResponse: %v", err)
	}
	if qResp.Histogram == nil || qResp.Histogram.Omitted || len(qResp.Histogram.Buckets) != 24 {
		t.Fatalf("unexpected api histogram: %+v", qResp.Histogram)
	}
	if qResp.Histogram.Buckets[2].Info != 1 || qResp.Histogram.Buckets[2].Error != 1 || qResp.Histogram.Buckets[18].Fatal != 1 {
		t.Fatalf("unexpected api bucket counts: b2=%+v b18=%+v", qResp.Histogram.Buckets[2], qResp.Histogram.Buckets[18])
	}

	// Without include_histogram, "histogram" key is omitted from JSON.
	reqBodyNoHist := fmt.Sprintf(`{"from":%q,"to":%q,"sources":["src_demo_api"],"min_severity":1}`,
		base.Format(time.RFC3339Nano), base.Add(24*time.Minute).Format(time.RFC3339Nano))
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/query", strings.NewReader(reqBodyNoHist))
	req2.Header.Set("Authorization", "Bearer "+roTok)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	rawResp2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || bytes.Contains(rawResp2, []byte(`"histogram"`)) {
		t.Fatalf("expected histogram omitted when include_histogram=false: status=%d body=%s", resp2.StatusCode, rawResp2)
	}
}
