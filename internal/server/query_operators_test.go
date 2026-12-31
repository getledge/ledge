package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

func seedServerQueryOpFixtures(t *testing.T, store *sqlite.Store, now time.Time) {
	t.Helper()
	ctx := context.Background()
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	events := []model.Event{
		{
			EventID:        "55555555-0000-4000-8000-000000000001",
			EventTime:      now.Add(-5 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 9, SeverityText: "INFO",
			Message:    "healthcheck ok",
			Attributes: json.RawMessage(`{"http":{"status":200,"path":"/health"},"env":"prod","note":null}`),
		},
		{
			EventID:        "55555555-0000-4000-8000-000000000002",
			EventTime:      now.Add(-4 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 13, SeverityText: "WARN",
			Message:    "payment retry slow",
			Attributes: json.RawMessage(`{"http":{"status":429,"path":"/api/v1/pay"},"env":"staging","latency":120.5}`),
		},
		{
			EventID:        "55555555-0000-4000-8000-000000000003",
			EventTime:      now.Add(-3 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17, SeverityText: "ERROR",
			Message:    "payment timeout upstream",
			Attributes: json.RawMessage(`{"http":{"status":503,"path":"/api/v1/charge"},"env":"prod","latency":540.25}`),
		},
		{
			EventID:        "55555555-0000-4000-8000-000000000004",
			EventTime:      now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
			SeverityNumber: 17, SeverityText: "ERROR",
			Message:    "payment timeout healthcheck",
			Attributes: json.RawMessage(`{"http":{"status":"503","path":"/api/v2/charge"},"env":"prod","latency":10.5}`),
		},
	}
	raw, err := json.Marshal(model.Batch{Version: model.NativeVersion, BatchID: "55555555-0000-4000-8000-000000000099", Events: events})
	if err != nil {
		t.Fatal(err)
	}
	b, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitNative(ctx, scope, b, len(raw)); err != nil {
		t.Fatal(err)
	}
}

func TestHeadlessAPIQueryOperatorsExcludeSeveritiesAndQueryBar(t *testing.T) {
	store, ts, readTok, _, _ := newTestApp(t)
	now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	seedServerQueryOpFixtures(t, store, now)

	doPost := func(path string, body any) (int, []byte) {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+readTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	// 1. Unified query bar `q` merged with explicit preset
	status, raw := doPost("/api/v1/query", map[string]any{
		"preset": "15m",
		"q":      `source:src_demo_api level:ERROR http.status>=500 http.path^=/api/v1/ -healthcheck "payment timeout"`,
	})
	if status != http.StatusOK {
		t.Fatalf("api query q: status=%d body=%s", status, raw)
	}
	var qResp struct {
		Rows []model.Record `json:"rows"`
	}
	if err := json.Unmarshal(raw, &qResp); err != nil || len(qResp.Rows) != 1 || qResp.Rows[0].EventID != "55555555-0000-4000-8000-000000000003" {
		t.Fatalf("api query q unexpected rows: %+v raw=%s", qResp.Rows, raw)
	}

	// 2. Explicit severities + exclude_terms + contains predicate
	status, raw = doPost("/api/v1/query", map[string]any{
		"preset":        "15m",
		"severities":    []int{13},
		"exclude_terms": []string{"healthcheck"},
		"predicates": []map[string]any{
			{"path": []string{"http", "path"}, "op": "contains", "type": "string", "value": "pay"},
		},
	})
	if status != http.StatusOK {
		t.Fatalf("api query explicit: status=%d body=%s", status, raw)
	}
	qResp.Rows = nil
	if err := json.Unmarshal(raw, &qResp); err != nil || len(qResp.Rows) != 1 || qResp.Rows[0].EventID != "55555555-0000-4000-8000-000000000002" {
		t.Fatalf("api query explicit unexpected rows: %+v", qResp.Rows)
	}

	// 3. Invalid `q` fails closed with 400 invalid_query; bad path -> 400 unsupported_path
	status, raw = doPost("/api/v1/query", map[string]any{"preset": "15m", "q": `http.status>"500"`})
	if status != http.StatusBadRequest || !strings.Contains(string(raw), `"invalid_query"`) {
		t.Fatalf("invalid q: status=%d body=%s", status, raw)
	}
	status, raw = doPost("/api/v1/query", map[string]any{"preset": "15m", "q": `bad-path=1`})
	if status != http.StatusBadRequest || !strings.Contains(string(raw), `"unsupported_path"`) {
		t.Fatalf("bad path q: status=%d body=%s", status, raw)
	}

	// 4. Live tail & poll accept `q`, `severities`, `exclude_terms`, and new predicates
	status, raw = doPost("/api/v1/live/tail", map[string]any{
		"q": `level:ERROR http.status>=500 -healthcheck`,
	})
	if status != http.StatusOK {
		t.Fatalf("api live tail q: status=%d body=%s", status, raw)
	}
	var liveResp struct {
		Rows []model.Record `json:"rows"`
	}
	if err := json.Unmarshal(raw, &liveResp); err != nil || len(liveResp.Rows) != 1 || liveResp.Rows[0].EventID != "55555555-0000-4000-8000-000000000003" {
		t.Fatalf("api live tail q unexpected rows: %+v", liveResp.Rows)
	}

	status, raw = doPost("/api/v1/live/poll", map[string]any{
		"after_id":      0,
		"severities":    []int{17},
		"exclude_terms": []string{"healthcheck"},
		"predicates": []map[string]any{
			{"path": []string{"latency"}, "op": "gt", "type": "real", "value": 100.0},
		},
	})
	if status != http.StatusOK {
		t.Fatalf("api live poll: status=%d body=%s", status, raw)
	}
	liveResp.Rows = nil
	if err := json.Unmarshal(raw, &liveResp); err != nil || len(liveResp.Rows) != 1 || liveResp.Rows[0].EventID != "55555555-0000-4000-8000-000000000003" {
		t.Fatalf("api live poll unexpected rows: %+v", liveResp.Rows)
	}
}

func TestWebUIQueryBarExcludeButtonExactSeverityAndCLICommand(t *testing.T) {
	store, ts, readTok, _, _ := newTestApp(t)
	origin := "http://" + ts.Listener.Addr().String()
	now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	seedServerQueryOpFixtures(t, store, now)

	client, csrf := login(t, ts, readTok)

	// 1. GET /investigate renders Query Bar, Exclude terms, and new predicate operators (without Exact severities checkboxes).
	resp, err := client.Get(origin + "/investigate")
	if err != nil {
		t.Fatal(err)
	}
	pageBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	pageHTML := string(pageBytes)
	for _, want := range []string{
		`id="f-query-bar"`,
		`name="q"`,
		`name="exclude_term"`,
		`value="gt"`,
		`value="gte"`,
		`value="lt"`,
		`value="lte"`,
		`value="prefix"`,
		`value="contains"`,
	} {
		if !strings.Contains(pageHTML, want) {
			t.Fatalf("/investigate missing %q", want)
		}
	}
	for _, forbid := range []string{
		`Exact severities`,
		`exact-sev-group`,
		`type="checkbox" name="exact_severity"`,
	} {
		if strings.Contains(pageHTML, forbid) {
			t.Fatalf("/investigate should not render %q", forbid)
		}
	}

	// 2. Submit Unified Query Bar via htmx POST -> returns matching row + OOB synced #filters + CLI command
	qVals := url.Values{
		"csrf":       {csrf},
		"preset":     {"15m"},
		"severity":   {"1"},
		"q":          {`source:src_demo_api level:ERROR http.status>=500 -healthcheck`},
		"intent":     {"search"},
		"generation": {"2"},
		"sequence":   {"2"},
	}
	code, hdr, body := postForm(t, client, origin, "/investigate/search", qVals, true)
	if code != http.StatusOK || hdr.Get("X-Fragment-Kind") != "results" {
		t.Fatalf("query bar hx search: code=%d kind=%q body=%s", code, hdr.Get("X-Fragment-Kind"), body)
	}
	resHTML := string(body)
	for _, want := range []string{
		"payment timeout upstream",
		`<form id="filters" hx-swap-oob="outerHTML"`,
		`name="exclude_term" value="healthcheck"`,
		`<input type="hidden" name="exact_severity" value="17">`,
		`<option value="gte" selected>gte</option>`,
		`--exact-severity ERROR`,
		`--exclude-term &#39;healthcheck&#39;`,
		`http.status:gte:integer:500`,
	} {
		if !strings.Contains(resHTML, want) {
			t.Fatalf("query bar response missing %q in:\n%s", want, resHTML)
		}
	}
	if strings.Contains(resHTML, "payment timeout healthcheck") || strings.Contains(resHTML, "healthcheck ok") {
		t.Fatalf("query bar response leaked excluded/non-matching row:\n%s", resHTML)
	}

	// 3. Zero-JS full HTML POST with Query Bar also works identically
	code, _, fullBody := postForm(t, client, origin, "/investigate/search", qVals, false)
	if code != http.StatusOK || !strings.Contains(string(fullBody), "<!DOCTYPE html>") || !strings.Contains(string(fullBody), "payment timeout upstream") {
		t.Fatalf("zero-JS query bar search failed: code=%d", code)
	}

	// 4. Open detail for event #1 (which has env="prod" and note=null):
	//    Verify Exclude (≠) button exists for non-null filterable attributes and NOT for null attribute.
	dVals := url.Values{
		"csrf":       {csrf},
		"preset":     {"15m"},
		"severity":   {"1"},
		"source":     {"src_demo_api"},
		"id":         {"1"},
		"generation": {"3"},
		"sequence":   {"3"},
	}
	code, _, detBody := postForm(t, client, origin, "/investigate/detail", dVals, true)
	if code != http.StatusOK {
		t.Fatalf("detail: code=%d body=%s", code, detBody)
	}
	detHTML := string(detBody)
	if !strings.Contains(detHTML, `id="btn-exclude"`) || !strings.Contains(detHTML, `≠ Exclude`) {
		t.Fatalf("detail missing Exclude button:\n%s", detHTML)
	}
	// Null attribute ("note") must NOT have an Exclude button with name="path" value="note" and op="neq"
	if strings.Contains(detHTML, `title="Exclude note = null"`) {
		t.Fatalf("detail must not render Exclude button for null attribute")
	}

	// Submit the Exclude form extracted from detail -> excludes env="prod" -> matches only staging row!
	exForm := extractFormByButtonID(t, detHTML, "btn-exclude")
	ops := exForm["op"]
	if len(ops) == 0 || ops[len(ops)-1] != "neq" {
		t.Fatalf("exclude button form ops=%v want trailing neq", ops)
	}
	code, _, exBody := postForm(t, client, origin, "/investigate/search", exForm, true)
	if code != http.StatusOK {
		t.Fatalf("exclude filter post: code=%d body=%s", code, exBody)
	}
	exText := string(exBody)
	if !strings.Contains(exText, "payment retry slow") || strings.Contains(exText, "healthcheck ok") {
		t.Fatalf("exclude filter unexpected results:\n%s", exText)
	}

	// 5. Web UI Live endpoint accepts exact_severity, exclude_term, and new predicate operators.
	lVals := liveVals(csrf, "liveqop001", "poll", "0", "0")
	lVals.Add("exact_severity", "17")
	lVals.Add("exclude_term", "healthcheck")
	lVals.Add("path", "http.status")
	lVals.Add("op", "gte")
	lVals.Add("ptype", "integer")
	lVals.Add("pval", "500")
	code, _, lBody := postForm(t, client, origin, "/investigate/live", lVals, true)
	if code != http.StatusOK || !strings.Contains(string(lBody), "payment timeout upstream") || strings.Contains(string(lBody), "payment timeout healthcheck") {
		t.Fatalf("live poll with new filters: code=%d body=%s", code, lBody)
	}

	// 6. Save and open view preserves exact_severity, exclude_term, and new predicates.
	saveVals := url.Values{
		"csrf":           {csrf},
		"preset":         {"15m"},
		"source":         {"src_demo_api"},
		"severity":       {"1"},
		"exact_severity": {"17"},
		"exclude_term":   {"healthcheck"},
		"path":           {"http.status"},
		"op":             {"gte"},
		"ptype":          {"integer"},
		"pval":           {"500"},
		"view":           {"err_view"},
		"intent":         {"save_view"},
		"generation":     {"5"},
		"sequence":       {"5"},
	}
	code, _, saveBody := postForm(t, client, origin, "/investigate/search", saveVals, false)
	if code != http.StatusOK || !strings.Contains(string(saveBody), copySaved) {
		t.Fatalf("save_view: code=%d", code)
	}
	openVals := url.Values{
		"csrf":       {csrf},
		"view":       {"err_view"},
		"intent":     {"open_view"},
		"generation": {"6"},
		"sequence":   {"6"},
	}
	code, _, openBody := postForm(t, client, origin, "/investigate/search", openVals, false)
	if code != http.StatusOK || !strings.Contains(string(openBody), "payment timeout upstream") || strings.Contains(string(openBody), "payment timeout healthcheck") {
		t.Fatalf("open_view: code=%d body=%s", code, openBody)
	}
}

func TestWebUISidebarEditOOBSyncsQueryBarAndHash(t *testing.T) {
	store, ts, readTok, _, _ := newTestApp(t)
	origin := "http://" + ts.Listener.Addr().String()
	now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	seedServerQueryOpFixtures(t, store, now)

	client, csrf := login(t, ts, readTok)

	// Step 1: Submit initial Query Bar search -> sets q and q_hash.
	initialQ := `source:src_demo_api level:ERROR http.status>=500`
	qVals := url.Values{
		"csrf":       {csrf},
		"preset":     {"15m"},
		"severity":   {"1"},
		"q":          {initialQ},
		"intent":     {"search"},
		"generation": {"2"},
		"sequence":   {"2"},
	}
	code, _, body1 := postForm(t, client, origin, "/investigate/search", qVals, true)
	if code != http.StatusOK {
		t.Fatalf("step 1 search: code=%d body=%s", code, body1)
	}
	// Extract synced q and q_hash from OOB #filters.
	qHash1 := queryBarHash(initialQ)
	if !strings.Contains(string(body1), `id="f-q-hash" name="q_hash" value="`+qHash1+`"`) {
		t.Fatalf("step 1 missing synced f-q-hash %q in:\n%s", qHash1, body1)
	}

	// Step 2: Sidebar edit (adds exclude_term="healthcheck") via htmx auto_search while leaving q/q_hash untouched.
	// v.SyncFilters is false, so results.html must OOB-swap #f-query-bar and #f-q-hash with the updated query.
	sideVals := url.Values{
		"csrf":           {csrf},
		"preset":         {"15m"},
		"source":         {"src_demo_api"},
		"severity":       {"1"},
		"exact_severity": {"17"},
		"exclude_term":   {"healthcheck"},
		"path":           {"http.status"},
		"op":             {"gte"},
		"ptype":          {"integer"},
		"pval":           {"500"},
		"q":              {initialQ},
		"q_hash":         {qHash1},
		"intent":         {"auto_search"},
		"generation":     {"3"},
		"sequence":       {"3"},
	}
	code, hdr, body2 := postForm(t, client, origin, "/investigate/search", sideVals, true)
	if code != http.StatusOK || hdr.Get("X-Fragment-Kind") != "results" {
		t.Fatalf("step 2 sidebar auto_search: code=%d kind=%q body=%s", code, hdr.Get("X-Fragment-Kind"), body2)
	}
	res2 := string(body2)
	wantSyncedQ := `source:src_demo_api level:ERROR -healthcheck http.status>=500`
	wantSyncedHash := queryBarHash(wantSyncedQ)
	for _, want := range []string{
		`<input type="text" id="f-query-bar" class="mono-input query-bar-input" name="q" hx-swap-oob="true" value="source:src_demo_api level:ERROR -healthcheck http.status&gt;=500"`,
		`<input type="hidden" id="f-q-hash" name="q_hash" hx-swap-oob="true" value="` + wantSyncedHash + `"`,
		"payment timeout upstream",
	} {
		if !strings.Contains(res2, want) {
			t.Fatalf("step 2 OOB response missing %q in:\n%s", want, res2)
		}
	}
	if strings.Contains(res2, "payment timeout healthcheck") {
		t.Fatalf("step 2 leaked excluded row")
	}

	// Step 3: Subsequent edit to #f-query-bar (e.g., narrowing status>=503) starting from the OOB-synced q
	// preserves the sidebar's -healthcheck exclusion!
	editedQ := `source:src_demo_api level:ERROR -healthcheck http.status>=503`
	step3Vals := url.Values{
		"csrf":           {csrf},
		"preset":         {"15m"},
		"source":         {"src_demo_api"},
		"severity":       {"1"},
		"exact_severity": {"17"},
		"exclude_term":   {"healthcheck"},
		"path":           {"http.status"},
		"op":             {"gte"},
		"ptype":          {"integer"},
		"pval":           {"500"},
		"q":              {editedQ},
		"q_hash":         {wantSyncedHash},
		"intent":         {"search"},
		"generation":     {"4"},
		"sequence":       {"4"},
	}
	code, _, body3 := postForm(t, client, origin, "/investigate/search", step3Vals, true)
	if code != http.StatusOK {
		t.Fatalf("step 3 query bar edit: code=%d body=%s", code, body3)
	}
	res3 := string(body3)
	if !strings.Contains(res3, `name="exclude_term" value="healthcheck"`) || !strings.Contains(res3, `name="pval" value="503"`) {
		t.Fatalf("step 3 did not preserve sidebar exclude_term + updated predicate:\n%s", res3)
	}
}
