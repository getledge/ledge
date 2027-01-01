package ship

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/cli"
	"github.com/getledge/ledge/internal/model"
)

func TestValidateIngestURL(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"https://logs.example.com", "https://logs.example.com/api/v1/batches"},
		{"https://logs.example.com/", "https://logs.example.com/api/v1/batches"},
		{"https://logs.example.com/api/v1/batches", "https://logs.example.com/api/v1/batches"},
		{"https://logs.example.com:8443/api/v1/batches", "https://logs.example.com:8443/api/v1/batches"},
		{"https://198.51.100.10:8443", "https://198.51.100.10:8443/api/v1/batches"},
		{"http://127.0.0.1:8787", "http://127.0.0.1:8787/api/v1/batches"},
		{"http://127.0.0.1:8787/", "http://127.0.0.1:8787/api/v1/batches"},
		{"http://127.0.0.1:8787/api/v1/batches", "http://127.0.0.1:8787/api/v1/batches"},
		{"http://[::1]:8787", "http://[::1]:8787/api/v1/batches"},
		{"http://[::1]:8787/api/v1/batches", "http://[::1]:8787/api/v1/batches"},
	}
	for _, tc := range valid {
		got, err := ValidateIngestURL(tc.in)
		if err != nil {
			t.Errorf("ValidateIngestURL(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ValidateIngestURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"http://logs.example.com",
		"http://logs.example.com:8787/api/v1/batches",
		"http://localhost:8787/api/v1/batches",
		"http://127.0.0.1/api/v1/batches",
		"http://[::1]/api/v1/batches",
		"https://user:pass@logs.example.com/api/v1/batches",
		"https://logs.example.com/api/v1/batches?token=abc",
		"https://logs.example.com/api/v1/batches#frag",
		"https://logs.example.com/api/v1/query",
		"https://logs.example.com/other",
		"https://logs.example.com:",
		"https://logs.example.com:99999",
		"ftp://logs.example.com/api/v1/batches",
	}
	for _, raw := range invalid {
		if got, err := ValidateIngestURL(raw); err == nil {
			t.Errorf("ValidateIngestURL(%q) succeeded with %q, want error", raw, got)
		}
	}
}

func TestValidateUnitNameAndSince(t *testing.T) {
	for _, okUnit := range []string{"demo.service", "app@1.service", "my-svc_01.service", "svc:1"} {
		if err := ValidateUnitName(okUnit); err != nil {
			t.Errorf("ValidateUnitName(%q) failed: %v", okUnit, err)
		}
	}
	badUnits := []string{
		"",
		"-f",
		"--unit=other",
		"demo service",
		"demo;id",
		"demo/evil",
		"demo\nother",
		strings.Repeat("a", MaxUnitBytes+1),
	}
	for _, u := range badUnits {
		if err := ValidateUnitName(u); err == nil {
			t.Errorf("ValidateUnitName(%q) succeeded, want error", u)
		}
	}

	for _, okSince := range []string{"", "1 hour ago", "2026-01-01 00:00:00", "today"} {
		if err := ValidateSince(okSince); err != nil {
			t.Errorf("ValidateSince(%q) failed: %v", okSince, err)
		}
	}
	for _, badSince := range []string{"-f", "--all", "today\n--lines=100", "a\x00b", strings.Repeat("x", MaxSinceBytes+1)} {
		if err := ValidateSince(badSince); err == nil {
			t.Errorf("ValidateSince(%q) succeeded, want error", badSince)
		}
	}
}

func TestLoadIngestTokenPermissionsAndCLIRejectsPlaintextFlag(t *testing.T) {
	dir := t.TempDir()

	good := filepath.Join(dir, "write.token")
	if err := os.WriteFile(good, []byte("synthetic_write_token_0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok, err := LoadIngestToken(good)
	if err != nil || tok != "synthetic_write_token_0123456789" {
		t.Fatalf("LoadIngestToken(0600) = (%q, %v)", tok, err)
	}

	ro := filepath.Join(dir, "ro.token")
	if err := os.WriteFile(ro, []byte("synthetic_ro_token"), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIngestToken(ro); err != nil {
		t.Fatalf("LoadIngestToken(0400) failed: %v", err)
	}

	insecure := filepath.Join(dir, "insecure.token")
	if err := os.WriteFile(insecure, []byte("synthetic_token"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(insecure, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIngestToken(insecure); err == nil {
		t.Fatal("expected error for 0644 token file")
	}

	link := filepath.Join(dir, "link.token")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIngestToken(link); err == nil {
		t.Fatal("expected error for symlink token file")
	}

	// Plaintext --token flag must be rejected with ExitUsage and helpful hint.
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{
		"--url", "http://127.0.0.1:8787",
		"--token", "synthetic_plaintext_secret",
		"--stdin",
	}, strings.NewReader(""), &out, &errBuf)
	if code != cli.ExitUsage {
		t.Fatalf("code=%d want %d (stderr=%s)", code, cli.ExitUsage, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "plaintext --token flag is disabled") {
		t.Fatalf("expected helpful --token error, got: %s", errBuf.String())
	}
}

func TestParseLevelString(t *testing.T) {
	cases := []struct {
		in   string
		num  int
		text string
		ok   bool
	}{
		{"TRACE", 1, "TRACE", true},
		{"debug", 5, "DEBUG", true},
		{"INFO", 9, "INFO", true},
		{"WARN", 13, "WARN", true},
		{"WARNING", 13, "WARN", true},
		{"ERROR", 17, "ERROR", true},
		{"FATAL", 21, "FATAL", true},
		{"DEBUG-4", 1, "TRACE", true},
		{"DEBUG-1", 1, "TRACE", true},
		{"DEBUG+2", 5, "DEBUG", true},
		{"INFO+2", 9, "INFO", true},
		{"INFO-4", 5, "DEBUG", true},
		{"INFO-8", 1, "TRACE", true},
		{"WARN+2", 13, "WARN", true},
		{"ERROR+1", 17, "ERROR", true},
		{"ERROR+4", 21, "FATAL", true},
		{"ERROR+8", 21, "FATAL", true},
		{"ERROR-4", 13, "WARN", true},
		{"UNKNOWN", 0, "", false},
		{"", 0, "", false},
	}
	for _, tc := range cases {
		num, text, ok := ParseLevelString(tc.in)
		if ok != tc.ok || num != tc.num || text != tc.text {
			t.Errorf("ParseLevelString(%q) = (%d, %q, %v), want (%d, %q, %v)", tc.in, num, text, ok, tc.num, tc.text, tc.ok)
		}
	}
}

func TestParseStructuredJSONContract(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	writeToken := "tok_write_synthetic_9999"
	extraSecret := "SYNTH_LITERAL_ABC123"
	traceID := "0123456789abcdef0123456789abcdef"
	spanID := "0123456789abcdef"

	line := fmt.Sprintf(`{
		"time": "2026-06-15T11:59:58.123456789Z",
		"level": "ERROR+4",
		"msg": "failed auth with %s and %s",
		"trace_id": %q,
		"span_id": %q,
		"count": 42,
		"neg_zero_int": -0,
		"ratio": 1.0,
		"latency_ms": 12.5,
		"neg_zero_float": -0.0,
		"ok": true,
		"empty": null,
		"tags": ["a", "has_%s"],
		"overflow_float": 1e500,
		"underflow_float": 1e-400,
		"overflow_int": 9999999999999999999999999999,
		"service": "demo-svc",
		"environment": "staging",
		"workspace_id": "ws_spoof",
		"source_id": "src_spoof",
		"received_at": "spoof",
		"ingest_id": "999",
		"password": "my-password",
		"Authorization": "Bearer abc",
		"nested": {
			"service": "nested-stays-plain",
			"api_token": "drop-me",
			"safe": "keep-me",
			"sub": {"Cookie": "drop-cookie", "x": 7}
		},
		"key_with_%s": "val",
		"exception.type": "*errors.errorString",
		"exception.message": "db timeout",
		"exception.stacktrace": "main.go:42\nruntime.go:10"
	}`, writeToken, extraSecret, traceID, spanID, extraSecret, extraSecret)

	ev, status, reason := ParsePayload(line, JournaldMeta{}, ParseOptions{
		MinSeverity: 1,
		Secrets:     []string{writeToken, extraSecret},
		Now:         func() time.Time { return now },
	})
	if status != ParseOK {
		t.Fatalf("ParsePayload status=%v reason=%v", status, reason)
	}

	// Must validate cleanly as a NATIVE-V1 batch.
	rawBatch := fmt.Sprintf(`{"version":1,"batch_id":"11111111-2222-4333-8444-555555555555","events":[%s]}`, ev.Data)
	batch, err := model.ValidateNative([]byte(rawBatch))
	if err != nil {
		t.Fatalf("ValidateNative failed: %v\nevent=%s", err, ev.Data)
	}
	got := batch.Events[0]

	if got.EventTime != "2026-06-15T11:59:58.123456Z" {
		t.Errorf("EventTime = %q, want microsecond-truncated UTC", got.EventTime)
	}
	if got.SeverityNumber != 21 || got.SeverityText != "FATAL" {
		t.Errorf("severity = (%d, %q), want (21, FATAL)", got.SeverityNumber, got.SeverityText)
	}
	if got.Message != "failed auth with [REDACTED] and [REDACTED]" {
		t.Errorf("Message = %q", got.Message)
	}
	if got.TraceID == nil || *got.TraceID != traceID {
		t.Errorf("TraceID = %v, want %q", got.TraceID, traceID)
	}
	if got.SpanID == nil || *got.SpanID != spanID {
		t.Errorf("SpanID = %v, want %q", got.SpanID, spanID)
	}

	rawAttrsStr := string(got.Attributes)
	for _, forbidden := range []string{writeToken, extraSecret, "my-password", "drop-me", "drop-cookie", "Bearer abc"} {
		if strings.Contains(rawAttrsStr, forbidden) {
			t.Errorf("attributes leaked %q: %s", forbidden, rawAttrsStr)
		}
	}

	// Verify exact JSON numeric lexical distinction (42 integer vs 1.0 real).
	if !strings.Contains(rawAttrsStr, `"count":42`) {
		t.Errorf("expected integer count:42 in %s", rawAttrsStr)
	}
	if !strings.Contains(rawAttrsStr, `"ratio":1.0`) {
		t.Errorf("expected float ratio:1.0 in %s", rawAttrsStr)
	}
	if !strings.Contains(rawAttrsStr, `"neg_zero_float":-0.0`) {
		t.Errorf("expected float neg_zero_float:-0.0 in %s", rawAttrsStr)
	}

	var attrs map[string]any
	dec := json.NewDecoder(bytes.NewReader(got.Attributes))
	dec.UseNumber()
	if err := dec.Decode(&attrs); err != nil {
		t.Fatal(err)
	}

	// Reserved root keys prefixed with attr_, while nested "service" remains "service".
	for _, k := range []string{"workspace_id", "source_id", "received_at", "ingest_id", "service", "environment"} {
		if _, exists := attrs[k]; exists {
			t.Errorf("reserved root key %q was not prefixed", k)
		}
		if _, exists := attrs["attr_"+k]; !exists {
			t.Errorf("expected prefixed key %q in attributes", "attr_"+k)
		}
	}
	nested := attrs["nested"].(map[string]any)
	if nested["service"] != "nested-stays-plain" {
		t.Errorf("nested.service = %v", nested["service"])
	}
	if _, leaked := nested["api_token"]; leaked {
		t.Errorf("nested.api_token should be dropped")
	}
	// Extra secret scrubbed inside attribute key and array value.
	if attrs["key_with_[REDACTED]"] != "val" {
		t.Errorf("expected scrubbed key key_with_[REDACTED], got attrs=%v", attrs)
	}
	tags := attrs["tags"].([]any)
	if tags[1] != "has_[REDACTED]" {
		t.Errorf("expected scrubbed array element, got %v", tags)
	}
	// Error tracking flat dotted keys preserved.
	if attrs["exception.type"] != "*errors.errorString" || attrs["exception.message"] != "db timeout" {
		t.Errorf("error tracking keys lost: %v", attrs)
	}
	// trace_id and span_id removed from attributes.
	if _, ok := attrs["trace_id"]; ok {
		t.Errorf("trace_id should not remain in attributes")
	}
	if _, ok := attrs["span_id"]; ok {
		t.Errorf("span_id should not remain in attributes")
	}
}

func TestSpanWithoutValidTraceNotPromoted(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	cases := []string{
		`{"level":"INFO","msg":"no trace","span_id":"0123456789abcdef"}`,
		`{"level":"INFO","msg":"zero trace","trace_id":"00000000000000000000000000000000","span_id":"0123456789abcdef"}`,
		`{"level":"INFO","msg":"bad trace","trace_id":"not-a-trace","span_id":"0123456789abcdef"}`,
	}
	for _, line := range cases {
		ev, status, _ := ParsePayload(line, JournaldMeta{}, ParseOptions{
			MinSeverity: 1,
			Now:         func() time.Time { return now },
		})
		if status != ParseOK {
			t.Fatalf("ParsePayload(%s) status=%v", line, status)
		}
		var parsed model.Event
		if err := json.Unmarshal(ev.Data, &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.TraceID != nil || parsed.SpanID != nil {
			t.Fatalf("expected nil trace_id and span_id for %s, got trace=%v span=%v", line, parsed.TraceID, parsed.SpanID)
		}
	}
}

func TestBoundsEnforcementAndStaleTimestamp(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	// 1. > 128 keys, > 128 array elems, depth > 8, long key, long string -> bounded and valid.
	big := map[string]any{
		"level":                  "ERROR",
		"msg":                    strings.Repeat("m", MaxMessageBytes+500),
		"exception.type":         "SyntheticError",
		"exception.message":      "boom",
		"exception.stacktrace":   "main.go:1",
		strings.Repeat("k", 200): strings.Repeat("v", MaxStringBytes+200),
	}
	arr := make([]int, 200)
	for i := range arr {
		arr[i] = i
	}
	big["arr"] = arr
	// Nesting depth 10.
	deep := map[string]any{"leaf": "too-deep"}
	for i := 0; i < 10; i++ {
		deep = map[string]any{"n": deep}
	}
	big["deep"] = deep
	for i := 0; i < 160; i++ {
		big[fmt.Sprintf("f_%03d", i)] = i
	}
	rawBig, _ := json.Marshal(big)

	ev, status, reason := ParsePayload(string(rawBig), JournaldMeta{}, ParseOptions{
		MinSeverity: 1,
		Now:         func() time.Time { return now },
	})
	if status != ParseOK {
		t.Fatalf("expected bounded event to succeed, got status=%v reason=%v", status, reason)
	}
	rawBatch := fmt.Sprintf(`{"version":1,"batch_id":"11111111-2222-4333-8444-555555555555","events":[%s]}`, ev.Data)
	batch, err := model.ValidateNative([]byte(rawBatch))
	if err != nil {
		t.Fatalf("bounded event failed ValidateNative: %v", err)
	}
	if len(batch.Events[0].Message) != MaxMessageBytes {
		t.Errorf("message len=%d want %d", len(batch.Events[0].Message), MaxMessageBytes)
	}
	if !strings.Contains(string(batch.Events[0].Attributes), `"exception.type":"SyntheticError"`) {
		t.Errorf("priority error key should survive 128-member trimming")
	}

	// 2. Event still > 32 KiB after per-string truncation -> dropped as ReasonEventTooLarge.
	huge := map[string]any{"level": "INFO", "msg": "huge"}
	for i := 0; i < 10; i++ {
		huge[fmt.Sprintf("s_%d", i)] = strings.Repeat("x", 6000)
	}
	rawHuge, _ := json.Marshal(huge)
	_, status, reason = ParsePayload(string(rawHuge), JournaldMeta{}, ParseOptions{
		MinSeverity: 1,
		Now:         func() time.Time { return now },
	})
	if status != ParseDropped || reason != ReasonEventTooLarge {
		t.Fatalf("expected ReasonEventTooLarge drop, got status=%v reason=%v", status, reason)
	}

	// 3. Stale timestamp (> 7d) dropped cleanly without journald realtime fallback.
	stale := `{"time":"2020-01-01T00:00:00Z","level":"INFO","msg":"ancient"}`
	_, status, reason = ParsePayload(stale, JournaldMeta{}, ParseOptions{
		MinSeverity: 1,
		Now:         func() time.Time { return now },
	})
	if status != ParseDropped || reason != ReasonInvalidEvent {
		t.Fatalf("expected ReasonInvalidEvent for stale timestamp, got status=%v reason=%v", status, reason)
	}

	// 4. Stale app clock falls back to in-window journald __REALTIME_TIMESTAMP.
	ev, status, reason = ParsePayload(stale, JournaldMeta{
		FromJournald:      true,
		HasRealtime:       true,
		RealtimeTimestamp: now.Add(-2 * time.Second),
	}, ParseOptions{
		MinSeverity: 1,
		Now:         func() time.Time { return now },
	})
	if status != ParseOK {
		t.Fatalf("expected fallback to journald timestamp, got status=%v reason=%v", status, reason)
	}
	var parsed model.Event
	_ = json.Unmarshal(ev.Data, &parsed)
	if parsed.EventTime != now.Add(-2*time.Second).Format("2006-01-02T15:04:05.000000Z") {
		t.Errorf("fallback EventTime = %q", parsed.EventTime)
	}
}

func TestParseJournaldAndPlainTextFallback(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	rtMicros := now.Add(-time.Second).UnixMicro()

	// 1. Journald byte-array MESSAGE containing invalid UTF-8 + plain-text panic escalation.
	msgBytes := append([]byte("panic: crash "), 0xff, 0xfe)
	intArr := make([]int, len(msgBytes))
	for i, b := range msgBytes {
		intArr[i] = int(b)
	}
	entryObj := map[string]any{
		"__CURSOR":             "s=abc;i=1",
		"__REALTIME_TIMESTAMP": fmt.Sprintf("%d", rtMicros),
		"PRIORITY":             "6",
		"_SYSTEMD_UNIT":        "demo.service",
		"_PID":                 "4321",
		"MESSAGE":              intArr,
	}
	rawEntry, _ := json.Marshal(entryObj)
	payload, meta, ok, err := ParseJournaldEntry(rawEntry)
	if err != nil || !ok {
		t.Fatalf("ParseJournaldEntry failed: ok=%v err=%v", ok, err)
	}
	if meta.Cursor != "s=abc;i=1" || meta.Priority != 6 || meta.Unit != "demo.service" || meta.PID != "4321" {
		t.Fatalf("unexpected meta: %+v", meta)
	}

	ev, status, reason := ParsePayload(payload, meta, ParseOptions{
		MinSeverity: 9,
		Now:         func() time.Time { return now },
	})
	if status != ParseOK {
		t.Fatalf("ParsePayload status=%v reason=%v", status, reason)
	}
	var parsed model.Event
	if err := json.Unmarshal(ev.Data, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.SeverityNumber != 21 || parsed.SeverityText != "FATAL" {
		t.Errorf("expected panic escalation to FATAL, got (%d, %q)", parsed.SeverityNumber, parsed.SeverityText)
	}
	if !strings.Contains(string(parsed.Attributes), `"format":"text"`) {
		t.Errorf("expected format=text attribute: %s", parsed.Attributes)
	}
	if !strings.Contains(string(parsed.Attributes), `"systemd":{"pid":"4321","unit":"demo.service"}`) {
		t.Errorf("expected systemd metadata: %s", parsed.Attributes)
	}

	// 2. BuildJournalctlArgs precedence: cursor > since > --lines 0.
	gotCursor := BuildJournalctlArgs("demo.service", "cur-1", "1 hour ago")
	if strings.Join(gotCursor, " ") != "--unit demo.service --output json --follow --after-cursor cur-1" {
		t.Errorf("cursor args = %v", gotCursor)
	}
	gotSince := BuildJournalctlArgs("demo.service", "", "1 hour ago")
	if strings.Join(gotSince, " ") != "--unit demo.service --output json --follow --since 1 hour ago" {
		t.Errorf("since args = %v", gotSince)
	}
	gotFresh := BuildJournalctlArgs("demo.service", "", "")
	if strings.Join(gotFresh, " ") != "--unit demo.service --output json --follow --lines 0" {
		t.Errorf("fresh args = %v", gotFresh)
	}
}

func TestReadBoundedLineOversized(t *testing.T) {
	oversized := strings.Repeat("A", MaxLineBytes+10000)
	input := oversized + "\nnormal line\n"
	br := bufio.NewReaderSize(strings.NewReader(input), 1024)

	line1, trunc1, err := readBoundedLine(br, MaxLineBytes)
	if err != nil || !trunc1 || len(line1) != MaxLineBytes {
		t.Fatalf("line1: len=%d trunc=%v err=%v", len(line1), trunc1, err)
	}
	line2, trunc2, err := readBoundedLine(br, MaxLineBytes)
	if err != nil || trunc2 || string(line2) != "normal line" {
		t.Fatalf("line2: %q trunc=%v err=%v", string(line2), trunc2, err)
	}
}

func TestCursorAtomicPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "cursor")

	cur, err := ReadCursor(path)
	if err != nil || cur != "" {
		t.Fatalf("missing ReadCursor = (%q, %v)", cur, err)
	}
	if err := WriteCursorAtomic(path, "s=1;i=100"); err != nil {
		t.Fatalf("WriteCursorAtomic: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("cursor perms = %#o, want 0600", fi.Mode().Perm())
	}
	cur, err = ReadCursor(path)
	if err != nil || cur != "s=1;i=100" {
		t.Fatalf("ReadCursor = (%q, %v)", cur, err)
	}
	if err := WriteCursorAtomic(path, "s=1;i=200"); err != nil {
		t.Fatal(err)
	}
	cur, err = ReadCursor(path)
	if err != nil || cur != "s=1;i=200" {
		t.Fatalf("ReadCursor after overwrite = (%q, %v)", cur, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "cursor" {
		t.Fatalf("expected only cursor file, found: %v", entries)
	}
}

func TestRedirectNeverFollowed(t *testing.T) {
	targetHit := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/api/v1/batches", http.StatusFound)
	}))
	defer redirector.Close()

	sh, err := New(Config{
		Endpoint:      redirector.URL,
		Token:         "synthetic_token_redirect_test",
		FlushInterval: 50 * time.Millisecond,
		RetryBudget:   2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, status, _ := ParsePayload(`{"level":"INFO","msg":"redirect check"}`, JournaldMeta{}, sh.ParseOptions())
	if status != ParseOK {
		t.Fatal("parse failed")
	}
	sh.Enqueue(ev)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = sh.Close(ctx)

	if targetHit {
		t.Fatal("HTTP redirect was followed; Bearer token would have been leaked")
	}
	st := sh.Stats()
	if st.Dropped[ReasonRejected.String()] != 1 {
		t.Fatalf("expected 1 rejected event on 302, got stats=%+v", st)
	}
}

func TestParseMultiLanguageLoggerDialects(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	epochMS := now.Add(-2 * time.Second).UnixMilli()
	tsISO := now.Add(-2 * time.Second).Format("2006-01-02T15:04:05.000000Z")
	traceID := "0123456789abcdef0123456789abcdef"
	spanID := "0123456789abcdef"

	cases := []struct {
		name        string
		line        string
		wantSevNum  int
		wantSevText string
		wantMsg     string
		wantTime    string
		wantTrace   string
		wantSpan    string
	}{
		{
			name:        "pino default epoch-ms and numeric level 50",
			line:        fmt.Sprintf(`{"level":50,"time":%d,"msg":"checkout failed","trace_id":%q,"span_id":%q,"err":{"type":"TypeError","message":"boom","stack":"TypeError: boom\n    at checkout (/app/orders.js:42:5)"}}`, epochMS, traceID, spanID),
			wantSevNum:  17,
			wantSevText: "ERROR",
			wantMsg:     "checkout failed",
			wantTime:    tsISO,
			wantTrace:   traceID,
			wantSpan:    spanID,
		},
		{
			name:        "python structlog event and timestamp",
			line:        fmt.Sprintf(`{"timestamp":%q,"level":"warning","event":"cache miss","sku":"demo-1"}`, tsISO),
			wantSevNum:  13,
			wantSevText: "WARN",
			wantMsg:     "cache miss",
			wantTime:    tsISO,
		},
		{
			name:        "rust tracing-subscriber json fields.message and span trace",
			line:        fmt.Sprintf(`{"timestamp":%q,"level":"ERROR","fields":{"message":"db query failed","attempt":2},"target":"demo_api::orders","span":{"name":"http_request","trace_id":%q,"span_id":%q}}`, tsISO, traceID, spanID),
			wantSevNum:  17,
			wantSevText: "ERROR",
			wantMsg:     "db query failed",
			wantTime:    tsISO,
			wantTrace:   traceID,
			wantSpan:    spanID,
		},
		{
			name:        "ruby rails severity and timestamp",
			line:        fmt.Sprintf(`{"timestamp":%q,"severity":"ERROR","message":"record not found","http.status":404}`, tsISO),
			wantSevNum:  17,
			wantSevText: "ERROR",
			wantMsg:     "record not found",
			wantTime:    tsISO,
		},
		{
			name:        "php monolog datetime numeric level 400 and level_name",
			line:        `{"message":"payment gateway error","context":{"order_id":99},"level":400,"level_name":"ERROR","channel":"billing","datetime":"2026-06-15T11:59:58+00:00","extra":{}}`,
			wantSevNum:  17,
			wantSevText: "ERROR",
			wantMsg:     "payment gateway error",
			wantTime:    tsISO,
		},
		{
			name:        "php monolog NOTICE string level_name",
			line:        `{"message":"deprecation notice","level_name":"NOTICE","datetime":"2026-06-15T11:59:58+00:00"}`,
			wantSevNum:  9,
			wantSevText: "INFO",
			wantMsg:     "deprecation notice",
			wantTime:    tsISO,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev, status, reason := ParsePayload(tc.line, JournaldMeta{}, ParseOptions{
				MinSeverity: 1,
				Now:         func() time.Time { return now },
			})
			if status != ParseOK {
				t.Fatalf("ParsePayload status=%v reason=%v", status, reason)
			}
			rawBatch := fmt.Sprintf(`{"version":1,"batch_id":"11111111-2222-4333-8444-555555555555","events":[%s]}`, ev.Data)
			batch, err := model.ValidateNative([]byte(rawBatch))
			if err != nil {
				t.Fatalf("ValidateNative failed: %v\npayload: %s", err, ev.Data)
			}
			got := batch.Events[0]
			if got.SeverityNumber != tc.wantSevNum || got.SeverityText != tc.wantSevText {
				t.Errorf("severity = (%d, %q), want (%d, %q)", got.SeverityNumber, got.SeverityText, tc.wantSevNum, tc.wantSevText)
			}
			if got.Message != tc.wantMsg {
				t.Errorf("message = %q, want %q", got.Message, tc.wantMsg)
			}
			if got.EventTime != tc.wantTime {
				t.Errorf("event_time = %q, want %q", got.EventTime, tc.wantTime)
			}
			if tc.wantTrace != "" {
				if got.TraceID == nil || *got.TraceID != tc.wantTrace {
					t.Errorf("trace_id = %v, want %q", got.TraceID, tc.wantTrace)
				}
			}
			if tc.wantSpan != "" {
				if got.SpanID == nil || *got.SpanID != tc.wantSpan {
					t.Errorf("span_id = %v, want %q", got.SpanID, tc.wantSpan)
				}
			}
		})
	}

	// Ensure small numeric time and explicit msg+event do not drop app attributes.
	ev, status, _ := ParsePayload(`{"level":"INFO","msg":"order done","event":"order.created","time":42}`, JournaldMeta{}, ParseOptions{
		MinSeverity: 1,
		Now:         func() time.Time { return now },
	})
	if status != ParseOK {
		t.Fatalf("expected ParseOK, got %v", status)
	}
	if !strings.Contains(string(ev.Data), `"event":"order.created"`) || !strings.Contains(string(ev.Data), `"time":42`) {
		t.Fatalf("expected non-timestamp time and event attr preserved, got: %s", ev.Data)
	}

	// Ensure unflattened Rust tracing fields.exception.* are promoted to top-level attributes
	// and unrelated non-level level_name alongside Pino numeric level is preserved.
	rustPanic := fmt.Sprintf(`{"timestamp":%q,"level":"ERROR","fields":{"message":"application panic","exception.type":"panic","exception.message":"index out of bounds","exception.stacktrace":"0: demo_api::run\n  at ./src/main.rs:10:5"},"target":"demo_api"}`, tsISO)
	evRust, statusRust, _ := ParsePayload(rustPanic, JournaldMeta{}, ParseOptions{MinSeverity: 1, Now: func() time.Time { return now }})
	if statusRust != ParseOK {
		t.Fatalf("expected rust panic ParseOK, got %v", statusRust)
	}
	if !strings.Contains(string(evRust.Data), `"exception.type":"panic"`) || !strings.Contains(string(evRust.Data), `"exception.stacktrace"`) {
		t.Fatalf("expected promoted exception.* attrs from fields, got: %s", evRust.Data)
	}

	pinoCustom := fmt.Sprintf(`{"level":30,"time":%d,"msg":"game stage","level_name":"dungeon_3"}`, epochMS)
	evPino, statusPino, _ := ParsePayload(pinoCustom, JournaldMeta{}, ParseOptions{MinSeverity: 1, Now: func() time.Time { return now }})
	if statusPino != ParseOK {
		t.Fatalf("expected pino custom ParseOK, got %v", statusPino)
	}
	if !strings.Contains(string(evPino.Data), `"level_name":"dungeon_3"`) {
		t.Fatalf("expected non-severity level_name preserved, got: %s", evPino.Data)
	}
}

func TestBoundedQueueDropReasons(t *testing.T) {
	// Block HTTP so events stay in queue until Close cancels.
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer func() {
		close(block)
		srv.Close()
	}()

	sh, err := New(Config{
		Endpoint:      srv.URL,
		Token:         "synthetic_token_queue_bounds",
		FlushInterval: 10 * time.Second,
		QueueEvents:   2,
		QueueBytes:    64 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, status, _ := ParsePayload(`{"level":"INFO","msg":"q"}`, JournaldMeta{}, sh.ParseOptions())
	if status != ParseOK {
		t.Fatal("parse failed")
	}
	if _, ok := sh.Enqueue(ev); !ok {
		t.Fatal("first enqueue should succeed")
	}
	if _, ok := sh.Enqueue(ev); !ok {
		t.Fatal("second enqueue should succeed")
	}
	if reason, ok := sh.Enqueue(ev); ok || reason != ReasonQueueFull {
		t.Fatalf("third enqueue = (%v, %v), want (queue_full, false)", reason, ok)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = sh.Close(ctx)

	if st := sh.Stats(); st.Dropped[ReasonQueueFull.String()] != 1 {
		t.Fatalf("expected 1 queue_full drop, got %+v", st)
	}
}
