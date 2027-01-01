package ship

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/getledge/ledge/internal/model"
)

// JournaldMeta carries optional journald envelope metadata extracted from a
// `journalctl --output json` record.
type JournaldMeta struct {
	FromJournald      bool
	Cursor            string
	RealtimeTimestamp time.Time
	HasRealtime       bool
	Priority          int // 0..7, or -1 if absent
	Unit              string
	PID               string
	Hostname          string
}

// ParseOptions controls parsing, filtering, redaction, and admission window checks.
type ParseOptions struct {
	MinSeverity int
	Secrets     []string // write token plus any --extra-secret literals
	Now         func() time.Time
}

// ParsedEvent is a validated, redacted, marshaled NATIVE-V1 event ready to enqueue.
type ParsedEvent struct {
	Data           []byte
	SeverityNumber int
	SeverityIndex  int // 0..5 (TRACE..FATAL)
	Cursor         string
}

// ParseStatus indicates the outcome of parsing one log payload.
type ParseStatus int

const (
	ParseOK ParseStatus = iota
	ParseSkipped
	ParseFiltered
	ParseDropped
)

// DropReason identifies why an event or batch was dropped without exposing payload data.
type DropReason int

const (
	ReasonParseError DropReason = iota
	ReasonInvalidEvent
	ReasonEventTooLarge
	ReasonQueueFull
	ReasonQueueBytes
	ReasonUnauthorized
	ReasonRejected
	ReasonInvalidReceipt
	ReasonRetryExhausted
	ReasonShutdown
	numReasons
)

var reasonNames = [numReasons]string{
	"parse_error",
	"invalid_event",
	"event_too_large",
	"queue_full",
	"queue_bytes",
	"unauthorized",
	"rejected",
	"invalid_receipt",
	"retry_exhausted",
	"shutdown_unsent",
}

func (r DropReason) String() string {
	if r < 0 || r >= numReasons {
		return "unknown"
	}
	return reasonNames[r]
}

var (
	// Keys containing these fragments (case-insensitive) are recursively dropped.
	sensitiveKeyFragments = []string{
		"password", "secret", "token", "authorization",
		"cookie", "header", "body", "credential",
	}

	// Reserved root attribute keys in NATIVE-V1 are prefixed with attr_.
	reservedRootKeys = map[string]struct{}{
		"workspace_id": {},
		"source_id":    {},
		"received_at":  {},
		"ingest_id":    {},
		"service":      {},
		"environment":  {},
	}

	// Error tracking keys are prioritized when trimming attributes to <= 128 members.
	priorityRootKeys = map[string]struct{}{
		"exception.type":       {},
		"exception.message":    {},
		"exception.stacktrace": {},
		"error.type":           {},
		"error.message":        {},
		"error.stack":          {},
		"err":                  {},
		"err.type":             {},
		"err.message":          {},
		"err.stack":            {},
		"code.function":        {},
		"code.filepath":        {},
		"logger":               {},
		"target":               {},
		"channel":              {},
	}

	spanIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

func validSpanID(s string) bool {
	return len(s) == 16 && spanIDRe.MatchString(s) && s != "0000000000000000"
}

func shouldDropKey(key string) bool {
	lower := strings.ToLower(key)
	for _, frag := range sensitiveKeyFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

// ParseJournaldEntry decodes one line from `journalctl --output json`.
// It handles both string MESSAGE and uint8 byte-array MESSAGE representations.
func ParseJournaldEntry(line []byte) (string, JournaldMeta, bool, error) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return "", JournaldMeta{}, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil {
		return "", JournaldMeta{}, false, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", JournaldMeta{}, false, errors.New("trailing data in journald JSON")
	}

	meta := JournaldMeta{
		FromJournald: true,
		Priority:     -1,
	}
	if s, ok := raw["__CURSOR"].(string); ok {
		meta.Cursor = strings.TrimSpace(s)
	}
	if us, ok := extractInt64Field(raw["__REALTIME_TIMESTAMP"]); ok && us > 0 {
		meta.RealtimeTimestamp = time.UnixMicro(us).UTC()
		meta.HasRealtime = true
	}
	if p, ok := extractInt64Field(raw["PRIORITY"]); ok && p >= 0 && p <= 7 {
		meta.Priority = int(p)
	}
	if s, ok := raw["_SYSTEMD_UNIT"].(string); ok {
		meta.Unit = strings.TrimSpace(s)
	}
	if pid, ok := extractStringOrNumber(raw["_PID"]); ok {
		meta.PID = strings.TrimSpace(pid)
	}
	if s, ok := raw["_HOSTNAME"].(string); ok {
		meta.Hostname = strings.TrimSpace(s)
	}

	msgVal, exists := raw["MESSAGE"]
	if !exists || msgVal == nil {
		return "", meta, false, nil
	}
	var payload string
	switch v := msgVal.(type) {
	case string:
		payload = sanitizeUTF8(v)
	case []any:
		buf := make([]byte, 0, len(v))
		for _, elem := range v {
			n, ok := extractInt64Field(elem)
			if !ok || n < 0 || n > 255 {
				return "", meta, false, errors.New("invalid byte array MESSAGE in journald JSON")
			}
			buf = append(buf, byte(n))
		}
		payload = sanitizeUTF8(string(buf))
	default:
		return "", meta, false, errors.New("unsupported MESSAGE type in journald JSON")
	}

	if strings.TrimSpace(payload) == "" {
		return "", meta, false, nil
	}
	return payload, meta, true, nil
}

func extractInt64Field(v any) (int64, bool) {
	switch val := v.(type) {
	case json.Number:
		n, err := val.Int64()
		return n, err == nil
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

func extractStringOrNumber(v any) (string, bool) {
	switch val := v.(type) {
	case string:
		return val, true
	case json.Number:
		return val.String(), true
	default:
		return "", false
	}
}

// ParsePayload parses a single log payload (JSON object or plain text),
// applies filtering, redaction, NATIVE-V1 bounds, and returns the serialized
// model.Event bytes ready for batching.
func ParsePayload(payload string, meta JournaldMeta, opts ParseOptions) (ParsedEvent, ParseStatus, DropReason) {
	payload = sanitizeUTF8(payload)
	trimmed := strings.TrimSpace(payload)
	if trimmed == "" {
		return ParsedEvent{}, ParseSkipped, 0
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	minSev := opts.MinSeverity
	if minSev <= 0 {
		minSev = 9 // default INFO
	}

	if strings.HasPrefix(trimmed, "{") {
		if obj, ok := decodeJSONObject(trimmed); ok {
			return buildStructuredEvent(obj, meta, opts.Secrets, minSev, now)
		}
	}
	return buildPlainTextEvent(trimmed, meta, opts.Secrets, minSev, now)
}

func decodeJSONObject(s string) (map[string]any, bool) {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return obj, true
}

func buildStructuredEvent(obj map[string]any, meta JournaldMeta, secrets []string, minSev int, now time.Time) (ParsedEvent, ParseStatus, DropReason) {
	// 1. Timestamp extraction and admission window check.
	eventTime, ok := extractEventTime(obj, meta, now)
	if !ok {
		return ParsedEvent{}, ParseDropped, ReasonInvalidEvent
	}

	// 2. Severity parsing and min-level filtering.
	sevNum, sevText := extractEventLevel(obj, meta)
	if sevNum < minSev {
		return ParsedEvent{}, ParseFiltered, 0
	}

	// 3. Message extraction (msg, message, structlog event, or Rust tracing fields.message).
	msg := extractEventMessage(obj)
	msg = scrubAndTruncate(msg, secrets, MaxMessageBytes)

	// 3b. Promote Rust tracing-subscriber nested fields.exception.* / fields.error.* keys
	// so stock unflattened JSON output populates Ledge /errors automatically.
	promoteNestedErrorFields(obj)

	// 4. Trace and span correlation extraction (top-level or Rust tracing span object).
	// Never send span_id without a valid trace_id.
	traceID, spanID := extractTraceAndSpan(obj)

	// 5. Remaining fields -> sanitized, bounded attributes.
	remaining := MaxAttributes
	attrs := sanitizeObject(obj, 1, &remaining, secrets)
	if meta.FromJournald {
		attachSystemdMeta(attrs, meta, &remaining, secrets)
	}

	return finalizeEvent(eventTime, sevNum, sevText, msg, attrs, traceID, spanID, meta.Cursor)
}

func buildPlainTextEvent(trimmed string, meta JournaldMeta, secrets []string, minSev int, now time.Time) (ParsedEvent, ParseStatus, DropReason) {
	// 1. Event time from journald __REALTIME_TIMESTAMP or now.
	var eventTime time.Time
	if meta.HasRealtime {
		if !inAdmissionWindow(meta.RealtimeTimestamp, now) {
			return ParsedEvent{}, ParseDropped, ReasonInvalidEvent
		}
		eventTime = meta.RealtimeTimestamp.UTC()
	} else {
		eventTime = now.UTC()
	}

	// 2. Severity from journald PRIORITY escalated by line text.
	sevNum, sevText := 9, "INFO"
	if meta.Priority >= 0 {
		sevNum, sevText = priorityToSeverity(meta.Priority)
	}
	textSevNum, textSevText := inferTextSeverity(trimmed)
	if textSevNum > sevNum {
		sevNum, sevText = textSevNum, textSevText
	}
	if sevNum < minSev {
		return ParsedEvent{}, ParseFiltered, 0
	}

	msg := scrubAndTruncate(trimmed, secrets, MaxMessageBytes)

	remaining := MaxAttributes
	attrs := map[string]any{"format": "text"}
	remaining--
	if meta.FromJournald {
		attachSystemdMeta(attrs, meta, &remaining, secrets)
	}

	return finalizeEvent(eventTime, sevNum, sevText, msg, attrs, nil, nil, meta.Cursor)
}

func finalizeEvent(
	eventTime time.Time,
	sevNum int,
	sevText string,
	msg string,
	attrs map[string]any,
	traceID *string,
	spanID *string,
	cursor string,
) (ParsedEvent, ParseStatus, DropReason) {
	rawAttrs, err := marshalCompact(attrs)
	if err != nil {
		return ParsedEvent{}, ParseDropped, ReasonInvalidEvent
	}
	if err := model.ValidateAttributes(rawAttrs); err != nil {
		return ParsedEvent{}, ParseDropped, ReasonInvalidEvent
	}

	ev := model.Event{
		EventID:        newUUIDv4(),
		EventTime:      eventTime.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z"),
		SeverityNumber: sevNum,
		SeverityText:   sevText,
		Message:        msg,
		Attributes:     json.RawMessage(rawAttrs),
		TraceID:        traceID,
		SpanID:         spanID,
	}
	data, err := marshalCompact(ev)
	if err != nil {
		return ParsedEvent{}, ParseDropped, ReasonInvalidEvent
	}
	if len(data) > MaxEventBytes {
		return ParsedEvent{}, ParseDropped, ReasonEventTooLarge
	}
	if err := model.ValidateJSON(data); err != nil {
		return ParsedEvent{}, ParseDropped, ReasonInvalidEvent
	}

	return ParsedEvent{
		Data:           data,
		SeverityNumber: sevNum,
		SeverityIndex:  (sevNum - 1) / 4,
		Cursor:         cursor,
	}, ParseOK, 0
}

func marshalCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// inAdmissionWindow checks NATIVE-V1 [-7d, +5m] with a 15-second transit margin
// so borderline events do not poison a batch at server admission time.
func inAdmissionWindow(t, now time.Time) bool {
	if t.After(now.Add(4*time.Minute + 45*time.Second)) {
		return false
	}
	if t.Before(now.Add(-7*24*time.Hour + 15*time.Second)) {
		return false
	}
	return true
}

func extractEventMessage(obj map[string]any) string {
	for _, key := range []string{"msg", "message", "event"} {
		if v, ok := obj[key].(string); ok {
			delete(obj, key)
			return v
		}
	}
	if fields, ok := obj["fields"].(map[string]any); ok {
		if v, ok := fields["message"].(string); ok {
			delete(fields, "message")
			if len(fields) == 0 {
				delete(obj, "fields")
			}
			return v
		}
	}
	return ""
}

func promoteNestedErrorFields(obj map[string]any) {
	fields, ok := obj["fields"].(map[string]any)
	if !ok || len(fields) == 0 {
		return
	}
	for _, key := range []string{
		"exception.type", "exception.message", "exception.stacktrace",
		"error.type", "error.message", "error.stack",
	} {
		if val, exists := fields[key]; exists {
			if _, already := obj[key]; !already {
				obj[key] = val
			}
			delete(fields, key)
		}
	}
	if len(fields) == 0 {
		delete(obj, "fields")
	}
}

func extractTraceAndSpan(obj map[string]any) (traceID, spanID *string) {
	if rawTrace, ok := obj["trace_id"].(string); ok && model.ValidTraceID(rawTrace) {
		t := rawTrace
		traceID = &t
		delete(obj, "trace_id")
		if rawSpan, ok := obj["span_id"].(string); ok && validSpanID(rawSpan) {
			s := rawSpan
			spanID = &s
			delete(obj, "span_id")
		}
		return traceID, spanID
	}
	if spanObj, ok := obj["span"].(map[string]any); ok {
		if rawTrace, ok := spanObj["trace_id"].(string); ok && model.ValidTraceID(rawTrace) {
			t := rawTrace
			traceID = &t
			delete(spanObj, "trace_id")
			if rawSpan, ok := spanObj["span_id"].(string); ok && validSpanID(rawSpan) {
				s := rawSpan
				spanID = &s
				delete(spanObj, "span_id")
			}
			if len(spanObj) == 0 {
				delete(obj, "span")
			}
		}
	}
	return traceID, spanID
}

func extractEventTime(obj map[string]any, meta JournaldMeta, now time.Time) (time.Time, bool) {
	if rawTime, hasTime := obj["time"]; hasTime {
		if parsed, ok := parseTimestampValue(rawTime, true); ok {
			delete(obj, "time")
			return admitParsedTime(parsed, meta, now)
		}
		if _, isStr := rawTime.(string); isStr || rawTime == nil {
			delete(obj, "time")
		}
	}

	for _, alias := range []string{"timestamp", "datetime"} {
		rawVal, exists := obj[alias]
		if !exists {
			continue
		}
		if parsed, ok := parseTimestampValue(rawVal, alias == "timestamp"); ok {
			delete(obj, alias)
			return admitParsedTime(parsed, meta, now)
		}
	}

	if meta.HasRealtime {
		if inAdmissionWindow(meta.RealtimeTimestamp, now) {
			return meta.RealtimeTimestamp.UTC(), true
		}
		return time.Time{}, false
	}
	return now.UTC(), true
}

func admitParsedTime(parsed time.Time, meta JournaldMeta, now time.Time) (time.Time, bool) {
	parsed = parsed.UTC()
	if inAdmissionWindow(parsed, now) {
		return parsed, true
	}
	// App clock timestamp is outside admission window; fall back to journald
	// realtime timestamp if available and in window, otherwise drop cleanly.
	if meta.HasRealtime && inAdmissionWindow(meta.RealtimeTimestamp, now) {
		return meta.RealtimeTimestamp.UTC(), true
	}
	return time.Time{}, false
}

func parseTimestampValue(raw any, allowEpoch bool) (time.Time, bool) {
	switch v := raw.(type) {
	case string:
		parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(v))
		if err != nil || parsed.IsZero() {
			return time.Time{}, false
		}
		return parsed.UTC(), true
	case json.Number:
		if !allowEpoch {
			return time.Time{}, false
		}
		n, err := v.Int64()
		if err != nil {
			return time.Time{}, false
		}
		switch {
		case n >= 1_000_000_000_000 && n <= 9_999_999_999_999:
			return time.UnixMilli(n).UTC(), true
		case n >= 1_000_000_000 && n <= 9_999_999_999:
			return time.Unix(n, 0).UTC(), true
		default:
			return time.Time{}, false
		}
	default:
		return time.Time{}, false
	}
}

func extractEventLevel(obj map[string]any, meta JournaldMeta) (int, string) {
	if rawLevel, ok := obj["level"]; ok {
		switch v := rawLevel.(type) {
		case string:
			if num, text, parsed := ParseLevelString(v); parsed {
				delete(obj, "level")
				return num, text
			}
		case json.Number:
			if num, text, parsed := parseNumericLevel(v); parsed {
				delete(obj, "level")
				if ln, hasName := obj["level_name"].(string); hasName {
					if _, _, validName := ParseLevelString(ln); validName {
						delete(obj, "level_name")
					}
				}
				return num, text
			}
		}
	}
	for _, alias := range []string{"level_name", "severity"} {
		if rawStr, ok := obj[alias].(string); ok {
			if num, text, parsed := ParseLevelString(rawStr); parsed {
				delete(obj, alias)
				return num, text
			}
		}
	}
	if meta.Priority >= 0 {
		return priorityToSeverity(meta.Priority)
	}
	return 9, "INFO"
}

func parseNumericLevel(n json.Number) (int, string, bool) {
	v, err := n.Int64()
	if err != nil {
		return 0, "", false
	}
	switch v {
	// Pino numeric levels (10..60)
	case 10:
		return 1, "TRACE", true
	case 20:
		return 5, "DEBUG", true
	case 30:
		return 9, "INFO", true
	case 40:
		return 13, "WARN", true
	case 50:
		return 17, "ERROR", true
	case 60:
		return 21, "FATAL", true
	// Monolog / PSR-3 numeric levels (100..600)
	case 100:
		return 5, "DEBUG", true
	case 200, 250:
		return 9, "INFO", true
	case 300:
		return 13, "WARN", true
	case 400:
		return 17, "ERROR", true
	case 500, 550, 600:
		return 21, "FATAL", true
	default:
		return 0, "", false
	}
}

// ParseLevelString parses standard level names and Go slog offset syntax
// (such as "ERROR+4" -> FATAL, "DEBUG-4" -> TRACE).
func ParseLevelString(raw string) (int, string, bool) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return 0, "", false
	}
	switch s {
	case "TRACE":
		return 1, "TRACE", true
	case "DEBUG":
		return 5, "DEBUG", true
	case "INFO", "NOTICE":
		return 9, "INFO", true
	case "WARN", "WARNING":
		return 13, "WARN", true
	case "ERROR", "ERR":
		return 17, "ERROR", true
	case "FATAL", "CRITICAL", "CRIT", "PANIC", "ALERT", "EMERG", "EMERGENCY":
		return 21, "FATAL", true
	}

	// Go slog offset format: BASE+N or BASE-N (e.g., ERROR+4, DEBUG-4).
	idx := strings.IndexAny(s, "+-")
	if idx <= 0 || idx >= len(s)-1 {
		return 0, "", false
	}
	baseName := s[:idx]
	offset, err := strconv.Atoi(s[idx:])
	if err != nil {
		return 0, "", false
	}
	var base int
	switch baseName {
	case "TRACE":
		base = -8
	case "DEBUG":
		base = -4
	case "INFO":
		base = 0
	case "WARN", "WARNING":
		base = 4
	case "ERROR", "ERR":
		base = 8
	case "FATAL":
		base = 12
	default:
		return 0, "", false
	}
	num, text := mapSlogNumericLevel(base + offset)
	return num, text, true
}

func mapSlogNumericLevel(lvl int) (int, string) {
	switch {
	case lvl >= 12:
		return 21, "FATAL"
	case lvl >= 8:
		return 17, "ERROR"
	case lvl >= 4:
		return 13, "WARN"
	case lvl >= 0:
		return 9, "INFO"
	case lvl >= -4:
		return 5, "DEBUG"
	default:
		return 1, "TRACE"
	}
}

func priorityToSeverity(p int) (int, string) {
	switch p {
	case 0, 1, 2:
		return 21, "FATAL"
	case 3:
		return 17, "ERROR"
	case 4:
		return 13, "WARN"
	case 5, 6:
		return 9, "INFO"
	case 7:
		return 5, "DEBUG"
	default:
		return 9, "INFO"
	}
}

func inferTextSeverity(line string) (int, string) {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "panic:") || strings.Contains(lower, "fatal"):
		return 21, "FATAL"
	case strings.Contains(lower, "error") || strings.Contains(lower, "failed"):
		return 17, "ERROR"
	case strings.Contains(lower, "warn"):
		return 13, "WARN"
	default:
		return 0, ""
	}
}

func sanitizeObject(src map[string]any, depth int, remaining *int, secrets []string) map[string]any {
	out := make(map[string]any)
	if len(src) == 0 || *remaining <= 0 {
		return out
	}

	keys := make([]string, 0, len(src))
	for k := range src {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if depth == 1 {
			_, pi := priorityRootKeys[keys[i]]
			_, pj := priorityRootKeys[keys[j]]
			if pi != pj {
				return pi
			}
			_, ri := reservedRootKeys[keys[i]]
			_, rj := reservedRootKeys[keys[j]]
			if ri != rj {
				return !ri // non-reserved before renamed reserved keys
			}
		}
		return keys[i] < keys[j]
	})

	for _, rawKey := range keys {
		if *remaining <= 0 {
			break
		}
		if shouldDropKey(rawKey) {
			continue
		}
		key := sanitizeUTF8(rawKey)
		key = scrubLiterals(key, secrets)
		if shouldDropKey(key) {
			continue
		}
		if depth == 1 {
			if _, reserved := reservedRootKeys[key]; reserved {
				key = "attr_" + key
			}
		}
		key = truncateUTF8(key, MaxKeyBytes)
		if _, exists := out[key]; exists {
			continue
		}

		// Reserve 1 member slot for this key before recursing into child containers.
		*remaining--
		val, keep := sanitizeValue(src[rawKey], depth+1, remaining, secrets)
		if !keep {
			*remaining++
			continue
		}
		out[key] = val
	}
	return out
}

func sanitizeValue(v any, depth int, remaining *int, secrets []string) (any, bool) {
	switch val := v.(type) {
	case nil:
		return nil, true
	case bool:
		return val, true
	case string:
		return scrubAndTruncate(val, secrets, MaxStringBytes), true
	case json.Number:
		return sanitizeNumber(val)
	case map[string]any:
		if depth > MaxNesting {
			return nil, false
		}
		sub := sanitizeObject(val, depth, remaining, secrets)
		if len(val) > 0 && len(sub) == 0 {
			// All child keys were redacted or exceeded bounds; drop empty container.
			return nil, false
		}
		return sub, true
	case []any:
		if depth > MaxNesting {
			return nil, false
		}
		limit := len(val)
		if limit > MaxArrayLength {
			limit = MaxArrayLength
		}
		arr := make([]any, 0, limit)
		for i := 0; i < limit; i++ {
			elem, keep := sanitizeValue(val[i], depth+1, remaining, secrets)
			if keep {
				arr = append(arr, elem)
			}
		}
		return arr, true
	default:
		return nil, false
	}
}

func sanitizeNumber(n json.Number) (any, bool) {
	s := n.String()
	if !strings.ContainsAny(s, ".eE") {
		i, err := n.Int64()
		if err != nil {
			return nil, false
		}
		return i, true
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, false
	}
	if f == 0 && hasNonZeroMantissa(s) {
		return nil, false
	}
	if f == 0 {
		if math.Signbit(f) {
			return json.Number("-0.0"), true
		}
		return json.Number("0.0"), true
	}
	fs := strconv.FormatFloat(f, 'g', -1, 64)
	if !strings.ContainsAny(fs, ".eE") {
		fs += ".0"
	}
	return json.Number(fs), true
}

func hasNonZeroMantissa(s string) bool {
	for _, c := range s {
		if c == 'e' || c == 'E' {
			break
		}
		if c >= '1' && c <= '9' {
			return true
		}
	}
	return false
}

func attachSystemdMeta(attrs map[string]any, meta JournaldMeta, remaining *int, secrets []string) {
	if _, exists := attrs["systemd"]; exists {
		return
	}
	unit := scrubAndTruncate(meta.Unit, secrets, 128)
	pid := scrubAndTruncate(meta.PID, secrets, 32)
	if unit == "" && pid == "" {
		return
	}
	needed := 1 // "systemd" key itself
	if unit != "" {
		needed++
	}
	if pid != "" {
		needed++
	}
	if *remaining < needed {
		return
	}
	sd := make(map[string]any, 2)
	if unit != "" {
		sd["unit"] = unit
	}
	if pid != "" {
		sd["pid"] = pid
	}
	attrs["systemd"] = sd
	*remaining -= needed
}

func sanitizeUTF8(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return s
}

func scrubLiterals(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[REDACTED]")
		}
	}
	return s
}

func scrubAndTruncate(s string, secrets []string, maxBytes int) string {
	s = sanitizeUTF8(s)
	s = scrubLiterals(s, secrets)
	return truncateUTF8(s, maxBytes)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func newUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("cryptographic RNG failure")
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
