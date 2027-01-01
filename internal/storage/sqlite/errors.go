package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/getledge/ledge/internal/model"
)

const (
	ErrorStatusOpen     = "open"
	ErrorStatusResolved = "resolved"
	ErrorStatusIgnored  = "ignored"

	maxErrorIssuesPerWorkspace = 2048
	maxErrorTitleBytes         = 256
	maxErrorCulpritBytes       = 256
	maxErrorExceptionTypeBytes = 128
	defaultErrorIssueLimit     = 50
	maxErrorIssueLimit         = 200
)

const createErrorIssuesTableSQL = `CREATE TABLE IF NOT EXISTS error_issues (
	workspace_id TEXT NOT NULL,
	issue_id TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	source_id TEXT NOT NULL,
	exception_type TEXT NOT NULL,
	title TEXT NOT NULL,
	culprit TEXT NOT NULL,
	severity INTEGER NOT NULL,
	status TEXT NOT NULL CHECK(status IN ('open','resolved','ignored')),
	occurrence_count INTEGER NOT NULL,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	sample_ingest_id INTEGER NOT NULL,
	sample_trace_id TEXT NOT NULL DEFAULT '',
	regression_count INTEGER NOT NULL DEFAULT 0,
	resolved_at INTEGER,
	PRIMARY KEY (workspace_id, issue_id),
	UNIQUE (workspace_id, fingerprint)
)`

const createErrorIssuesWSStatusIndexSQL = `CREATE INDEX IF NOT EXISTS idx_error_issues_ws_status ON error_issues(workspace_id, status, last_seen DESC, issue_id ASC)`

const createErrorIssuesWSLastSeenIndexSQL = `CREATE INDEX IF NOT EXISTS idx_error_issues_ws_last_seen ON error_issues(workspace_id, last_seen DESC, issue_id ASC)`

var (
	errorIssueIDRe = regexp.MustCompile(`^err_[0-9a-f]{16}$`)

	errNormTimestampRe = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})`)
	errNormUUIDRe      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	errNormIPv4Re      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	errNormHexPrefRe   = regexp.MustCompile(`(?i)\b0x[0-9a-f]+\b`)
	errNormHexBareRe   = regexp.MustCompile(`\b[0-9a-fA-F]{8,}\b`)
	errNormDigitsRe    = regexp.MustCompile(`\d+`)
	errNormSpaceRe     = regexp.MustCompile(`\s+`)
)

// ErrorInfo holds structured error fields extracted from a single log event.
type ErrorInfo struct {
	ExceptionType string
	Title         string
	Culprit       string
	Stacktrace    string
}

// ErrorIssue represents one workspace-scoped grouped error issue.
type ErrorIssue struct {
	WorkspaceID     string `json:"workspace_id"`
	IssueID         string `json:"issue_id"`
	Fingerprint     string `json:"fingerprint"`
	SourceID        string `json:"source_id"`
	ExceptionType   string `json:"exception_type"`
	Title           string `json:"title"`
	Culprit         string `json:"culprit"`
	Severity        int    `json:"severity"`
	Status          string `json:"status"`
	OccurrenceCount int64  `json:"occurrence_count"`
	FirstSeen       string `json:"first_seen"`
	LastSeen        string `json:"last_seen"`
	SampleIngestID  string `json:"sample_ingest_id"`
	SampleTraceID   string `json:"sample_trace_id,omitempty"`
	RegressionCount int64  `json:"regression_count"`
	ResolvedAt      string `json:"resolved_at,omitempty"`
}

// ErrorIssueFilter filters ListErrorIssues results.
type ErrorIssueFilter struct {
	Status   string
	SourceID string
	Limit    int
}

// ErrorIssueDetail bundles an error issue with its latest retained sample event
// and extracted stack trace.
type ErrorIssueDetail struct {
	Issue       ErrorIssue    `json:"issue"`
	SampleEvent *model.Record `json:"sample_event,omitempty"`
	Stacktrace  string        `json:"stacktrace,omitempty"`
}

// IsValidErrorIssueID reports whether id matches the deterministic err_<16-hex> format.
func IsValidErrorIssueID(id string) bool {
	return errorIssueIDRe.MatchString(id)
}

// IsValidErrorStatus reports whether status is a valid persisted issue state.
func IsValidErrorStatus(status string) bool {
	switch status {
	case ErrorStatusOpen, ErrorStatusResolved, ErrorStatusIgnored:
		return true
	default:
		return false
	}
}

// NormalizeErrorToken replaces volatile tokens (RFC3339 timestamps, UUIDs,
// IPv4 addresses, hex tokens >=8 chars or 0x-prefixed, and numeric IDs) with
// deterministic placeholders so identical errors group into one issue.
func NormalizeErrorToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = errNormTimestampRe.ReplaceAllString(s, "<TS>")
	s = errNormUUIDRe.ReplaceAllString(s, "<UUID>")
	s = errNormIPv4Re.ReplaceAllString(s, "<IP>")
	s = errNormHexPrefRe.ReplaceAllString(s, "<HEX>")
	s = errNormHexBareRe.ReplaceAllStringFunc(s, func(tok string) string {
		if hasHexLetter(tok) {
			return "<HEX>"
		}
		return tok
	})
	s = errNormDigitsRe.ReplaceAllString(s, "<NUM>")
	s = errNormSpaceRe.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

func hasHexLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			return true
		}
	}
	return false
}

// ComputeErrorFingerprint returns a deterministic 64-hex SHA-256 fingerprint
// and its corresponding err_<16-hex> issue ID.
func ComputeErrorFingerprint(sourceID, exceptionType, culprit, title string) (fingerprint, issueID string) {
	normCulprit := NormalizeErrorToken(culprit)
	normTitle := NormalizeErrorToken(title)
	payload := sourceID + "|" + strings.TrimSpace(exceptionType) + "|" + normCulprit + "|" + normTitle
	sum := sha256.Sum256([]byte(payload))
	fp := hex.EncodeToString(sum[:])
	return fp, "err_" + fp[:16]
}

// ExtractErrorInfo inspects an event's severity and structured attributes to
// decide whether it represents a trackable error and extracts normalized fields.
func ExtractErrorInfo(sourceID string, severity int, message string, rawAttrs json.RawMessage) (ErrorInfo, bool) {
	attrs := decodeAttrMap(rawAttrs)

	excType, hasExcType := lookupAttrString(attrs, "exception.type")
	excMsg, hasExcMsg := lookupAttrString(attrs, "exception.message")
	excStack, hasExcStack := lookupAttrString(attrs, "exception.stacktrace")
	errType, hasErrType := lookupAttrString(attrs, "error.type")
	errStack, hasErrStack := lookupAttrString(attrs, "error.stack")
	errMsg, _ := lookupAttrString(attrs, "error.message")
	pinoErrType, hasPinoErrType := lookupAttrString(attrs, "err.type")
	pinoErrStack, hasPinoErrStack := lookupAttrString(attrs, "err.stack")
	pinoErrMsg, _ := lookupAttrString(attrs, "err.message")

	hasStructured := hasExcType || hasExcMsg || hasExcStack || hasErrType || hasErrStack || hasPinoErrType || hasPinoErrStack
	if severity < 17 && !hasStructured {
		return ErrorInfo{}, false
	}

	exceptionType := firstNonEmpty(excType, errType, pinoErrType)
	if exceptionType == "" {
		if severity >= 21 {
			exceptionType = "FATAL"
		} else {
			exceptionType = "ERROR"
		}
	}
	exceptionType = truncateUTF8(sanitizeInline(exceptionType), maxErrorExceptionTypeBytes)
	if exceptionType == "" {
		exceptionType = "ERROR"
	}

	stacktrace := firstNonEmpty(excStack, errStack, pinoErrStack)

	titleSrc := firstNonEmpty(excMsg, errMsg, pinoErrMsg, message)
	title := firstNonEmptyLine(titleSrc)
	title = truncateUTF8(sanitizeInline(title), maxErrorTitleBytes)
	if title == "" {
		title = truncateUTF8(exceptionType, maxErrorTitleBytes)
	}

	culprit := extractTopStackFrame(stacktrace)
	if culprit == "" {
		codeFunc, _ := lookupAttrString(attrs, "code.function")
		loggerName, _ := lookupAttrString(attrs, "logger")
		codeFile, _ := lookupAttrString(attrs, "code.filepath")
		rustTarget, _ := lookupAttrString(attrs, "target")
		phpChannel, _ := lookupAttrString(attrs, "channel")
		culprit = firstNonEmpty(codeFunc, loggerName, codeFile, rustTarget, phpChannel, sourceID)
	}
	culprit = truncateUTF8(sanitizeInline(culprit), maxErrorCulpritBytes)
	if culprit == "" {
		culprit = truncateUTF8(sanitizeInline(sourceID), maxErrorCulpritBytes)
	}

	return ErrorInfo{
		ExceptionType: exceptionType,
		Title:         title,
		Culprit:       culprit,
		Stacktrace:    stacktrace,
	}, true
}

func decodeAttrMap(raw json.RawMessage) map[string]any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil
	}
	return obj
}

// lookupAttrString resolves either a flat dotted key (e.g. "exception.type") or
// a nested JSON path (e.g. {"exception":{"type":"..."}}).
func lookupAttrString(obj map[string]any, dotted string) (string, bool) {
	if obj == nil || dotted == "" {
		return "", false
	}
	if v, ok := obj[dotted]; ok {
		if s, okStr := attrValueToString(v); okStr {
			return s, true
		}
	}
	parts := strings.Split(dotted, ".")
	if len(parts) < 2 {
		return "", false
	}
	var cur any = obj
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		next, exists := m[p]
		if !exists {
			return "", false
		}
		cur = next
	}
	return attrValueToString(cur)
}

func attrValueToString(v any) (string, bool) {
	switch val := v.(type) {
	case string:
		if strings.TrimSpace(val) == "" {
			return "", false
		}
		return val, true
	case json.Number:
		s := val.String()
		return s, s != ""
	case bool:
		return strconv.FormatBool(val), true
	default:
		return "", false
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

func extractTopStackFrame(stack string) string {
	if strings.TrimSpace(stack) == "" {
		return ""
	}
	rawLines := strings.Split(stack, "\n")
	lines := make([]string, 0, len(rawLines))
	for _, raw := range rawLines {
		line := strings.TrimSpace(raw)
		if line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return ""
	}

	// 1. Python tracebacks list frames outermost-first; prefer the innermost app frame.
	if frame := extractPythonFrame(lines); frame != "" {
		return frame
	}
	// 2. PHP stack traces (#0 /app/Order.php(42): ...); prefer the first non-vendor frame.
	if frame := extractPHPFrame(lines); frame != "" {
		return frame
	}
	// 3. Rust backtraces (0: crate::fn / at ./src/main.rs:42:5); skip std/panic unwind frames.
	if frame := extractRustFrame(lines); frame != "" {
		return frame
	}
	// 4. Ruby backtraces (/app/orders.rb:42:in `save'); prefer the first non-gem frame.
	if frame := extractRubyFrame(lines); frame != "" {
		return frame
	}
	// 5. JS/TS stack traces (at fn (file.ts:42:12)); skip node: internals / node_modules when app frame exists.
	if frame := extractJSFrame(lines); frame != "" {
		return frame
	}

	// 6. Go, Java, and generic stack traces.
	var fallback string
	for _, line := range lines {
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "traceback (most recent call last)") ||
			strings.HasPrefix(lower, "goroutine ") ||
			strings.HasPrefix(lower, "panic:") ||
			strings.HasPrefix(lower, "caused by:") {
			continue
		}
		if fallback == "" {
			fallback = line
		}
		if strings.HasPrefix(line, "at ") ||
			strings.HasPrefix(line, "File ") ||
			strings.Contains(line, ".go:") ||
			strings.Contains(line, ".py:") ||
			strings.Contains(line, ".js:") ||
			strings.Contains(line, ".ts:") ||
			strings.Contains(line, ".java:") ||
			(strings.Contains(line, "(") && strings.Contains(line, ")")) {
			return line
		}
	}
	return fallback
}

func extractPythonFrame(lines []string) string {
	var lastAny string
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		if !strings.HasPrefix(line, "File ") || !strings.Contains(line, ", line ") {
			continue
		}
		if lastAny == "" {
			lastAny = line
		}
		if !isPythonLibraryFrame(line) {
			return line
		}
	}
	return lastAny
}

func isPythonLibraryFrame(line string) bool {
	return strings.Contains(line, "site-packages/") ||
		strings.Contains(line, "site-packages\\") ||
		strings.Contains(line, "dist-packages/") ||
		strings.Contains(line, "/lib/python") ||
		strings.Contains(line, "<frozen ")
}

func extractPHPFrame(lines []string) string {
	var firstPHP string
	var firstHash string
	for _, line := range lines {
		isPHP := strings.Contains(line, ".php(") || strings.Contains(line, ".php:")
		if isPHP {
			if firstPHP == "" {
				firstPHP = line
			}
			if !strings.Contains(line, "/vendor/") && !strings.Contains(line, "\\vendor\\") {
				return line
			}
		}
		if firstHash == "" && strings.HasPrefix(line, "#0 ") && line != "#0 {main}" {
			firstHash = line
		}
	}
	if firstPHP != "" {
		return firstPHP
	}
	return firstHash
}

func extractRustFrame(lines []string) string {
	hasRustSignal := false
	for _, line := range lines {
		if strings.Contains(line, ".rs:") {
			hasRustSignal = true
			break
		}
		if idx, sym, ok := parseRustNumberedFrame(line); ok && (sym == "rust_begin_unwind" || (idx == 0 && strings.Contains(sym, "::"))) {
			hasRustSignal = true
			break
		}
	}
	if !hasRustSignal {
		return ""
	}

	var firstAny string
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if _, sym, ok := parseRustNumberedFrame(line); ok {
			atPath := ""
			if i+1 < len(lines) && strings.HasPrefix(lines[i+1], "at ") {
				atPath = strings.TrimSpace(strings.TrimPrefix(lines[i+1], "at "))
				i++
			}
			frame := sym
			if atPath != "" {
				frame = sym + " (" + atPath + ")"
			}
			if firstAny == "" {
				firstAny = frame
			}
			if !isRustRuntimeFrame(sym, atPath) {
				return frame
			}
			continue
		}
		if strings.Contains(line, ".rs:") {
			if firstAny == "" {
				firstAny = line
			}
			if !isRustRuntimeFrame(line, line) {
				return line
			}
		}
	}
	return firstAny
}

func parseRustNumberedFrame(line string) (int, string, bool) {
	colon := strings.IndexByte(line, ':')
	if colon <= 0 || colon > 4 {
		return 0, "", false
	}
	if colon+1 >= len(line) || line[colon+1] != ' ' {
		return 0, "", false
	}
	num := 0
	for i := 0; i < colon; i++ {
		if line[i] < '0' || line[i] > '9' {
			return 0, "", false
		}
		num = num*10 + int(line[i]-'0')
	}
	sym := strings.TrimSpace(line[colon+1:])
	if sym == "" {
		return 0, "", false
	}
	return num, sym, true
}

func isRustRuntimeFrame(sym, atPath string) bool {
	for _, prefix := range []string{
		"std::backtrace",
		"std::panicking",
		"std::sys",
		"core::panicking",
		"rust_begin_unwind",
		"__rust_start_panic",
		"backtrace::",
	} {
		if strings.HasPrefix(sym, prefix) {
			return true
		}
	}
	return strings.Contains(atPath, "/rustc/") ||
		strings.Contains(atPath, "/.cargo/registry/") ||
		strings.Contains(atPath, "/cargo/registry/")
}

func extractRubyFrame(lines []string) string {
	var firstAny string
	for _, line := range lines {
		if !strings.Contains(line, ".rb:") {
			continue
		}
		if firstAny == "" {
			firstAny = line
		}
		if !strings.Contains(line, "/gems/") && !strings.HasPrefix(line, "<internal:") {
			return line
		}
	}
	return firstAny
}

func extractJSFrame(lines []string) string {
	var firstAny string
	for _, line := range lines {
		if !strings.HasPrefix(line, "at ") {
			continue
		}
		// Avoid Java stack frames like "at com.example.App.main(App.java:10)" colliding with JS filtering.
		if strings.Contains(line, ".java:") {
			return ""
		}
		if firstAny == "" {
			firstAny = line
		}
		if !isJSRuntimeFrame(line) {
			return line
		}
	}
	return firstAny
}

func isJSRuntimeFrame(line string) bool {
	return strings.Contains(line, "(node:") ||
		strings.Contains(line, " node:") ||
		strings.Contains(line, "/node_modules/") ||
		strings.Contains(line, "\\node_modules\\")
}

func sanitizeInline(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.TrimSpace(s)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimSpace(s[:cut])
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func maybeTrackEventErrorTx(ctx context.Context, tx *sql.Tx, scope model.Scope, ingestID, seenAtMicros int64, e *model.Event) (*ErrorTransition, error) {
	info, ok := ExtractErrorInfo(scope.SourceID, e.SeverityNumber, e.Message, e.Attributes)
	if !ok {
		return nil, nil
	}
	return upsertErrorIssueTx(ctx, tx, scope.WorkspaceID, scope.SourceID, ingestID, seenAtMicros, e.SeverityNumber, derefString(e.TraceID), info)
}

func upsertErrorIssueTx(
	ctx context.Context,
	tx *sql.Tx,
	workspaceID, sourceID string,
	ingestID, seenAtMicros int64,
	severity int,
	traceID string,
	info ErrorInfo,
) (*ErrorTransition, error) {
	fp, issueID := ComputeErrorFingerprint(sourceID, info.ExceptionType, info.Culprit, info.Title)

	var existingID, existingStatus string
	var existingSev int
	var existingOcc, existingReg int64
	err := tx.QueryRowContext(ctx,
		`SELECT issue_id, status, severity, occurrence_count, regression_count FROM error_issues WHERE workspace_id = ? AND fingerprint = ?`,
		workspaceID, fp,
	).Scan(&existingID, &existingStatus, &existingSev, &existingOcc, &existingReg)
	if err == nil {
		_, err = tx.ExecContext(ctx,
			`UPDATE error_issues SET
				title = ?,
				culprit = ?,
				severity = MAX(severity, ?),
				occurrence_count = occurrence_count + 1,
				last_seen = MAX(last_seen, ?),
				sample_ingest_id = ?,
				sample_trace_id = ?,
				regression_count = CASE WHEN status = 'resolved' THEN regression_count + 1 ELSE regression_count END,
				status = CASE WHEN status = 'resolved' THEN 'open' ELSE status END,
				resolved_at = CASE WHEN status = 'resolved' THEN NULL ELSE resolved_at END
			 WHERE workspace_id = ? AND fingerprint = ?`,
			info.Title, info.Culprit, severity, seenAtMicros, ingestID, traceID,
			workspaceID, fp,
		)
		if err != nil {
			return nil, err
		}
		if existingStatus == ErrorStatusResolved {
			sev := severity
			if existingSev > sev {
				sev = existingSev
			}
			return &ErrorTransition{
				Kind:            AlertKindErrorRegression,
				WorkspaceID:     workspaceID,
				SourceID:        sourceID,
				IssueID:         existingID,
				Fingerprint:     fp,
				ExceptionType:   info.ExceptionType,
				Title:           info.Title,
				Culprit:         info.Culprit,
				Severity:        sev,
				OccurrenceCount: existingOcc + 1,
				RegressionCount: existingReg + 1,
				SampleIngestID:  ingestID,
				SampleTraceID:   traceID,
				SeenAtMicros:    seenAtMicros,
			}, nil
		}
		return nil, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	var count int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM error_issues WHERE workspace_id = ?`,
		workspaceID,
	).Scan(&count); err != nil {
		return nil, err
	}
	if count >= maxErrorIssuesPerWorkspace {
		evict := count - maxErrorIssuesPerWorkspace + 1
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM error_issues
			 WHERE workspace_id = ? AND issue_id IN (
				SELECT issue_id FROM error_issues
				WHERE workspace_id = ?
				ORDER BY CASE WHEN status = 'open' THEN 1 ELSE 0 END ASC, last_seen ASC, issue_id ASC
				LIMIT ?
			 )`,
			workspaceID, workspaceID, evict,
		); err != nil {
			return nil, err
		}
	}

	_, err = tx.ExecContext(ctx,
		`INSERT INTO error_issues (
			workspace_id, issue_id, fingerprint, source_id, exception_type,
			title, culprit, severity, status, occurrence_count,
			first_seen, last_seen, sample_ingest_id, sample_trace_id,
			regression_count, resolved_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', 1, ?, ?, ?, ?, 0, NULL)`,
		workspaceID, issueID, fp, sourceID, info.ExceptionType,
		info.Title, info.Culprit, severity,
		seenAtMicros, seenAtMicros, ingestID, traceID,
	)
	if err != nil {
		return nil, err
	}
	return &ErrorTransition{
		Kind:            AlertKindErrorNew,
		WorkspaceID:     workspaceID,
		SourceID:        sourceID,
		IssueID:         issueID,
		Fingerprint:     fp,
		ExceptionType:   info.ExceptionType,
		Title:           info.Title,
		Culprit:         info.Culprit,
		Severity:        severity,
		OccurrenceCount: 1,
		RegressionCount: 0,
		SampleIngestID:  ingestID,
		SampleTraceID:   traceID,
		SeenAtMicros:    seenAtMicros,
	}, nil
}

func scanErrorIssue(scanner interface{ Scan(...any) error }) (ErrorIssue, error) {
	var issue ErrorIssue
	var firstSeen, lastSeen, sampleIngest int64
	var resolvedAt sql.NullInt64
	if err := scanner.Scan(
		&issue.WorkspaceID,
		&issue.IssueID,
		&issue.Fingerprint,
		&issue.SourceID,
		&issue.ExceptionType,
		&issue.Title,
		&issue.Culprit,
		&issue.Severity,
		&issue.Status,
		&issue.OccurrenceCount,
		&firstSeen,
		&lastSeen,
		&sampleIngest,
		&issue.SampleTraceID,
		&issue.RegressionCount,
		&resolvedAt,
	); err != nil {
		return ErrorIssue{}, err
	}
	issue.FirstSeen = time.UnixMicro(firstSeen).UTC().Format(time.RFC3339Nano)
	issue.LastSeen = time.UnixMicro(lastSeen).UTC().Format(time.RFC3339Nano)
	issue.SampleIngestID = strconv.FormatInt(sampleIngest, 10)
	if resolvedAt.Valid {
		issue.ResolvedAt = time.UnixMicro(resolvedAt.Int64).UTC().Format(time.RFC3339Nano)
	}
	return issue, nil
}

const errorIssueCols = `workspace_id, issue_id, fingerprint, source_id, exception_type, title, culprit, severity, status, occurrence_count, first_seen, last_seen, sample_ingest_id, sample_trace_id, regression_count, resolved_at`

// ListErrorIssues lists grouped error issues for workspaceID ordered by last_seen DESC.
func (s *Store) ListErrorIssues(ctx context.Context, workspaceID string, filter ErrorIssueFilter) ([]ErrorIssue, error) {
	if workspaceID == "" || !idRe.MatchString(workspaceID) {
		return nil, model.ErrValidation
	}
	status := strings.TrimSpace(filter.Status)
	if status == "" {
		status = ErrorStatusOpen
	}
	if status != "all" && !IsValidErrorStatus(status) {
		return nil, model.ErrValidation
	}
	if filter.SourceID != "" && !idRe.MatchString(filter.SourceID) {
		return nil, model.ErrValidation
	}
	limit := filter.Limit
	if limit == 0 {
		limit = defaultErrorIssueLimit
	}
	if limit < 1 || limit > maxErrorIssueLimit {
		return nil, model.ErrValidation
	}

	var b strings.Builder
	b.WriteString(`SELECT ` + errorIssueCols + ` FROM error_issues WHERE workspace_id = ?`)
	args := []any{workspaceID}
	if status != "all" {
		b.WriteString(` AND status = ?`)
		args = append(args, status)
	}
	if filter.SourceID != "" {
		b.WriteString(` AND source_id = ?`)
		args = append(args, filter.SourceID)
	}
	b.WriteString(` ORDER BY last_seen DESC, issue_id ASC LIMIT ?`)
	args = append(args, limit)

	var issues []ErrorIssue
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		budget.arm(stepLimit(ctx))
		rows, err := conn.QueryContext(ctx, b.String(), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			issue, err := scanErrorIssue(rows)
			if err != nil {
				return err
			}
			issues = append(issues, issue)
		}
		return rows.Err()
	})
	if err != nil {
		var berr *BudgetError
		if errors.As(err, &berr) {
			return nil, ErrTooBroad
		}
		if errors.Is(err, ErrQueryTimeout) || errors.Is(err, context.DeadlineExceeded) || errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			return nil, ErrQueryTimeout
		}
		return nil, ErrStorage
	}
	return issues, nil
}

// GetErrorIssue loads a single workspace-scoped error issue along with its
// latest retained sample log event and extracted stack trace (when retained).
func (s *Store) GetErrorIssue(ctx context.Context, workspaceID, issueID string) (ErrorIssueDetail, error) {
	if workspaceID == "" || !idRe.MatchString(workspaceID) || !IsValidErrorIssueID(issueID) {
		return ErrorIssueDetail{}, ErrNotFound
	}

	cutoff := retentionCutoff(s.now())
	var detail ErrorIssueDetail
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		budget.arm(stepLimit(ctx))
		row := conn.QueryRowContext(ctx,
			`SELECT `+errorIssueCols+` FROM error_issues WHERE workspace_id = ? AND issue_id = ?`,
			workspaceID, issueID,
		)
		issue, err := scanErrorIssue(row)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		detail.Issue = issue

		sampleID, err := strconv.ParseInt(issue.SampleIngestID, 10, 64)
		if err != nil || sampleID <= 0 {
			return nil
		}

		var rec model.Record
		var ingestID, eventTime, receivedAt int64
		var attrs []byte
		var traceID, spanID sql.NullString
		qErr := conn.QueryRowContext(ctx,
			`SELECT ingest_id, event_id, source_id, event_time, received_at, severity_number, severity_text, message, attributes, trace_id, span_id
			 FROM logs
			 WHERE workspace_id = ? AND ingest_id = ?`,
			workspaceID, sampleID,
		).Scan(
			&ingestID, &rec.EventID, &rec.SourceID, &eventTime, &receivedAt,
			&rec.SeverityNumber, &rec.SeverityText, &rec.Message, &attrs, &traceID, &spanID,
		)
		if errors.Is(qErr, sql.ErrNoRows) {
			return nil
		}
		if qErr != nil {
			return qErr
		}
		if receivedAt < cutoff {
			return nil
		}
		rec.IngestID = fmt.Sprintf("%d", ingestID)
		rec.EventTime = time.UnixMicro(eventTime).UTC().Format(time.RFC3339Nano)
		rec.ReceivedAt = time.UnixMicro(receivedAt).UTC().Format(time.RFC3339Nano)
		rec.Attributes = attrs
		if traceID.Valid {
			rec.TraceID = traceID.String
		}
		if spanID.Valid {
			rec.SpanID = spanID.String
		}
		detail.SampleEvent = &rec
		if info, ok := ExtractErrorInfo(rec.SourceID, rec.SeverityNumber, rec.Message, rec.Attributes); ok {
			detail.Stacktrace = info.Stacktrace
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrorIssueDetail{}, ErrNotFound
		}
		if errors.Is(err, ErrQueryTimeout) || errors.Is(err, context.DeadlineExceeded) || errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			return ErrorIssueDetail{}, ErrQueryTimeout
		}
		return ErrorIssueDetail{}, ErrStorage
	}
	return detail, nil
}

// UpdateErrorIssueStatus updates an issue's status ('open', 'resolved', or 'ignored')
// through the single-writer maintenance queue.
func (s *Store) UpdateErrorIssueStatus(ctx context.Context, workspaceID, issueID, status string) (ErrorIssue, error) {
	if !IsValidErrorStatus(status) {
		return ErrorIssue{}, model.ErrValidation
	}
	if workspaceID == "" || !idRe.MatchString(workspaceID) || !IsValidErrorIssueID(issueID) {
		return ErrorIssue{}, ErrNotFound
	}

	var updated ErrorIssue
	err := s.SubmitMaintenance(ctx, 128, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		var resolvedArg any
		if status == ErrorStatusResolved {
			resolvedArg = s.now().UTC().UnixMicro()
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE error_issues SET status = ?, resolved_at = ? WHERE workspace_id = ? AND issue_id = ?`,
			status, resolvedArg, workspaceID, issueID,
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
		issue, err := scanErrorIssue(tx.QueryRowContext(ctx,
			`SELECT `+errorIssueCols+` FROM error_issues WHERE workspace_id = ? AND issue_id = ?`,
			workspaceID, issueID,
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
		updated = issue
		return nil
	})
	if err != nil {
		return ErrorIssue{}, err
	}
	s.noteWriteCommit()
	return updated, nil
}
