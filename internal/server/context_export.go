package server

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

const (
	copySurrounding        = "Surrounding logs"
	defaultHistogramCount  = 24
	defaultSurroundingSize = 10
	maxSurroundingSize     = 25
)

type apiContextRequest struct {
	Before *int `json:"before"`
	After  *int `json:"after"`
}

type histogramSegment struct {
	X      int
	Y      int
	Width  int
	Height int
	Class  string
	Title  string
}

type histogramBucketView struct {
	Index    int
	Start    string
	End      string
	Label    string
	Total    int64
	Title    string
	HitX     int
	HitWidth int
	Segments []histogramSegment
}

type histogramXLabel struct {
	X     int
	Label string
}

type histogramView struct {
	Omitted    bool
	Total      int64
	Max        int64
	Mid        int64
	TraceTotal int64
	DebugTotal int64
	InfoTotal  int64
	WarnTotal  int64
	ErrorTotal int64
	FatalTotal int64
	XLabels    []histogramXLabel
	Buckets    []histogramBucketView
}

func clampContextArg(n int) int {
	if n < 0 {
		return 0
	}
	if n > maxSurroundingSize {
		return maxSurroundingSize
	}
	return n
}

func parseOptionalContextParam(raw string) (int, error) {
	if raw == "" {
		return defaultSurroundingSize, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, errForm
	}
	return clampContextArg(n), nil
}

func (s *Server) contextPOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.formWithExtra(w, r, "before", "after")
	if !ok {
		return
	}
	f, err := parseUI(r)
	if err != nil || f.ID == "" {
		s.fail(w, r, sess, f, http.StatusBadRequest, "invalid_query", copyInvalid)
		return
	}
	idInt, err := strconv.ParseInt(f.ID, 10, 64)
	if err != nil || idInt <= 0 || strconv.FormatInt(idInt, 10) != f.ID {
		s.fail(w, r, sess, f, http.StatusBadRequest, "invalid_query", copyInvalid)
		return
	}
	before, err := parseOptionalContextParam(r.PostFormValue("before"))
	if err != nil {
		s.fail(w, r, sess, f, http.StatusBadRequest, "invalid_query", copyInvalid)
		return
	}
	after, err := parseOptionalContextParam(r.PostFormValue("after"))
	if err != nil {
		s.fail(w, r, sess, f, http.StatusBadRequest, "invalid_query", copyInvalid)
		return
	}

	if f.Preset == "" && f.From == "" && f.To == "" && f.Cursor == "" {
		f.Preset = "15m"
	}
	q, err := s.queryFor(r, sess, f)
	if err != nil {
		s.writeQueryError(w, r, sess, f, err)
		return
	}

	res, err := s.store.Surrounding(r.Context(), scopeFor(sess), idInt, before, after)
	if err != nil {
		switch {
		case errors.Is(err, sqlite.ErrNotFound):
			s.fail(w, r, sess, f, http.StatusNotFound, "not_found", copyNotFound)
		case errors.Is(err, sqlite.ErrTooBroad):
			s.fail(w, r, sess, f, http.StatusUnprocessableEntity, "query_too_broad", copyTooBroad)
		case errors.Is(err, sqlite.ErrQueryTimeout):
			s.fail(w, r, sess, f, http.StatusGatewayTimeout, "query_timeout", copyTimeout)
		default:
			safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		}
		return
	}

	v := s.viewFromQuery(r, sess, f, q)
	anchor := res.Anchor
	v.Detail = &anchor
	v.Attrs = walkAttrs(anchor.Attributes)
	v.Surrounding = &res
	v.PageCursor = f.Cursor
	v.Status = copySurrounding
	v.Code = "surrounding"
	v.Focus = "surrounding"
	v.Selection = f.ID
	v.OriginID = f.ID
	v.SuppressResults = false
	s.render(w, r, "surrounding", v, http.StatusOK)
}

func (s *Server) apiEventContext(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireAPIPrincipal(w, r, false)
	if !ok {
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/events/")
	if !strings.HasSuffix(trimmed, "/context") {
		writeAPIError(w, http.StatusBadRequest, "invalid_event_id", "Invalid event ID")
		return
	}
	idStr := strings.TrimSuffix(trimmed, "/context")
	if idStr == "" || strings.Contains(idStr, "/") {
		writeAPIError(w, http.StatusBadRequest, "invalid_event_id", "Invalid event ID")
		return
	}
	idInt, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || idInt <= 0 || strconv.FormatInt(idInt, 10) != idStr {
		writeAPIError(w, http.StatusBadRequest, "invalid_event_id", "Invalid event ID")
		return
	}

	before, after := defaultSurroundingSize, defaultSurroundingSize
	if r.Method == http.MethodPost {
		var req apiContextRequest
		if err := decodeAPIJSON(w, r, &req); err != nil {
			writeDecodeError(w, err)
			return
		}
		if req.Before != nil {
			before = clampContextArg(*req.Before)
		}
		if req.After != nil {
			after = clampContextArg(*req.After)
		}
	}

	res, err := s.store.Surrounding(r.Context(), model.Scope{WorkspaceID: principal.WorkspaceID}, idInt, before, after)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "not_found", "Event not found")
			return
		}
		s.writeAPIStoreError(w, err)
		return
	}
	writeAPIJSON(w, http.StatusOK, res)
}

func (s *Server) exportPOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.formWithExtra(w, r, "format")
	if !ok {
		return
	}
	format := r.PostFormValue("format")
	if format != "jsonl" && format != "csv" {
		safeError(w, http.StatusBadRequest, "invalid_query", "Query validation failed", false)
		return
	}
	f, err := parseUI(r)
	if err != nil {
		safeError(w, http.StatusBadRequest, "invalid_query", "Query validation failed", false)
		return
	}
	q, err := s.queryFor(r, sess, f)
	if err != nil {
		s.writeExportError(w, err)
		return
	}
	if q.Limit <= 0 || q.Limit > 200 {
		q.Limit = 200
	}

	page, err := s.store.ReadPage(r.Context(), scopeFor(sess), q)
	if err != nil {
		s.writeExportError(w, err)
		return
	}

	var bw boundedWriter
	switch format {
	case "jsonl":
		enc := json.NewEncoder(&bw)
		enc.SetEscapeHTML(false)
		for _, rec := range page.Rows {
			if err := enc.Encode(rec); err != nil {
				break
			}
		}
		if bw.overflow {
			safeError(w, http.StatusRequestEntityTooLarge, "export_too_large", "Export exceeds 2 MiB limit", false)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", `attachment; filename="ledge-export.jsonl"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bw.Bytes())

	case "csv":
		cw := csv.NewWriter(&bw)
		header := []string{
			"timestamp", "received_at", "severity", "source_id",
			"trace_id", "span_id", "ingest_id", "event_id", "message", "attributes",
		}
		_ = cw.Write(header)
		for _, rec := range page.Rows {
			sev := rec.SeverityText
			if sev == "" {
				sev = strconv.Itoa(rec.SeverityNumber)
			}
			row := []string{
				neutralizeCSVCell(rec.EventTime),
				neutralizeCSVCell(rec.ReceivedAt),
				neutralizeCSVCell(sev),
				neutralizeCSVCell(rec.SourceID),
				neutralizeCSVCell(rec.TraceID),
				neutralizeCSVCell(rec.SpanID),
				neutralizeCSVCell(rec.IngestID),
				neutralizeCSVCell(rec.EventID),
				neutralizeCSVCell(rec.Message),
				neutralizeCSVCell(string(rec.Attributes)),
			}
			if err := cw.Write(row); err != nil {
				break
			}
		}
		cw.Flush()
		if bw.overflow {
			safeError(w, http.StatusRequestEntityTooLarge, "export_too_large", "Export exceeds 2 MiB limit", false)
			return
		}
		if cw.Error() != nil {
			safeError(w, http.StatusInternalServerError, "internal", "Export failed", false)
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", `attachment; filename="ledge-export.csv"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bw.Bytes())
	}
}

func (s *Server) writeExportError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, model.ErrUnsupportedPath):
		safeError(w, http.StatusBadRequest, "unsupported_path", "Attribute path not supported", false)
	case errors.Is(err, sqlite.ErrTooBroad):
		safeError(w, http.StatusUnprocessableEntity, "query_too_broad", "Query too broad", false)
	case errors.Is(err, sqlite.ErrQueryTimeout):
		safeError(w, http.StatusGatewayTimeout, "query_timeout", "Query timed out", false)
	case errors.Is(err, sqlite.ErrCursorExpired):
		safeError(w, http.StatusGone, "cursor_expired", "Results expired", false)
	case errors.Is(err, sqlite.ErrCursorScope):
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusForbidden, "forbidden", "Forbidden", false)
	case errors.Is(err, sqlite.ErrCursorInvalid), errors.Is(err, model.ErrValidation), errors.Is(err, errForm):
		safeError(w, http.StatusBadRequest, "invalid_query", "Query validation failed", false)
	default:
		safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
	}
}

// neutralizeCSVCell prefixes spreadsheet formula lead characters (=, +, -, @, \t, \r)
// with a single quote to prevent formula injection when opened in spreadsheet tools.
func neutralizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	default:
		return s
	}
}

// buildCLICommand constructs a copyable placeholder `ledge query` command for the
// active search filters. It never emits real hostnames, tokens, or CSRF secrets.
func buildCLICommand(q model.Query) string {
	parts := []string{
		"ledge query",
		"--url 'https://<PUBLIC_HOST>'",
		"--token-file /path/to/read.token",
	}
	if q.From != "" {
		parts = append(parts, "--from "+shellSingleQuote(q.From))
	}
	if q.To != "" {
		parts = append(parts, "--to "+shellSingleQuote(q.To))
	}
	for _, src := range q.Sources {
		if src != "" {
			parts = append(parts, "--source "+shellSingleQuote(src))
		}
	}
	if len(q.Severities) > 0 {
		sevs, err := model.NormalizeSeverities(q.Severities)
		if err != nil {
			sevs = q.Severities
		}
		for _, sev := range sevs {
			parts = append(parts, "--exact-severity "+severityCLILabel(sev))
		}
	} else if q.MinSeverity > 1 {
		parts = append(parts, "--severity "+severityCLILabel(q.MinSeverity))
	}
	if q.TraceID != "" {
		parts = append(parts, "--trace-id "+shellSingleQuote(q.TraceID))
	}
	for _, term := range q.Terms {
		if term != "" {
			parts = append(parts, "--term "+shellSingleQuote(term))
		}
	}
	for _, ex := range q.ExcludeTerms {
		if ex != "" {
			parts = append(parts, "--exclude-term "+shellSingleQuote(ex))
		}
	}
	for _, p := range q.Predicates {
		parts = append(parts, "--pred "+shellSingleQuote(formatCLIPredicate(p)))
	}
	if q.Limit > 0 && q.Limit != 50 {
		parts = append(parts, "--limit "+strconv.Itoa(q.Limit))
	}
	return strings.Join(parts, " ")
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func severityCLILabel(n int) string {
	switch n {
	case 1:
		return "TRACE"
	case 5:
		return "DEBUG"
	case 9:
		return "INFO"
	case 13:
		return "WARN"
	case 17:
		return "ERROR"
	case 21:
		return "FATAL"
	default:
		return strconv.Itoa(n)
	}
}

func formatCLIPredicate(p model.Predicate) string {
	path := strings.Join(p.Path, ".")
	if p.Op == "missing" || p.Op == "exists" {
		return path + ":" + p.Op
	}
	val := ""
	switch p.Type {
	case "string":
		var s string
		if err := json.Unmarshal(p.Value, &s); err == nil {
			val = s
		}
	case "null":
		val = ""
	default:
		val = strings.TrimSpace(string(p.Value))
	}
	return fmt.Sprintf("%s:%s:%s:%s", path, p.Op, p.Type, val)
}

func buildHistogramView(res sqlite.HistogramResult) *histogramView {
	hv := &histogramView{
		Omitted: res.Omitted,
	}
	if res.Omitted || len(res.Buckets) == 0 {
		return hv
	}

	var maxTotal, grandTotal int64
	for _, b := range res.Buckets {
		grandTotal += b.Total
		hv.TraceTotal += b.Trace
		hv.DebugTotal += b.Debug
		hv.InfoTotal += b.Info
		hv.WarnTotal += b.Warn
		hv.ErrorTotal += b.Error
		hv.FatalTotal += b.Fatal
		if b.Total > maxTotal {
			maxTotal = b.Total
		}
	}
	hv.Total = grandTotal
	hv.Max = maxTotal
	hv.Mid = maxTotal / 2

	const (
		plotLeft  = 34
		plotRight = 714
		topPad    = 10
		chartH    = 88
		baselineY = topPad + chartH
	)
	chartW := plotRight - plotLeft
	n := len(res.Buckets)
	slotW := chartW / n
	if slotW < 4 {
		slotW = 4
	}
	gap := 4
	if slotW <= 12 {
		gap = 2
	}
	barW := slotW - gap
	if barW < 2 {
		barW = 2
	}

	showSeconds := false
	if st, err1 := time.Parse(time.RFC3339Nano, res.Buckets[0].Start); err1 == nil {
		if et, err2 := time.Parse(time.RFC3339Nano, res.Buckets[0].End); err2 == nil {
			if et.Sub(st) < time.Minute {
				showSeconds = true
			}
		}
	}

	hv.Buckets = make([]histogramBucketView, 0, n)
	for i, b := range res.Buckets {
		slotX := plotLeft + i*slotW
		x := slotX + gap/2
		label := formatBucketLabel(b.Start, showSeconds)
		title := formatBucketTitle(b)
		bv := histogramBucketView{
			Index:    i,
			Start:    b.Start,
			End:      b.End,
			Label:    label,
			Total:    b.Total,
			Title:    title,
			HitX:     slotX,
			HitWidth: slotW,
		}
		if b.Total > 0 && maxTotal > 0 {
			levels := []struct {
				class string
				name  string
				count int64
			}{
				{"hist-trace", "TRACE", b.Trace},
				{"hist-debug", "DEBUG", b.Debug},
				{"hist-info", "INFO", b.Info},
				{"hist-warn", "WARN", b.Warn},
				{"hist-error", "ERROR", b.Error},
				{"hist-fatal", "FATAL", b.Fatal},
			}
			curY := baselineY
			for _, lv := range levels {
				if lv.count <= 0 {
					continue
				}
				h := int((lv.count * int64(chartH)) / maxTotal)
				if h < 2 {
					h = 2
				}
				avail := curY - topPad
				if avail <= 0 {
					break
				}
				if h > avail {
					h = avail
				}
				curY -= h
				bv.Segments = append(bv.Segments, histogramSegment{
					X:      x,
					Y:      curY,
					Width:  barW,
					Height: h,
					Class:  lv.class,
					Title:  fmt.Sprintf("%s %s: %d", label, lv.name, lv.count),
				})
			}
		}
		hv.Buckets = append(hv.Buckets, bv)
	}
	if n > 0 {
		step := n / 5
		if step < 1 {
			step = 1
		}
		for i := 0; i < n; i += step {
			cx := plotLeft + i*slotW + slotW/2
			hv.XLabels = append(hv.XLabels, histogramXLabel{X: cx, Label: hv.Buckets[i].Label})
		}
		lastIdx := n - 1
		if lastIdx > 0 && (len(hv.XLabels) == 0 || hv.XLabels[len(hv.XLabels)-1].Label != hv.Buckets[lastIdx].Label) {
			cx := plotLeft + lastIdx*slotW + slotW/2
			if cx > plotRight-24 {
				cx = plotRight - 24
			}
			hv.XLabels = append(hv.XLabels, histogramXLabel{X: cx, Label: hv.Buckets[lastIdx].Label})
		}
	}
	return hv
}

func formatBucketLabel(ts string, withSeconds bool) string {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return ts
	}
	if withSeconds {
		return t.UTC().Format("15:04:05")
	}
	return t.UTC().Format("15:04")
}

func formatBucketTitle(b sqlite.HistogramBucket) string {
	start := formatUTC(b.Start)
	end := formatUTC(b.End)
	if b.Total == 0 {
		return fmt.Sprintf("%s to %s UTC: 0 events", start, end)
	}
	var parts []string
	if b.Fatal > 0 {
		parts = append(parts, fmt.Sprintf("fatal:%d", b.Fatal))
	}
	if b.Error > 0 {
		parts = append(parts, fmt.Sprintf("error:%d", b.Error))
	}
	if b.Warn > 0 {
		parts = append(parts, fmt.Sprintf("warn:%d", b.Warn))
	}
	if b.Info > 0 {
		parts = append(parts, fmt.Sprintf("info:%d", b.Info))
	}
	if b.Debug > 0 {
		parts = append(parts, fmt.Sprintf("debug:%d", b.Debug))
	}
	if b.Trace > 0 {
		parts = append(parts, fmt.Sprintf("trace:%d", b.Trace))
	}
	return fmt.Sprintf("%s to %s UTC: %d events (%s)", start, end, b.Total, strings.Join(parts, ", "))
}
