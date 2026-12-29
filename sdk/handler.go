package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// LevelFatal maps to Ledge severity_number 21 ("FATAL").
const LevelFatal = slog.Level(12)

type traceCtxKey struct{}

type traceContext struct {
	traceID string
	spanID  string
}

// WithTrace attaches W3C trace_id (32 lowercase hex) and span_id (16 lowercase
// hex) to ctx so logs emitted with ctx are correlated in Ledge.
func WithTrace(ctx context.Context, traceID, spanID string) context.Context {
	traceID = strings.ToLower(strings.TrimSpace(traceID))
	spanID = strings.ToLower(strings.TrimSpace(spanID))
	if !validHexID(traceID, 32) {
		return ctx
	}
	if !validHexID(spanID, 16) {
		spanID = ""
	}
	return context.WithValue(ctx, traceCtxKey{}, traceContext{traceID: traceID, spanID: spanID})
}

// TraceFromContext returns the W3C trace_id and span_id attached to ctx, if any.
func TraceFromContext(ctx context.Context) (traceID, spanID string) {
	if ctx == nil {
		return "", ""
	}
	tc, ok := ctx.Value(traceCtxKey{}).(traceContext)
	if !ok {
		return "", ""
	}
	return tc.traceID, tc.spanID
}

func validHexID(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
		if c != '0' {
			allZero = false
		}
	}
	return !allZero
}

// Handler returns a bounded, redacting slog.Handler backed by c.
// For a disabled or nil Client, Handler returns a no-op handler.
func (c *Client) Handler() slog.Handler {
	if !c.Enabled() {
		return noopHandler{}
	}
	return &slogHandler{
		c:    c,
		base: cloneMap(c.baseAttr),
	}
}

type noopHandler struct{}

func (noopHandler) Enabled(context.Context, slog.Level) bool  { return false }
func (noopHandler) Handle(context.Context, slog.Record) error { return nil }
func (h noopHandler) WithAttrs([]slog.Attr) slog.Handler      { return h }
func (h noopHandler) WithGroup(string) slog.Handler           { return h }

type slogHandler struct {
	c       *Client
	base    map[string]any
	groups  []string
	invalid bool
	reason  DropReason
}

func (h *slogHandler) Enabled(_ context.Context, l slog.Level) bool {
	return h.c.Enabled() && l >= h.c.level.Level()
}

func (h *slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if h.invalid || len(attrs) == 0 {
		return h
	}
	base := cloneMap(h.base)
	added := map[string]any{}
	for _, a := range attrs {
		if err := addAttr(added, a, h.c.secrets, 1+len(h.groups)); err != nil {
			return &slogHandler{c: h.c, invalid: true, reason: dropReasonFor(err)}
		}
	}
	if len(added) == 0 {
		return h
	}
	mergeUnderGroups(base, h.groups, added)
	if err := checkShape(base); err != nil {
		return &slogHandler{c: h.c, invalid: true, reason: dropReasonFor(err)}
	}
	return &slogHandler{c: h.c, base: base, groups: h.groups}
}

func (h *slogHandler) WithGroup(name string) slog.Handler {
	if h.invalid || name == "" {
		return h
	}
	if len(h.groups) >= MaxNesting-1 {
		return &slogHandler{c: h.c, invalid: true, reason: ReasonAttributeLimit}
	}
	if !utf8.ValidString(name) || len(name) > maxKeyBytes ||
		shouldDropKey(name) || scrubString(name, h.c.secrets) != name {
		return &slogHandler{c: h.c, invalid: true, reason: ReasonRedaction}
	}
	groups := make([]string, len(h.groups)+1)
	copy(groups, h.groups)
	groups[len(h.groups)] = name
	return &slogHandler{c: h.c, base: h.base, groups: groups}
}

func (h *slogHandler) Handle(ctx context.Context, r slog.Record) error {
	c := h.c
	c.handled.Add(1)
	if h.invalid {
		c.drop(h.reason, 1, 0)
		return nil
	}
	rec := map[string]any{}
	var snapErr error
	r.Attrs(func(a slog.Attr) bool {
		if err := addAttr(rec, a, c.secrets, 1+len(h.groups)); err != nil {
			snapErr = err
			return false
		}
		return true
	})
	if snapErr != nil {
		c.drop(dropReasonFor(snapErr), 1, 0)
		return nil
	}
	attrs := cloneMap(h.base)
	if len(rec) > 0 {
		mergeUnderGroups(attrs, h.groups, rec)
	}
	if err := checkShape(attrs); err != nil {
		c.drop(dropReasonFor(err), 1, 0)
		return nil
	}
	rawAttrs, err := json.Marshal(attrs)
	if err != nil {
		c.drop(ReasonRedaction, 1, 0)
		return nil
	}
	if len(rawAttrs) > MaxEventBytes {
		c.drop(ReasonEventTooLarge, 1, 0)
		return nil
	}

	msg := scrubString(r.Message, c.secrets)
	if len(msg) > maxMsgBytes {
		msg = truncateUTF8(msg, maxMsgBytes)
	}

	now := time.Now()
	t := r.Time
	if t.IsZero() {
		t = now
	}
	if t.After(now.Add(5*time.Minute)) || t.Before(now.Add(-7*24*time.Hour)) {
		c.drop(ReasonInvalidEvent, 1, 0)
		return nil
	}
	t = t.UTC().Truncate(time.Microsecond)

	sevNum, sevText := mapLevel(r.Level)
	traceID, spanID := TraceFromContext(ctx)
	ev := wireEvent{
		EventID:        newUUIDv4(),
		EventTime:      t.Format("2006-01-02T15:04:05.000000Z"),
		SeverityNumber: sevNum,
		SeverityText:   sevText,
		Message:        msg,
		Attributes:     rawAttrs,
		TraceID:        traceID,
		SpanID:         spanID,
	}
	data, err := json.Marshal(ev)
	if err != nil {
		c.drop(ReasonRedaction, 1, 0)
		return nil
	}
	if len(data) > MaxEventBytes {
		c.drop(ReasonEventTooLarge, 1, 0)
		return nil
	}
	if reason, ok := c.enqueue(data); !ok {
		c.drop(reason, 1, 0)
	}
	return nil
}

func dropReasonFor(err error) DropReason {
	if err == errRedactDepth || err == errRedactMembers {
		return ReasonAttributeLimit
	}
	return ReasonRedaction
}

func mapLevel(l slog.Level) (int, string) {
	switch {
	case l >= LevelFatal:
		return 21, "FATAL"
	case l >= slog.LevelError:
		return 17, "ERROR"
	case l >= slog.LevelWarn:
		return 13, "WARN"
	case l >= slog.LevelInfo:
		return 9, "INFO"
	case l >= slog.LevelDebug:
		return 5, "DEBUG"
	default:
		return 1, "TRACE"
	}
}

// RecordError emits a structured ERROR event carrying exception.type,
// exception.message, and a captured caller stacktrace so Ledge automatically
// fingerprints and groups it in Error Tracking (/errors).
func (c *Client) RecordError(ctx context.Context, err error, msg string, attrs ...slog.Attr) {
	if !c.Enabled() || err == nil {
		return
	}
	if msg == "" {
		msg = err.Error()
	}
	rec := slog.NewRecord(time.Now(), slog.LevelError, msg, 0)
	rec.AddAttrs(
		slog.String("exception.type", fmt.Sprintf("%T", err)),
		slog.String("exception.message", err.Error()),
		slog.String("exception.stacktrace", captureStack(2)),
	)
	if len(attrs) > 0 {
		rec.AddAttrs(attrs...)
	}
	_ = c.Handler().Handle(ctx, rec)
}

func captureStack(skip int) string {
	var pcs [32]uintptr
	n := runtime.Callers(skip+1, pcs[:])
	if n == 0 {
		return ""
	}
	frames := runtime.CallersFrames(pcs[:n])
	var b strings.Builder
	for {
		f, more := frames.Next()
		fmt.Fprintf(&b, "%s\n\t%s:%d\n", f.Function, f.File, f.Line)
		if !more || b.Len() > 6000 {
			break
		}
	}
	return truncateUTF8(b.String(), 6000)
}

// TeeHandler fans out slog records to multiple handlers.
type TeeHandler struct {
	handlers []slog.Handler
}

// NewTeeHandler returns a slog.Handler that forwards records to all non-nil handlers.
func NewTeeHandler(handlers ...slog.Handler) slog.Handler {
	list := make([]slog.Handler, 0, len(handlers))
	for _, h := range handlers {
		if h != nil {
			list = append(list, h)
		}
	}
	return &TeeHandler{handlers: list}
}

func (t *TeeHandler) Enabled(ctx context.Context, l slog.Level) bool {
	for _, h := range t.handlers {
		if h.Enabled(ctx, l) {
			return true
		}
	}
	return false
}

func (t *TeeHandler) Handle(ctx context.Context, r slog.Record) error {
	var firstErr error
	for _, h := range t.handlers {
		if h.Enabled(ctx, r.Level) {
			if err := h.Handle(ctx, r.Clone()); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (t *TeeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := make([]slog.Handler, len(t.handlers))
	for i, h := range t.handlers {
		next[i] = h.WithAttrs(attrs)
	}
	return &TeeHandler{handlers: next}
}

func (t *TeeHandler) WithGroup(name string) slog.Handler {
	next := make([]slog.Handler, len(t.handlers))
	for i, h := range t.handlers {
		next[i] = h.WithGroup(name)
	}
	return &TeeHandler{handlers: next}
}

// InstallDefault tees both the default slog logger and standard library log
// output into Ledge while preserving the exact existing stderr output format.
// It returns a restore function. When c is disabled, InstallDefault is a no-op.
func (c *Client) InstallDefault() func() {
	if !c.Enabled() {
		return func() {}
	}
	prevSlog := slog.Default()
	prevLogOut := log.Writer()
	if prevLogOut == nil {
		prevLogOut = os.Stderr
	}

	// Install slog default FIRST using a direct TextHandler to prevLogOut (never
	// wrapping slog's built-in defaultHandler, which calls back into log.Output
	// and would recurse), THEN point stdlib log at NewLogWriter(prevLogOut).
	// That guarantees:
	//   - slog.* writes once to prevLogOut and once to Ledge
	//   - log.* writes exact unmodified bytes to prevLogOut and once to Ledge
	//   - works even when log.SetFlags(0) has been called
	stderrSlog := slog.NewTextHandler(prevLogOut, &slog.HandlerOptions{Level: c.level})
	slog.SetDefault(slog.New(NewTeeHandler(stderrSlog, c.Handler())))
	log.SetOutput(c.NewLogWriter(prevLogOut))

	return func() {
		slog.SetDefault(prevSlog)
		log.SetOutput(prevLogOut)
	}
}

// NewLogWriter wraps downstream so every byte is written unchanged to
// downstream while completed lines are also forwarded asynchronously to Ledge.
// When c is disabled, NewLogWriter returns downstream unchanged.
func (c *Client) NewLogWriter(downstream io.Writer) io.Writer {
	if !c.Enabled() {
		return downstream
	}
	return &lineBridgeWriter{
		c:          c,
		downstream: downstream,
		h:          c.Handler(),
	}
}

type lineBridgeWriter struct {
	mu         sync.Mutex
	c          *Client
	downstream io.Writer
	h          slog.Handler
	buf        bytes.Buffer
}

func (w *lineBridgeWriter) Write(p []byte) (int, error) {
	var n int
	var err error
	if w.downstream != nil {
		n, err = w.downstream.Write(p)
	} else {
		n = len(p)
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		b := w.buf.Bytes()
		idx := bytes.IndexByte(b, '\n')
		if idx < 0 {
			if w.buf.Len() > maxMsgBytes {
				line := strings.TrimSpace(w.buf.String())
				w.buf.Reset()
				w.emit(line)
			}
			break
		}
		line := strings.TrimSpace(string(b[:idx]))
		w.buf.Next(idx + 1)
		w.emit(line)
	}
	return n, err
}

func (w *lineBridgeWriter) emit(line string) {
	if line == "" {
		return
	}
	lvl := inferLineLevel(line)
	if !w.h.Enabled(context.Background(), lvl) {
		return
	}
	rec := slog.NewRecord(time.Now(), lvl, line, 0)
	rec.AddAttrs(slog.String("logger", "stdlib"))
	_ = w.h.Handle(context.Background(), rec)
}

func inferLineLevel(line string) slog.Level {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "panic:") || strings.Contains(lower, "fatal"):
		return LevelFatal
	case strings.Contains(lower, "error") || strings.Contains(lower, "failed"):
		return slog.LevelError
	case strings.Contains(lower, "warn"):
		return slog.LevelWarn
	default:
		return slog.LevelInfo
	}
}
