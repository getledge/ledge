package sdk

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"time"
)

// WrapHTTP wraps next to correlate requests with W3C trace_id/span_id, log
// structured HTTP outcomes (without query strings), capture 5xx errors, and
// record panics with stack traces into Ledge Error Tracking before re-panicking.
//
// When c is disabled or nil, WrapHTTP returns next unchanged.
func (c *Client) WrapHTTP(next http.Handler) http.Handler {
	if !c.Enabled() || next == nil {
		return next
	}
	h := c.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		traceID, spanID := traceFromRequest(r)
		ctx := WithTrace(r.Context(), traceID, spanID)
		r = r.WithContext(ctx)

		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		path := r.URL.Path
		if path == "" {
			path = "/"
		}

		defer func() {
			if rec := recover(); rec != nil {
				stack := truncateUTF8(string(debug.Stack()), 6000)
				errRec := slog.NewRecord(time.Now(), LevelFatal, fmt.Sprintf("http panic on %s %s: %v", r.Method, path, rec), 0)
				errRec.AddAttrs(
					slog.String("exception.type", "panic"),
					slog.String("exception.message", fmt.Sprintf("%v", rec)),
					slog.String("exception.stacktrace", stack),
					slog.String("http.method", r.Method),
					slog.String("http.path", path),
					slog.Int64("http.duration_ms", time.Since(start).Milliseconds()),
				)
				_ = h.Handle(ctx, errRec)
				panic(rec)
			}
		}()

		next.ServeHTTP(sw, r)

		status := sw.status
		if status < 400 && isQuietPath(path) {
			return
		}

		durMS := time.Since(start).Milliseconds()
		lvl := slog.LevelInfo
		switch {
		case status >= 500:
			lvl = slog.LevelError
		case status >= 400:
			lvl = slog.LevelWarn
		}
		if !h.Enabled(ctx, lvl) {
			return
		}

		msg := fmt.Sprintf("%s %s %d", r.Method, path, status)
		rec := slog.NewRecord(time.Now(), lvl, msg, 0)
		rec.AddAttrs(
			slog.String("http.method", r.Method),
			slog.String("http.path", path),
			slog.Int("http.status", status),
			slog.Int64("http.bytes", sw.bytes),
			slog.Int64("http.duration_ms", durMS),
		)
		if status >= 500 {
			rec.AddAttrs(
				slog.String("exception.type", "HTTP5xxError"),
				slog.String("exception.message", fmt.Sprintf("%s %s returned %d", r.Method, path, status)),
			)
		}
		_ = h.Handle(ctx, rec)
	})
}

func isQuietPath(path string) bool {
	switch path {
	case "/health", "/healthz", "/api/health", "/favicon.ico", "/robots.txt":
		return true
	}
	return strings.HasPrefix(path, "/assets/") ||
		strings.HasPrefix(path, "/static/") ||
		strings.HasPrefix(path, "/media/")
}

func traceFromRequest(r *http.Request) (traceID, spanID string) {
	if tp := strings.TrimSpace(r.Header.Get("traceparent")); tp != "" {
		parts := strings.Split(tp, "-")
		if len(parts) == 4 && len(parts[0]) == 2 && validHexID(strings.ToLower(parts[1]), 32) {
			traceID = strings.ToLower(parts[1])
		}
	}
	if traceID == "" {
		traceID = randomHex(16)
	}
	spanID = randomHex(8)
	return traceID, spanID
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		b[0] = 1
	}
	allZero := true
	for _, v := range b {
		if v != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		b[len(b)-1] = 1
	}
	return hex.EncodeToString(b)
}

type statusWriter struct {
	http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := w.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, errors.New("ledge sdk: hijacker not supported")
}

func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
