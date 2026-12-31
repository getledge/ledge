// Command otlpservice is a compilable synthetic Go service showing how to emit
// already-redacted structured logs via the pinned slog -> otelslog ->
// otlploghttp (protobuf) pipeline into Ledge's logs-only POST /v1/logs route.
//
// Remote export is opt-in: omitting -endpoint keeps local logging only (safe
// disable). OTLP delivery is at-least-once and may duplicate rows on retries
// (separate from the native 48h batch receipt guarantee).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/otlp"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/trace"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("otlpservice", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "Ledge OTLP base URL (e.g. http://127.0.0.1:<PORT> or https://<PUBLIC_HOST>); empty disables remote export")
	tokenFile := fs.String("token-file", "", "0600 file holding the write-only source token")
	secretFile := fs.String("secret-file", "", "optional file of extra literal secrets to scrub, one per line")
	marker := fs.String("marker", "", "optional synthetic marker token included in emitted messages")
	events := fs.Int("events", 5, "synthetic log events to emit")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	local := slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo})
	handler := slog.Handler(local)

	var provider *sdklog.LoggerProvider
	var redactor *otlp.RedactingSlogHandler
	if *endpoint != "" {
		p, r, err := newOTLPPipeline(context.Background(), *endpoint, *tokenFile, *secretFile)
		if err != nil {
			slog.New(local).Warn("otlp remote logging disabled", "reason", "configuration")
		} else {
			provider = p
			redactor = r
			handler = slog.NewMultiHandler(local, redactor)
		}
	}

	logger := slog.New(handler).With("component", "demo-otlp-worker")

	// Attach synthetic trace/span correlation on context (no trace ingestion).
	tid, _ := trace.TraceIDFromHex("11111111111111111111111111111111")
	sid, _ := trace.SpanIDFromHex("2222222222222222")
	spanCtx := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    tid,
		SpanID:     sid,
		TraceFlags: trace.FlagsSampled,
	})
	baseCtx := trace.ContextWithSpanContext(context.Background(), spanCtx)

	msg := "synthetic otlp request completed"
	if *marker != "" {
		msg = msg + " " + *marker
	}
	for i := 0; i < *events; i++ {
		logger.InfoContext(baseCtx, msg,
			slog.Group("task", "attempt", i+1, "ok", true),
			"duration_ms", 2.5,
			"password", "never-sent-synthetic-secret",
		)
	}

	if provider == nil {
		fmt.Fprintln(stdout, `{"otlp":"disabled"}`)
		return 0
	}

	flushCtx, cancelFlush := context.WithTimeout(context.Background(), 3*time.Second)
	flushErr := provider.ForceFlush(flushCtx)
	cancelFlush()

	shutCtx, cancelShut := context.WithTimeout(context.Background(), 5*time.Second)
	shutErr := provider.Shutdown(shutCtx)
	cancelShut()

	out, _ := json.Marshal(map[string]any{
		"otlp":     "enabled",
		"redacted": redactor.RedactedCount(),
		"dropped":  redactor.DroppedCount(),
		"flush_ok": flushErr == nil,
		"shut_ok":  shutErr == nil,
	})
	fmt.Fprintln(stdout, string(out))
	if flushErr != nil || shutErr != nil {
		return 1
	}
	return 0
}

func newOTLPPipeline(ctx context.Context, rawEndpoint, tokenFile, secretFile string) (*sdklog.LoggerProvider, *otlp.RedactingSlogHandler, error) {
	u, err := url.Parse(rawEndpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.RawQuery != "" || u.Fragment != "" {
		return nil, nil, errors.New("invalid endpoint")
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return nil, nil, errors.New("http endpoint must be loopback")
		}
	}
	token, err := readSmallFile(tokenFile)
	if err != nil || len(token) < 32 {
		return nil, nil, errors.New("invalid token file")
	}
	secrets := []string{token}
	if secretFile != "" {
		raw, err := readSmallFile(secretFile)
		if err != nil {
			return nil, nil, err
		}
		for _, line := range strings.Split(raw, "\n") {
			if s := strings.TrimSpace(line); s != "" {
				secrets = append(secrets, s)
			}
		}
	}

	opts := []otlploghttp.Option{
		otlploghttp.WithEndpoint(u.Host),
		otlploghttp.WithURLPath("/v1/logs"),
		otlploghttp.WithHeaders(map[string]string{
			"Authorization": "Bearer " + token,
		}),
		otlploghttp.WithCompression(otlploghttp.GzipCompression),
		otlploghttp.WithTimeout(5 * time.Second),
	}
	if u.Scheme == "http" {
		opts = append(opts, otlploghttp.WithInsecure())
	}
	exp, err := otlploghttp.New(ctx, opts...)
	if err != nil {
		return nil, nil, err
	}

	res := resource.NewSchemaless(
		attribute.String("service.name", "demo-otlp-client"),
		attribute.String("deployment.environment", "staging"),
	)
	batchProc := sdklog.NewBatchProcessor(exp,
		sdklog.WithExportMaxBatchSize(200),
		sdklog.WithExportInterval(250*time.Millisecond),
		sdklog.WithExportTimeout(5*time.Second),
	)
	redactProc := otlp.NewRedactingProcessor(batchProc, secrets)
	provider := sdklog.NewLoggerProvider(
		sdklog.WithResource(res),
		sdklog.WithProcessor(redactProc),
	)
	bridge := otelslog.NewHandler("demo-otlp-worker", otelslog.WithLoggerProvider(provider))
	redactor := otlp.NewRedactingSlogHandler(bridge, secrets)
	return provider, redactor, nil
}

func readSmallFile(path string) (string, error) {
	if path == "" {
		return "", errors.New("missing path")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Size() > 8192 {
		return "", errors.New("file too large")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}
