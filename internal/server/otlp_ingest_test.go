package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/otlp"
	"github.com/getledge/ledge/internal/storage/sqlite"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/trace"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

func TestOTLPGoExporterEndToEndCanaryAndTypedQuery(t *testing.T) {
	var wireMu sync.Mutex
	var wirePayloads [][]byte

	store, ts, readTok, writeTok, dbPath := newTestApp(t)
	origHandler := ts.Config.Handler
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/logs" && r.Body != nil {
			raw, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			decoded := raw
			if r.Header.Get("Content-Encoding") == "gzip" {
				if zr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
					if d, err := io.ReadAll(zr); err == nil {
						decoded = d
					}
					zr.Close()
				}
			}
			wireMu.Lock()
			wirePayloads = append(wirePayloads, decoded)
			wireMu.Unlock()
		}
		origHandler.ServeHTTP(w, r)
	})

	const canary = "CANARY_OTLP_E2E_DO_NOT_LEAK_7741"
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	exp, err := otlploghttp.New(ctx,
		otlploghttp.WithEndpoint(u.Host),
		otlploghttp.WithURLPath("/v1/logs"),
		otlploghttp.WithInsecure(),
		otlploghttp.WithHeaders(map[string]string{"Authorization": "Bearer " + writeTok}),
		otlploghttp.WithCompression(otlploghttp.GzipCompression),
		otlploghttp.WithTimeout(5*time.Second),
	)
	if err != nil {
		t.Fatalf("otlploghttp.New: %v", err)
	}

	// Attempt to spoof service.name and workspace_id via OTel Resource.
	res := resource.NewSchemaless(
		attribute.String("service.name", "spoofed-service-name"),
		attribute.String("workspace_id", "ws_demo_b"),
		attribute.String("source_id", "src_demo_worker"),
	)
	batchProc := sdklog.NewBatchProcessor(exp,
		sdklog.WithExportMaxBatchSize(200),
		sdklog.WithExportInterval(50*time.Millisecond),
	)
	redactProc := otlp.NewRedactingProcessor(batchProc, []string{writeTok, canary})
	provider := sdklog.NewLoggerProvider(
		sdklog.WithResource(res),
		sdklog.WithProcessor(redactProc),
	)
	bridge := otelslog.NewHandler("demo-otlp", otelslog.WithLoggerProvider(provider))
	redactor := otlp.NewRedactingSlogHandler(bridge, []string{writeTok, canary})
	logger := slog.New(redactor).With("authorization", "Bearer "+canary)

	tid, _ := trace.TraceIDFromHex("abcdef0123456789abcdef0123456789")
	sid, _ := trace.SpanIDFromHex("0123456789abcdef")
	spanCtx := trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid, SpanID: sid, TraceFlags: trace.FlagsSampled})
	emitCtx := trace.ContextWithSpanContext(ctx, spanCtx)

	logger.WarnContext(emitCtx, "otlp synthetic order event "+canary,
		slog.Group("task", "attempt", 7, "ok", true, "secret_token", canary),
		"duration_ms", 12.5,
		"password", canary,
	)

	shutCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := provider.Shutdown(shutCtx); err != nil {
		t.Fatalf("provider shutdown: %v", err)
	}

	// 1. Canary must be absent on the wire.
	wireMu.Lock()
	if len(wirePayloads) == 0 {
		wireMu.Unlock()
		t.Fatal("expected at least one OTLP wire request")
	}
	for i, wp := range wirePayloads {
		if bytes.Contains(wp, []byte(canary)) || bytes.Contains(wp, []byte(writeTok)) {
			wireMu.Unlock()
			t.Fatalf("wire payload %d leaked canary or token", i)
		}
	}
	wireMu.Unlock()

	// 2. Stored in token-bound ws_demo_a / src_demo_api (NOT spoofed ws_demo_b / src_demo_worker).
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := model.Query{
		Sources:     []string{"src_demo_api"},
		From:        now.Add(-5 * time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(5 * time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 13,
		Terms:       []string{"otlp", "order"},
		Predicates: []model.Predicate{
			{Path: []string{"task", "attempt"}, Op: "eq", Type: "integer", Value: json.RawMessage(`7`)},
			{Path: []string{"task", "ok"}, Op: "eq", Type: "boolean", Value: json.RawMessage(`true`)},
			{Path: []string{"duration_ms"}, Op: "eq", Type: "real", Value: json.RawMessage(`12.5`)},
		},
		Limit: 200,
	}
	rows, err := store.Search(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, q)
	if err != nil {
		t.Fatalf("search A: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows in A=%d want 1", len(rows))
	}
	if rows[0].SourceID != "src_demo_api" || rows[0].SeverityText != "WARN" {
		t.Fatalf("unexpected row metadata: %+v", rows[0])
	}
	if strings.Contains(rows[0].Message, canary) || bytes.Contains(rows[0].Attributes, []byte(canary)) {
		t.Fatal("stored row leaked canary")
	}

	// Confirm ws_demo_b received zero rows despite spoofed resource.
	rowsB, err := store.Search(ctx, model.Scope{WorkspaceID: "ws_demo_b"}, model.Query{
		From:        q.From,
		To:          q.To,
		MinSeverity: 1,
		Limit:       200,
	})
	if err != nil || len(rowsB) != 0 {
		t.Fatalf("ws_demo_b should have 0 rows, got %d err=%v", len(rowsB), err)
	}

	// 3. Check HTML search & detail surfaces: registered source shown, canary absent.
	client, csrf := login(t, ts, readTok)
	vals := resultForm(csrf, q)
	code, _, body := postForm(t, client, ts.URL, "/investigate/search", vals, false)
	if code != 200 || !bytes.Contains(body, []byte("demo-api (staging)")) || bytes.Contains(body, []byte(canary)) {
		t.Fatalf("html search: status=%d has_demo=%v has_canary=%v", code, bytes.Contains(body, []byte("demo-api (staging)")), bytes.Contains(body, []byte(canary)))
	}
	vals.Set("id", rows[0].IngestID)
	code, _, detBody := postForm(t, client, ts.URL, "/investigate/detail", vals, true)
	if code != 200 || bytes.Contains(detBody, []byte(canary)) {
		t.Fatalf("html detail: status=%d has_canary=%v", code, bytes.Contains(detBody, []byte(canary)))
	}

	// 4. Canary absent from SQLite DB & WAL/SHM files.
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		data, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(canary)) {
			t.Fatalf("file %s contains canary", p)
		}
	}
}

func TestOTLPProtocolBoundsErrorsAndAtLeastOnce(t *testing.T) {
	store, ts, _, writeTok, _ := newTestApp(t)
	now := time.Now().UTC()

	postOTLP := func(tok, ct, ce string, body []byte) int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/logs", bytes.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		if ce != "" {
			req.Header.Set("Content-Encoding", ce)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	oneRec := func(msg string) []byte {
		b, err := proto.Marshal(&collogspb.ExportLogsServiceRequest{
			ResourceLogs: []*logspb.ResourceLogs{{
				ScopeLogs: []*logspb.ScopeLogs{{
					LogRecords: []*logspb.LogRecord{{
						TimeUnixNano:   uint64(now.UnixNano()),
						SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
						Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: msg}},
					}},
				}},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	valid := oneRec("synthetic at-least-once event")

	// Unauthorized -> 401.
	if st := postOTLP("", "application/x-protobuf", "", valid); st != http.StatusUnauthorized {
		t.Fatalf("no token: got %d want 401", st)
	}
	if st := postOTLP(strings.Repeat("0", 64), "application/x-protobuf", "", valid); st != http.StatusUnauthorized {
		t.Fatalf("bad token: got %d want 401", st)
	}

	// Unsupported media type (JSON) and encoding (br) -> 415.
	if st := postOTLP(writeTok, "application/json", "", []byte(`{}`)); st != http.StatusUnsupportedMediaType {
		t.Fatalf("json content-type: got %d want 415", st)
	}
	if st := postOTLP(writeTok, "application/x-protobuf", "br", valid); st != http.StatusUnsupportedMediaType {
		t.Fatalf("br encoding: got %d want 415", st)
	}

	// Oversize payload -> 413.
	if st := postOTLP(writeTok, "application/x-protobuf", "", bytes.Repeat([]byte("a"), model.MaxNativeBytes+10)); st != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize: got %d want 413", st)
	}

	// Metrics and traces routes are NOT served (logs-only -> 404).
	for _, path := range []string{"/v1/metrics", "/v1/traces"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(valid))
		req.Header.Set("Authorization", "Bearer "+writeTok)
		req.Header.Set("Content-Type", "application/x-protobuf")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: got %d want 404", path, resp.StatusCode)
		}
	}

	// Whole-request rejection: valid record + invalid BytesValue record -> 400 and 0 rows stored.
	mixed, _ := proto.Marshal(&collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			ScopeLogs: []*logspb.ScopeLogs{{
				LogRecords: []*logspb.LogRecord{
					{
						TimeUnixNano:   uint64(now.UnixNano()),
						SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
						Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "should-not-commit"}},
					},
					{
						TimeUnixNano:   uint64(now.UnixNano()),
						SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
						Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "bad-bytes"}},
						Attributes: []*commonpb.KeyValue{{
							Key:   "raw",
							Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_BytesValue{BytesValue: []byte{0xff}}},
						}},
					},
				},
			}},
		}},
	})
	if st := postOTLP(writeTok, "application/x-protobuf", "", mixed); st != http.StatusBadRequest {
		t.Fatalf("mixed invalid: got %d want 400", st)
	}

	// Explicit at-least-once semantics: re-posting identical OTLP request creates 2 rows.
	if st := postOTLP(writeTok, "application/x-protobuf", "", valid); st != http.StatusOK {
		t.Fatalf("first valid: %d", st)
	}
	if st := postOTLP(writeTok, "application/x-protobuf", "", valid); st != http.StatusOK {
		t.Fatalf("second valid retry: %d", st)
	}
	rows, err := store.Search(context.Background(), model.Scope{WorkspaceID: "ws_demo_a"}, model.Query{
		Sources:     []string{"src_demo_api"},
		From:        now.Add(-time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Limit:       200,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 rows (at-least-once retry duplicate, and 0 from rejected mixed), got %d", len(rows))
	}
}

func TestOTLPOutageBoundedShutdown(t *testing.T) {
	// Point exporter at an unreachable closed local port and verify Shutdown returns within deadline.
	ctx := context.Background()
	exp, err := otlploghttp.New(ctx,
		otlploghttp.WithEndpoint("127.0.0.1:1"),
		otlploghttp.WithURLPath("/v1/logs"),
		otlploghttp.WithInsecure(),
		otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: false}),
		otlploghttp.WithTimeout(200*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	batchProc := sdklog.NewBatchProcessor(exp, sdklog.WithExportTimeout(200*time.Millisecond))
	provider := sdklog.NewLoggerProvider(sdklog.WithProcessor(otlp.NewRedactingProcessor(batchProc, nil)))
	logger := slog.New(otlp.NewRedactingSlogHandler(otelslog.NewHandler("outage-demo", otelslog.WithLoggerProvider(provider)), nil))
	logger.Info("synthetic outage event")

	start := time.Now()
	shutCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = provider.Shutdown(shutCtx)
	if time.Since(start) > 3*time.Second {
		t.Fatalf("shutdown exceeded bound: %v", time.Since(start))
	}
}

func TestOTLPFanOut413AndDiskGuardDiagnostics(t *testing.T) {
	store, ts, readTok, writeTok, _ := newTestApp(t)
	now := time.Now().UTC()

	var freeBytes, totalBytes atomic.Int64
	freeBytes.Store(50 << 30)
	totalBytes.Store(100 << 30)
	store.SetDiskStatFunc(func(string) (sqlite.DiskStat, error) {
		return sqlite.DiskStat{FreeBytes: freeBytes.Load(), TotalBytes: totalBytes.Load()}, nil
	})

	postOTLP := func(body []byte) (int, http.Header, []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/logs", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+writeTok)
		req.Header.Set("Content-Type", "application/x-protobuf")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, b
	}

	// 1. Compact protobuf (< 32 KiB) with large Resource.Attributes x 200 records -> 413 payload_too_large.
	resAttrs := make([]*commonpb.KeyValue, 4)
	for i := range resAttrs {
		resAttrs[i] = &commonpb.KeyValue{
			Key:   fmt.Sprintf("res_pad_%d", i),
			Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: strings.Repeat("r", 6*1024)}},
		}
	}
	recs := make([]*logspb.LogRecord, 200)
	for i := range recs {
		recs[i] = &logspb.LogRecord{
			TimeUnixNano:   uint64(now.UnixNano()),
			SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
			Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "fanout http test"}},
		}
	}
	fanOutBody, err := proto.Marshal(&collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			Resource:  &resourcepb.Resource{Attributes: resAttrs},
			ScopeLogs: []*logspb.ScopeLogs{{LogRecords: recs}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(fanOutBody) >= 32*1024 {
		t.Fatalf("expected compact wire protobuf < 32 KiB, got %d", len(fanOutBody))
	}
	status, _, respBody := postOTLP(fanOutBody)
	if status != http.StatusRequestEntityTooLarge || !strings.Contains(string(respBody), `"payload_too_large"`) {
		t.Fatalf("fan-out: status=%d body=%s want 413 payload_too_large", status, string(respBody))
	}

	// 2. Disk guard active (<20% free) -> 503 storage_unavailable + Retry-After: 5 + counter increment.
	validBody, err := proto.Marshal(&collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			ScopeLogs: []*logspb.ScopeLogs{{
				LogRecords: []*logspb.LogRecord{{
					TimeUnixNano:   uint64(now.UnixNano()),
					SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
					Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "disk guard otlp"}},
				}},
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	freeBytes.Store(10 << 30)
	status, hdr, respBody := postOTLP(validBody)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("disk guard otlp: got %d want 503 body=%s", status, string(respBody))
	}
	if hdr.Get("Retry-After") != "5" {
		t.Fatalf("expected Retry-After: 5, got %q", hdr.Get("Retry-After"))
	}
	if !strings.Contains(string(respBody), `"storage_unavailable"`) {
		t.Fatalf("expected storage_unavailable, got %s", string(respBody))
	}

	// Verify /admin/diagnostics reports incremented storage_pressure_rejected counter.
	opClient, _ := loginLocalOperator(t, ts, ts.URL, readTok)
	diagResp, err := opClient.Get(ts.URL + "/admin/diagnostics")
	if err != nil {
		t.Fatal(err)
	}
	diagBody, _ := io.ReadAll(diagResp.Body)
	diagResp.Body.Close()
	if diagResp.StatusCode != http.StatusOK {
		t.Fatalf("admin diagnostics: status=%d body=%s", diagResp.StatusCode, string(diagBody))
	}
	var doc map[string]any
	if err := json.Unmarshal(diagBody, &doc); err != nil {
		t.Fatalf("unmarshal diagnostics: %v", err)
	}
	if doc["storage_pressure_rejected"].(float64) != 1 {
		t.Fatalf("storage_pressure_rejected=%v want 1", doc["storage_pressure_rejected"])
	}

	// Restore disk headroom -> OTLP ingest succeeds.
	freeBytes.Store(50 << 30)
	status, _, respBody = postOTLP(validBody)
	if status != http.StatusOK {
		t.Fatalf("recovered otlp: got %d want 200 body=%s", status, string(respBody))
	}
}
