package otlp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

func marshalReq(t *testing.T, req *collogspb.ExportLogsServiceRequest) []byte {
	t.Helper()
	b, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecodeExportLogsRequestValidAndTyped(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	tid, _ := hex.DecodeString("11111111111111111111111111111111")
	sid, _ := hex.DecodeString("2222222222222222")

	req := &collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			Resource: &resourcepb.Resource{
				Attributes: []*commonpb.KeyValue{
					{Key: "service.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "spoofed-svc"}}},
					{Key: "workspace_id", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "ws_demo_b"}}},
				},
			},
			ScopeLogs: []*logspb.ScopeLogs{{
				Scope: &commonpb.InstrumentationScope{Name: "demo-scope", Version: "1.0.0"},
				LogRecords: []*logspb.LogRecord{{
					TimeUnixNano:   uint64(now.UnixNano()),
					SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_WARN,
					Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "synthetic otlp message"}},
					TraceId:        tid,
					SpanId:         sid,
					Attributes: []*commonpb.KeyValue{
						{Key: "attempt", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: 3}}},
						{Key: "ratio", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: 2.0}}},
						{Key: "ok", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_BoolValue{BoolValue: true}}},
						{Key: "empty_val", Value: &commonpb.AnyValue{}},
						{Key: "tags", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{
							ArrayValue: &commonpb.ArrayValue{Values: []*commonpb.AnyValue{
								{Value: &commonpb.AnyValue_StringValue{StringValue: "a"}},
							}},
						}}},
						{Key: "nested", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{
							KvlistValue: &commonpb.KeyValueList{Values: []*commonpb.KeyValue{
								{Key: "code", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: 200}}},
							}},
						}}},
					},
				}},
			}},
		}},
	}

	events, err := DecodeExportLogsRequest(marshalReq(t, req), now)
	if err != nil {
		t.Fatalf("decode valid: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("len=%d want 1", len(events))
	}
	ev := events[0]
	if ev.SeverityNumber != 13 || ev.SeverityText != "WARN" {
		t.Fatalf("severity: %d %s", ev.SeverityNumber, ev.SeverityText)
	}
	if ev.TraceID == nil || *ev.TraceID != "11111111111111111111111111111111" {
		t.Fatalf("trace_id: %v", ev.TraceID)
	}
	if ev.SpanID == nil || *ev.SpanID != "2222222222222222" {
		t.Fatalf("span_id: %v", ev.SpanID)
	}
	// Verify integral double 2.0 marshaled as real (2.0), not integer (2).
	if !strings.Contains(string(ev.Attributes), `"ratio":2.0`) {
		t.Fatalf("expected ratio as real 2.0 in %s", ev.Attributes)
	}
	var attrs map[string]any
	if err := json.Unmarshal(ev.Attributes, &attrs); err != nil {
		t.Fatal(err)
	}
	res, ok := attrs["otel_resource"].(map[string]any)
	if !ok || res["service.name"] != "spoofed-svc" {
		t.Fatalf("expected namespaced otel_resource: %v", attrs)
	}
}

func TestDecodeExportLogsRequestRejectsUnsupportedAndInvalid(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	baseRecord := func() *logspb.LogRecord {
		return &logspb.LogRecord{
			TimeUnixNano:   uint64(now.UnixNano()),
			SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
			Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "ok"}},
		}
	}
	wrap := func(recs ...*logspb.LogRecord) []byte {
		return marshalReq(t, &collogspb.ExportLogsServiceRequest{
			ResourceLogs: []*logspb.ResourceLogs{{
				ScopeLogs: []*logspb.ScopeLogs{{LogRecords: recs}},
			}},
		})
	}

	// Empty request.
	if _, err := DecodeExportLogsRequest(wrap(), now); err == nil {
		t.Fatal("empty request should fail")
	}

	// >200 records -> ErrBatchTooLarge.
	many := make([]*logspb.LogRecord, 201)
	for i := range many {
		many[i] = baseRecord()
	}
	if _, err := DecodeExportLogsRequest(wrap(many...), now); !errors.Is(err, ErrBatchTooLarge) {
		t.Fatalf("201 records: got %v want ErrBatchTooLarge", err)
	}

	// BytesValue rejected.
	rBytes := baseRecord()
	rBytes.Attributes = []*commonpb.KeyValue{{Key: "bin", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_BytesValue{BytesValue: []byte{1, 2}}}}}
	if _, err := DecodeExportLogsRequest(wrap(baseRecord(), rBytes), now); !errors.Is(err, ErrUnsupportedValue) {
		t.Fatalf("bytes value: got %v want ErrUnsupportedValue", err)
	}

	// Non-string body rejected.
	rIntBody := baseRecord()
	rIntBody.Body = &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: 42}}
	if _, err := DecodeExportLogsRequest(wrap(rIntBody), now); !errors.Is(err, ErrUnsupportedValue) {
		t.Fatalf("int body: got %v want ErrUnsupportedValue", err)
	}

	// NaN double rejected.
	rNaN := baseRecord()
	rNaN.Attributes = []*commonpb.KeyValue{{Key: "x", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: math.NaN()}}}}
	if _, err := DecodeExportLogsRequest(wrap(rNaN), now); err == nil {
		t.Fatal("NaN should fail")
	}

	// Reserved root keys rejected.
	for _, k := range []string{"workspace_id", "source_id", "service", "environment", "received_at", "ingest_id"} {
		r := baseRecord()
		r.Attributes = []*commonpb.KeyValue{{Key: k, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "spoof"}}}}
		if _, err := DecodeExportLogsRequest(wrap(r), now); err == nil {
			t.Fatalf("reserved key %s should fail", k)
		}
	}

	// Span without trace rejected.
	rSpanOnly := baseRecord()
	rSpanOnly.SpanId = []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if _, err := DecodeExportLogsRequest(wrap(rSpanOnly), now); err == nil {
		t.Fatal("span without trace should fail")
	}

	// Future timestamp > 5m rejected.
	rFuture := baseRecord()
	rFuture.TimeUnixNano = uint64(now.Add(10 * time.Minute).UnixNano())
	if _, err := DecodeExportLogsRequest(wrap(rFuture), now); err == nil {
		t.Fatal("future timestamp should fail")
	}
}

type captureHandler struct {
	records []slog.Record
}

func (c *captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (c *captureHandler) Handle(_ context.Context, r slog.Record) error {
	c.records = append(c.records, r.Clone())
	return nil
}
func (c *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *captureHandler) WithGroup(string) slog.Handler      { return c }

func TestRedactingSlogHandlerStripsSecretsAndFailsClosed(t *testing.T) {
	const canary = "CANARY_OTLP_REDACT_999"
	capH := &captureHandler{}
	red := NewRedactingSlogHandler(capH, []string{canary})
	logger := slog.New(red).With("authorization", "Bearer "+canary, "safe_key", "ok_"+canary)

	logger.Info("msg with "+canary,
		"password", canary,
		slog.Group("req", "cookie", canary, "id", "r1"),
	)
	// Arbitrary struct fails closed and drops the record.
	type opaque struct{ Secret string }
	logger.Info("dropped arbitrary", slog.Any("obj", opaque{Secret: canary}))

	if len(capH.records) != 1 {
		t.Fatalf("records=%d want 1", len(capH.records))
	}
	if red.DroppedCount() != 1 || red.RedactedCount() < 3 {
		t.Fatalf("counts dropped=%d redacted=%d", red.DroppedCount(), red.RedactedCount())
	}
	rec := capH.records[0]
	if strings.Contains(rec.Message, canary) {
		t.Fatalf("message leaked canary: %s", rec.Message)
	}
	rec.Attrs(func(a slog.Attr) bool {
		if strings.Contains(a.String(), canary) {
			t.Fatalf("attr leaked canary: %v", a)
		}
		if a.Key == "password" || a.Key == "authorization" {
			t.Fatalf("sensitive key not stripped: %s", a.Key)
		}
		return true
	})
}
