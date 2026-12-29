package otlp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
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

type panickingLogValuer struct {
	secret string
}

func (p panickingLogValuer) LogValue() slog.Value {
	panic("boom secret=" + p.secret)
}

type cyclicLogValuer struct{}

func (c cyclicLogValuer) LogValue() slog.Value {
	return slog.AnyValue(c)
}

type chainLogValuer struct {
	remaining int
}

func (c chainLogValuer) LogValue() slog.Value {
	if c.remaining <= 1 {
		return slog.StringValue("resolved_ok")
	}
	return slog.AnyValue(chainLogValuer{remaining: c.remaining - 1})
}

type mutableLogValuer struct {
	val *string
}

func (m mutableLogValuer) LogValue() slog.Value {
	return slog.StringValue(*m.val)
}

func TestRedactingSlogHandlerLogValuerFailsClosed(t *testing.T) {
	const canary = "CANARY_PANIC_SECRET_4412"
	capH := &captureHandler{}
	red := NewRedactingSlogHandler(capH, []string{canary})
	logger := slog.New(red)

	// Panicking LogValuer in Handle must drop record and never emit !PANIC:.
	logger.Info("panic in handle", slog.Any("bad", panickingLogValuer{secret: canary}))
	// Panicking LogValuer in WithAttrs must mark derived handler invalid and drop.
	logger.With(slog.Any("bad", panickingLogValuer{secret: canary})).Info("panic in with")
	// Cyclic LogValuer must drop record and never emit !MAX_LOG_VALUES_EXCEEDED.
	logger.Info("cyclic in handle", slog.Any("loop", cyclicLogValuer{}))
	// Depth > 8 LogValuer chain (9 hops) must fail closed.
	logger.Info("deep chain", slog.Any("chain9", chainLogValuer{remaining: 9}))
	// Depth == 8 LogValuer chain (8 hops) must succeed.
	logger.Info("ok chain", slog.Any("chain8", chainLogValuer{remaining: 8}))

	if red.DroppedCount() != 4 {
		t.Fatalf("dropped=%d want 4", red.DroppedCount())
	}
	if len(capH.records) != 1 {
		t.Fatalf("records=%d want 1", len(capH.records))
	}
	rec := capH.records[0]
	if rec.Message != "ok chain" {
		t.Fatalf("unexpected emitted message: %q", rec.Message)
	}
	var gotVal string
	rec.Attrs(func(a slog.Attr) bool {
		s := a.String()
		if strings.Contains(s, "!PANIC") || strings.Contains(s, "MAX_LOG_VALUES_EXCEEDED") || strings.Contains(s, canary) {
			t.Fatalf("unsafe resolved value leaked: %s", s)
		}
		if a.Key == "chain8" {
			gotVal = a.Value.String()
		}
		return true
	})
	if gotVal != "resolved_ok" {
		t.Fatalf("chain8=%q want resolved_ok", gotVal)
	}
}

func attrsToMap(attrs []slog.Attr) map[string]any {
	m := make(map[string]any, len(attrs))
	for _, a := range attrs {
		if a.Value.Kind() == slog.KindGroup {
			m[a.Key] = attrsToMap(a.Value.Group())
		} else {
			m[a.Key] = a.Value.Any()
		}
	}
	return m
}

func recordAttrsMap(r slog.Record) map[string]any {
	var list []slog.Attr
	r.Attrs(func(a slog.Attr) bool {
		list = append(list, a)
		return true
	})
	return attrsToMap(list)
}

func TestRedactingSlogHandlerEagerSnapshotGroupScopingDepthAndZeroAttr(t *testing.T) {
	const canary = "CANARY_GROUP_SCOPE_8821"
	capH := &captureHandler{}
	red := NewRedactingSlogHandler(capH, []string{canary})

	// 1. Eager snapshot in WithAttrs + pre-group attrs must NOT be wrapped by later WithGroup.
	dyn := "initial_val"
	l := slog.New(red).
		With("pre_root", "root_ok", slog.Any("snap", mutableLogValuer{val: &dyn}), slog.Attr{}).
		WithGroup("req").
		With("in_req", "req_ok", slog.Attr{}).
		WithGroup("sub").
		With("in_sub", "sub_ok")
	// Mutate backing value after WithAttrs; emitted record must keep the snapshot.
	dyn = "mutated_after_with_" + canary
	l.Info("scoped event", "leaf", "leaf_ok", slog.Attr{})

	if len(capH.records) != 1 {
		t.Fatalf("records=%d want 1", len(capH.records))
	}
	got := recordAttrsMap(capH.records[0])
	if got["pre_root"] != "root_ok" || got["snap"] != "initial_val" {
		t.Fatalf("pre-group/snapshot attrs wrong: %#v", got)
	}
	if _, hasEmpty := got[""]; hasEmpty {
		t.Fatalf("zero slog.Attr{} was not skipped: %#v", got)
	}
	reqMap, ok := got["req"].(map[string]any)
	if !ok {
		t.Fatalf("expected req group, got %#v", got)
	}
	if _, leakedPre := reqMap["pre_root"]; leakedPre {
		t.Fatalf("pre-group attr wrongly wrapped inside req: %#v", reqMap)
	}
	if reqMap["in_req"] != "req_ok" {
		t.Fatalf("in_req missing: %#v", reqMap)
	}
	subMap, ok := reqMap["sub"].(map[string]any)
	if !ok || subMap["in_sub"] != "sub_ok" || subMap["leaf"] != "leaf_ok" {
		t.Fatalf("sub group wrong: %#v", reqMap)
	}

	// 2. Sensitive and reserved active groups drop attributes added inside them cleanly.
	beforeRedacted := red.RedactedCount()
	sensLogger := slog.New(red).With("keep_root", "yes").WithGroup("password").With("dropped_with", canary)
	sensLogger.Info("sensitive group event", "dropped_rec", canary, slog.Attr{})
	resLogger := slog.New(red).With("keep_root", "yes2").WithGroup("workspace_id").With("spoof", "ws_b")
	resLogger.Info("reserved group event", "spoof2", "ws_c")

	if len(capH.records) != 3 {
		t.Fatalf("records=%d want 3", len(capH.records))
	}
	if red.RedactedCount() < beforeRedacted+4 {
		t.Fatalf("expected redactions counted for dropped group attrs: before=%d after=%d", beforeRedacted, red.RedactedCount())
	}
	mSens := recordAttrsMap(capH.records[1])
	if len(mSens) != 1 || mSens["keep_root"] != "yes" {
		t.Fatalf("sensitive group leaked attrs: %#v", mSens)
	}
	mRes := recordAttrsMap(capH.records[2])
	if len(mRes) != 1 || mRes["keep_root"] != "yes2" {
		t.Fatalf("reserved group leaked attrs: %#v", mRes)
	}

	// 3. Depth accounting: 7 active groups (depth 8) allowed for scalars, >8 fails closed.
	g7 := slog.New(red).
		WithGroup("g1").WithGroup("g2").WithGroup("g3").
		WithGroup("g4").WithGroup("g5").WithGroup("g6").WithGroup("g7")
	g7.Info("depth 8 ok", "k", "v")
	if len(capH.records) != 4 {
		t.Fatalf("depth 8 scalar should emit, records=%d", len(capH.records))
	}
	// Adding one more slog.Group inside g7 puts depth at 9 -> must fail closed.
	g7.Info("depth 9 slog.Group", slog.Group("g8", "k", "v"))
	// Adding an 8th WithGroup puts depth at 9 -> must fail closed.
	g7.WithGroup("g8").Info("depth 9 WithGroup", "k", "v")
	// Intermediate WithGroup (5) + nested slog.Group (3) = depth 9 -> must fail closed.
	g5 := slog.New(red).WithGroup("g1").WithGroup("g2").WithGroup("g3").WithGroup("g4").WithGroup("g5")
	g5.Info("depth 9 mixed", slog.Group("g6", slog.Group("g7", slog.Group("g8", "k", "v"))))

	if len(capH.records) != 4 {
		t.Fatalf("depth > 8 records should be dropped, records=%d want 4", len(capH.records))
	}
	if red.DroppedCount() != 3 {
		t.Fatalf("dropped=%d want 3", red.DroppedCount())
	}
}

type captureProcessor struct {
	records []sdklog.Record
}

func (c *captureProcessor) OnEmit(_ context.Context, r *sdklog.Record) error {
	c.records = append(c.records, r.Clone())
	return nil
}
func (c *captureProcessor) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (c *captureProcessor) Shutdown(context.Context) error                         { return nil }
func (c *captureProcessor) ForceFlush(context.Context) error                       { return nil }

func TestRedactingProcessorDefenseInDepth(t *testing.T) {
	const canary = "CANARY_PROC_DEFENSE_5519"
	ctx := context.Background()

	emitWithResource := func(res *resource.Resource, body otellog.Value, attrs ...otellog.KeyValue) (*captureProcessor, *RedactingProcessor) {
		capP := &captureProcessor{}
		redP := NewRedactingProcessor(capP, []string{canary})
		provider := sdklog.NewLoggerProvider(
			sdklog.WithResource(res),
			sdklog.WithProcessor(redP),
		)
		var rec otellog.Record
		rec.SetBody(body)
		rec.AddAttributes(attrs...)
		provider.Logger("test").Emit(ctx, rec)
		return capP, redP
	}

	safeRes := resource.NewSchemaless(attribute.String("service.name", "demo-svc"))

	// 1. NaN / +Inf / -Inf dropped (both top-level and nested in map/slice).
	for _, tc := range []struct {
		name string
		attr otellog.KeyValue
	}{
		{"top_nan", otellog.Float64("x", math.NaN())},
		{"top_pos_inf", otellog.Float64("x", math.Inf(1))},
		{"top_neg_inf", otellog.Float64("x", math.Inf(-1))},
		{"map_nan", otellog.Map("m", otellog.Float64("y", math.NaN()))},
		{"slice_inf", otellog.Slice("s", otellog.Float64Value(math.Inf(1)))},
	} {
		capP, redP := emitWithResource(safeRes, otellog.StringValue("ok"), tc.attr)
		if len(capP.records) != 0 || redP.DroppedCount() != 1 {
			t.Fatalf("%s: emitted=%d dropped=%d want 0/1", tc.name, len(capP.records), redP.DroppedCount())
		}
	}

	// 2. Top-level kv.Key containing literal secret fails closed (including sensitive key + secret).
	for _, key := range []string{"key_" + canary, "password_" + canary} {
		capP, redP := emitWithResource(safeRes, otellog.StringValue("ok"), otellog.String(key, "val"))
		if len(capP.records) != 0 || redP.DroppedCount() != 1 {
			t.Fatalf("secret key %q: emitted=%d dropped=%d want 0/1", key, len(capP.records), redP.DroppedCount())
		}
	}

	// 3. Sensitive or secret-bearing Resource attributes fail closed and drop the record.
	badResources := []struct {
		name string
		res  *resource.Resource
	}{
		{"sensitive_key", resource.NewSchemaless(attribute.String("auth.token", "not-empty"))},
		{"secret_in_val", resource.NewSchemaless(attribute.String("service.name", "svc_"+canary))},
		{"secret_in_slice", resource.NewSchemaless(attribute.StringSlice("tags", []string{"ok", canary}))},
		{"secret_in_key", resource.NewSchemaless(attribute.String("k_"+canary, "val"))},
	}
	for _, tc := range badResources {
		capP, redP := emitWithResource(tc.res, otellog.StringValue("ok"), otellog.String("safe", "v"))
		if len(capP.records) != 0 || redP.DroppedCount() != 1 {
			t.Fatalf("resource %s: emitted=%d dropped=%d want 0/1", tc.name, len(capP.records), redP.DroppedCount())
		}
	}

	// 4. Safe resource + scrubbed attribute preserves sibling unmodified attributes.
	capP, redP := emitWithResource(safeRes, otellog.StringValue("hello "+canary),
		otellog.String("keep", "plain"),
		otellog.String("note", "v_"+canary),
	)
	if len(capP.records) != 1 || redP.DroppedCount() != 0 {
		t.Fatalf("safe record: emitted=%d dropped=%d", len(capP.records), redP.DroppedCount())
	}
	seen := map[string]string{}
	capP.records[0].WalkAttributes(func(kv otellog.KeyValue) bool {
		seen[kv.Key] = kv.Value.AsString()
		return true
	})
	if seen["keep"] != "plain" || seen["note"] != "v_[REDACTED]" {
		t.Fatalf("unexpected attributes after scrub: %#v", seen)
	}
}

func TestDecodeExportLogsRequestResourceFanOutBound(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	// Build a compact protobuf (< 32 KiB) with ~24 KiB of Resource.Attributes
	// shared across 200 log records (~4.8 MiB if materialized unchecked).
	resAttrs := make([]*commonpb.KeyValue, 4)
	for i := range resAttrs {
		resAttrs[i] = &commonpb.KeyValue{
			Key:   fmt.Sprintf("res_blob_%d", i),
			Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: strings.Repeat("x", 6*1024)}},
		}
	}
	recs := make([]*logspb.LogRecord, 200)
	for i := range recs {
		recs[i] = &logspb.LogRecord{
			TimeUnixNano:   uint64(now.UnixNano()),
			SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
			Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "fanout"}},
		}
	}
	raw := marshalReq(t, &collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			Resource:  &resourcepb.Resource{Attributes: resAttrs},
			ScopeLogs: []*logspb.ScopeLogs{{LogRecords: recs}},
		}},
	})
	if len(raw) >= 32*1024 {
		t.Fatalf("expected compact wire protobuf < 32 KiB, got %d bytes", len(raw))
	}

	if _, _, err := DecodeExportLogsRequestWithSize(raw, now); !errors.Is(err, ErrBatchTooLarge) {
		t.Fatalf("200-record large-resource fan-out: got %v want ErrBatchTooLarge", err)
	}

	// Verify small valid request returns accurate materialized byte size > wire size.
	smallRaw := marshalReq(t, &collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			Resource:  &resourcepb.Resource{Attributes: resAttrs[:1]},
			ScopeLogs: []*logspb.ScopeLogs{{LogRecords: recs[:5]}},
		}},
	})
	events, matBytes, err := DecodeExportLogsRequestWithSize(smallRaw, now)
	if err != nil {
		t.Fatalf("small fan-out should succeed: %v", err)
	}
	if len(events) != 5 || matBytes <= len(smallRaw) || matBytes > MaxMaterializedBytes {
		t.Fatalf("unexpected materialized size: events=%d matBytes=%d wireBytes=%d", len(events), matBytes, len(smallRaw))
	}
}
