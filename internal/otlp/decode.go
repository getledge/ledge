package otlp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/getledge/ledge/internal/model"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

// MaxMaterializedBytes caps the cumulative materialized JSON size of all
// decoded events produced by a single OTLP ExportLogsServiceRequest so shared
// Resource.Attributes cannot fan out across up to 200 records into multi-MiB
// memory and disk amplification.
const MaxMaterializedBytes = 512 * 1024

var (
	ErrInvalidOTLP      = errors.New("invalid otlp logs payload")
	ErrUnsupportedValue = errors.New("unsupported otlp value type")
	ErrBatchTooLarge    = errors.New("otlp batch exceeds record limit")
)

var reservedRootKeys = map[string]bool{
	"workspace_id": true,
	"source_id":    true,
	"received_at":  true,
	"ingest_id":    true,
	"service":      true,
	"environment":  true,
}

var severityTexts = [6]string{"TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"}

// DecodeExportLogsRequest parses and validates an OTLP/HTTP protobuf
// ExportLogsServiceRequest into Ledge native events. Validation is whole-request:
// any invalid or unsupported record rejects the entire payload.
func DecodeExportLogsRequest(raw []byte, now time.Time) ([]model.Event, error) {
	events, _, err := DecodeExportLogsRequestWithSize(raw, now)
	return events, err
}

// DecodeExportLogsRequestWithSize parses and validates an OTLP/HTTP protobuf
// ExportLogsServiceRequest into Ledge native events and returns the cumulative
// materialized JSON byte size across all decoded events. Requests whose
// cumulative materialized bytes exceed MaxMaterializedBytes (512 KiB) are
// rejected with ErrBatchTooLarge.
func DecodeExportLogsRequestWithSize(raw []byte, now time.Time) ([]model.Event, int, error) {
	if len(raw) == 0 || len(raw) > model.MaxNativeBytes {
		return nil, 0, ErrInvalidOTLP
	}
	var req collogspb.ExportLogsServiceRequest
	if err := proto.Unmarshal(raw, &req); err != nil {
		return nil, 0, ErrInvalidOTLP
	}

	var events []model.Event
	materializedBytes := 0
	for _, rl := range req.GetResourceLogs() {
		var resAttrs map[string]any
		if rl.GetResource() != nil && len(rl.GetResource().GetAttributes()) > 0 {
			m, err := kvListToMap(rl.GetResource().GetAttributes(), 2)
			if err != nil {
				return nil, 0, err
			}
			resAttrs = m
		}
		for _, sl := range rl.GetScopeLogs() {
			var scopeMeta map[string]any
			if sc := sl.GetScope(); sc != nil && (sc.GetName() != "" || sc.GetVersion() != "") {
				scopeMeta = map[string]any{}
				if sc.GetName() != "" {
					if !utf8.ValidString(sc.GetName()) || len(sc.GetName()) > 256 {
						return nil, 0, ErrInvalidOTLP
					}
					scopeMeta["name"] = sc.GetName()
				}
				if sc.GetVersion() != "" {
					if !utf8.ValidString(sc.GetVersion()) || len(sc.GetVersion()) > 128 {
						return nil, 0, ErrInvalidOTLP
					}
					scopeMeta["version"] = sc.GetVersion()
				}
			}
			for _, lr := range sl.GetLogRecords() {
				if len(events) >= model.MaxNativeEvents {
					return nil, 0, ErrBatchTooLarge
				}
				ev, evBytes, err := convertLogRecord(lr, resAttrs, scopeMeta, now)
				if err != nil {
					return nil, 0, err
				}
				materializedBytes += evBytes
				if materializedBytes > MaxMaterializedBytes {
					return nil, 0, ErrBatchTooLarge
				}
				events = append(events, ev)
			}
		}
	}
	if len(events) == 0 {
		return nil, 0, ErrInvalidOTLP
	}
	return events, materializedBytes, nil
}

func convertLogRecord(lr *logspb.LogRecord, resAttrs, scopeMeta map[string]any, now time.Time) (model.Event, int, error) {
	if lr == nil {
		return model.Event{}, 0, ErrInvalidOTLP
	}

	// Timestamp: prefer TimeUnixNano, fallback to ObservedTimeUnixNano.
	tsNano := lr.GetTimeUnixNano()
	if tsNano == 0 {
		tsNano = lr.GetObservedTimeUnixNano()
	}
	if tsNano == 0 || tsNano > math.MaxInt64 {
		return model.Event{}, 0, ErrInvalidOTLP
	}
	micros := int64(tsNano / 1000)
	if err := model.AdmitEventTime(micros, now); err != nil {
		return model.Event{}, 0, err
	}

	// Severity: OTel 1..24 maps directly; 0 (UNSPECIFIED) defaults to 9 (INFO).
	sev := int(lr.GetSeverityNumber())
	if sev == 0 {
		sev = 9
	}
	if sev < 1 || sev > 24 {
		return model.Event{}, 0, ErrInvalidOTLP
	}
	sevText := severityTexts[(sev-1)/4]

	// Message body: empty or UTF-8 string <= 16 KiB only.
	var msg string
	if body := lr.GetBody(); body != nil && body.Value != nil {
		sv, ok := body.Value.(*commonpb.AnyValue_StringValue)
		if !ok {
			return model.Event{}, 0, ErrUnsupportedValue
		}
		msg = sv.StringValue
		if !utf8.ValidString(msg) || len(msg) > 16*1024 {
			return model.Event{}, 0, ErrInvalidOTLP
		}
	}

	// Attributes: reject reserved root keys on log records; namespace resource/scope safely.
	rootMap, err := kvListToMap(lr.GetAttributes(), 1)
	if err != nil {
		return model.Event{}, 0, err
	}
	for k := range rootMap {
		if reservedRootKeys[k] {
			return model.Event{}, 0, ErrInvalidOTLP
		}
	}
	if len(resAttrs) > 0 {
		if _, exists := rootMap["otel_resource"]; exists {
			return model.Event{}, 0, ErrInvalidOTLP
		}
		rootMap["otel_resource"] = resAttrs
	}
	if len(scopeMeta) > 0 {
		if _, exists := rootMap["otel_scope"]; exists {
			return model.Event{}, 0, ErrInvalidOTLP
		}
		rootMap["otel_scope"] = scopeMeta
	}

	attrsJSON, err := json.Marshal(rootMap)
	if err != nil {
		return model.Event{}, 0, ErrInvalidOTLP
	}
	if err := model.ValidateAttributes(attrsJSON); err != nil {
		return model.Event{}, 0, err
	}

	// Trace & span correlation (log metadata only; no trace ingestion).
	var tracePtr, spanPtr *string
	if tb := lr.GetTraceId(); len(tb) > 0 {
		if len(tb) != 16 {
			return model.Event{}, 0, ErrInvalidOTLP
		}
		if !allZero(tb) {
			s := hex.EncodeToString(tb)
			tracePtr = &s
		}
	}
	if sb := lr.GetSpanId(); len(sb) > 0 {
		if len(sb) != 8 {
			return model.Event{}, 0, ErrInvalidOTLP
		}
		if !allZero(sb) {
			if tracePtr == nil {
				return model.Event{}, 0, ErrInvalidOTLP
			}
			s := hex.EncodeToString(sb)
			spanPtr = &s
		}
	}

	evID, err := newUUIDv4()
	if err != nil {
		return model.Event{}, 0, err
	}
	ev := model.Event{
		EventID:         evID,
		EventTime:       time.UnixMicro(micros).UTC().Format(time.RFC3339Nano),
		EventTimeMicros: micros,
		SeverityNumber:  sev,
		SeverityText:    sevText,
		Message:         msg,
		Attributes:      attrsJSON,
		TraceID:         tracePtr,
		SpanID:          spanPtr,
	}
	compact, err := json.Marshal(ev)
	if err != nil || len(compact) > 32*1024 {
		return model.Event{}, 0, ErrInvalidOTLP
	}
	return ev, len(compact), nil
}

func kvListToMap(kvs []*commonpb.KeyValue, depth int) (map[string]any, error) {
	if depth > 8 {
		return nil, ErrInvalidOTLP
	}
	out := make(map[string]any, len(kvs))
	for _, kv := range kvs {
		if kv == nil {
			return nil, ErrInvalidOTLP
		}
		k := kv.GetKey()
		if k == "" || len(k) > 128 || !utf8.ValidString(k) || strings.ContainsRune(k, 0) {
			return nil, ErrInvalidOTLP
		}
		if _, dup := out[k]; dup {
			return nil, ErrInvalidOTLP
		}
		v, err := anyValueToJSON(kv.GetValue(), depth)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func anyValueToJSON(v *commonpb.AnyValue, depth int) (any, error) {
	if v == nil || v.Value == nil {
		return nil, nil
	}
	switch x := v.Value.(type) {
	case *commonpb.AnyValue_StringValue:
		if !utf8.ValidString(x.StringValue) || len(x.StringValue) > 8*1024 {
			return nil, ErrInvalidOTLP
		}
		return x.StringValue, nil
	case *commonpb.AnyValue_BoolValue:
		return x.BoolValue, nil
	case *commonpb.AnyValue_IntValue:
		return x.IntValue, nil
	case *commonpb.AnyValue_DoubleValue:
		if math.IsNaN(x.DoubleValue) || math.IsInf(x.DoubleValue, 0) {
			return nil, ErrInvalidOTLP
		}
		// Ensure float64 marshals with a decimal point when integral so SQLite
		// json_type preserves real vs integer distinction.
		return jsonFloat(x.DoubleValue), nil
	case *commonpb.AnyValue_ArrayValue:
		if depth >= 8 {
			return nil, ErrInvalidOTLP
		}
		vals := x.ArrayValue.GetValues()
		if len(vals) > 128 {
			return nil, ErrInvalidOTLP
		}
		arr := make([]any, len(vals))
		for i, elem := range vals {
			ev, err := anyValueToJSON(elem, depth+1)
			if err != nil {
				return nil, err
			}
			arr[i] = ev
		}
		return arr, nil
	case *commonpb.AnyValue_KvlistValue:
		return kvListToMap(x.KvlistValue.GetValues(), depth+1)
	case *commonpb.AnyValue_BytesValue:
		return nil, ErrUnsupportedValue
	default:
		return nil, ErrUnsupportedValue
	}
}

type jsonFloat float64

func (f jsonFloat) MarshalJSON() ([]byte, error) {
	v := float64(f)
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return nil, ErrInvalidOTLP
	}
	if v == 0 && math.Signbit(v) {
		return []byte("-0.0"), nil
	}
	s := fmt.Sprintf("%g", v)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return []byte(s), nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
