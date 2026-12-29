package otlp

import (
	"context"
	"log/slog"
	"math"
	"slices"
	"strings"
	"sync/atomic"

	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

var sensitiveKeyParts = []string{
	"password",
	"secret",
	"token",
	"authorization",
	"cookie",
	"header",
	"body",
	"credential",
}

// RedactingSlogHandler wraps an OTel slog bridge handler (e.g. otelslog.Handler)
// and synchronously resolves LogValuers, strips sensitive/reserved keys, scrubs
// literal secrets from messages and strings, and fails closed on arbitrary objects
// BEFORE records enter OpenTelemetry batching or export.
type RedactingSlogHandler struct {
	next     slog.Handler
	secrets  []string
	groups   []string
	attrs    []slog.Attr
	redacted *atomic.Int64
	dropped  *atomic.Int64
}

// NewRedactingSlogHandler creates a pre-OTel redacting slog.Handler.
func NewRedactingSlogHandler(next slog.Handler, secrets []string) *RedactingSlogHandler {
	clean := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if s != "" {
			clean = append(clean, s)
		}
	}
	return &RedactingSlogHandler{
		next:     next,
		secrets:  clean,
		redacted: &atomic.Int64{},
		dropped:  &atomic.Int64{},
	}
}

func (h *RedactingSlogHandler) RedactedCount() int64 { return h.redacted.Load() }
func (h *RedactingSlogHandler) DroppedCount() int64  { return h.dropped.Load() }

func (h *RedactingSlogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next != nil && h.next.Enabled(ctx, level)
}

func (h *RedactingSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cp := *h
	cp.attrs = append(slices.Clone(h.attrs), attrs...)
	return &cp
}

func (h *RedactingSlogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	cp := *h
	cp.groups = append(slices.Clone(h.groups), name)
	return &cp
}

func (h *RedactingSlogHandler) Handle(ctx context.Context, r slog.Record) error {
	if h.next == nil {
		return nil
	}
	msg, changed := scrubLiterals(r.Message, h.secrets)
	if changed {
		h.redacted.Add(1)
	}
	out := slog.NewRecord(r.Time, r.Level, msg, r.PC)

	all := make([]slog.Attr, 0, len(h.attrs)+r.NumAttrs())
	all = append(all, h.attrs...)
	r.Attrs(func(a slog.Attr) bool {
		all = append(all, a)
		return true
	})

	sanitized, ok := h.redactAttrs(all, len(h.groups) == 0, 1)
	if !ok {
		h.dropped.Add(1)
		return nil
	}
	// Wrap in active groups from innermost outward.
	for i := len(h.groups) - 1; i >= 0; i-- {
		gName := h.groups[i]
		if isSensitiveKey(gName) || (i == 0 && reservedRootKeys[gName]) {
			h.redacted.Add(1)
			sanitized = nil
			break
		}
		gScrub, gChanged := scrubLiterals(gName, h.secrets)
		if gChanged {
			h.redacted.Add(1)
		}
		anyAttrs := make([]any, len(sanitized))
		for j, a := range sanitized {
			anyAttrs[j] = a
		}
		sanitized = []slog.Attr{slog.Group(gScrub, anyAttrs...)}
	}
	out.AddAttrs(sanitized...)
	return h.next.Handle(ctx, out)
}

func (h *RedactingSlogHandler) redactAttrs(in []slog.Attr, atRoot bool, depth int) ([]slog.Attr, bool) {
	if depth > 8 {
		return nil, false
	}
	out := make([]slog.Attr, 0, len(in))
	for _, a := range in {
		v, ok := safeResolve(a.Value)
		if !ok {
			return nil, false
		}
		if a.Key == "" && v.Kind() == slog.KindGroup {
			sub, ok := h.redactAttrs(v.Group(), atRoot, depth)
			if !ok {
				return nil, false
			}
			out = append(out, sub...)
			continue
		}
		if isSensitiveKey(a.Key) || (atRoot && reservedRootKeys[a.Key]) {
			h.redacted.Add(1)
			continue
		}
		k, kChanged := scrubLiterals(a.Key, h.secrets)
		if kChanged {
			h.redacted.Add(1)
		}
		switch v.Kind() {
		case slog.KindString:
			s, changed := scrubLiterals(v.String(), h.secrets)
			if changed {
				h.redacted.Add(1)
			}
			out = append(out, slog.String(k, s))
		case slog.KindBool:
			out = append(out, slog.Bool(k, v.Bool()))
		case slog.KindInt64:
			out = append(out, slog.Int64(k, v.Int64()))
		case slog.KindUint64:
			u := v.Uint64()
			if u > math.MaxInt64 {
				return nil, false
			}
			out = append(out, slog.Int64(k, int64(u)))
		case slog.KindFloat64:
			f := v.Float64()
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, false
			}
			out = append(out, slog.Float64(k, f))
		case slog.KindDuration:
			out = append(out, slog.Int64(k, v.Duration().Nanoseconds()))
		case slog.KindTime:
			out = append(out, slog.String(k, v.Time().UTC().Format("2006-01-02T15:04:05.999999Z")))
		case slog.KindGroup:
			sub, ok := h.redactAttrs(v.Group(), false, depth+1)
			if !ok {
				return nil, false
			}
			anySub := make([]any, len(sub))
			for i, sa := range sub {
				anySub[i] = sa
			}
			out = append(out, slog.Group(k, anySub...))
		case slog.KindAny:
			if v.Any() == nil {
				out = append(out, slog.Any(k, nil))
				continue
			}
			// Fail closed on arbitrary objects (matching native SDK privacy rule).
			return nil, false
		default:
			return nil, false
		}
	}
	return out, true
}

func safeResolve(v slog.Value) (out slog.Value, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return v.Resolve(), true
}

// RedactingProcessor wraps a downstream OpenTelemetry sdk/log.Processor as
// defense-in-depth, scrubbing bodies and attributes on a cloned Record while
// preserving Resource and InstrumentationScope.
type RedactingProcessor struct {
	next     sdklog.Processor
	secrets  []string
	dropped  atomic.Int64
	redacted atomic.Int64
}

func NewRedactingProcessor(next sdklog.Processor, secrets []string) *RedactingProcessor {
	clean := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if s != "" {
			clean = append(clean, s)
		}
	}
	return &RedactingProcessor{next: next, secrets: clean}
}

func (p *RedactingProcessor) RedactedCount() int64 { return p.redacted.Load() }
func (p *RedactingProcessor) DroppedCount() int64  { return p.dropped.Load() }

func (p *RedactingProcessor) OnEmit(ctx context.Context, r *sdklog.Record) error {
	if p.next == nil {
		return nil
	}
	cloned := r.Clone()

	body := cloned.Body()
	switch body.Kind() {
	case otellog.KindEmpty:
	case otellog.KindString:
		scrubbed, changed := scrubLiterals(body.AsString(), p.secrets)
		if changed {
			p.redacted.Add(1)
			cloned.SetBody(otellog.StringValue(scrubbed))
		}
	default:
		p.dropped.Add(1)
		return nil
	}

	var updates []otellog.KeyValue
	dropRecord := false
	cloned.WalkAttributes(func(kv otellog.KeyValue) bool {
		if reservedRootKeys[kv.Key] {
			// Reserved root keys cannot be removed from sdklog.Record without losing
			// Resource/Scope, so fail closed and drop the record if bypass occurred.
			dropRecord = true
			return false
		}
		if isSensitiveKey(kv.Key) {
			p.redacted.Add(1)
			updates = append(updates, otellog.String(kv.Key, "[REDACTED]"))
			return true
		}
		rv, changed, ok := p.redactValue(kv.Value, 1)
		if !ok {
			dropRecord = true
			return false
		}
		if changed {
			p.redacted.Add(1)
			updates = append(updates, otellog.KeyValue{Key: kv.Key, Value: rv})
		}
		return true
	})
	if dropRecord {
		p.dropped.Add(1)
		return nil
	}
	if len(updates) > 0 {
		cloned.SetAttributes(updates...)
	}
	return p.next.OnEmit(ctx, &cloned)
}

func (p *RedactingProcessor) Enabled(ctx context.Context, param sdklog.EnabledParameters) bool {
	return p.next != nil && p.next.Enabled(ctx, param)
}

func (p *RedactingProcessor) Shutdown(ctx context.Context) error {
	if p.next == nil {
		return nil
	}
	return p.next.Shutdown(ctx)
}

func (p *RedactingProcessor) ForceFlush(ctx context.Context) error {
	if p.next == nil {
		return nil
	}
	return p.next.ForceFlush(ctx)
}

func (p *RedactingProcessor) redactValue(v otellog.Value, depth int) (otellog.Value, bool, bool) {
	if depth > 8 {
		return otellog.Value{}, false, false
	}
	switch v.Kind() {
	case otellog.KindEmpty, otellog.KindBool, otellog.KindInt64, otellog.KindFloat64:
		return v, false, true
	case otellog.KindString:
		s, changed := scrubLiterals(v.AsString(), p.secrets)
		return otellog.StringValue(s), changed, true
	case otellog.KindBytes:
		return otellog.Value{}, false, false
	case otellog.KindSlice:
		in := v.AsSlice()
		out := make([]otellog.Value, 0, len(in))
		anyChanged := false
		for _, elem := range in {
			rv, ch, ok := p.redactValue(elem, depth+1)
			if !ok {
				return otellog.Value{}, false, false
			}
			if ch {
				anyChanged = true
			}
			out = append(out, rv)
		}
		return otellog.SliceValue(out...), anyChanged, true
	case otellog.KindMap:
		in := v.AsMap()
		out := make([]otellog.KeyValue, 0, len(in))
		anyChanged := false
		for _, kv := range in {
			if isSensitiveKey(kv.Key) {
				anyChanged = true
				continue
			}
			ks, kChanged := scrubLiterals(kv.Key, p.secrets)
			if kChanged {
				anyChanged = true
			}
			rv, vChanged, ok := p.redactValue(kv.Value, depth+1)
			if !ok {
				return otellog.Value{}, false, false
			}
			if vChanged {
				anyChanged = true
			}
			out = append(out, otellog.KeyValue{Key: ks, Value: rv})
		}
		return otellog.MapValue(out...), anyChanged, true
	default:
		return otellog.Value{}, false, false
	}
}

func scrubLiterals(s string, secrets []string) (string, bool) {
	out := s
	for _, sec := range secrets {
		if strings.Contains(out, sec) {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	return out, out != s
}

func isSensitiveKey(k string) bool {
	low := strings.ToLower(k)
	for _, part := range sensitiveKeyParts {
		if strings.Contains(low, part) {
			return true
		}
	}
	return false
}
