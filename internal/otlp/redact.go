package otlp

import (
	"context"
	"log/slog"
	"math"
	"slices"
	"strings"
	"sync/atomic"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
)

const (
	maxAttrDepth     = 8
	maxLogValueDepth = 8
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
	next      slog.Handler
	secrets   []string
	groups    []string
	attrs     []slog.Attr
	dropGroup bool
	invalid   bool
	redacted  *atomic.Int64
	dropped   *atomic.Int64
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
	if h.invalid || len(attrs) == 0 {
		return h
	}
	if h.dropGroup {
		for _, a := range attrs {
			if !a.Equal(slog.Attr{}) {
				h.redacted.Add(1)
			}
		}
		return h
	}
	sanitized, ok := h.redactAttrs(attrs, len(h.groups) == 0, 1+len(h.groups))
	if !ok {
		cp := *h
		cp.invalid = true
		return &cp
	}
	if len(sanitized) == 0 {
		return h
	}
	cp := *h
	cp.attrs = mergeAttrsAtGroups(h.attrs, h.groups, sanitized)
	return &cp
}

func (h *RedactingSlogHandler) WithGroup(name string) slog.Handler {
	if name == "" || h.invalid {
		return h
	}
	if h.dropGroup {
		return h
	}
	if isSensitiveKey(name) || (len(h.groups) == 0 && reservedRootKeys[name]) {
		cp := *h
		cp.dropGroup = true
		return &cp
	}
	if 1+len(h.groups)+1 > maxAttrDepth {
		cp := *h
		cp.invalid = true
		return &cp
	}
	gScrub, gChanged := scrubLiterals(name, h.secrets)
	if gChanged {
		h.redacted.Add(1)
	}
	cp := *h
	cp.groups = append(slices.Clone(h.groups), gScrub)
	return &cp
}

func (h *RedactingSlogHandler) Handle(ctx context.Context, r slog.Record) error {
	if h.next == nil {
		return nil
	}
	if h.invalid {
		h.dropped.Add(1)
		return nil
	}

	var finalAttrs []slog.Attr
	if h.dropGroup {
		r.Attrs(func(a slog.Attr) bool {
			if !a.Equal(slog.Attr{}) {
				h.redacted.Add(1)
			}
			return true
		})
		finalAttrs = h.attrs
	} else {
		recAttrs := make([]slog.Attr, 0, r.NumAttrs())
		r.Attrs(func(a slog.Attr) bool {
			recAttrs = append(recAttrs, a)
			return true
		})
		sanitized, ok := h.redactAttrs(recAttrs, len(h.groups) == 0, 1+len(h.groups))
		if !ok {
			h.dropped.Add(1)
			return nil
		}
		finalAttrs = mergeAttrsAtGroups(h.attrs, h.groups, sanitized)
	}

	msg, changed := scrubLiterals(r.Message, h.secrets)
	if changed {
		h.redacted.Add(1)
	}
	out := slog.NewRecord(r.Time, r.Level, msg, r.PC)
	out.AddAttrs(finalAttrs...)
	return h.next.Handle(ctx, out)
}

func (h *RedactingSlogHandler) redactAttrs(in []slog.Attr, atRoot bool, depth int) ([]slog.Attr, bool) {
	if depth > maxAttrDepth {
		return nil, false
	}
	out := make([]slog.Attr, 0, len(in))
	for _, a := range in {
		if a.Equal(slog.Attr{}) {
			continue
		}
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
		if a.Key == "" && v.Kind() == slog.KindAny && v.Any() == nil {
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
			if len(sub) == 0 {
				continue
			}
			out = append(out, groupAttr(k, sub))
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

func mergeAttrsAtGroups(base []slog.Attr, groups []string, added []slog.Attr) []slog.Attr {
	if len(added) == 0 {
		return base
	}
	if len(groups) == 0 {
		return mergeAttrList(base, added)
	}
	gName := groups[0]
	out := slices.Clone(base)
	for i, a := range out {
		if a.Key == gName && a.Value.Kind() == slog.KindGroup {
			merged := mergeAttrsAtGroups(a.Value.Group(), groups[1:], added)
			out[i] = groupAttr(gName, merged)
			return out
		}
	}
	nested := wrapInGroups(groups, added)
	for i, a := range out {
		if a.Key == gName {
			out[i] = nested
			return out
		}
	}
	return append(out, nested)
}

func mergeAttrList(base, added []slog.Attr) []slog.Attr {
	out := slices.Clone(base)
	for _, a := range added {
		replaced := false
		for i, existing := range out {
			if existing.Key != a.Key {
				continue
			}
			if existing.Value.Kind() == slog.KindGroup && a.Value.Kind() == slog.KindGroup {
				merged := mergeAttrList(existing.Value.Group(), a.Value.Group())
				out[i] = groupAttr(a.Key, merged)
			} else {
				out[i] = a
			}
			replaced = true
			break
		}
		if !replaced {
			out = append(out, a)
		}
	}
	return out
}

func wrapInGroups(groups []string, attrs []slog.Attr) slog.Attr {
	cur := attrs
	for i := len(groups) - 1; i >= 0; i-- {
		cur = []slog.Attr{groupAttr(groups[i], cur)}
	}
	return cur[0]
}

func groupAttr(key string, attrs []slog.Attr) slog.Attr {
	return slog.Attr{Key: key, Value: slog.GroupValue(attrs...)}
}

// safeResolve evaluates LogValuers synchronously with a bounded step limit.
// Unlike slog.Value.Resolve, panicking or cyclic LogValuers fail closed instead
// of producing !PANIC: or !MAX_LOG_VALUES_EXCEEDED strings onto the wire.
func safeResolve(v slog.Value) (out slog.Value, ok bool) {
	defer func() {
		if recover() != nil {
			out, ok = slog.Value{}, false
		}
	}()
	for i := 0; i < maxLogValueDepth; i++ {
		if v.Kind() != slog.KindLogValuer {
			return v, true
		}
		v = v.LogValuer().LogValue()
	}
	if v.Kind() != slog.KindLogValuer {
		return v, true
	}
	return slog.Value{}, false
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
	if p.next == nil || r == nil {
		return nil
	}
	if !p.resourceAllowed(r.Resource()) {
		p.dropped.Add(1)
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

	kept := make([]otellog.KeyValue, 0, cloned.AttributesLen())
	anyChanged := false
	dropRecord := false
	cloned.WalkAttributes(func(kv otellog.KeyValue) bool {
		if reservedRootKeys[kv.Key] {
			// Reserved root keys cannot be removed from sdklog.Record without losing
			// Resource/Scope, so fail closed and drop the record if bypass occurred.
			dropRecord = true
			return false
		}
		if _, keyHasSecret := scrubLiterals(kv.Key, p.secrets); keyHasSecret {
			// Top-level keys containing secret literals cannot be renamed or deleted
			// cleanly on sdklog.Record without rebuilding; fail closed.
			dropRecord = true
			return false
		}
		if isSensitiveKey(kv.Key) {
			p.redacted.Add(1)
			anyChanged = true
			kept = append(kept, otellog.String(kv.Key, "[REDACTED]"))
			return true
		}
		rv, changed, ok := p.redactValue(kv.Value, 1)
		if !ok {
			dropRecord = true
			return false
		}
		if changed {
			p.redacted.Add(1)
			anyChanged = true
		}
		kept = append(kept, otellog.KeyValue{Key: kv.Key, Value: rv})
		return true
	})
	if dropRecord {
		p.dropped.Add(1)
		return nil
	}
	if anyChanged {
		cloned.SetAttributes(kept...)
	}
	return p.next.OnEmit(ctx, &cloned)
}

func (p *RedactingProcessor) resourceAllowed(res *resource.Resource) bool {
	if res == nil {
		return true
	}
	iter := res.Iter()
	for iter.Next() {
		kv := iter.Attribute()
		k := string(kv.Key)
		if isSensitiveKey(k) {
			return false
		}
		if _, hasSecret := scrubLiterals(k, p.secrets); hasSecret {
			return false
		}
		switch kv.Value.Type() {
		case attribute.EMPTY, attribute.BOOL, attribute.INT64, attribute.BOOLSLICE, attribute.INT64SLICE:
		case attribute.FLOAT64:
			f := kv.Value.AsFloat64()
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return false
			}
		case attribute.FLOAT64SLICE:
			for _, f := range kv.Value.AsFloat64Slice() {
				if math.IsNaN(f) || math.IsInf(f, 0) {
					return false
				}
			}
		case attribute.STRING:
			if _, hasSecret := scrubLiterals(kv.Value.AsString(), p.secrets); hasSecret {
				return false
			}
		case attribute.STRINGSLICE:
			for _, s := range kv.Value.AsStringSlice() {
				if _, hasSecret := scrubLiterals(s, p.secrets); hasSecret {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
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
	if depth > maxAttrDepth {
		return otellog.Value{}, false, false
	}
	switch v.Kind() {
	case otellog.KindEmpty, otellog.KindBool, otellog.KindInt64:
		return v, false, true
	case otellog.KindFloat64:
		f := v.AsFloat64()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return otellog.Value{}, false, false
		}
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
