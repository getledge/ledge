package sdk

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	errRedactDepth   = errors.New("redact: depth exceeded")
	errRedactMembers = errors.New("redact: too many members")
	errRedactKey     = errors.New("redact: invalid key")
	errRedactValue   = errors.New("redact: unsupported value")
)

const (
	maxRedactDepth   = MaxNesting
	maxRedactMembers = MaxAttributes
	maxKeyBytes      = 128
	maxStringBytes   = 8192
	maxMsgBytes      = 8192
	maxResolveSteps  = 32
)

// Keys containing these case-insensitive fragments are dropped before enqueue.
var dropKeys = []string{
	"password", "secret", "token", "authorization",
	"cookie", "header", "body", "credential",
}

// Root attribute keys reserved by the Ledge server admission contract.
var reservedRootKeys = map[string]struct{}{
	"workspace_id": {},
	"source_id":    {},
	"received_at":  {},
	"ingest_id":    {},
	"service":      {},
	"environment":  {},
}

func shouldDropKey(key string) bool {
	lower := strings.ToLower(key)
	for _, frag := range dropKeys {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

func scrubString(s string, secrets []string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[REDACTED]")
		}
	}
	if len(s) > maxStringBytes {
		s = truncateUTF8(s, maxStringBytes)
	}
	return s
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	s = s[:maxBytes]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func resolveLogValue(v slog.Value) (out slog.Value, err error) {
	defer func() {
		if recover() != nil {
			out, err = slog.Value{}, errRedactValue
		}
	}()
	for i := 0; i < maxResolveSteps; i++ {
		if v.Kind() != slog.KindLogValuer {
			return v, nil
		}
		v = v.LogValuer().LogValue()
	}
	return slog.Value{}, errRedactValue
}

func scalarValue(v slog.Value, secrets []string) (any, error) {
	switch v.Kind() {
	case slog.KindAny:
		raw := v.Any()
		if raw == nil {
			return nil, nil
		}
		if e, ok := raw.(error); ok {
			return scrubString(e.Error(), secrets), nil
		}
		// Never dump arbitrary struct fields onto the wire.
		return fmt.Sprintf("<%T>", raw), nil
	case slog.KindString:
		return scrubString(v.String(), secrets), nil
	case slog.KindBool:
		return v.Bool(), nil
	case slog.KindInt64:
		return v.Int64(), nil
	case slog.KindUint64:
		u := v.Uint64()
		if u > math.MaxInt64 {
			return strconv.FormatUint(u, 10), nil
		}
		return int64(u), nil
	case slog.KindFloat64:
		f := v.Float64()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, errRedactValue
		}
		s := strconv.FormatFloat(f, 'g', -1, 64)
		if !strings.ContainsAny(s, ".eE") {
			s += ".0"
		}
		return json.Number(s), nil
	case slog.KindTime:
		return v.Time().UTC().Format("2006-01-02T15:04:05.000000Z"), nil
	case slog.KindDuration:
		return int64(v.Duration()), nil
	default:
		return nil, errRedactValue
	}
}

func addAttr(dst map[string]any, a slog.Attr, secrets []string, depth int) error {
	if a.Equal(slog.Attr{}) {
		return nil
	}
	v, err := resolveLogValue(a.Value)
	if err != nil {
		return err
	}
	if v.Kind() == slog.KindGroup {
		members := v.Group()
		if len(members) == 0 {
			return nil
		}
		if a.Key == "" {
			for _, m := range members {
				if err := addAttr(dst, m, secrets, depth); err != nil {
					return err
				}
			}
			return nil
		}
	}
	key := a.Key
	if !utf8.ValidString(key) || len(key) > maxKeyBytes {
		return errRedactKey
	}
	if shouldDropKey(key) || scrubString(key, secrets) != key {
		return nil
	}
	if depth == 1 {
		if _, reserved := reservedRootKeys[key]; reserved {
			key = "attr_" + key
		}
	}
	if v.Kind() == slog.KindGroup {
		if depth+1 > maxRedactDepth {
			return errRedactDepth
		}
		sub := map[string]any{}
		for _, m := range v.Group() {
			if err := addAttr(sub, m, secrets, depth+1); err != nil {
				return err
			}
			if len(sub) > maxRedactMembers {
				return errRedactMembers
			}
		}
		if len(sub) == 0 {
			return nil
		}
		if existing, ok := dst[key].(map[string]any); ok {
			for k, x := range sub {
				existing[k] = x
			}
			return nil
		}
		dst[key] = sub
		return nil
	}
	sv, err := scalarValue(v, secrets)
	if err != nil {
		return err
	}
	dst[key] = sv
	if len(dst) > maxRedactMembers {
		return errRedactMembers
	}
	return nil
}

func checkShape(m map[string]any) error {
	n := 0
	var walk func(m map[string]any, depth int) error
	walk = func(m map[string]any, depth int) error {
		for _, v := range m {
			n++
			if n > maxRedactMembers {
				return errRedactMembers
			}
			if sub, ok := v.(map[string]any); ok {
				if depth+1 > maxRedactDepth {
					return errRedactDepth
				}
				if err := walk(sub, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(m, 1)
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if em, ok := v.(map[string]any); ok {
			out[k] = cloneMap(em)
		} else {
			out[k] = v
		}
	}
	return out
}

func mergeUnderGroups(dst map[string]any, groups []string, src map[string]any) {
	cur := dst
	for _, g := range groups {
		next, ok := cur[g].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[g] = next
		}
		cur = next
	}
	for k, v := range src {
		if sm, ok := v.(map[string]any); ok {
			if dm, ok := cur[k].(map[string]any); ok {
				mergeUnderGroups(dm, nil, sm)
				continue
			}
		}
		cur[k] = v
	}
}
