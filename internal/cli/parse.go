package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/scott/ledge/internal/model"
)

type stringSliceFlag []string

func (f *stringSliceFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *stringSliceFlag) Set(val string) error {
	*f = append(*f, val)
	return nil
}

// ParseSeverity parses either a severity name (TRACE|DEBUG|INFO|WARN|ERROR|FATAL,
// case-insensitive) or a numeric severity 1..24. An empty string returns 0.
func ParseSeverity(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	switch strings.ToUpper(s) {
	case "TRACE":
		return 1, nil
	case "DEBUG":
		return 5, nil
	case "INFO":
		return 9, nil
	case "WARN":
		return 13, nil
	case "ERROR":
		return 17, nil
	case "FATAL":
		return 21, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 24 || strconv.Itoa(n) != s {
		return 0, fmt.Errorf("invalid severity %q: expected TRACE|DEBUG|INFO|WARN|ERROR|FATAL or 1..24", raw)
	}
	return n, nil
}

// ParsePredicate parses either:
//   - string equality shorthand: path=value (e.g. env=prod, http.method=GET)
//   - typed form: path:op:type:value (e.g. task.attempt:eq:integer:1,
//     http.ok:eq:boolean:true, latency:eq:real:1.5, err:eq:null:, key:missing)
func ParsePredicate(raw string) (model.Predicate, error) {
	if raw == "" {
		return model.Predicate{}, errors.New("predicate must not be empty")
	}
	eqIdx := strings.IndexByte(raw, '=')
	colonIdx := strings.IndexByte(raw, ':')

	// Colon-delimited typed form: path:op[:type[:value]]
	if colonIdx >= 0 && (eqIdx < 0 || colonIdx < eqIdx) {
		parts := strings.SplitN(raw, ":", 4)
		if len(parts) < 2 {
			return model.Predicate{}, fmt.Errorf("invalid predicate %q", raw)
		}
		segs, err := parsePredicatePath(parts[0])
		if err != nil {
			return model.Predicate{}, fmt.Errorf("invalid predicate %q: %w", raw, err)
		}
		op := parts[1]
		switch op {
		case "missing", "exists":
			if len(parts) >= 3 && parts[2] != "" {
				return model.Predicate{}, fmt.Errorf("invalid predicate %q: %s operator takes no type", raw, op)
			}
			if len(parts) == 4 && parts[3] != "" {
				return model.Predicate{}, fmt.Errorf("invalid predicate %q: %s operator takes no value", raw, op)
			}
			return model.Predicate{Path: segs, Op: op}, nil
		case "eq", "neq":
			if len(parts) < 3 {
				return model.Predicate{}, fmt.Errorf("invalid predicate %q: expected path:%s:type:value", raw, op)
			}
			typ := parts[2]
			hasVal := len(parts) == 4
			val := ""
			if hasVal {
				val = parts[3]
			}
			switch typ {
			case "string":
				if !hasVal {
					return model.Predicate{}, fmt.Errorf("invalid predicate %q: string predicate requires value", raw)
				}
				enc, err := json.Marshal(val)
				if err != nil {
					return model.Predicate{}, fmt.Errorf("invalid predicate %q: %w", raw, err)
				}
				return model.Predicate{Path: segs, Op: op, Type: "string", Value: enc}, nil
			case "integer":
				if !hasVal || val == "" {
					return model.Predicate{}, fmt.Errorf("invalid predicate %q: integer predicate requires value", raw)
				}
				n, err := strconv.ParseInt(val, 10, 64)
				if err != nil {
					return model.Predicate{}, fmt.Errorf("invalid predicate %q: invalid integer %q", raw, val)
				}
				return model.Predicate{Path: segs, Op: op, Type: "integer", Value: json.RawMessage(strconv.FormatInt(n, 10))}, nil
			case "real":
				if !hasVal || val == "" {
					return model.Predicate{}, fmt.Errorf("invalid predicate %q: real predicate requires value", raw)
				}
				f, err := strconv.ParseFloat(val, 64)
				if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
					return model.Predicate{}, fmt.Errorf("invalid predicate %q: invalid real %q", raw, val)
				}
				return model.Predicate{Path: segs, Op: op, Type: "real", Value: json.RawMessage(strconv.FormatFloat(f, 'g', -1, 64))}, nil
			case "boolean":
				if val != "true" && val != "false" {
					return model.Predicate{}, fmt.Errorf("invalid predicate %q: boolean value must be true or false", raw)
				}
				return model.Predicate{Path: segs, Op: op, Type: "boolean", Value: json.RawMessage(val)}, nil
			case "null":
				if op == "neq" {
					return model.Predicate{}, fmt.Errorf("invalid predicate %q: neq does not support null type", raw)
				}
				if val != "" && val != "null" {
					return model.Predicate{}, fmt.Errorf("invalid predicate %q: null predicate value must be empty or null", raw)
				}
				return model.Predicate{Path: segs, Op: op, Type: "null"}, nil
			default:
				return model.Predicate{}, fmt.Errorf("invalid predicate %q: unsupported type %q", raw, typ)
			}
		default:
			return model.Predicate{}, fmt.Errorf("invalid predicate %q: unsupported op %q", raw, op)
		}
	}

	// Shorthand string equality form: path=value
	if eqIdx > 0 {
		segs, err := parsePredicatePath(raw[:eqIdx])
		if err != nil {
			return model.Predicate{}, fmt.Errorf("invalid predicate %q: %w", raw, err)
		}
		enc, err := json.Marshal(raw[eqIdx+1:])
		if err != nil {
			return model.Predicate{}, fmt.Errorf("invalid predicate %q: %w", raw, err)
		}
		return model.Predicate{
			Path:  segs,
			Op:    "eq",
			Type:  "string",
			Value: enc,
		}, nil
	}

	return model.Predicate{}, fmt.Errorf("invalid predicate %q: expected path=value or path:op:type:value", raw)
}

func parsePredicatePath(raw string) ([]string, error) {
	if raw == "" {
		return nil, errors.New("empty path")
	}
	segs := strings.Split(raw, ".")
	if _, err := model.JSONPath(segs); err != nil {
		return nil, err
	}
	return segs, nil
}

// ValidateIngestID validates a canonical positive integer ingest_id string.
func ValidateIngestID(id string) error {
	if id == "" || strings.Contains(id, "/") {
		return fmt.Errorf("invalid ingest_id %q: expected positive integer", id)
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != id {
		return fmt.Errorf("invalid ingest_id %q: expected positive integer", id)
	}
	return nil
}
