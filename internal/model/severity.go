package model

import (
	"sort"
	"strconv"
	"strings"
)

var severityTexts = [6]string{"TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"}

// MaxSeverities is the maximum number of exact severity filters allowed in one query.
const MaxSeverities = 6

// SeverityBand returns the inclusive OTel severity_number range [lo, hi] for n (1..24).
// TRACE=1..4, DEBUG=5..8, INFO=9..12, WARN=13..16, ERROR=17..20, FATAL=21..24.
func SeverityBand(n int) (lo, hi int, ok bool) {
	if n < 1 || n > 24 {
		return 0, 0, false
	}
	base := ((n - 1) / 4) * 4 + 1
	return base, base + 3, true
}

// NormalizeSeverities validates, deduplicates, and sorts a slice of severity numbers (1..24).
func NormalizeSeverities(in []int) ([]int, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxSeverities {
		return nil, ErrValidation
	}
	seen := make(map[int]struct{}, len(in))
	out := make([]int, 0, len(in))
	for _, n := range in {
		if n < 1 || n > 24 {
			return nil, ErrValidation
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}

// SeverityBands returns sorted, deduplicated inclusive [lo, hi] OTel severity bands
// covering every severity in in.
func SeverityBands(in []int) [][2]int {
	if len(in) == 0 {
		return nil
	}
	var seen [6]bool
	for _, n := range in {
		if n < 1 || n > 24 {
			continue
		}
		seen[(n-1)/4] = true
	}
	bands := make([][2]int, 0, 6)
	for i, on := range seen {
		if on {
			lo := i*4 + 1
			bands = append(bands, [2]int{lo, lo + 3})
		}
	}
	return bands
}

// SeverityMatches reports whether severityNumber satisfies the query's severity filter.
// When severities is non-empty, it matches any selected OTel severity band;
// otherwise it falls back to severityNumber >= minSeverity.
func SeverityMatches(severityNumber, minSeverity int, severities []int) bool {
	if len(severities) > 0 {
		for _, s := range severities {
			lo, hi, ok := SeverityBand(s)
			if ok && severityNumber >= lo && severityNumber <= hi {
				return true
			}
		}
		return false
	}
	if minSeverity <= 1 {
		return true
	}
	return severityNumber >= minSeverity
}

// ParseSeverity parses a severity level name (TRACE|DEBUG|INFO|WARN|ERROR|FATAL,
// case-insensitive) or a canonical numeric severity 1..24.
func ParseSeverity(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	switch strings.ToUpper(s) {
	case "TRACE":
		return 1, true
	case "DEBUG":
		return 5, true
	case "INFO":
		return 9, true
	case "WARN":
		return 13, true
	case "ERROR":
		return 17, true
	case "FATAL":
		return 21, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 24 || strconv.Itoa(n) != s {
		return 0, false
	}
	return n, true
}

// SeverityLabel returns the OTel band name for canonical band bases (1,5,9,13,17,21)
// or the decimal number otherwise.
func SeverityLabel(n int) string {
	switch n {
	case 1:
		return "TRACE"
	case 5:
		return "DEBUG"
	case 9:
		return "INFO"
	case 13:
		return "WARN"
	case 17:
		return "ERROR"
	case 21:
		return "FATAL"
	default:
		return strconv.Itoa(n)
	}
}
