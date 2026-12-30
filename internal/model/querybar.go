package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	queryBarIntRe  = regexp.MustCompile(`^-?[0-9]+$`)
	queryBarRealRe = regexp.MustCompile(`^-?(?:[0-9]+\.[0-9]+|[0-9]+(?:\.[0-9]+)?[eE][+-]?[0-9]+)$`)
)

// ParsedQueryBar holds the structured filters extracted from a unified query-bar string.
type ParsedQueryBar struct {
	Sources        []string
	MinSeverity    int
	HasMinSeverity bool
	Severities     []int
	TraceID        string
	Terms          []string
	ExcludeTerms   []string
	Predicates     []Predicate
}

// ParseQueryBar deterministically parses a unified query-bar expression into
// structured clauses, failing closed with ErrValidation or ErrUnsupportedPath
// on malformed syntax, unclosed quotes, invalid values, or bound violations.
func ParseQueryBar(raw string) (ParsedQueryBar, error) {
	var out ParsedQueryBar
	if !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) || len(raw) > MaxQueryBytes {
		return out, fmt.Errorf("%w: invalid query bar input", ErrValidation)
	}
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}

	tokens, err := tokenizeQueryBar(raw)
	if err != nil {
		return out, err
	}

	seenSources := map[string]struct{}{}
	for _, tok := range tokens {
		if err := applyQueryBarToken(&out, tok, seenSources); err != nil {
			return ParsedQueryBar{}, err
		}
	}

	if len(out.Terms)+len(out.ExcludeTerms) > MaxTerms {
		return ParsedQueryBar{}, fmt.Errorf("%w: too many search terms (max %d)", ErrValidation, MaxTerms)
	}
	if len(out.Predicates) > MaxPredicates {
		return ParsedQueryBar{}, fmt.Errorf("%w: too many attribute predicates (max %d)", ErrValidation, MaxPredicates)
	}
	if len(out.Sources) > MaxSources {
		return ParsedQueryBar{}, fmt.Errorf("%w: too many sources (max %d)", ErrValidation, MaxSources)
	}
	if len(out.Severities) > 0 {
		sevs, err := NormalizeSeverities(out.Severities)
		if err != nil {
			return ParsedQueryBar{}, fmt.Errorf("%w: invalid severities", ErrValidation)
		}
		out.Severities = sevs
	}
	return out, nil
}

// MergeQueryBar parses raw and merges its clauses into base, deduplicating
// identical entries and enforcing native v1 query bounds.
func MergeQueryBar(base Query, raw string) (Query, error) {
	if strings.TrimSpace(raw) == "" {
		return base, nil
	}
	parsed, err := ParseQueryBar(raw)
	if err != nil {
		return Query{}, err
	}

	merged := base
	merged.Sources = appendUniqueStrings(append([]string(nil), base.Sources...), parsed.Sources)
	if len(merged.Sources) > MaxSources {
		return Query{}, fmt.Errorf("%w: too many sources", ErrValidation)
	}

	if parsed.HasMinSeverity {
		if merged.MinSeverity <= 1 || parsed.MinSeverity > merged.MinSeverity {
			merged.MinSeverity = parsed.MinSeverity
		}
	}

	if len(parsed.Severities) > 0 {
		seen := make(map[int]struct{}, len(base.Severities)+len(parsed.Severities))
		combined := make([]int, 0, len(base.Severities)+len(parsed.Severities))
		for _, s := range base.Severities {
			if s < 1 || s > 24 {
				return Query{}, ErrValidation
			}
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			combined = append(combined, s)
		}
		for _, s := range parsed.Severities {
			if s < 1 || s > 24 {
				return Query{}, ErrValidation
			}
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			combined = append(combined, s)
		}
		sevs, err := NormalizeSeverities(combined)
		if err != nil {
			return Query{}, err
		}
		merged.Severities = sevs
	}

	if parsed.TraceID != "" {
		if merged.TraceID != "" && merged.TraceID != parsed.TraceID {
			return Query{}, fmt.Errorf("%w: conflicting trace_id filters", ErrValidation)
		}
		merged.TraceID = parsed.TraceID
	}

	merged.Terms = appendUniqueStrings(append([]string(nil), base.Terms...), parsed.Terms)
	merged.ExcludeTerms = appendUniqueStrings(append([]string(nil), base.ExcludeTerms...), parsed.ExcludeTerms)
	if len(merged.Terms)+len(merged.ExcludeTerms) > MaxTerms {
		return Query{}, fmt.Errorf("%w: too many search terms (max %d)", ErrValidation, MaxTerms)
	}

	merged.Predicates = appendUniquePredicates(clonePredicates(base.Predicates), parsed.Predicates)
	if len(merged.Predicates) > MaxPredicates {
		return Query{}, fmt.Errorf("%w: too many attribute predicates (max %d)", ErrValidation, MaxPredicates)
	}

	return merged, nil
}

type qbToken struct {
	raw           string
	quotedPhrase  bool
	negatedPhrase bool
	phrase        string
}

func isQBWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func tokenizeQueryBar(s string) ([]qbToken, error) {
	var tokens []qbToken
	i := 0
	n := len(s)
	for i < n {
		for i < n && isQBWhitespace(s[i]) {
			i++
		}
		if i >= n {
			break
		}

		// Standalone quoted phrase: "..."
		if s[i] == '"' {
			phrase, next, err := readQuoted(s, i)
			if err != nil {
				return nil, err
			}
			if next < n && !isQBWhitespace(s[next]) {
				return nil, fmt.Errorf("%w: unexpected characters after closing quote", ErrValidation)
			}
			tokens = append(tokens, qbToken{quotedPhrase: true, phrase: phrase})
			i = next
			continue
		}

		// Negated quoted phrase: -"..."
		if s[i] == '-' && i+1 < n && s[i+1] == '"' {
			phrase, next, err := readQuoted(s, i+1)
			if err != nil {
				return nil, err
			}
			if next < n && !isQBWhitespace(s[next]) {
				return nil, fmt.Errorf("%w: unexpected characters after closing quote", ErrValidation)
			}
			tokens = append(tokens, qbToken{negatedPhrase: true, phrase: phrase})
			i = next
			continue
		}

		// General token, possibly containing an operator followed by a quoted value.
		start := i
		inQuote := false
		for i < n {
			c := s[i]
			if !inQuote && isQBWhitespace(c) {
				break
			}
			if c == '"' {
				if inQuote {
					inQuote = false
					i++
					if i < n && !isQBWhitespace(s[i]) {
						return nil, fmt.Errorf("%w: unexpected characters after closing quote", ErrValidation)
					}
					break
				}
				inQuote = true
				i++
				continue
			}
			if inQuote && c == '\\' {
				if i+1 >= n {
					return nil, fmt.Errorf("%w: unclosed quote", ErrValidation)
				}
				i += 2
				continue
			}
			i++
		}
		if inQuote {
			return nil, fmt.Errorf("%w: unclosed quote", ErrValidation)
		}
		tokens = append(tokens, qbToken{raw: s[start:i]})
	}
	return tokens, nil
}

func readQuoted(s string, start int) (string, int, error) {
	if start >= len(s) || s[start] != '"' {
		return "", start, fmt.Errorf("%w: expected opening quote", ErrValidation)
	}
	var b strings.Builder
	i := start + 1
	for i < len(s) {
		c := s[i]
		if c == '"' {
			return b.String(), i + 1, nil
		}
		if c == '\\' {
			if i+1 >= len(s) {
				return "", i, fmt.Errorf("%w: unclosed quote", ErrValidation)
			}
			next := s[i+1]
			if next != '"' && next != '\\' {
				return "", i, fmt.Errorf("%w: unsupported escape sequence \\%c", ErrValidation, next)
			}
			b.WriteByte(next)
			i += 2
			continue
		}
		b.WriteByte(c)
		i++
	}
	return "", i, fmt.Errorf("%w: unclosed quote", ErrValidation)
}

func applyQueryBarToken(out *ParsedQueryBar, tok qbToken, seenSources map[string]struct{}) error {
	if tok.quotedPhrase {
		if tok.phrase == "" || len(tok.phrase) > MaxTermBytes {
			return fmt.Errorf("%w: search phrase must be 1..%d bytes", ErrValidation, MaxTermBytes)
		}
		out.Terms = append(out.Terms, tok.phrase)
		return nil
	}
	if tok.negatedPhrase {
		if tok.phrase == "" || len(tok.phrase) > MaxTermBytes {
			return fmt.Errorf("%w: excluded phrase must be 1..%d bytes", ErrValidation, MaxTermBytes)
		}
		out.ExcludeTerms = append(out.ExcludeTerms, tok.phrase)
		return nil
	}

	raw := tok.raw
	if raw == "" {
		return fmt.Errorf("%w: empty clause", ErrValidation)
	}

	// Negated clause: -path:* (missing predicate) or -word (exclude FTS term).
	if raw[0] == '-' {
		body := raw[1:]
		if body == "" {
			return fmt.Errorf("%w: empty exclusion", ErrValidation)
		}
		if strings.HasSuffix(body, ":*") {
			pathStr := body[:len(body)-2]
			segs := strings.Split(pathStr, ".")
			if err := validatePath(segs); err != nil {
				return err
			}
			out.Predicates = append(out.Predicates, Predicate{Path: segs, Op: "missing"})
			return nil
		}
		if strings.ContainsAny(body, `"=:<>`) {
			return fmt.Errorf("%w: invalid negated clause %q", ErrValidation, raw)
		}
		if len(body) > MaxTermBytes {
			return fmt.Errorf("%w: excluded term exceeds %d bytes", ErrValidation, MaxTermBytes)
		}
		out.ExcludeTerms = append(out.ExcludeTerms, body)
		return nil
	}

	opIdx, op := findQueryBarOp(raw)
	if opIdx < 0 {
		if strings.ContainsRune(raw, '"') {
			return fmt.Errorf("%w: malformed quote in %q", ErrValidation, raw)
		}
		if len(raw) > MaxTermBytes {
			return fmt.Errorf("%w: search term exceeds %d bytes", ErrValidation, MaxTermBytes)
		}
		out.Terms = append(out.Terms, raw)
		return nil
	}

	key := raw[:opIdx]
	rhsRaw := raw[opIdx+len(op):]
	if key == "" || rhsRaw == "" {
		return fmt.Errorf("%w: malformed clause %q", ErrValidation, raw)
	}
	if strings.ContainsRune(key, '"') {
		return fmt.Errorf("%w: malformed key %q", ErrValidation, key)
	}

	var val string
	quoted := false
	if rhsRaw[0] == '"' {
		var next int
		var err error
		val, next, err = readQuoted(rhsRaw, 0)
		if err != nil {
			return err
		}
		if next != len(rhsRaw) {
			return fmt.Errorf("%w: unexpected trailing characters in %q", ErrValidation, raw)
		}
		quoted = true
	} else {
		if strings.ContainsRune(rhsRaw, '"') {
			return fmt.Errorf("%w: malformed quote in %q", ErrValidation, raw)
		}
		val = rhsRaw
	}

	if op == ":" {
		return applyColonDirective(out, key, val, quoted, seenSources)
	}

	if key == "level" || key == "severity" {
		if op != ">=" || quoted {
			return fmt.Errorf("%w: unsupported severity operator %q", ErrValidation, raw)
		}
		sev, ok := ParseSeverity(val)
		if !ok {
			return fmt.Errorf("%w: invalid severity %q", ErrValidation, val)
		}
		if out.HasMinSeverity && out.MinSeverity != sev {
			return fmt.Errorf("%w: conflicting minimum severity clauses", ErrValidation)
		}
		out.MinSeverity = sev
		out.HasMinSeverity = true
		return nil
	}

	pred, err := buildQueryBarPredicate(key, op, val, quoted)
	if err != nil {
		return err
	}
	out.Predicates = append(out.Predicates, pred)
	return nil
}

func applyColonDirective(out *ParsedQueryBar, key, val string, quoted bool, seenSources map[string]struct{}) error {
	switch key {
	case "level", "severity":
		if quoted {
			return fmt.Errorf("%w: level value must not be quoted", ErrValidation)
		}
		parts := strings.Split(val, ",")
		for _, part := range parts {
			if part == "" {
				return fmt.Errorf("%w: empty severity in %q", ErrValidation, val)
			}
			sev, ok := ParseSeverity(part)
			if !ok {
				return fmt.Errorf("%w: invalid severity %q", ErrValidation, part)
			}
			out.Severities = append(out.Severities, sev)
		}
		if len(out.Severities) > MaxSeverities {
			return fmt.Errorf("%w: too many severity filters (max %d)", ErrValidation, MaxSeverities)
		}
		return nil

	case "source":
		if quoted {
			return fmt.Errorf("%w: source value must not be quoted", ErrValidation)
		}
		parts := strings.Split(val, ",")
		for _, src := range parts {
			if !sourceIDRe.MatchString(src) {
				return fmt.Errorf("%w: invalid source %q", ErrValidation, src)
			}
			if _, ok := seenSources[src]; ok {
				continue
			}
			seenSources[src] = struct{}{}
			out.Sources = append(out.Sources, src)
		}
		return nil

	case "trace":
		if quoted || !ValidTraceID(val) {
			return fmt.Errorf("%w: invalid trace_id %q", ErrValidation, val)
		}
		if out.TraceID != "" && out.TraceID != val {
			return fmt.Errorf("%w: conflicting trace clauses", ErrValidation)
		}
		out.TraceID = val
		return nil

	default:
		if val == "*" && !quoted {
			segs := strings.Split(key, ".")
			if err := validatePath(segs); err != nil {
				return err
			}
			out.Predicates = append(out.Predicates, Predicate{Path: segs, Op: "exists"})
			return nil
		}
		return fmt.Errorf("%w: unsupported directive %q", ErrValidation, key+":"+val)
	}
}

func buildQueryBarPredicate(key, rawOp, val string, quoted bool) (Predicate, error) {
	segs := strings.Split(key, ".")
	if err := validatePath(segs); err != nil {
		return Predicate{}, err
	}

	var op string
	switch rawOp {
	case "=":
		op = "eq"
	case "!=":
		op = "neq"
	case ">":
		op = "gt"
	case ">=":
		op = "gte"
	case "<":
		op = "lt"
	case "<=":
		op = "lte"
	case "^=":
		op = "prefix"
	case "~=":
		op = "contains"
	default:
		return Predicate{}, fmt.Errorf("%w: unsupported operator %q", ErrValidation, rawOp)
	}

	pred := Predicate{Path: segs, Op: op}

	if op == "prefix" || op == "contains" {
		raw, err := json.Marshal(val)
		if err != nil {
			return Predicate{}, ErrValidation
		}
		pred.Type = "string"
		pred.Value = raw
	} else if quoted {
		raw, err := json.Marshal(val)
		if err != nil {
			return Predicate{}, ErrValidation
		}
		pred.Type = "string"
		pred.Value = raw
	} else {
		typ, rawVal := inferQueryBarValue(val)
		pred.Type = typ
		pred.Value = rawVal
	}

	if err := validatePredicate(&pred); err != nil {
		return Predicate{}, err
	}
	return pred, nil
}

func inferQueryBarValue(val string) (string, json.RawMessage) {
	if val == "null" {
		return "null", nil
	}
	if val == "true" || val == "false" {
		return "boolean", json.RawMessage(val)
	}
	if queryBarIntRe.MatchString(val) {
		if n, err := strconv.ParseInt(val, 10, 64); err == nil {
			return "integer", json.RawMessage(strconv.FormatInt(n, 10))
		}
	}
	if queryBarRealRe.MatchString(val) {
		if f, err := strconv.ParseFloat(val, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return "real", json.RawMessage(strconv.FormatFloat(f, 'g', -1, 64))
		}
	}
	raw, _ := json.Marshal(val)
	return "string", raw
}

func findQueryBarOp(s string) (int, string) {
	for i := 0; i < len(s); i++ {
		if s[i] == '"' {
			return -1, ""
		}
		if i+1 < len(s) {
			two := s[i : i+2]
			switch two {
			case ">=", "<=", "!=", "^=", "~=":
				return i, two
			}
		}
		switch s[i] {
		case '=', '>', '<', ':':
			return i, s[i : i+1]
		}
	}
	return -1, ""
}

// FormatQueryBar renders a structured Query's filter clauses into a canonical
// unified query-bar expression that round-trips through ParseQueryBar.
func FormatQueryBar(q Query) string {
	var parts []string
	if len(q.Sources) > 0 {
		parts = append(parts, "source:"+strings.Join(q.Sources, ","))
	}
	if len(q.Severities) > 0 {
		sevs, err := NormalizeSeverities(q.Severities)
		if err != nil {
			sevs = q.Severities
		}
		labels := make([]string, len(sevs))
		for i, n := range sevs {
			labels[i] = SeverityLabel(n)
		}
		parts = append(parts, "level:"+strings.Join(labels, ","))
	} else if q.MinSeverity > 1 {
		parts = append(parts, "level>="+SeverityLabel(q.MinSeverity))
	}
	if q.TraceID != "" {
		parts = append(parts, "trace:"+q.TraceID)
	}
	for _, t := range q.Terms {
		if t == "" {
			continue
		}
		parts = append(parts, formatQueryBarTerm(t))
	}
	for _, ex := range q.ExcludeTerms {
		if ex == "" {
			continue
		}
		parts = append(parts, "-"+formatQueryBarTerm(ex))
	}
	for _, p := range q.Predicates {
		parts = append(parts, formatQueryBarPredicate(p))
	}
	return strings.Join(parts, " ")
}

func formatQueryBarTerm(t string) string {
	if needsQueryBarTermQuote(t) {
		return quoteQueryBarString(t)
	}
	return t
}

func needsQueryBarTermQuote(t string) bool {
	if t == "" || t[0] == '-' {
		return true
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if isQBWhitespace(c) || c == '"' || c == '\\' || c == '=' || c == ':' || c == '<' || c == '>' || c == '!' || c == '^' || c == '~' {
			return true
		}
	}
	return false
}

func quoteQueryBarString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' || s[i] == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return b.String()
}

func formatQueryBarPredicate(p Predicate) string {
	path := strings.Join(p.Path, ".")
	switch p.Op {
	case "exists":
		return path + ":*"
	case "missing":
		return "-" + path + ":*"
	}
	opSym := "="
	switch p.Op {
	case "eq":
		opSym = "="
	case "neq":
		opSym = "!="
	case "gt":
		opSym = ">"
	case "gte":
		opSym = ">="
	case "lt":
		opSym = "<"
	case "lte":
		opSym = "<="
	case "prefix":
		opSym = "^="
	case "contains":
		opSym = "~="
	}
	switch p.Type {
	case "null":
		return path + opSym + "null"
	case "boolean", "integer":
		return path + opSym + strings.TrimSpace(string(p.Value))
	case "real":
		v := strings.TrimSpace(string(p.Value))
		if !strings.ContainsAny(v, ".eE") {
			v += ".0"
		}
		return path + opSym + v
	case "string":
		var s string
		if err := json.Unmarshal(p.Value, &s); err != nil {
			s = string(p.Value)
		}
		if p.Op == "prefix" || p.Op == "contains" {
			if needsQueryBarValueQuote(s, false) {
				return path + opSym + quoteQueryBarString(s)
			}
			return path + opSym + s
		}
		if needsQueryBarValueQuote(s, true) {
			return path + opSym + quoteQueryBarString(s)
		}
		return path + opSym + s
	default:
		return path + opSym + strings.TrimSpace(string(p.Value))
	}
}

func needsQueryBarValueQuote(s string, avoidInference bool) bool {
	if s == "" {
		return true
	}
	for i := 0; i < len(s); i++ {
		if isQBWhitespace(s[i]) || s[i] == '"' || s[i] == '\\' {
			return true
		}
	}
	if avoidInference {
		typ, _ := inferQueryBarValue(s)
		if typ != "string" {
			return true
		}
	}
	return false
}

func appendUniqueStrings(dst, src []string) []string {
	if len(src) == 0 {
		return dst
	}
	seen := make(map[string]struct{}, len(dst))
	for _, s := range dst {
		seen[s] = struct{}{}
	}
	for _, s := range src {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		dst = append(dst, s)
	}
	return dst
}

func clonePredicates(in []Predicate) []Predicate {
	if len(in) == 0 {
		return nil
	}
	out := make([]Predicate, len(in))
	for i := range in {
		out[i] = in[i]
		out[i].Path = append([]string(nil), in[i].Path...)
		if in[i].Value != nil {
			out[i].Value = append([]byte(nil), in[i].Value...)
		}
	}
	return out
}

func appendUniquePredicates(dst, src []Predicate) []Predicate {
	for _, p := range src {
		dup := false
		for _, e := range dst {
			if predicatesEqual(e, p) {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, p)
		}
	}
	return dst
}

func predicatesEqual(a, b Predicate) bool {
	if a.Op != b.Op || a.Type != b.Type || len(a.Path) != len(b.Path) {
		return false
	}
	for i := range a.Path {
		if a.Path[i] != b.Path[i] {
			return false
		}
	}
	return bytes.Equal(bytes.TrimSpace(a.Value), bytes.TrimSpace(b.Value))
}
