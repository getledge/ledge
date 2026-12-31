package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

var errForm = errors.New("form validation failed")

func (s *Server) form(w http.ResponseWriter, r *http.Request) (sqlite.Session, bool) {
	return s.formWithExtra(w, r)
}

func (s *Server) formWithExtra(w http.ResponseWriter, r *http.Request, extraAllowed ...string) (sqlite.Session, bool) {
	sess, err := s.readSession(r)
	if err != nil {
		s.writeSessionErr(w, r, err)
		return sqlite.Session{}, false
	}

	if r.Method != http.MethodPost {
		safeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed", false)
		return sqlite.Session{}, false
	}

	if r.Header.Get("Origin") != s.origin {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusForbidden, "forbidden", "Forbidden", false)
		return sqlite.Session{}, false
	}

	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		safeError(w, http.StatusUnsupportedMediaType, "unsupported_media", "Unsupported media type", false)
		return sqlite.Session{}, false
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		safeError(w, http.StatusBadRequest, "invalid_query", "Query validation failed", false)
		return sqlite.Session{}, false
	}

	if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusForbidden, "forbidden", "Forbidden", false)
		return sqlite.Session{}, false
	}

	allowed := map[string]bool{
		"csrf": true, "source": true, "from": true, "to": true,
		"severity": true, "exact_severity": true, "trace_id": true, "term": true, "exclude_term": true,
		"q": true, "q_hash": true,
		"id": true, "generation": true,
		"sequence": true, "origin": true, "cursor": true,
		"preset": true, "intent": true, "view": true,
		"path": true, "op": true, "ptype": true, "pval": true,
	}
	for _, k := range extraAllowed {
		allowed[k] = true
	}
	multi := map[string]bool{
		"term": true, "exclude_term": true, "exact_severity": true,
		"source": true, "path": true, "op": true, "ptype": true, "pval": true,
	}
	for k := range r.PostForm {
		if !allowed[k] {
			safeError(w, http.StatusBadRequest, "invalid_query", "Query validation failed", false)
			return sqlite.Session{}, false
		}
	}

	for k, vals := range r.PostForm {
		if len(vals) > 1 && !multi[k] {
			safeError(w, http.StatusBadRequest, "invalid_query", "Query validation failed", false)
			return sqlite.Session{}, false
		}
	}
	if intent := r.PostFormValue("intent"); intent != "" && !intentRe.MatchString(intent) {
		safeError(w, http.StatusBadRequest, "invalid_query", "Query validation failed", false)
		return sqlite.Session{}, false
	}

	if g := r.PostFormValue("generation"); g != "" {
		if n, err := strconv.ParseUint(g, 10, 64); err != nil || g[0] == '0' || g == "0" || n > 1000000000 {
			safeError(w, http.StatusBadRequest, "invalid_query", "Query validation failed", false)
			return sqlite.Session{}, false
		}
	}
	if sq := r.PostFormValue("sequence"); sq != "" {
		if n, err := strconv.ParseUint(sq, 10, 64); err != nil || sq[0] == '0' || sq == "0" || n > 1000000000 {
			safeError(w, http.StatusBadRequest, "invalid_query", "Query validation failed", false)
			return sqlite.Session{}, false
		}
	}
	if id := r.PostFormValue("id"); id != "" {
		if n, err := strconv.ParseUint(id, 10, 64); err != nil || id[0] == '0' || id == "0" || n > 9223372036854775807 {
			safeError(w, http.StatusBadRequest, "invalid_query", "Query validation failed", false)
			return sqlite.Session{}, false
		}
	}
	if o := r.PostFormValue("origin"); o != "" {
		if n, err := strconv.ParseUint(o, 10, 64); err != nil || o[0] == '0' || o == "0" || n > 9223372036854775807 {
			safeError(w, http.StatusBadRequest, "invalid_query", "Query validation failed", false)
			return sqlite.Session{}, false
		}
	}

	return sess, true
}

func parseQuery(r *http.Request) (model.Query, error) {
	q := model.Query{Limit: 200}

	if src := r.PostFormValue("source"); src != "" {
		q.Sources = []string{src}
	}
	q.From = r.PostFormValue("from")
	q.To = r.PostFormValue("to")
	q.TraceID = r.PostFormValue("trace_id")

	if sev := r.PostFormValue("severity"); sev != "" {
		n, err := strconv.Atoi(sev)
		if err != nil {
			return q, errForm
		}
		q.MinSeverity = n
	} else {
		q.MinSeverity = 1
	}

	terms := r.PostForm["term"]
	for _, t := range terms {
		if t != "" {
			q.Terms = append(q.Terms, t)
		}
	}

	if lim := r.PostFormValue("limit"); lim != "" {
		n, err := strconv.Atoi(lim)
		if err != nil {
			return q, errForm
		}
		q.Limit = n
	}

	q.Cursor = r.PostFormValue("cursor")

	if err := model.ValidateQuery(q); err != nil {
		return q, err
	}
	return q, nil
}

var intentRe = regexp.MustCompile(`^(search|auto_search|filter|add_term|add_exclude_term|add_pred|clear|save_view|open_view|delete_view|remove_term:[0-7]|remove_exclude_term:[0-7]|remove_pred:[0-7])$`)

var viewNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// predInput is one attribute row on the form, before it becomes a predicate.
type predInput struct {
	Path  string
	Op    string
	Type  string
	Value string
}

// uiForm is the posted investigation form, including empty rows kept for redisplay.
type uiForm struct {
	Q            string
	QHash        string
	Preset       string
	Sources      []string
	From         string
	To           string
	Severity     string
	Severities   []string
	TraceID      string
	Terms        []string
	ExcludeTerms []string
	Preds        []predInput
	Cursor       string
	ViewName     string
	Intent       string
	ID           string
	Origin       string
	Generation   string
	Sequence     string
}

func parseUI(r *http.Request) (uiForm, error) {
	f := uiForm{
		Q:          r.PostFormValue("q"),
		QHash:      r.PostFormValue("q_hash"),
		Preset:     r.PostFormValue("preset"),
		From:       r.PostFormValue("from"),
		To:         r.PostFormValue("to"),
		Severity:   r.PostFormValue("severity"),
		TraceID:    r.PostFormValue("trace_id"),
		Cursor:     r.PostFormValue("cursor"),
		ViewName:   r.PostFormValue("view"),
		Intent:     r.PostFormValue("intent"),
		ID:         r.PostFormValue("id"),
		Origin:     r.PostFormValue("origin"),
		Generation: r.PostFormValue("generation"),
		Sequence:   r.PostFormValue("sequence"),
	}
	for _, src := range r.PostForm["source"] {
		if src != "" {
			f.Sources = append(f.Sources, src)
		}
	}
	for _, sev := range r.PostForm["exact_severity"] {
		if sev != "" {
			f.Severities = append(f.Severities, sev)
		}
	}
	f.Terms = append([]string(nil), r.PostForm["term"]...)
	f.ExcludeTerms = append([]string(nil), r.PostForm["exclude_term"]...)
	paths := r.PostForm["path"]
	ops := r.PostForm["op"]
	types := r.PostForm["ptype"]
	vals := r.PostForm["pval"]
	if len(ops) != len(paths) || len(types) != len(paths) || len(vals) != len(paths) {
		return f, errForm
	}
	if len(paths) > model.MaxPredicates || len(f.Terms) > model.MaxTerms || len(f.ExcludeTerms) > model.MaxTerms || len(f.Severities) > model.MaxSeverities {
		return f, errForm
	}
	for i := range paths {
		f.Preds = append(f.Preds, predInput{Path: paths[i], Op: ops[i], Type: types[i], Value: vals[i]})
	}
	return f, nil
}

func (f uiForm) cursorOnly() bool {
	return f.Cursor != "" && f.From == "" && f.To == "" && strings.TrimSpace(f.Q) == ""
}

func (f uiForm) searchTerms() []string {
	var out []string
	for _, t := range f.Terms {
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (f uiForm) searchExcludeTerms() []string {
	var out []string
	for _, t := range f.ExcludeTerms {
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (f uiForm) searchSeverities() ([]int, error) {
	if len(f.Severities) == 0 {
		return nil, nil
	}
	raw := make([]int, 0, len(f.Severities))
	for _, s := range f.Severities {
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil, errForm
		}
		raw = append(raw, n)
	}
	return model.NormalizeSeverities(raw)
}

func queryBarHash(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func (f uiForm) searchPreds() ([]model.Predicate, error) {
	var out []model.Predicate
	for _, p := range f.Preds {
		if strings.TrimSpace(p.Path) == "" {
			continue
		}
		pred, err := predFromInput(p)
		if err != nil {
			return nil, err
		}
		out = append(out, pred)
	}
	return out, nil
}

func predFromInput(p predInput) (model.Predicate, error) {
	segs := strings.Split(p.Path, ".")
	pred := model.Predicate{Path: segs, Op: p.Op}
	if p.Op == "missing" || p.Op == "exists" {
		return pred, nil
	}
	switch p.Op {
	case "eq", "neq":
		pred.Type = p.Type
		switch p.Type {
		case "null":
			if p.Op == "neq" {
				return pred, errForm
			}
			pred.Value = []byte("null")
		case "boolean":
			if p.Value != "true" && p.Value != "false" {
				return pred, errForm
			}
			pred.Value = []byte(p.Value)
		case "integer", "real":
			if p.Value == "" {
				return pred, errForm
			}
			pred.Value = []byte(strings.TrimSpace(p.Value))
		case "string":
			raw, err := json.Marshal(p.Value)
			if err != nil {
				return pred, errForm
			}
			pred.Value = raw
		default:
			return pred, errForm
		}
		return pred, nil
	case "gt", "gte", "lt", "lte":
		if p.Type != "integer" && p.Type != "real" {
			return pred, errForm
		}
		if strings.TrimSpace(p.Value) == "" {
			return pred, errForm
		}
		pred.Type = p.Type
		pred.Value = []byte(strings.TrimSpace(p.Value))
		return pred, nil
	case "prefix", "contains":
		if p.Type != "string" || p.Value == "" {
			return pred, errForm
		}
		raw, err := json.Marshal(p.Value)
		if err != nil {
			return pred, errForm
		}
		pred.Type = "string"
		pred.Value = raw
		return pred, nil
	default:
		return pred, errForm
	}
}

func inputsFromPreds(preds []model.Predicate) []predInput {
	out := make([]predInput, 0, len(preds))
	for _, p := range preds {
		in := predInput{Path: strings.Join(p.Path, "."), Op: p.Op, Type: p.Type}
		switch p.Type {
		case "string":
			var s string
			if err := json.Unmarshal(p.Value, &s); err == nil {
				in.Value = s
			}
		case "null", "", "any", "exists":
		default:
			in.Value = strings.TrimSpace(string(p.Value))
		}
		out = append(out, in)
	}
	return out
}
