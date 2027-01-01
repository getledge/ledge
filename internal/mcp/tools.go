package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/getledge/ledge/internal/model"
)

const (
	toolQueryLogs         = "ledge_query_logs"
	toolGetEvent          = "ledge_get_event"
	toolGetEventContext   = "ledge_get_event_context"
	toolTailLogs          = "ledge_tail_logs"
	toolListSources       = "ledge_list_sources"
	toolListViews         = "ledge_list_views"
	toolListErrors        = "ledge_list_errors"
	toolGetError          = "ledge_get_error"
	toolGetDiagnostics    = "ledge_get_diagnostics"
	toolUpdateErrorStatus = "ledge_update_error_status"

	defaultQueryLimit    = 50
	defaultContextWindow = 10
	maxContextWindow     = 25
	defaultErrorLimit    = 50
)

var (
	validPresets = map[string]struct{}{
		"5m":  {},
		"15m": {},
		"1h":  {},
		"12h": {},
		"24h": {},
	}
	errorIssueIDRe = regexp.MustCompile(`^err_[0-9a-f]{16}$`)
	sourceIDRe     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

func readOnlyAnnotations() toolAnnotations {
	return toolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: false,
		IdempotentHint:  true,
		OpenWorldHint:   false,
	}
}

func triageAnnotations() toolAnnotations {
	return toolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: false,
		IdempotentHint:  true,
		OpenWorldHint:   false,
	}
}

func predicateItemSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"path", "op"},
		"properties": map[string]any{
			"path": map[string]any{
				"type":        "array",
				"description": "Attribute JSON path segments (1..8 identifier segments, e.g. [\"http\", \"status\"]).",
				"minItems":    1,
				"maxItems":    8,
				"items":       map[string]any{"type": "string"},
			},
			"op": map[string]any{
				"type":        "string",
				"description": "Comparison operator.",
				"enum":        []string{"eq", "neq", "exists", "missing"},
			},
			"type": map[string]any{
				"type":        "string",
				"description": "Value type (required for eq/neq; omit for exists/missing).",
				"enum":        []string{"string", "integer", "real", "boolean", "null"},
			},
			"value": map[string]any{
				"description": "JSON value matching the declared type (omit for exists/missing/null).",
			},
		},
	}
}

func toolDefinitions(allowTriage bool) []toolDefinition {
	ro := readOnlyAnnotations()
	tools := []toolDefinition{
		{
			Name:        toolQueryLogs,
			Description: "Run a bounded historical log search against Ledge (POST /api/v1/query). Supports time windows, saved views, source/severity/FTS5/attribute/trace filters, cursor pagination, and an optional 24-bucket severity histogram.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"preset": map[string]any{
						"type":        "string",
						"description": "Relative lookback window preset (cannot be combined with from/to).",
						"enum":        []string{"5m", "15m", "1h", "12h", "24h"},
					},
					"from": map[string]any{
						"type":        "string",
						"description": "Start timestamp in RFC3339 UTC format (max 7-day window).",
					},
					"to": map[string]any{
						"type":        "string",
						"description": "End timestamp in RFC3339 UTC format (requires from; defaults to now+1s if from is set).",
					},
					"view": map[string]any{
						"type":        "string",
						"description": "Saved workspace view name whose filters act as defaults.",
					},
					"sources": map[string]any{
						"type":        "array",
						"description": "Filter by source_id values (max 32).",
						"maxItems":    model.MaxSources,
						"items":       map[string]any{"type": "string"},
					},
					"min_severity": map[string]any{
						"type":        "integer",
						"description": "Minimum severity number 1..24 (1=TRACE, 5=DEBUG, 9=INFO, 13=WARN, 17=ERROR, 21=FATAL).",
						"minimum":     1,
						"maximum":     24,
					},
					"terms": map[string]any{
						"type":        "array",
						"description": "FTS5 phrase search terms (max 8).",
						"maxItems":    model.MaxTerms,
						"items":       map[string]any{"type": "string"},
					},
					"predicates": map[string]any{
						"type":        "array",
						"description": "Typed attribute predicates (max 8).",
						"maxItems":    model.MaxPredicates,
						"items":       predicateItemSchema(),
					},
					"trace_id": map[string]any{
						"type":        "string",
						"description": "W3C trace ID (32 lowercase hex characters).",
					},
					"limit": map[string]any{
						"type":        "integer",
						"description": "Maximum events to return (1..200; default 50).",
						"minimum":     1,
						"maximum":     200,
					},
					"cursor": map[string]any{
						"type":        "string",
						"description": "Opaque signed next_cursor from a previous query page (may be passed alone to preserve bound filters).",
					},
					"include_histogram": map[string]any{
						"type":        "boolean",
						"description": "When true, include a 24-bucket severity volume histogram across the queried window.",
					},
				},
			},
			Annotations: ro,
		},
		{
			Name:        toolGetEvent,
			Description: "Fetch a single retained log event by its positive integer ingest_id (GET /api/v1/events/{id}).",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"ingest_id"},
				"properties": map[string]any{
					"ingest_id": map[string]any{
						"type":        "string",
						"description": "Canonical positive integer ingest_id of the event.",
					},
				},
			},
			Annotations: ro,
		},
		{
			Name:        toolGetEventContext,
			Description: "Fetch chronological surrounding log events from the same workspace and source before and after an anchor event (POST /api/v1/events/{id}/context).",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"ingest_id"},
				"properties": map[string]any{
					"ingest_id": map[string]any{
						"type":        "string",
						"description": "Canonical positive integer ingest_id of the anchor event.",
					},
					"before": map[string]any{
						"type":        "integer",
						"description": "Number of preceding events to return (clamped to 0..25; default 10).",
						"minimum":     0,
						"maximum":     maxContextWindow,
					},
					"after": map[string]any{
						"type":        "integer",
						"description": "Number of following events to return (clamped to 0..25; default 10).",
						"minimum":     0,
						"maximum":     maxContextWindow,
					},
				},
			},
			Annotations: ro,
		},
		{
			Name:        toolTailLogs,
			Description: "Fetch recent matching log events in ascending ingest_id order along with the committed watermark (POST /api/v1/live/tail).",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"sources": map[string]any{
						"type":        "array",
						"description": "Filter by source_id values (max 32).",
						"maxItems":    model.MaxSources,
						"items":       map[string]any{"type": "string"},
					},
					"min_severity": map[string]any{
						"type":        "integer",
						"description": "Minimum severity number 1..24 (1=TRACE, 5=DEBUG, 9=INFO, 13=WARN, 17=ERROR, 21=FATAL).",
						"minimum":     1,
						"maximum":     24,
					},
					"terms": map[string]any{
						"type":        "array",
						"description": "FTS5 phrase search terms (max 8).",
						"maxItems":    model.MaxTerms,
						"items":       map[string]any{"type": "string"},
					},
					"predicates": map[string]any{
						"type":        "array",
						"description": "Typed attribute predicates (max 8).",
						"maxItems":    model.MaxPredicates,
						"items":       predicateItemSchema(),
					},
					"trace_id": map[string]any{
						"type":        "string",
						"description": "W3C trace ID (32 lowercase hex characters).",
					},
					"limit": map[string]any{
						"type":        "integer",
						"description": "Maximum events to return (1..200; default 50).",
						"minimum":     1,
						"maximum":     200,
					},
				},
			},
			Annotations: ro,
		},
		{
			Name:        toolListSources,
			Description: "List registered log sources in the token's workspace (GET /api/v1/sources).",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]any{},
			},
			Annotations: ro,
		},
		{
			Name:        toolListViews,
			Description: "List saved investigation views in the token's workspace (GET /api/v1/views).",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]any{},
			},
			Annotations: ro,
		},
		{
			Name:        toolListErrors,
			Description: "List grouped error issues in the token's workspace (POST /api/v1/errors/query).",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"status": map[string]any{
						"type":        "string",
						"description": "Filter by issue status (default open).",
						"enum":        []string{"open", "resolved", "ignored", "all"},
					},
					"source_id": map[string]any{
						"type":        "string",
						"description": "Optional source_id filter.",
					},
					"limit": map[string]any{
						"type":        "integer",
						"description": "Maximum issues to return (1..200; default 50).",
						"minimum":     1,
						"maximum":     200,
					},
				},
			},
			Annotations: ro,
		},
		{
			Name:        toolGetError,
			Description: "Inspect a grouped error issue by issue_id, including its latest retained sample event and extracted stack trace (GET /api/v1/errors/{id}).",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"issue_id"},
				"properties": map[string]any{
					"issue_id": map[string]any{
						"type":        "string",
						"description": "Deterministic error issue ID (format: err_<16-hex>).",
					},
				},
			},
			Annotations: ro,
		},
		{
			Name:        toolGetDiagnostics,
			Description: "Fetch non-secret operational diagnostics for the Ledge server and SQLite store (GET /api/v1/diagnostics). Requires an operator_read-scoped API token.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]any{},
			},
			Annotations: ro,
		},
	}

	if allowTriage {
		tools = append(tools, toolDefinition{
			Name:        toolUpdateErrorStatus,
			Description: "Update the triage status of a grouped error issue (POST /api/v1/errors/{id}/status). Opt-in via --allow-triage; requires an operator_read-scoped API token.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"issue_id", "status"},
				"properties": map[string]any{
					"issue_id": map[string]any{
						"type":        "string",
						"description": "Deterministic error issue ID (format: err_<16-hex>).",
					},
					"status": map[string]any{
						"type":        "string",
						"description": "Target triage status.",
						"enum":        []string{"open", "resolved", "ignored"},
					},
				},
			},
			Annotations: triageAnnotations(),
		})
	}
	return tools
}

// Strict argument structs for each tool.
type queryLogsArgs struct {
	Preset           string            `json:"preset"`
	From             string            `json:"from"`
	To               string            `json:"to"`
	View             string            `json:"view"`
	Sources          []string          `json:"sources"`
	MinSeverity      *int              `json:"min_severity"`
	Terms            []string          `json:"terms"`
	Predicates       []model.Predicate `json:"predicates"`
	TraceID          string            `json:"trace_id"`
	Limit            *int              `json:"limit"`
	Cursor           string            `json:"cursor"`
	IncludeHistogram bool              `json:"include_histogram"`
}

type getEventArgs struct {
	IngestID string `json:"ingest_id"`
}

type getEventContextArgs struct {
	IngestID string `json:"ingest_id"`
	Before   *int   `json:"before"`
	After    *int   `json:"after"`
}

type tailLogsArgs struct {
	Sources     []string          `json:"sources"`
	MinSeverity *int              `json:"min_severity"`
	Terms       []string          `json:"terms"`
	Predicates  []model.Predicate `json:"predicates"`
	TraceID     string            `json:"trace_id"`
	Limit       *int              `json:"limit"`
}

type emptyArgs struct{}

type listErrorsArgs struct {
	Status   string `json:"status"`
	SourceID string `json:"source_id"`
	Limit    *int   `json:"limit"`
}

type getErrorArgs struct {
	IssueID string `json:"issue_id"`
}

type updateErrorStatusArgs struct {
	IssueID string `json:"issue_id"`
	Status  string `json:"status"`
}

func decodeStrictArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	if trimmed[0] != '{' {
		return errors.New("tool arguments must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid tool arguments: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("invalid tool arguments: trailing content")
	}
	return nil
}

func validateIngestID(id string) error {
	if id == "" || strings.Contains(id, "/") {
		return fmt.Errorf("invalid ingest_id %q: expected positive integer", id)
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != id {
		return fmt.Errorf("invalid ingest_id %q: expected positive integer", id)
	}
	return nil
}

func validateIssueID(id string) error {
	if !errorIssueIDRe.MatchString(id) {
		return fmt.Errorf("invalid issue_id %q: expected err_<16-hex>", id)
	}
	return nil
}

func validateCommonFilters(sources, terms []string, predicates []model.Predicate, minSeverity *int, traceID string) error {
	if len(sources) > model.MaxSources {
		return fmt.Errorf("sources exceeds maximum of %d", model.MaxSources)
	}
	for _, s := range sources {
		if !sourceIDRe.MatchString(s) {
			return fmt.Errorf("invalid source_id %q", s)
		}
	}
	if minSeverity != nil && (*minSeverity < 1 || *minSeverity > 24) {
		return fmt.Errorf("min_severity must be between 1 and 24 (got %d)", *minSeverity)
	}
	if traceID != "" && !model.ValidTraceID(traceID) {
		return fmt.Errorf("invalid trace_id %q: expected 32 lowercase hex characters", traceID)
	}
	if len(terms) > model.MaxTerms {
		return fmt.Errorf("terms exceeds maximum of %d", model.MaxTerms)
	}
	for _, t := range terms {
		if t == "" || len(t) > model.MaxTermBytes || !utf8.ValidString(t) || strings.ContainsRune(t, 0) {
			return errors.New("invalid term: must be non-empty valid UTF-8 <= 128 bytes")
		}
	}
	if len(predicates) > model.MaxPredicates {
		return fmt.Errorf("predicates exceeds maximum of %d", model.MaxPredicates)
	}
	if len(predicates) > 0 {
		check := model.Query{
			From:        "2026-01-01T00:00:00Z",
			To:          "2026-01-01T00:01:00Z",
			MinSeverity: 1,
			Predicates:  predicates,
			Limit:       1,
		}
		if err := model.ValidateQuery(check); err != nil {
			return fmt.Errorf("invalid predicates: %w", err)
		}
	}
	return nil
}

func clampInt(v, minVal, maxVal int) int {
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

func (s *Server) toolErrorResult(msg string) toolCallResult {
	return toolCallResult{
		Content: []toolContent{{
			Type: "text",
			Text: s.redact(msg),
		}},
		IsError: true,
	}
}

func (s *Server) toolSuccessResult(payload any) (toolCallResult, error) {
	if raw, ok := payload.(json.RawMessage); ok {
		trimmed := bytes.TrimSpace(raw)
		var pretty bytes.Buffer
		text := string(trimmed)
		if err := json.Indent(&pretty, trimmed, "", "  "); err == nil {
			text = pretty.String()
		}
		res := toolCallResult{
			Content: []toolContent{{
				Type: "text",
				Text: s.redact(text),
			}},
		}
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var obj map[string]any
			if err := json.Unmarshal(trimmed, &obj); err == nil {
				res.StructuredContent = obj
			}
		}
		return res, nil
	}

	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return toolCallResult{}, err
	}
	res := toolCallResult{
		Content: []toolContent{{
			Type: "text",
			Text: s.redact(string(raw)),
		}},
	}
	if s.secret == "" || !bytes.Contains(raw, []byte(s.secret)) {
		res.StructuredContent = payload
	}
	return res, nil
}

func (s *Server) handleToolCall(ctx context.Context, rawParams json.RawMessage) (any, *rpcError) {
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
		return nil, &rpcError{Code: CodeInvalidParams, Message: "params must be a JSON object"}
	}
	var params toolCallParams
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&params); err != nil {
		return nil, &rpcError{Code: CodeInvalidParams, Message: s.redact("invalid params: " + err.Error())}
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, &rpcError{Code: CodeInvalidParams, Message: "invalid params: trailing content"}
	}
	if strings.TrimSpace(params.Name) == "" {
		return nil, &rpcError{Code: CodeInvalidParams, Message: "params.name is required"}
	}
	if meta := bytes.TrimSpace(params.Meta); len(meta) > 0 && !bytes.Equal(meta, []byte("null")) && meta[0] != '{' {
		return nil, &rpcError{Code: CodeInvalidParams, Message: "invalid params: _meta must be a JSON object"}
	}

	// Verify tool exists and is enabled before decoding tool-specific args.
	switch params.Name {
	case toolQueryLogs:
		return s.callQueryLogs(ctx, params.Arguments)
	case toolGetEvent:
		return s.callGetEvent(ctx, params.Arguments)
	case toolGetEventContext:
		return s.callGetEventContext(ctx, params.Arguments)
	case toolTailLogs:
		return s.callTailLogs(ctx, params.Arguments)
	case toolListSources:
		return s.callListSources(ctx, params.Arguments)
	case toolListViews:
		return s.callListViews(ctx, params.Arguments)
	case toolListErrors:
		return s.callListErrors(ctx, params.Arguments)
	case toolGetError:
		return s.callGetError(ctx, params.Arguments)
	case toolGetDiagnostics:
		return s.callGetDiagnostics(ctx, params.Arguments)
	case toolUpdateErrorStatus:
		if !s.allowTriage {
			return nil, &rpcError{
				Code:    CodeInvalidParams,
				Message: fmt.Sprintf("tool %q is disabled (start with --allow-triage to enable error status updates)", toolUpdateErrorStatus),
			}
		}
		return s.callUpdateErrorStatus(ctx, params.Arguments)
	default:
		return nil, &rpcError{
			Code:    CodeInvalidParams,
			Message: fmt.Sprintf("unknown tool: %s", s.redact(params.Name)),
		}
	}
}

func (s *Server) callQueryLogs(ctx context.Context, rawArgs json.RawMessage) (any, *rpcError) {
	var args queryLogsArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}

	cursorOnly := args.Cursor != "" &&
		args.Preset == "" && args.From == "" && args.To == "" && args.View == "" &&
		len(args.Sources) == 0 && args.MinSeverity == nil &&
		len(args.Terms) == 0 && len(args.Predicates) == 0 &&
		args.TraceID == "" && args.Limit == nil && !args.IncludeHistogram

	var req QueryRequest
	if cursorOnly {
		req.Cursor = args.Cursor
	} else {
		if err := validateCommonFilters(args.Sources, args.Terms, args.Predicates, args.MinSeverity, args.TraceID); err != nil {
			return s.toolErrorResult(err.Error()), nil
		}
		if args.Limit != nil && (*args.Limit < 1 || *args.Limit > 200) {
			return s.toolErrorResult(fmt.Sprintf("limit must be between 1 and 200 (got %d)", *args.Limit)), nil
		}
		if args.Preset != "" {
			if _, ok := validPresets[args.Preset]; !ok {
				return s.toolErrorResult(fmt.Sprintf("invalid preset %q: expected 5m|15m|1h|12h|24h", args.Preset)), nil
			}
			if args.From != "" || args.To != "" {
				return s.toolErrorResult("preset cannot be combined with from or to"), nil
			}
		}
		if args.To != "" && args.From == "" {
			return s.toolErrorResult("to requires from"), nil
		}

		fromStr, toStr := args.From, args.To
		if fromStr != "" {
			fromT, err := time.Parse(time.RFC3339Nano, fromStr)
			if err != nil {
				return s.toolErrorResult("invalid from timestamp: expected RFC3339 UTC"), nil
			}
			var toT time.Time
			if toStr != "" {
				toT, err = time.Parse(time.RFC3339Nano, toStr)
				if err != nil {
					return s.toolErrorResult("invalid to timestamp: expected RFC3339 UTC"), nil
				}
			} else {
				toT = time.Now().UTC().Truncate(time.Microsecond).Add(time.Second)
			}
			if !fromT.Before(toT) {
				return s.toolErrorResult("from must be before to"), nil
			}
			if toT.Sub(fromT) > model.MaxWindow {
				return s.toolErrorResult("time window exceeds maximum 7 days"), nil
			}
			fromStr = fromT.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
			toStr = toT.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
		}

		limit := defaultQueryLimit
		if args.Limit != nil {
			limit = *args.Limit
		}
		minSev := 0
		if args.MinSeverity != nil {
			minSev = *args.MinSeverity
		}

		req = QueryRequest{
			From:             fromStr,
			To:               toStr,
			Preset:           args.Preset,
			View:             args.View,
			Sources:          args.Sources,
			MinSeverity:      minSev,
			Terms:            args.Terms,
			Predicates:       args.Predicates,
			TraceID:          args.TraceID,
			Limit:            limit,
			Cursor:           args.Cursor,
			IncludeHistogram: args.IncludeHistogram,
		}
	}

	resp, err := s.backend.QueryLogs(ctx, req)
	if err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	res, err := s.toolSuccessResult(resp)
	if err != nil {
		return nil, &rpcError{Code: CodeInternalError, Message: s.redact("encode tool result: " + err.Error())}
	}
	return res, nil
}

func (s *Server) callGetEvent(ctx context.Context, rawArgs json.RawMessage) (any, *rpcError) {
	var args getEventArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	if err := validateIngestID(args.IngestID); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	resp, err := s.backend.GetEvent(ctx, args.IngestID)
	if err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	res, err := s.toolSuccessResult(resp)
	if err != nil {
		return nil, &rpcError{Code: CodeInternalError, Message: s.redact("encode tool result: " + err.Error())}
	}
	return res, nil
}

func (s *Server) callGetEventContext(ctx context.Context, rawArgs json.RawMessage) (any, *rpcError) {
	var args getEventContextArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	if err := validateIngestID(args.IngestID); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	before := defaultContextWindow
	if args.Before != nil {
		before = clampInt(*args.Before, 0, maxContextWindow)
	}
	after := defaultContextWindow
	if args.After != nil {
		after = clampInt(*args.After, 0, maxContextWindow)
	}
	resp, err := s.backend.GetEventContext(ctx, args.IngestID, before, after)
	if err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	res, err := s.toolSuccessResult(resp)
	if err != nil {
		return nil, &rpcError{Code: CodeInternalError, Message: s.redact("encode tool result: " + err.Error())}
	}
	return res, nil
}

func (s *Server) callTailLogs(ctx context.Context, rawArgs json.RawMessage) (any, *rpcError) {
	var args tailLogsArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	if err := validateCommonFilters(args.Sources, args.Terms, args.Predicates, args.MinSeverity, args.TraceID); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	limit := defaultQueryLimit
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > 200 {
			return s.toolErrorResult(fmt.Sprintf("limit must be between 1 and 200 (got %d)", *args.Limit)), nil
		}
		limit = *args.Limit
	}
	minSev := 0
	if args.MinSeverity != nil {
		minSev = *args.MinSeverity
	}
	resp, err := s.backend.TailLogs(ctx, LiveTailRequest{
		Sources:     args.Sources,
		MinSeverity: minSev,
		Terms:       args.Terms,
		Predicates:  args.Predicates,
		TraceID:     args.TraceID,
		Limit:       limit,
	})
	if err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	res, err := s.toolSuccessResult(resp)
	if err != nil {
		return nil, &rpcError{Code: CodeInternalError, Message: s.redact("encode tool result: " + err.Error())}
	}
	return res, nil
}

func (s *Server) callListSources(ctx context.Context, rawArgs json.RawMessage) (any, *rpcError) {
	var args emptyArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	resp, err := s.backend.ListSources(ctx)
	if err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	res, err := s.toolSuccessResult(resp)
	if err != nil {
		return nil, &rpcError{Code: CodeInternalError, Message: s.redact("encode tool result: " + err.Error())}
	}
	return res, nil
}

func (s *Server) callListViews(ctx context.Context, rawArgs json.RawMessage) (any, *rpcError) {
	var args emptyArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	resp, err := s.backend.ListViews(ctx)
	if err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	res, err := s.toolSuccessResult(resp)
	if err != nil {
		return nil, &rpcError{Code: CodeInternalError, Message: s.redact("encode tool result: " + err.Error())}
	}
	return res, nil
}

func (s *Server) callListErrors(ctx context.Context, rawArgs json.RawMessage) (any, *rpcError) {
	var args listErrorsArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	status := strings.TrimSpace(args.Status)
	if status == "" {
		status = "open"
	}
	switch status {
	case "open", "resolved", "ignored", "all":
	default:
		return s.toolErrorResult(fmt.Sprintf("invalid status %q: expected open|resolved|ignored|all", status)), nil
	}
	sourceID := strings.TrimSpace(args.SourceID)
	if sourceID != "" && !sourceIDRe.MatchString(sourceID) {
		return s.toolErrorResult(fmt.Sprintf("invalid source_id %q", sourceID)), nil
	}
	limit := defaultErrorLimit
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > 200 {
			return s.toolErrorResult(fmt.Sprintf("limit must be between 1 and 200 (got %d)", *args.Limit)), nil
		}
		limit = *args.Limit
	}
	resp, err := s.backend.ListErrors(ctx, ErrorIssuesQueryRequest{
		Status:   status,
		SourceID: sourceID,
		Limit:    limit,
	})
	if err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	res, err := s.toolSuccessResult(resp)
	if err != nil {
		return nil, &rpcError{Code: CodeInternalError, Message: s.redact("encode tool result: " + err.Error())}
	}
	return res, nil
}

func (s *Server) callGetError(ctx context.Context, rawArgs json.RawMessage) (any, *rpcError) {
	var args getErrorArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	if err := validateIssueID(args.IssueID); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	resp, err := s.backend.GetError(ctx, args.IssueID)
	if err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	res, err := s.toolSuccessResult(resp)
	if err != nil {
		return nil, &rpcError{Code: CodeInternalError, Message: s.redact("encode tool result: " + err.Error())}
	}
	return res, nil
}

func (s *Server) callGetDiagnostics(ctx context.Context, rawArgs json.RawMessage) (any, *rpcError) {
	var args emptyArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	raw, err := s.backend.GetDiagnostics(ctx)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden {
			return s.toolErrorResult(fmt.Sprintf("diagnostics requires an operator_read-scoped API token (%s)", apiErr.Error())), nil
		}
		return s.toolErrorResult(err.Error()), nil
	}
	res, err := s.toolSuccessResult(raw)
	if err != nil {
		return nil, &rpcError{Code: CodeInternalError, Message: s.redact("encode tool result: " + err.Error())}
	}
	return res, nil
}

func (s *Server) callUpdateErrorStatus(ctx context.Context, rawArgs json.RawMessage) (any, *rpcError) {
	var args updateErrorStatusArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	if err := validateIssueID(args.IssueID); err != nil {
		return s.toolErrorResult(err.Error()), nil
	}
	switch args.Status {
	case "open", "resolved", "ignored":
	default:
		return s.toolErrorResult(fmt.Sprintf("invalid status %q: expected open|resolved|ignored", args.Status)), nil
	}
	resp, err := s.backend.UpdateErrorStatus(ctx, args.IssueID, args.Status)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden {
			return s.toolErrorResult(fmt.Sprintf("updating error status requires an operator_read-scoped API token (%s)", apiErr.Error())), nil
		}
		return s.toolErrorResult(err.Error()), nil
	}
	res, err := s.toolSuccessResult(resp)
	if err != nil {
		return nil, &rpcError{Code: CodeInternalError, Message: s.redact("encode tool result: " + err.Error())}
	}
	return res, nil
}
