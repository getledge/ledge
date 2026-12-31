package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/getledge/ledge/internal/model"
)

const (
	// ProtocolVersionLatest is the preferred MCP stdio protocol version.
	ProtocolVersionLatest = "2025-03-26"
	// ProtocolVersionCompat is the older supported MCP stdio protocol version.
	ProtocolVersionCompat = "2024-11-05"

	// ServerName identifies this MCP server in initialize serverInfo.
	ServerName = "ledge-mcp"

	// MaxMessageBytes caps a single newline-delimited JSON-RPC frame (1 MiB)
	// to prevent unbounded memory allocation on malformed or hostile stdin.
	MaxMessageBytes = 1 << 20
)

// Standard JSON-RPC 2.0 error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

// APIError represents an HTTP error returned by Ledge's /api/v1/* API.
type APIError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter int
}

func (e *APIError) Error() string {
	if e.Code != "" {
		if e.Message != "" {
			return fmt.Sprintf("HTTP %d (%s): %s", e.Status, e.Code, e.Message)
		}
		return fmt.Sprintf("HTTP %d (%s)", e.Status, e.Code)
	}
	if e.Status >= 300 && e.Status < 400 {
		return fmt.Sprintf("HTTP %d: redirect refused", e.Status)
	}
	if e.Message != "" {
		return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, http.StatusText(e.Status))
}

// QueryRequest mirrors POST /api/v1/query.
type QueryRequest struct {
	From             string            `json:"from,omitempty"`
	To               string            `json:"to,omitempty"`
	Preset           string            `json:"preset,omitempty"`
	View             string            `json:"view,omitempty"`
	Sources          []string          `json:"sources,omitempty"`
	MinSeverity      int               `json:"min_severity,omitempty"`
	Terms            []string          `json:"terms,omitempty"`
	Predicates       []model.Predicate `json:"predicates,omitempty"`
	TraceID          string            `json:"trace_id,omitempty"`
	Limit            int               `json:"limit,omitempty"`
	Cursor           string            `json:"cursor,omitempty"`
	IncludeHistogram bool              `json:"include_histogram,omitempty"`
}

// LiveTailRequest mirrors POST /api/v1/live/tail.
type LiveTailRequest struct {
	Sources     []string          `json:"sources,omitempty"`
	MinSeverity int               `json:"min_severity,omitempty"`
	Terms       []string          `json:"terms,omitempty"`
	Predicates  []model.Predicate `json:"predicates,omitempty"`
	TraceID     string            `json:"trace_id,omitempty"`
	Limit       int               `json:"limit,omitempty"`
}

// ErrorIssuesQueryRequest mirrors POST /api/v1/errors/query.
type ErrorIssuesQueryRequest struct {
	Status   string `json:"status,omitempty"`
	SourceID string `json:"source_id,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

// Backend executes Ledge /api/v1/* requests on behalf of MCP tool calls.
// Implementations return JSON-serializable object payloads (or json.RawMessage)
// and *APIError for HTTP non-200 responses.
type Backend interface {
	QueryLogs(ctx context.Context, req QueryRequest) (any, error)
	GetEvent(ctx context.Context, ingestID string) (any, error)
	GetEventContext(ctx context.Context, ingestID string, before, after int) (any, error)
	TailLogs(ctx context.Context, req LiveTailRequest) (any, error)
	ListSources(ctx context.Context) (any, error)
	ListViews(ctx context.Context) (any, error)
	ListErrors(ctx context.Context, req ErrorIssuesQueryRequest) (any, error)
	GetError(ctx context.Context, issueID string) (any, error)
	GetDiagnostics(ctx context.Context) (json.RawMessage, error)
	UpdateErrorStatus(ctx context.Context, issueID, status string) (any, error)
}

type optionalRaw struct {
	present bool
	raw     json.RawMessage
}

func (o *optionalRaw) UnmarshalJSON(b []byte) error {
	o.present = true
	o.raw = append([]byte(nil), b...)
	return nil
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      optionalRaw     `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type initializeParams struct {
	ProtocolVersion string          `json:"protocolVersion,omitempty"`
	Capabilities    json.RawMessage `json:"capabilities,omitempty"`
	ClientInfo      json.RawMessage `json:"clientInfo,omitempty"`
}

type initializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    serverCapabilities `json:"capabilities"`
	ServerInfo      serverInfo         `json:"serverInfo"`
}

type serverCapabilities struct {
	Tools map[string]any `json:"tools"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

type toolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

type toolsListResult struct {
	Tools []toolDefinition `json:"tools"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Meta      json.RawMessage `json:"_meta,omitempty"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolCallResult struct {
	Content           []toolContent `json:"content"`
	StructuredContent any           `json:"structuredContent,omitempty"`
	IsError           bool          `json:"isError,omitempty"`
}
