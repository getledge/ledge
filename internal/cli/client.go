package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/model"
)

const (
	// DefaultTimeout is the default per-request HTTP timeout for the CLI client.
	DefaultTimeout = 15 * time.Second
	// MaxResponseBytes is the strict upper bound on API responses (2 MiB).
	MaxResponseBytes = 2 * 1024 * 1024
)

// ClientConfig configures a reusable Ledge headless read API client.
type ClientConfig struct {
	BaseURL    string
	Token      string
	CACertPath string
	Timeout    time.Duration
}

// Client is a hardened HTTP client for Ledge's headless JSON read API (/api/v1/*).
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

// APIError represents a non-200 HTTP response from the Ledge API.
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

type apiErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// QueryRequest is the JSON request payload for POST /api/v1/query.
type QueryRequest struct {
	Q                string            `json:"q,omitempty"`
	From             string            `json:"from,omitempty"`
	To               string            `json:"to,omitempty"`
	Preset           string            `json:"preset,omitempty"`
	View             string            `json:"view,omitempty"`
	Sources          []string          `json:"sources,omitempty"`
	MinSeverity      int               `json:"min_severity,omitempty"`
	Severities       []int             `json:"severities,omitempty"`
	Terms            []string          `json:"terms,omitempty"`
	ExcludeTerms     []string          `json:"exclude_terms,omitempty"`
	Predicates       []model.Predicate `json:"predicates,omitempty"`
	TraceID          string            `json:"trace_id,omitempty"`
	Limit            int               `json:"limit,omitempty"`
	Cursor           string            `json:"cursor,omitempty"`
	IncludeHistogram bool              `json:"include_histogram,omitempty"`
}

// HistogramBucket represents one severity-bucketed time slice in QueryResponse.
type HistogramBucket struct {
	Start string `json:"start"`
	End   string `json:"end"`
	Trace int64  `json:"trace"`
	Debug int64  `json:"debug"`
	Info  int64  `json:"info"`
	Warn  int64  `json:"warn"`
	Error int64  `json:"error"`
	Fatal int64  `json:"fatal"`
	Total int64  `json:"total"`
}

// HistogramResult holds the optional severity volume histogram on QueryResponse.
type HistogramResult struct {
	Buckets []HistogramBucket `json:"buckets"`
	Omitted bool              `json:"omitted"`
}

// QueryResponse is the JSON response payload for POST /api/v1/query.
type QueryResponse struct {
	Rows       []model.Record   `json:"rows"`
	NextCursor string           `json:"next_cursor"`
	HasMore    bool             `json:"has_more"`
	Watermark  int64            `json:"watermark"`
	Histogram  *HistogramResult `json:"histogram,omitempty"`
}

// EventResponse is the JSON response payload for GET /api/v1/events/{id}.
type EventResponse struct {
	Event model.Record `json:"event"`
}

// LiveTailRequest is the JSON request payload for POST /api/v1/live/tail.
type LiveTailRequest struct {
	Q            string            `json:"q,omitempty"`
	Sources      []string          `json:"sources,omitempty"`
	MinSeverity  int               `json:"min_severity,omitempty"`
	Severities   []int             `json:"severities,omitempty"`
	Terms        []string          `json:"terms,omitempty"`
	ExcludeTerms []string          `json:"exclude_terms,omitempty"`
	Predicates   []model.Predicate `json:"predicates,omitempty"`
	TraceID      string            `json:"trace_id,omitempty"`
	Limit        int               `json:"limit,omitempty"`
}

// LivePollRequest is the JSON request payload for POST /api/v1/live/poll.
type LivePollRequest struct {
	AfterID      int64             `json:"after_id"`
	Q            string            `json:"q,omitempty"`
	Sources      []string          `json:"sources,omitempty"`
	MinSeverity  int               `json:"min_severity,omitempty"`
	Severities   []int             `json:"severities,omitempty"`
	Terms        []string          `json:"terms,omitempty"`
	ExcludeTerms []string          `json:"exclude_terms,omitempty"`
	Predicates   []model.Predicate `json:"predicates,omitempty"`
	TraceID      string            `json:"trace_id,omitempty"`
	Limit        int               `json:"limit,omitempty"`
}

// LiveResponse is the JSON response payload for live tail and poll endpoints.
type LiveResponse struct {
	Rows      []model.Record `json:"rows"`
	Watermark int64          `json:"watermark"`
	Gap       bool           `json:"gap"`
}

// SourceItem represents one registered source from GET /api/v1/sources.
type SourceItem struct {
	SourceID    string `json:"source_id"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
	Revoked     bool   `json:"revoked"`
}

// SourcesResponse is the JSON response payload for GET /api/v1/sources.
type SourcesResponse struct {
	Sources []SourceItem `json:"sources"`
}

// SavedViewItem represents one saved investigation view from GET /api/v1/views.
type SavedViewItem struct {
	Name         string            `json:"name"`
	Preset       string            `json:"preset"`
	MinSeverity  int               `json:"min_severity"`
	Severities   []int             `json:"severities,omitempty"`
	TraceID      string            `json:"trace_id,omitempty"`
	Sources      []string          `json:"sources"`
	Terms        []string          `json:"terms"`
	ExcludeTerms []string          `json:"exclude_terms,omitempty"`
	Predicates   []model.Predicate `json:"predicates,omitempty"`
}

// ViewsResponse is the JSON response payload for GET /api/v1/views.
type ViewsResponse struct {
	Views []SavedViewItem `json:"views"`
}

// NewClient validates cfg and returns a reusable hardened API client.
func NewClient(cfg ClientConfig) (*Client, error) {
	baseURL, err := ValidateBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("read token required")
	}
	if strings.ContainsAny(cfg.Token, "\r\n\x00") {
		return nil, errors.New("invalid read token")
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 {
		return nil, errors.New("timeout must be positive")
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if cfg.CACertPath != "" {
		pool, err := LoadCACertPool(cfg.CACertPath)
		if err != nil {
			return nil, err
		}
		tlsCfg.RootCAs = pool
	}

	transport := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: tlsCfg,
	}

	return &Client{
		baseURL: baseURL,
		token:   cfg.Token,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Query runs a bounded historical search via POST /api/v1/query.
func (c *Client) Query(ctx context.Context, req QueryRequest) (QueryResponse, error) {
	var resp QueryResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/query", req, &resp); err != nil {
		return QueryResponse{}, err
	}
	return resp, nil
}

// Detail fetches one retained event by ingest_id via GET /api/v1/events/{id}.
func (c *Client) Detail(ctx context.Context, ingestID string) (EventResponse, error) {
	if err := ValidateIngestID(ingestID); err != nil {
		return EventResponse{}, err
	}
	var resp EventResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/events/"+ingestID, nil, &resp); err != nil {
		return EventResponse{}, err
	}
	return resp, nil
}

// LiveTail fetches initial recent matching rows and watermark via POST /api/v1/live/tail.
func (c *Client) LiveTail(ctx context.Context, req LiveTailRequest) (LiveResponse, error) {
	var resp LiveResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/live/tail", req, &resp); err != nil {
		return LiveResponse{}, err
	}
	return resp, nil
}

// LivePoll fetches committed matching rows after after_id via POST /api/v1/live/poll.
func (c *Client) LivePoll(ctx context.Context, req LivePollRequest) (LiveResponse, error) {
	var resp LiveResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/live/poll", req, &resp); err != nil {
		return LiveResponse{}, err
	}
	return resp, nil
}

// Sources lists registered sources for the token's workspace via GET /api/v1/sources.
func (c *Client) Sources(ctx context.Context) (SourcesResponse, error) {
	var resp SourcesResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/sources", nil, &resp); err != nil {
		return SourcesResponse{}, err
	}
	return resp, nil
}

// Views lists saved views for the token's workspace via GET /api/v1/views.
func (c *Client) Views(ctx context.Context) (ViewsResponse, error) {
	var resp ViewsResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/views", nil, &resp); err != nil {
		return ViewsResponse{}, err
	}
	return resp, nil
}

// Diagnostics fetches non-secret diagnostics via GET /api/v1/diagnostics.
func (c *Client) Diagnostics(ctx context.Context) (json.RawMessage, error) {
	var raw json.RawMessage
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/diagnostics", nil, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build request: %s", redactSecret(err.Error(), c.token))
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %s", redactSecret(err.Error(), c.token))
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read response: %s", redactSecret(err.Error(), c.token))
	}
	if len(raw) > MaxResponseBytes {
		return errors.New("response exceeded 2 MiB limit")
	}

	if resp.StatusCode != http.StatusOK {
		apiErr := &APIError{
			Status:     resp.StatusCode,
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
		}
		var env apiErrorEnvelope
		if json.Unmarshal(raw, &env) == nil && (env.Error.Code != "" || env.Error.Message != "") {
			apiErr.Code = redactSecret(env.Error.Code, c.token)
			apiErr.Message = redactSecret(env.Error.Message, c.token)
		}
		return apiErr
	}

	if out == nil {
		return nil
	}
	if rawOut, ok := out.(*json.RawMessage); ok {
		trimmed := bytes.TrimSpace(raw)
		if !json.Valid(trimmed) {
			return errors.New("server returned invalid JSON")
		}
		*rawOut = append((*rawOut)[:0], trimmed...)
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode response JSON: %w", err)
	}
	return nil
}

func parseRetryAfter(hdr string) int {
	hdr = strings.TrimSpace(hdr)
	if hdr == "" {
		return 0
	}
	n, err := strconv.Atoi(hdr)
	if err != nil || n <= 0 {
		return 0
	}
	if n > 60 {
		return 60
	}
	return n
}
