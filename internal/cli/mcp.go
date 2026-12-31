package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/getledge/ledge/internal/mcp"
)

// Version is the CLI/MCP server build version reported by `ledge mcp` in
// initialize serverInfo. Binaries may set it from their link-time Version.
var Version = "dev"

type mcpBackend struct {
	client *Client
}

// NewMCPBackend adapts a hardened Ledge *Client to mcp.Backend so MCP tools
// invoke Ledge's /api/v1/* JSON API with full TLS, redirect, bound, and
// token-redaction protections.
func NewMCPBackend(client *Client) mcp.Backend {
	return &mcpBackend{client: client}
}

func wrapMCPError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return &mcp.APIError{
			Status:     apiErr.Status,
			Code:       apiErr.Code,
			Message:    apiErr.Message,
			RetryAfter: apiErr.RetryAfter,
		}
	}
	return err
}

func (b *mcpBackend) QueryLogs(ctx context.Context, req mcp.QueryRequest) (any, error) {
	resp, err := b.client.Query(ctx, QueryRequest{
		From:             req.From,
		To:               req.To,
		Preset:           req.Preset,
		View:             req.View,
		Sources:          req.Sources,
		MinSeverity:      req.MinSeverity,
		Terms:            req.Terms,
		Predicates:       req.Predicates,
		TraceID:          req.TraceID,
		Limit:            req.Limit,
		Cursor:           req.Cursor,
		IncludeHistogram: req.IncludeHistogram,
	})
	if err != nil {
		return nil, wrapMCPError(err)
	}
	return resp, nil
}

func (b *mcpBackend) GetEvent(ctx context.Context, ingestID string) (any, error) {
	resp, err := b.client.Detail(ctx, ingestID)
	if err != nil {
		return nil, wrapMCPError(err)
	}
	return resp, nil
}

func (b *mcpBackend) GetEventContext(ctx context.Context, ingestID string, before, after int) (any, error) {
	resp, err := b.client.ContextPOST(ctx, ingestID, before, after)
	if err != nil {
		return nil, wrapMCPError(err)
	}
	return resp, nil
}

func (b *mcpBackend) TailLogs(ctx context.Context, req mcp.LiveTailRequest) (any, error) {
	resp, err := b.client.LiveTail(ctx, LiveTailRequest{
		Sources:     req.Sources,
		MinSeverity: req.MinSeverity,
		Terms:       req.Terms,
		Predicates:  req.Predicates,
		TraceID:     req.TraceID,
		Limit:       req.Limit,
	})
	if err != nil {
		return nil, wrapMCPError(err)
	}
	return resp, nil
}

func (b *mcpBackend) ListSources(ctx context.Context) (any, error) {
	resp, err := b.client.Sources(ctx)
	if err != nil {
		return nil, wrapMCPError(err)
	}
	return resp, nil
}

func (b *mcpBackend) ListViews(ctx context.Context) (any, error) {
	resp, err := b.client.Views(ctx)
	if err != nil {
		return nil, wrapMCPError(err)
	}
	return resp, nil
}

func (b *mcpBackend) ListErrors(ctx context.Context, req mcp.ErrorIssuesQueryRequest) (any, error) {
	resp, err := b.client.QueryErrors(ctx, ErrorIssuesQueryRequest{
		Status:   req.Status,
		SourceID: req.SourceID,
		Limit:    req.Limit,
	})
	if err != nil {
		return nil, wrapMCPError(err)
	}
	return resp, nil
}

func (b *mcpBackend) GetError(ctx context.Context, issueID string) (any, error) {
	resp, err := b.client.GetError(ctx, issueID)
	if err != nil {
		return nil, wrapMCPError(err)
	}
	return resp, nil
}

func (b *mcpBackend) GetDiagnostics(ctx context.Context) (json.RawMessage, error) {
	raw, err := b.client.Diagnostics(ctx)
	if err != nil {
		return nil, wrapMCPError(err)
	}
	return raw, nil
}

func (b *mcpBackend) UpdateErrorStatus(ctx context.Context, issueID, status string) (any, error) {
	resp, err := b.client.UpdateErrorStatus(ctx, issueID, status)
	if err != nil {
		return nil, wrapMCPError(err)
	}
	return resp, nil
}

func runMCP(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var common commonFlags
	bindCommonFlags(fs, &common)

	var allowTriage bool
	fs.BoolVar(&allowTriage, "allow-triage", false, "opt-in: enable ledge_update_error_status mutation tool (requires operator_read token)")

	if err := fs.Parse(args); err != nil {
		return handleFlagParseError(err, "mcp", stderr)
	}
	if fs.NArg() > 0 {
		return printUsageError(stderr, "mcp", fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}

	client, tok, err := common.buildClient()
	if err != nil {
		return printUsageError(stderr, "mcp", err)
	}

	srv, err := mcp.NewServer(mcp.Config{
		Backend:     NewMCPBackend(client),
		In:          stdin,
		Out:         stdout,
		Err:         stderr,
		Version:     Version,
		AllowTriage: allowTriage,
		Secret:      tok,
	})
	if err != nil {
		return printRuntimeError(stderr, "mcp", err, tok)
	}
	if err := srv.Serve(ctx); err != nil {
		return printRuntimeError(stderr, "mcp", err, tok)
	}
	return ExitOK
}
