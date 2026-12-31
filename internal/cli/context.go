package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/getledge/ledge/internal/model"
)

const (
	defaultContextCount = 10
	maxContextCount     = 25
)

// ContextRequest is the optional JSON payload for POST /api/v1/events/{id}/context.
type ContextRequest struct {
	Before *int `json:"before,omitempty"`
	After  *int `json:"after,omitempty"`
}

// ContextResponse is the JSON response payload for GET/POST /api/v1/events/{id}/context.
type ContextResponse struct {
	Anchor model.Record   `json:"anchor"`
	Before []model.Record `json:"before"`
	After  []model.Record `json:"after"`
}

// Context fetches chronological surrounding logs around ingestID via
// GET or POST /api/v1/events/{id}/context.
func (c *Client) Context(ctx context.Context, ingestID string, before, after int) (ContextResponse, error) {
	if err := ValidateIngestID(ingestID); err != nil {
		return ContextResponse{}, err
	}
	if before < 0 || before > maxContextCount {
		return ContextResponse{}, fmt.Errorf("--before must be between 0 and %d", maxContextCount)
	}
	if after < 0 || after > maxContextCount {
		return ContextResponse{}, fmt.Errorf("--after must be between 0 and %d", maxContextCount)
	}

	path := "/api/v1/events/" + ingestID + "/context"
	var resp ContextResponse
	if before == defaultContextCount && after == defaultContextCount {
		if err := c.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
			return ContextResponse{}, err
		}
		return resp, nil
	}
	b, a := before, after
	if err := c.doJSON(ctx, http.MethodPost, path, ContextRequest{Before: &b, After: &a}, &resp); err != nil {
		return ContextResponse{}, err
	}
	return resp, nil
}

// ContextPOST fetches chronological surrounding logs around ingestID via
// POST /api/v1/events/{id}/context, clamping before and after to 0..25.
func (c *Client) ContextPOST(ctx context.Context, ingestID string, before, after int) (ContextResponse, error) {
	if err := ValidateIngestID(ingestID); err != nil {
		return ContextResponse{}, err
	}
	if before < 0 {
		before = 0
	} else if before > maxContextCount {
		before = maxContextCount
	}
	if after < 0 {
		after = 0
	} else if after > maxContextCount {
		after = maxContextCount
	}

	path := "/api/v1/events/" + ingestID + "/context"
	var resp ContextResponse
	b, a := before, after
	if err := c.doJSON(ctx, http.MethodPost, path, ContextRequest{Before: &b, After: &a}, &resp); err != nil {
		return ContextResponse{}, err
	}
	return resp, nil
}

func runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("context", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var common commonFlags
	bindCommonFlags(fs, &common)

	var (
		idFlag string
		before int
		after  int
		format string
	)
	fs.StringVar(&idFlag, "id", "", "anchor event ingest_id")
	fs.IntVar(&before, "before", defaultContextCount, "number of preceding events (0..25)")
	fs.IntVar(&after, "after", defaultContextCount, "number of following events (0..25)")
	fs.StringVar(&format, "format", "compact", "output format (compact|jsonl|json)")

	// Support both `ledge context <id> [flags]` and `ledge context [flags] <id>`.
	var leadingID string
	parseArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingID = args[0]
		parseArgs = args[1:]
	}

	if err := fs.Parse(parseArgs); err != nil {
		return handleFlagParseError(err, "context", stderr)
	}

	var positionalID string
	if leadingID != "" {
		if fs.NArg() > 0 {
			return printUsageError(stderr, "context", fmt.Errorf("unexpected extra positional arguments: %s", strings.Join(fs.Args(), " ")))
		}
		positionalID = leadingID
	} else {
		if fs.NArg() > 1 {
			return printUsageError(stderr, "context", fmt.Errorf("unexpected extra positional arguments: %s", strings.Join(fs.Args()[1:], " ")))
		}
		if fs.NArg() == 1 {
			positionalID = fs.Arg(0)
		}
	}

	if positionalID != "" && idFlag != "" {
		return printUsageError(stderr, "context", errors.New("specify either positional <ingest_id> or --id, not both"))
	}
	id := idFlag
	if id == "" {
		id = positionalID
	}
	if id == "" {
		return printUsageError(stderr, "context", errors.New("ingest_id required: pass <ingest_id> or --id <ingest_id>"))
	}
	if err := ValidateIngestID(id); err != nil {
		return printUsageError(stderr, "context", err)
	}
	if before < 0 || before > maxContextCount {
		return printUsageError(stderr, "context", fmt.Errorf("--before must be between 0 and %d", maxContextCount))
	}
	if after < 0 || after > maxContextCount {
		return printUsageError(stderr, "context", fmt.Errorf("--after must be between 0 and %d", maxContextCount))
	}
	switch format {
	case "compact", "jsonl", "json":
	default:
		return printUsageError(stderr, "context", fmt.Errorf("invalid --format %q: expected compact|jsonl|json", format))
	}

	client, tok, err := common.buildClient()
	if err != nil {
		return printUsageError(stderr, "context", err)
	}

	resp, err := client.Context(ctx, id, before, after)
	if err != nil {
		return printRuntimeError(stderr, "context", err, tok)
	}

	switch format {
	case "json":
		if err := writePrettyJSON(stdout, resp); err != nil {
			return printRuntimeError(stderr, "context", err, tok)
		}
	case "jsonl":
		all := make([]model.Record, 0, len(resp.Before)+1+len(resp.After))
		all = append(all, resp.Before...)
		all = append(all, resp.Anchor)
		all = append(all, resp.After...)
		if err := writeRows(stdout, "jsonl", all); err != nil {
			return printRuntimeError(stderr, "context", err, tok)
		}
	case "compact":
		if err := writeCompactContext(stdout, resp); err != nil {
			return printRuntimeError(stderr, "context", err, tok)
		}
	}
	return ExitOK
}

func writeCompactContext(w io.Writer, resp ContextResponse) error {
	for _, rec := range resp.Before {
		if _, err := fmt.Fprintf(w, "  %s\n", formatCompactRecord(rec)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "> %s\n", formatCompactRecord(resp.Anchor)); err != nil {
		return err
	}
	for _, rec := range resp.After {
		if _, err := fmt.Fprintf(w, "  %s\n", formatCompactRecord(rec)); err != nil {
			return err
		}
	}
	return nil
}
