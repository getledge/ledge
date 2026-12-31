package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"text/tabwriter"

	"github.com/getledge/ledge/internal/model"
)

var errorIssueIDRe = regexp.MustCompile(`^err_[0-9a-f]{16}$`)

// ErrorIssueItem represents one grouped error issue from /api/v1/errors*.
type ErrorIssueItem struct {
	WorkspaceID     string `json:"workspace_id"`
	IssueID         string `json:"issue_id"`
	Fingerprint     string `json:"fingerprint"`
	SourceID        string `json:"source_id"`
	ExceptionType   string `json:"exception_type"`
	Title           string `json:"title"`
	Culprit         string `json:"culprit"`
	Severity        int    `json:"severity"`
	Status          string `json:"status"`
	OccurrenceCount int64  `json:"occurrence_count"`
	FirstSeen       string `json:"first_seen"`
	LastSeen        string `json:"last_seen"`
	SampleIngestID  string `json:"sample_ingest_id"`
	SampleTraceID   string `json:"sample_trace_id,omitempty"`
	RegressionCount int64  `json:"regression_count"`
	ResolvedAt      string `json:"resolved_at,omitempty"`
}

// ErrorIssuesQueryRequest is the JSON request payload for POST /api/v1/errors/query.
type ErrorIssuesQueryRequest struct {
	Status   string `json:"status,omitempty"`
	SourceID string `json:"source_id,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

// ErrorIssuesResponse is the JSON response payload for GET /api/v1/errors and POST /api/v1/errors/query.
type ErrorIssuesResponse struct {
	Issues []ErrorIssueItem `json:"issues"`
}

// ErrorIssueDetailResponse is the JSON response payload for GET /api/v1/errors/{id}.
type ErrorIssueDetailResponse struct {
	Issue       ErrorIssueItem `json:"issue"`
	SampleEvent *model.Record  `json:"sample_event,omitempty"`
	Stacktrace  string         `json:"stacktrace,omitempty"`
}

// ErrorIssueStatusRequest is the JSON request payload for POST /api/v1/errors/{id}/status.
type ErrorIssueStatusRequest struct {
	Status string `json:"status"`
}

// ErrorIssueStatusResponse is the JSON response payload for POST /api/v1/errors/{id}/status.
type ErrorIssueStatusResponse struct {
	Issue ErrorIssueItem `json:"issue"`
}

// ValidateErrorIssueID validates the deterministic err_<16-hex> issue identifier.
func ValidateErrorIssueID(id string) error {
	if !errorIssueIDRe.MatchString(id) {
		return fmt.Errorf("invalid issue_id %q: expected err_<16-hex>", id)
	}
	return nil
}

// QueryErrors lists grouped error issues via POST /api/v1/errors/query.
func (c *Client) QueryErrors(ctx context.Context, req ErrorIssuesQueryRequest) (ErrorIssuesResponse, error) {
	var resp ErrorIssuesResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/errors/query", req, &resp); err != nil {
		return ErrorIssuesResponse{}, err
	}
	return resp, nil
}

// GetError fetches one error issue detail via GET /api/v1/errors/{id}.
func (c *Client) GetError(ctx context.Context, issueID string) (ErrorIssueDetailResponse, error) {
	if err := ValidateErrorIssueID(issueID); err != nil {
		return ErrorIssueDetailResponse{}, err
	}
	var resp ErrorIssueDetailResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/errors/"+issueID, nil, &resp); err != nil {
		return ErrorIssueDetailResponse{}, err
	}
	return resp, nil
}

// UpdateErrorStatus updates an error issue status via POST /api/v1/errors/{id}/status.
func (c *Client) UpdateErrorStatus(ctx context.Context, issueID, status string) (ErrorIssueStatusResponse, error) {
	if err := ValidateErrorIssueID(issueID); err != nil {
		return ErrorIssueStatusResponse{}, err
	}
	switch status {
	case "open", "resolved", "ignored":
	default:
		return ErrorIssueStatusResponse{}, fmt.Errorf("invalid status %q: expected open|resolved|ignored", status)
	}
	var resp ErrorIssueStatusResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/errors/"+issueID+"/status", ErrorIssueStatusRequest{Status: status}, &resp); err != nil {
		return ErrorIssueStatusResponse{}, err
	}
	return resp, nil
}

func runErrors(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printErrorsUsage(stderr)
		return ExitUsage
	}
	switch args[0] {
	case "list":
		return runErrorsList(ctx, args[1:], stdout, stderr)
	case "show":
		return runErrorsShow(ctx, args[1:], stdout, stderr)
	case "resolve":
		return runErrorsSetStatus(ctx, "resolve", "resolved", args[1:], stdout, stderr)
	case "ignore":
		return runErrorsSetStatus(ctx, "ignore", "ignored", args[1:], stdout, stderr)
	case "reopen":
		return runErrorsSetStatus(ctx, "reopen", "open", args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printErrorsUsage(stdout)
		return ExitOK
	default:
		fmt.Fprintf(stderr, "ledge errors: unknown action %q\n", args[0])
		printErrorsUsage(stderr)
		return ExitUsage
	}
}

func printErrorsUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: ledge errors <list|show|resolve|ignore|reopen> [flags]")
}

func runErrorsList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("errors list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var common commonFlags
	bindCommonFlags(fs, &common)

	var (
		status   string
		sourceID string
		limit    int
		format   string
	)
	fs.StringVar(&status, "status", "open", "filter by status (open|resolved|ignored|all)")
	fs.StringVar(&sourceID, "source", "", "filter by source_id")
	fs.IntVar(&limit, "limit", 50, "maximum issues to return (1..200)")
	fs.StringVar(&format, "format", "table", "output format (table|jsonl|json)")

	if err := fs.Parse(args); err != nil {
		return handleFlagParseError(err, "errors list", stderr)
	}
	if fs.NArg() > 0 {
		return printUsageError(stderr, "errors list", fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}
	switch status {
	case "open", "resolved", "ignored", "all":
	default:
		return printUsageError(stderr, "errors list", fmt.Errorf("invalid --status %q: expected open|resolved|ignored|all", status))
	}
	if limit < 1 || limit > 200 {
		return printUsageError(stderr, "errors list", errors.New("--limit must be between 1 and 200"))
	}
	switch format {
	case "table", "jsonl", "json":
	default:
		return printUsageError(stderr, "errors list", fmt.Errorf("invalid --format %q: expected table|jsonl|json", format))
	}

	client, tok, err := common.buildClient()
	if err != nil {
		return printUsageError(stderr, "errors list", err)
	}

	resp, err := client.QueryErrors(ctx, ErrorIssuesQueryRequest{
		Status:   status,
		SourceID: sourceID,
		Limit:    limit,
	})
	if err != nil {
		return printRuntimeError(stderr, "errors list", err, tok)
	}

	switch format {
	case "json":
		if err := writePrettyJSON(stdout, resp); err != nil {
			return printRuntimeError(stderr, "errors list", err, tok)
		}
	case "jsonl":
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		for _, iss := range resp.Issues {
			if err := enc.Encode(iss); err != nil {
				return printRuntimeError(stderr, "errors list", err, tok)
			}
		}
	case "table":
		if err := writeErrorIssuesTable(stdout, resp.Issues); err != nil {
			return printRuntimeError(stderr, "errors list", err, tok)
		}
	}
	return ExitOK
}

func parseIssueIDAndCommon(subcmd string, args []string, defaultFormat string) (commonFlags, string, string, int, error) {
	fs := flag.NewFlagSet(subcmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var common commonFlags
	bindCommonFlags(fs, &common)

	var (
		idFlag string
		format string
	)
	fs.StringVar(&idFlag, "id", "", "error issue ID (err_<16-hex>)")
	fs.StringVar(&format, "format", defaultFormat, "output format (pretty|json)")

	var leadingID string
	parseArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingID = args[0]
		parseArgs = args[1:]
	}
	if err := fs.Parse(parseArgs); err != nil {
		return commonFlags{}, "", "", -1, err
	}

	var positionalID string
	if leadingID != "" {
		if fs.NArg() > 0 {
			return commonFlags{}, "", "", ExitUsage, fmt.Errorf("unexpected extra positional arguments: %s", strings.Join(fs.Args(), " "))
		}
		positionalID = leadingID
	} else {
		if fs.NArg() > 1 {
			return commonFlags{}, "", "", ExitUsage, fmt.Errorf("unexpected extra positional arguments: %s", strings.Join(fs.Args()[1:], " "))
		}
		if fs.NArg() == 1 {
			positionalID = fs.Arg(0)
		}
	}

	if positionalID != "" && idFlag != "" {
		return commonFlags{}, "", "", ExitUsage, errors.New("specify either positional <issue_id> or --id, not both")
	}
	id := idFlag
	if id == "" {
		id = positionalID
	}
	if id == "" {
		return commonFlags{}, "", "", ExitUsage, errors.New("issue_id required: pass <issue_id> or --id <issue_id>")
	}
	if err := ValidateErrorIssueID(id); err != nil {
		return commonFlags{}, "", "", ExitUsage, err
	}
	switch format {
	case "pretty", "json":
	default:
		return commonFlags{}, "", "", ExitUsage, fmt.Errorf("invalid --format %q: expected pretty|json", format)
	}
	return common, id, format, ExitOK, nil
}

func runErrorsShow(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	common, issueID, format, code, err := parseIssueIDAndCommon("errors show", args, "pretty")
	if err != nil {
		if code == -1 {
			return handleFlagParseError(err, "errors show", stderr)
		}
		return printUsageError(stderr, "errors show", err)
	}

	client, tok, err := common.buildClient()
	if err != nil {
		return printUsageError(stderr, "errors show", err)
	}

	resp, err := client.GetError(ctx, issueID)
	if err != nil {
		return printRuntimeError(stderr, "errors show", err, tok)
	}

	switch format {
	case "json":
		if err := writePrettyJSON(stdout, resp); err != nil {
			return printRuntimeError(stderr, "errors show", err, tok)
		}
	case "pretty":
		if err := writePrettyErrorDetail(stdout, resp); err != nil {
			return printRuntimeError(stderr, "errors show", err, tok)
		}
	}
	return ExitOK
}

func runErrorsSetStatus(ctx context.Context, action, targetStatus string, args []string, stdout, stderr io.Writer) int {
	subcmd := "errors " + action
	common, issueID, format, code, err := parseIssueIDAndCommon(subcmd, args, "pretty")
	if err != nil {
		if code == -1 {
			return handleFlagParseError(err, subcmd, stderr)
		}
		return printUsageError(stderr, subcmd, err)
	}

	client, tok, err := common.buildClient()
	if err != nil {
		return printUsageError(stderr, subcmd, err)
	}

	resp, err := client.UpdateErrorStatus(ctx, issueID, targetStatus)
	if err != nil {
		return printRuntimeError(stderr, subcmd, err, tok)
	}

	switch format {
	case "json":
		if err := writePrettyJSON(stdout, resp); err != nil {
			return printRuntimeError(stderr, subcmd, err, tok)
		}
	case "pretty":
		if _, err := fmt.Fprintf(stdout, "%s  status=%s  occurrences=%d  regressions=%d\n",
			resp.Issue.IssueID, resp.Issue.Status, resp.Issue.OccurrenceCount, resp.Issue.RegressionCount); err != nil {
			return printRuntimeError(stderr, subcmd, err, tok)
		}
	}
	return ExitOK
}

func writeErrorIssuesTable(w io.Writer, issues []ErrorIssueItem) error {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ISSUE_ID\tSTATUS\tCOUNT\tREGRESSIONS\tSOURCE\tTYPE\tLAST_SEEN\tTITLE"); err != nil {
		return err
	}
	for _, iss := range issues {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\n",
			iss.IssueID,
			iss.Status,
			iss.OccurrenceCount,
			iss.RegressionCount,
			iss.SourceID,
			sanitizeSingleLine(iss.ExceptionType),
			iss.LastSeen,
			sanitizeSingleLine(iss.Title),
		); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func writePrettyErrorDetail(w io.Writer, resp ErrorIssueDetailResponse) error {
	iss := resp.Issue
	var b strings.Builder
	fmt.Fprintf(&b, "Issue ID:       %s\n", iss.IssueID)
	fmt.Fprintf(&b, "Status:         %s\n", iss.Status)
	fmt.Fprintf(&b, "Source:         %s\n", iss.SourceID)
	fmt.Fprintf(&b, "Exception Type: %s\n", iss.ExceptionType)
	fmt.Fprintf(&b, "Title:          %s\n", iss.Title)
	fmt.Fprintf(&b, "Culprit:        %s\n", iss.Culprit)
	fmt.Fprintf(&b, "Severity:       %d\n", iss.Severity)
	fmt.Fprintf(&b, "Occurrences:    %d\n", iss.OccurrenceCount)
	fmt.Fprintf(&b, "Regressions:    %d\n", iss.RegressionCount)
	fmt.Fprintf(&b, "First Seen:     %s\n", iss.FirstSeen)
	fmt.Fprintf(&b, "Last Seen:      %s\n", iss.LastSeen)
	if iss.ResolvedAt != "" {
		fmt.Fprintf(&b, "Resolved At:    %s\n", iss.ResolvedAt)
	}
	fmt.Fprintf(&b, "Sample Ingest:  %s\n", iss.SampleIngestID)
	if iss.SampleTraceID != "" {
		fmt.Fprintf(&b, "Sample Trace:   %s\n", iss.SampleTraceID)
	}
	fmt.Fprintf(&b, "Fingerprint:    %s\n", iss.Fingerprint)
	if resp.Stacktrace != "" {
		fmt.Fprintf(&b, "Stack Trace:\n%s\n", resp.Stacktrace)
	}
	if resp.SampleEvent != nil {
		fmt.Fprintf(&b, "Sample Message: %s\n", resp.SampleEvent.Message)
		attrs := bytes.TrimSpace(resp.SampleEvent.Attributes)
		if len(attrs) > 0 {
			var attrBuf bytes.Buffer
			if err := json.Indent(&attrBuf, attrs, "  ", "  "); err == nil {
				fmt.Fprintf(&b, "Sample Attributes:\n  %s\n", attrBuf.String())
			} else {
				fmt.Fprintf(&b, "Sample Attributes: %s\n", string(attrs))
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
