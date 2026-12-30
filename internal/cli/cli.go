package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/scott/ledge/internal/model"
)

// Deterministic CLI exit codes.
const (
	ExitOK    = 0 // Success (or zero matches with --fail-on-match)
	ExitError = 1 // API, network, HTTP, or server error
	ExitUsage = 2 // Invalid CLI usage, flags, URL, or token file
	ExitMatch = 3 // --fail-on-match matched at least one event
)

var validPresets = map[string]struct{}{
	"5m":  {},
	"15m": {},
	"1h":  {},
	"24h": {},
}

type commonFlags struct {
	configPath string
	baseURL    string
	tokenFile  string
	caCert     string
	timeout    durationFlag
}

func bindCommonFlags(fs *flag.FlagSet, c *commonFlags) {
	c.timeout.val = DefaultTimeout
	fs.StringVar(&c.configPath, "config", "", "0600 CLI config JSON path (or LEDGE_CONFIG, default ~/.config/ledge/cli.json)")
	fs.StringVar(&c.baseURL, "url", "", "Ledge base URL (or LEDGE_URL)")
	fs.StringVar(&c.tokenFile, "token-file", "", "0600 file containing read API token (or LEDGE_TOKEN_FILE / LEDGE_READ_TOKEN)")
	fs.StringVar(&c.caCert, "ca-cert", "", "optional PEM CA bundle path for HTTPS (or LEDGE_CA_CERT)")
	fs.Var(&c.timeout, "timeout", "HTTP request timeout (or LEDGE_TIMEOUT, default 15s)")
}

func (c commonFlags) buildClient() (*Client, string, error) {
	fileCfg, err := loadEffectiveConfig(c.configPath)
	if err != nil {
		return nil, "", err
	}

	rawURL := strings.TrimSpace(c.baseURL)
	if rawURL == "" {
		rawURL = strings.TrimSpace(os.Getenv(envURL))
	}
	if rawURL == "" {
		rawURL = fileCfg.URL
	}

	timeout := DefaultTimeout
	if c.timeout.set {
		timeout = c.timeout.val
	} else if rawTimeout := strings.TrimSpace(os.Getenv(envTimeout)); rawTimeout != "" {
		d, err := time.ParseDuration(rawTimeout)
		if err != nil || d <= 0 {
			return nil, "", fmt.Errorf("invalid %s %q: must be a positive duration", envTimeout, rawTimeout)
		}
		timeout = d
	} else if fileCfg.Timeout != "" {
		d, err := time.ParseDuration(fileCfg.Timeout)
		if err != nil || d <= 0 {
			return nil, "", fmt.Errorf("invalid config timeout %q: must be a positive duration", fileCfg.Timeout)
		}
		timeout = d
	}
	if timeout <= 0 {
		return nil, "", errors.New("--timeout must be positive")
	}

	if _, err := ValidateBaseURL(rawURL); err != nil {
		return nil, "", err
	}

	tok, err := LoadTokenWithFallback(c.tokenFile, fileCfg.TokenFile)
	if err != nil {
		return nil, "", err
	}

	caCert := strings.TrimSpace(c.caCert)
	if caCert == "" {
		caCert = strings.TrimSpace(os.Getenv(envCACert))
	}
	if caCert == "" {
		caCert = fileCfg.CACert
	}

	client, err := NewClient(ClientConfig{
		BaseURL:    rawURL,
		Token:      tok,
		CACertPath: caCert,
		Timeout:    timeout,
	})
	if err != nil {
		return nil, "", err
	}
	return client, tok, nil
}

// Run executes a headless Ledge CLI subcommand using os.Stdin and returns a
// deterministic exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return RunWithStdin(ctx, args, os.Stdin, stdout, stderr)
}

// RunWithStdin executes a headless Ledge CLI subcommand with an explicit stdin
// reader (used by `ledge mcp` and tests) and returns a deterministic exit code.
func RunWithStdin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if len(args) == 0 {
		printRootUsage(stderr)
		return ExitUsage
	}
	switch args[0] {
	case "query":
		return runQuery(ctx, args[1:], stdout, stderr)
	case "tail":
		return runTail(ctx, args[1:], stdout, stderr)
	case "detail":
		return runDetail(ctx, args[1:], stdout, stderr)
	case "context":
		return runContext(ctx, args[1:], stdout, stderr)
	case "sources":
		return runSources(ctx, args[1:], stdout, stderr)
	case "views":
		return runViews(ctx, args[1:], stdout, stderr)
	case "diagnostics":
		return runDiagnostics(ctx, args[1:], stdout, stderr)
	case "errors":
		return runErrors(ctx, args[1:], stdout, stderr)
	case "mcp":
		return runMCP(ctx, args[1:], stdin, stdout, stderr)
	case "-h", "--help", "help":
		printRootUsage(stdout)
		return ExitOK
	default:
		fmt.Fprintf(stderr, "ledge: unknown subcommand %q\n", args[0])
		printRootUsage(stderr)
		return ExitUsage
	}
}

func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: ledge <subcommand> [flags]")
	fmt.Fprintln(w, "Headless subcommands:   query, tail, detail, context, sources, views, diagnostics, errors, mcp")
	fmt.Fprintln(w, "Shipping subcommand:    ship")
	fmt.Fprintln(w, "Server/ops subcommands: serve, backup, restore, setup-owner, version")
}

func handleFlagParseError(err error, subcmd string, stderr io.Writer) int {
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(stderr, "Usage: ledge %s [flags]\n", subcmd)
		return ExitOK
	}
	msg := err.Error()
	if strings.Contains(msg, "-token") && !strings.Contains(msg, "-token-file") {
		fmt.Fprintf(stderr, "ledge %s: %s (plaintext --token flag is disabled; use --token-file or %s)\n", subcmd, msg, envReadToken)
		return ExitUsage
	}
	fmt.Fprintf(stderr, "ledge %s: %s\n", subcmd, msg)
	return ExitUsage
}

func printUsageError(stderr io.Writer, subcmd string, err error) int {
	fmt.Fprintf(stderr, "ledge %s: %s\n", subcmd, err.Error())
	return ExitUsage
}

func printRuntimeError(stderr io.Writer, subcmd string, err error, secret string) int {
	fmt.Fprintf(stderr, "ledge %s: %s\n", subcmd, redactSecret(err.Error(), secret))
	return ExitError
}

func parseFilterFlags(sources, terms, rawPreds []string, sevRaw, traceID string) ([]string, []string, []model.Predicate, int, string, error) {
	minSev, err := ParseSeverity(sevRaw)
	if err != nil {
		return nil, nil, nil, 0, "", err
	}
	if traceID != "" && !model.ValidTraceID(traceID) {
		return nil, nil, nil, 0, "", fmt.Errorf("invalid --trace-id %q: expected 32 lowercase hex characters", traceID)
	}
	var preds []model.Predicate
	if len(rawPreds) > 0 {
		preds = make([]model.Predicate, 0, len(rawPreds))
		for _, rp := range rawPreds {
			p, err := ParsePredicate(rp)
			if err != nil {
				return nil, nil, nil, 0, "", err
			}
			preds = append(preds, p)
		}
	}
	return sources, terms, preds, minSev, traceID, nil
}

func runQuery(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("query", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var common commonFlags
	bindCommonFlags(fs, &common)

	var (
		since       time.Duration
		fromStr     string
		toStr       string
		preset      string
		view        string
		sources     stringSliceFlag
		severityRaw string
		terms       stringSliceFlag
		rawPreds    stringSliceFlag
		traceID     string
		limit       int
		cursor      string
		format      string
		failOnMatch bool
	)
	fs.DurationVar(&since, "since", 15*time.Minute, "relative lookback duration (e.g. 15m, 1h, 24h)")
	fs.StringVar(&fromStr, "from", "", "start timestamp (RFC3339 UTC)")
	fs.StringVar(&toStr, "to", "", "end timestamp (RFC3339 UTC)")
	fs.StringVar(&preset, "preset", "", "named relative preset (5m|15m|1h|24h)")
	fs.StringVar(&view, "view", "", "saved view name")
	fs.Var(&sources, "source", "filter by source_id (repeatable)")
	fs.StringVar(&severityRaw, "severity", "", "minimum severity (TRACE|DEBUG|INFO|WARN|ERROR|FATAL or 1..24)")
	fs.Var(&terms, "term", "FTS5 phrase term (repeatable)")
	fs.Var(&rawPreds, "pred", "attribute predicate: path=value or path:op:type:value (repeatable)")
	fs.StringVar(&traceID, "trace-id", "", "W3C trace ID (32 lowercase hex)")
	fs.IntVar(&limit, "limit", 50, "maximum events to return (1..200)")
	fs.StringVar(&cursor, "cursor", "", "opaque pagination cursor from previous query")
	fs.StringVar(&format, "format", "compact", "output format (compact|jsonl|json)")
	fs.BoolVar(&failOnMatch, "fail-on-match", false, "exit with code 3 when >= 1 event matches")

	if err := fs.Parse(args); err != nil {
		return handleFlagParseError(err, "query", stderr)
	}
	if fs.NArg() > 0 {
		return printUsageError(stderr, "query", fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}
	switch format {
	case "compact", "jsonl", "json":
	default:
		return printUsageError(stderr, "query", fmt.Errorf("invalid --format %q: expected compact|jsonl|json", format))
	}
	if limit < 1 || limit > 200 {
		return printUsageError(stderr, "query", errors.New("--limit must be between 1 and 200"))
	}

	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	srcs, tms, preds, minSev, tid, err := parseFilterFlags(sources, terms, rawPreds, severityRaw, traceID)
	if err != nil {
		return printUsageError(stderr, "query", err)
	}

	var req QueryRequest
	cursorOnly := explicit["cursor"] &&
		!explicit["since"] && !explicit["from"] && !explicit["to"] && !explicit["preset"] &&
		!explicit["view"] && !explicit["source"] && !explicit["severity"] &&
		!explicit["term"] && !explicit["pred"] && !explicit["trace-id"] && !explicit["limit"]

	if cursorOnly {
		req.Cursor = cursor
	} else {
		if explicit["since"] && (explicit["from"] || explicit["to"] || explicit["preset"]) {
			return printUsageError(stderr, "query", errors.New("--since cannot be combined with --from, --to, or --preset"))
		}
		if explicit["preset"] && (explicit["from"] || explicit["to"]) {
			return printUsageError(stderr, "query", errors.New("--preset cannot be combined with --from or --to"))
		}
		if explicit["to"] && !explicit["from"] {
			return printUsageError(stderr, "query", errors.New("--to requires --from"))
		}

		req = QueryRequest{
			View:        view,
			Sources:     srcs,
			MinSeverity: minSev,
			Terms:       tms,
			Predicates:  preds,
			TraceID:     tid,
			Limit:       limit,
			Cursor:      cursor,
		}

		switch {
		case explicit["from"]:
			fromT, err := time.Parse(time.RFC3339Nano, fromStr)
			if err != nil {
				return printUsageError(stderr, "query", fmt.Errorf("invalid --from timestamp: %w", err))
			}
			var toT time.Time
			if toStr != "" {
				toT, err = time.Parse(time.RFC3339Nano, toStr)
				if err != nil {
					return printUsageError(stderr, "query", fmt.Errorf("invalid --to timestamp: %w", err))
				}
			} else {
				toT = time.Now().UTC().Truncate(time.Microsecond).Add(time.Second)
			}
			if !fromT.Before(toT) {
				return printUsageError(stderr, "query", errors.New("--from must be before --to"))
			}
			if toT.Sub(fromT) > model.MaxWindow {
				return printUsageError(stderr, "query", errors.New("time window exceeds maximum 7 days"))
			}
			req.From = fromT.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
			req.To = toT.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)

		case explicit["preset"]:
			if _, ok := validPresets[preset]; !ok {
				return printUsageError(stderr, "query", fmt.Errorf("invalid --preset %q: expected 5m|15m|1h|24h", preset))
			}
			req.Preset = preset

		case explicit["since"]:
			if since <= 0 {
				return printUsageError(stderr, "query", errors.New("--since must be positive"))
			}
			if since > model.MaxWindow {
				return printUsageError(stderr, "query", errors.New("--since exceeds maximum 7d window"))
			}
			now := time.Now().UTC().Truncate(time.Microsecond)
			fromT := now.Add(-since)
			toT := now.Add(time.Second)
			if toT.Sub(fromT) > model.MaxWindow {
				toT = now
			}
			req.From = fromT.Format(time.RFC3339Nano)
			req.To = toT.Format(time.RFC3339Nano)

		case !explicit["view"] && !explicit["cursor"]:
			// Default 15m window when --from/--to/--view/--cursor/--preset are not specified.
			req.Preset = "15m"
		}
	}

	client, tok, err := common.buildClient()
	if err != nil {
		return printUsageError(stderr, "query", err)
	}

	resp, err := client.Query(ctx, req)
	if err != nil {
		return printRuntimeError(stderr, "query", err, tok)
	}

	switch format {
	case "json":
		if err := writePrettyJSON(stdout, resp); err != nil {
			return printRuntimeError(stderr, "query", err, tok)
		}
	case "compact", "jsonl":
		if err := writeRows(stdout, format, resp.Rows); err != nil {
			return printRuntimeError(stderr, "query", err, tok)
		}
		if format == "compact" && resp.HasMore && resp.NextCursor != "" {
			fmt.Fprintf(stderr, "ledge query: more results available; next --cursor %s\n", resp.NextCursor)
		}
	}

	if failOnMatch && len(resp.Rows) > 0 {
		return ExitMatch
	}
	return ExitOK
}

func runTail(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tail", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var common commonFlags
	bindCommonFlags(fs, &common)

	var (
		sources     stringSliceFlag
		severityRaw string
		terms       stringSliceFlag
		rawPreds    stringSliceFlag
		traceID     string
		limit       int
		interval    time.Duration
		once        bool
		maxPolls    int
		format      string
	)
	fs.Var(&sources, "source", "filter by source_id (repeatable)")
	fs.StringVar(&severityRaw, "severity", "", "minimum severity (TRACE|DEBUG|INFO|WARN|ERROR|FATAL or 1..24)")
	fs.Var(&terms, "term", "FTS5 phrase term (repeatable)")
	fs.Var(&rawPreds, "pred", "attribute predicate: path=value or path:op:type:value (repeatable)")
	fs.StringVar(&traceID, "trace-id", "", "W3C trace ID (32 lowercase hex)")
	fs.IntVar(&limit, "limit", 50, "maximum events per fetch (1..200)")
	fs.DurationVar(&interval, "interval", time.Second, "poll interval (minimum 250ms)")
	fs.BoolVar(&once, "once", false, "fetch initial tail and exit")
	fs.IntVar(&maxPolls, "max-polls", 0, "maximum follow-up poll requests (0 = unlimited)")
	fs.StringVar(&format, "format", "compact", "output format (compact|jsonl)")

	if err := fs.Parse(args); err != nil {
		return handleFlagParseError(err, "tail", stderr)
	}
	if fs.NArg() > 0 {
		return printUsageError(stderr, "tail", fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}
	switch format {
	case "compact", "jsonl":
	default:
		return printUsageError(stderr, "tail", fmt.Errorf("invalid --format %q: expected compact|jsonl", format))
	}
	if limit < 1 || limit > 200 {
		return printUsageError(stderr, "tail", errors.New("--limit must be between 1 and 200"))
	}
	if interval < 250*time.Millisecond {
		return printUsageError(stderr, "tail", errors.New("--interval must be at least 250ms"))
	}
	if maxPolls < 0 {
		return printUsageError(stderr, "tail", errors.New("--max-polls must be >= 0"))
	}

	srcs, tms, preds, minSev, tid, err := parseFilterFlags(sources, terms, rawPreds, severityRaw, traceID)
	if err != nil {
		return printUsageError(stderr, "tail", err)
	}

	client, tok, err := common.buildClient()
	if err != nil {
		return printUsageError(stderr, "tail", err)
	}

	tailResp, err := client.LiveTail(ctx, LiveTailRequest{
		Sources:     srcs,
		MinSeverity: minSev,
		Terms:       tms,
		Predicates:  preds,
		TraceID:     tid,
		Limit:       limit,
	})
	if err != nil {
		if ctx.Err() != nil {
			return ExitOK
		}
		return printRuntimeError(stderr, "tail", err, tok)
	}
	if err := writeRows(stdout, format, tailResp.Rows); err != nil {
		return printRuntimeError(stderr, "tail", err, tok)
	}
	if tailResp.Gap {
		fmt.Fprintln(stderr, "ledge tail: notice: gap detected on initial tail; older matching events may have been omitted")
	}
	afterID := maxWatermark(tailResp.Watermark, tailResp.Rows)
	if once {
		return ExitOK
	}

	wait := interval
	polls := 0
	for {
		if maxPolls > 0 && polls >= maxPolls {
			return ExitOK
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ExitOK
		case <-timer.C:
		}
		polls++

		pollResp, err := client.LivePoll(ctx, LivePollRequest{
			AfterID:     afterID,
			Sources:     srcs,
			MinSeverity: minSev,
			Terms:       tms,
			Predicates:  preds,
			TraceID:     tid,
			Limit:       limit,
		})
		if err != nil {
			if ctx.Err() != nil {
				return ExitOK
			}
			var apiErr *APIError
			if errors.As(err, &apiErr) && (apiErr.Status == http.StatusTooManyRequests || apiErr.Status == http.StatusServiceUnavailable) {
				wait = nextBackoff(wait, interval, apiErr.RetryAfter)
				fmt.Fprintf(stderr, "ledge tail: notice: %s; backing off %s\n", redactSecret(apiErr.Error(), tok), wait)
				continue
			}
			return printRuntimeError(stderr, "tail", err, tok)
		}
		wait = interval
		if err := writeRows(stdout, format, pollResp.Rows); err != nil {
			return printRuntimeError(stderr, "tail", err, tok)
		}
		if next := maxWatermark(pollResp.Watermark, pollResp.Rows); next > afterID {
			afterID = next
		}
		if pollResp.Gap {
			fmt.Fprintln(stderr, "ledge tail: notice: gap detected during poll; some matching events may have been skipped")
		}
	}
}

func maxWatermark(wm int64, rows []model.Record) int64 {
	best := wm
	for _, r := range rows {
		if n, err := strconv.ParseInt(r.IngestID, 10, 64); err == nil && n > best {
			best = n
		}
	}
	return best
}

func nextBackoff(current, base time.Duration, retryAfterSec int) time.Duration {
	if retryAfterSec > 0 {
		d := time.Duration(retryAfterSec) * time.Second
		if d < base {
			d = base
		}
		if d > 60*time.Second {
			d = 60 * time.Second
		}
		return d
	}
	next := current * 2
	if next < time.Second {
		next = time.Second
	}
	if next < base {
		next = base
	}
	if next > 30*time.Second {
		next = 30 * time.Second
	}
	return next
}

func runDetail(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("detail", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var common commonFlags
	bindCommonFlags(fs, &common)

	var (
		idFlag string
		format string
	)
	fs.StringVar(&idFlag, "id", "", "event ingest_id")
	fs.StringVar(&format, "format", "pretty", "output format (pretty|json)")

	// Support both `ledge detail <id> [flags]` and `ledge detail [flags] <id>`.
	var leadingID string
	parseArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingID = args[0]
		parseArgs = args[1:]
	}

	if err := fs.Parse(parseArgs); err != nil {
		return handleFlagParseError(err, "detail", stderr)
	}

	var positionalID string
	if leadingID != "" {
		if fs.NArg() > 0 {
			return printUsageError(stderr, "detail", fmt.Errorf("unexpected extra positional arguments: %s", strings.Join(fs.Args(), " ")))
		}
		positionalID = leadingID
	} else {
		if fs.NArg() > 1 {
			return printUsageError(stderr, "detail", fmt.Errorf("unexpected extra positional arguments: %s", strings.Join(fs.Args()[1:], " ")))
		}
		if fs.NArg() == 1 {
			positionalID = fs.Arg(0)
		}
	}

	if positionalID != "" && idFlag != "" {
		return printUsageError(stderr, "detail", errors.New("specify either positional <ingest_id> or --id, not both"))
	}
	id := idFlag
	if id == "" {
		id = positionalID
	}
	if id == "" {
		return printUsageError(stderr, "detail", errors.New("ingest_id required: pass <ingest_id> or --id <ingest_id>"))
	}
	if err := ValidateIngestID(id); err != nil {
		return printUsageError(stderr, "detail", err)
	}
	switch format {
	case "pretty", "json":
	default:
		return printUsageError(stderr, "detail", fmt.Errorf("invalid --format %q: expected pretty|json", format))
	}

	client, tok, err := common.buildClient()
	if err != nil {
		return printUsageError(stderr, "detail", err)
	}

	resp, err := client.Detail(ctx, id)
	if err != nil {
		return printRuntimeError(stderr, "detail", err, tok)
	}

	switch format {
	case "json":
		if err := writePrettyJSON(stdout, resp); err != nil {
			return printRuntimeError(stderr, "detail", err, tok)
		}
	case "pretty":
		if err := writePrettyDetail(stdout, resp.Event); err != nil {
			return printRuntimeError(stderr, "detail", err, tok)
		}
	}
	return ExitOK
}

func runSources(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sources", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var common commonFlags
	bindCommonFlags(fs, &common)

	var format string
	fs.StringVar(&format, "format", "table", "output format (table|json)")

	if err := fs.Parse(args); err != nil {
		return handleFlagParseError(err, "sources", stderr)
	}
	if fs.NArg() > 0 {
		return printUsageError(stderr, "sources", fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}
	switch format {
	case "table", "json":
	default:
		return printUsageError(stderr, "sources", fmt.Errorf("invalid --format %q: expected table|json", format))
	}

	client, tok, err := common.buildClient()
	if err != nil {
		return printUsageError(stderr, "sources", err)
	}

	resp, err := client.Sources(ctx)
	if err != nil {
		return printRuntimeError(stderr, "sources", err, tok)
	}

	switch format {
	case "json":
		if err := writePrettyJSON(stdout, resp); err != nil {
			return printRuntimeError(stderr, "sources", err, tok)
		}
	case "table":
		if err := writeSourcesTable(stdout, resp.Sources); err != nil {
			return printRuntimeError(stderr, "sources", err, tok)
		}
	}
	return ExitOK
}

func runViews(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("views", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var common commonFlags
	bindCommonFlags(fs, &common)

	var format string
	fs.StringVar(&format, "format", "table", "output format (table|json)")

	if err := fs.Parse(args); err != nil {
		return handleFlagParseError(err, "views", stderr)
	}
	if fs.NArg() > 0 {
		return printUsageError(stderr, "views", fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}
	switch format {
	case "table", "json":
	default:
		return printUsageError(stderr, "views", fmt.Errorf("invalid --format %q: expected table|json", format))
	}

	client, tok, err := common.buildClient()
	if err != nil {
		return printUsageError(stderr, "views", err)
	}

	resp, err := client.Views(ctx)
	if err != nil {
		return printRuntimeError(stderr, "views", err, tok)
	}

	switch format {
	case "json":
		if err := writePrettyJSON(stdout, resp); err != nil {
			return printRuntimeError(stderr, "views", err, tok)
		}
	case "table":
		if err := writeViewsTable(stdout, resp.Views); err != nil {
			return printRuntimeError(stderr, "views", err, tok)
		}
	}
	return ExitOK
}

func runDiagnostics(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diagnostics", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var common commonFlags
	bindCommonFlags(fs, &common)

	if err := fs.Parse(args); err != nil {
		return handleFlagParseError(err, "diagnostics", stderr)
	}
	if fs.NArg() > 0 {
		return printUsageError(stderr, "diagnostics", fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " ")))
	}

	client, tok, err := common.buildClient()
	if err != nil {
		return printUsageError(stderr, "diagnostics", err)
	}

	raw, err := client.Diagnostics(ctx)
	if err != nil {
		return printRuntimeError(stderr, "diagnostics", err, tok)
	}
	if err := writePrettyRawJSON(stdout, raw); err != nil {
		return printRuntimeError(stderr, "diagnostics", err, tok)
	}
	return ExitOK
}
