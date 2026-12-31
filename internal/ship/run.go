package ship

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/cli"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

// BuildJournalctlArgs returns the argument list passed to journalctl.
// When cursor is non-empty, it resumes strictly after that cursor.
// Otherwise when since is non-empty, it starts from --since.
// Otherwise it starts live from the end (--lines 0).
func BuildJournalctlArgs(unit, cursor, since string) []string {
	args := []string{"--unit", unit, "--output", "json", "--follow"}
	switch {
	case cursor != "":
		args = append(args, "--after-cursor", cursor)
	case since != "":
		args = append(args, "--since", since)
	default:
		args = append(args, "--lines", "0")
	}
	return args
}

// Run executes the `ledge ship` subcommand and returns a deterministic exit code:
//   - 0 (cli.ExitOK): clean completion or clean signal shutdown
//   - 1 (cli.ExitError): runtime, HTTP, auth (401/403), or journalctl error
//   - 2 (cli.ExitUsage): invalid flags, URL, unit name, or token file
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithJournalctl(ctx, args, stdin, stdout, stderr, "journalctl")
}

func runWithJournalctl(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, journalctlBin string) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if stdin == nil {
		stdin = strings.NewReader("")
	}

	fs := flag.NewFlagSet("ship", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		rawURL        string
		tokenFile     string
		caCert        string
		unit          string
		useStdin      bool
		cursorFile    string
		since         string
		minLevelRaw   string
		flushInterval time.Duration
		timeout       time.Duration
		retryBudget   time.Duration
		statsInterval time.Duration
		extraSecrets  stringSliceFlag
	)

	fs.StringVar(&rawURL, "url", "", "Ledge ingest URL or base URL (or LEDGE_INGEST_URL / LEDGE_URL)")
	fs.StringVar(&tokenFile, "token-file", "", "0600 file containing write-only source token (or LEDGE_INGEST_TOKEN_FILE / LEDGE_INGEST_TOKEN)")
	fs.StringVar(&caCert, "ca-cert", "", "optional PEM CA bundle path for HTTPS")
	fs.StringVar(&unit, "unit", "", "systemd unit name to tail via journalctl (mutually exclusive with --stdin)")
	fs.BoolVar(&useStdin, "stdin", false, "read newline-delimited logs from stdin until EOF (mutually exclusive with --unit)")
	fs.StringVar(&cursorFile, "cursor-file", "", "optional path to atomically persist last acknowledged journald __CURSOR")
	fs.StringVar(&since, "since", "", "optional initial journalctl --since value when --cursor-file does not exist yet")
	fs.StringVar(&minLevelRaw, "min-level", "", "minimum severity to ship: trace|debug|info|warn|error|fatal (default info, or LEDGE_LEVEL)")
	fs.DurationVar(&flushInterval, "flush-interval", DefaultFlushInterval, "batch flush interval (50ms..30s)")
	fs.DurationVar(&timeout, "timeout", DefaultRequestTimeout, "per-request HTTP timeout (1ms..60s)")
	fs.DurationVar(&retryBudget, "retry-budget", DefaultRetryBudget, "per-batch retry budget (up to 10m)")
	fs.DurationVar(&statsInterval, "stats-interval", 0, "optional interval for payload-free counter summaries to stderr (0 = disabled)")
	fs.Var(&extraSecrets, "extra-secret", "additional literal secret to scrub as [REDACTED] (repeatable)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printShipUsage(stderr)
			return cli.ExitOK
		}
		msg := err.Error()
		if strings.Contains(msg, "-token") && !strings.Contains(msg, "-token-file") {
			fmt.Fprintf(stderr, "ledge ship: %s (plaintext --token flag is disabled; use --token-file, %s, or %s)\n", msg, envIngestTokenFile, envIngestToken)
			return cli.ExitUsage
		}
		fmt.Fprintf(stderr, "ledge ship: %s\n", msg)
		return cli.ExitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ledge ship: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return cli.ExitUsage
	}

	if useStdin && unit != "" {
		fmt.Fprintln(stderr, "ledge ship: --unit and --stdin are mutually exclusive")
		return cli.ExitUsage
	}
	if !useStdin && unit == "" {
		fmt.Fprintln(stderr, "ledge ship: either --unit <name> or --stdin is required")
		return cli.ExitUsage
	}
	if useStdin && cursorFile != "" {
		fmt.Fprintln(stderr, "ledge ship: --cursor-file cannot be combined with --stdin")
		return cli.ExitUsage
	}
	if useStdin && since != "" {
		fmt.Fprintln(stderr, "ledge ship: --since cannot be combined with --stdin")
		return cli.ExitUsage
	}
	if unit != "" {
		if err := ValidateUnitName(unit); err != nil {
			fmt.Fprintf(stderr, "ledge ship: %s\n", err)
			return cli.ExitUsage
		}
		if err := ValidateSince(since); err != nil {
			fmt.Fprintf(stderr, "ledge ship: %s\n", err)
			return cli.ExitUsage
		}
	}
	if statsInterval < 0 {
		fmt.Fprintln(stderr, "ledge ship: --stats-interval must be >= 0")
		return cli.ExitUsage
	}

	if rawURL == "" {
		rawURL = os.Getenv(envIngestURL)
	}
	if rawURL == "" {
		rawURL = os.Getenv(envFallbackURL)
	}
	endpoint, err := ValidateIngestURL(rawURL)
	if err != nil {
		fmt.Fprintf(stderr, "ledge ship: %s\n", err)
		return cli.ExitUsage
	}

	if minLevelRaw == "" {
		minLevelRaw = os.Getenv(envLevel)
	}
	minSev, err := ParseMinLevel(minLevelRaw)
	if err != nil {
		fmt.Fprintf(stderr, "ledge ship: %s\n", err)
		return cli.ExitUsage
	}

	tok, err := LoadIngestToken(tokenFile)
	if err != nil {
		fmt.Fprintf(stderr, "ledge ship: %s\n", err)
		return cli.ExitUsage
	}

	sh, err := New(Config{
		Endpoint:       endpoint,
		Token:          tok,
		ExtraSecrets:   extraSecrets,
		CACertPath:     caCert,
		CursorFile:     cursorFile,
		MinSeverity:    minSev,
		FlushInterval:  flushInterval,
		RequestTimeout: timeout,
		RetryBudget:    retryBudget,
		OnCursorError: func(cerr error) {
			fmt.Fprintf(stderr, "ledge ship: cursor persist error: %s\n", redactToken(cerr.Error(), tok))
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "ledge ship: %s\n", redactToken(err.Error(), tok))
		return cli.ExitUsage
	}

	var stopStats func()
	if statsInterval > 0 {
		stopStats = startStatsReporter(sh, statsInterval, stderr)
		defer stopStats()
	}

	var runErr error
	if useStdin {
		runErr = sh.StreamStdin(ctx, stdin)
	} else {
		runErr = sh.StreamJournald(ctx, journalctlBin, unit, since)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), sh.shutdownTimeout)
	closeErr := sh.Close(shutdownCtx)
	cancel()

	if stopStats != nil {
		stopStats()
	}

	st := sh.Stats()
	if st.Unauthorized {
		fmt.Fprintln(stderr, "ledge ship: stopped due to unauthorized response (HTTP 401/403)")
		return cli.ExitError
	}
	if runErr != nil {
		fmt.Fprintf(stderr, "ledge ship: %s\n", redactToken(runErr.Error(), tok))
		return cli.ExitError
	}
	if closeErr != nil {
		fmt.Fprintf(stderr, "ledge ship: shutdown drain incomplete: %s\n", redactToken(closeErr.Error(), tok))
		return cli.ExitError
	}
	if useStdin && (st.RejectedBatches > 0 || st.Dropped[ReasonShutdown.String()] > 0) {
		fmt.Fprintf(stderr, "ledge ship: delivery incomplete (acked=%d rejected_batches=%d)\n", st.AckedEvents, st.RejectedBatches)
		return cli.ExitError
	}
	return cli.ExitOK
}

// StreamStdin reads newline-delimited log lines from r until EOF, ctx cancellation,
// or HTTP 401/403 stop. Oversized lines (> 256 KiB) are drained and dropped cleanly.
func (s *Shipper) StreamStdin(ctx context.Context, r io.Reader) error {
	br := bufio.NewReaderSize(r, 64*1024)
	opts := s.ParseOptions()

	for {
		if ctx.Err() != nil || s.Unauthorized() {
			return nil
		}
		line, truncated, err := readBoundedLine(br, MaxLineBytes)
		if len(line) > 0 || truncated {
			s.RecordLineRead()
			if truncated {
				s.RecordDrop(ReasonEventTooLarge)
			} else {
				ev, status, reason := ParsePayload(string(line), JournaldMeta{}, opts)
				switch status {
				case ParseOK:
					if _, ok := s.EnqueueWait(ctx, ev); !ok {
						if s.Unauthorized() || ctx.Err() != nil {
							return nil
						}
					}
				case ParseFiltered:
					s.RecordFiltered()
				case ParseDropped:
					s.RecordDrop(reason)
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read stdin: %w", err)
		}
	}
}

// StreamJournaldReader consumes newline-delimited `journalctl --output json`
// records from r until EOF, ctx cancellation, or HTTP 401/403 stop.
func (s *Shipper) StreamJournaldReader(ctx context.Context, r io.Reader) error {
	br := bufio.NewReaderSize(r, 64*1024)
	opts := s.ParseOptions()

	for {
		if ctx.Err() != nil || s.Unauthorized() {
			return nil
		}
		line, truncated, err := readBoundedLine(br, MaxLineBytes)
		if len(line) > 0 || truncated {
			s.RecordLineRead()
			if truncated {
				s.RecordDrop(ReasonEventTooLarge)
			} else {
				payload, meta, ok, parseErr := ParseJournaldEntry(line)
				if parseErr != nil {
					s.RecordDrop(ReasonParseError)
				} else if ok {
					ev, status, reason := ParsePayload(payload, meta, opts)
					switch status {
					case ParseOK:
						if _, enqueued := s.EnqueueWait(ctx, ev); !enqueued {
							if s.Unauthorized() || ctx.Err() != nil {
								return nil
							}
						}
					case ParseFiltered:
						s.RecordFiltered()
					case ParseDropped:
						s.RecordDrop(reason)
					}
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read journald stream: %w", err)
		}
	}
}

// StreamJournald spawns journalctl for unit, resuming after any persisted
// cursor in Config.CursorFile, and streams records until ctx cancellation or
// HTTP 401/403 stop.
func (s *Shipper) StreamJournald(ctx context.Context, journalctlBin, unit, since string) error {
	if journalctlBin == "" {
		journalctlBin = "journalctl"
	}
	cursor, err := ReadCursor(s.cursorFile)
	if err != nil {
		return err
	}

	args := BuildJournalctlArgs(unit, cursor, since)
	cmdCtx, cancelCmd := context.WithCancel(ctx)
	defer cancelCmd()

	cmd := exec.CommandContext(cmdCtx, journalctlBin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("journalctl stdout pipe: %w", err)
	}
	var errBuf boundedWriter
	errBuf.limit = 4096
	cmd.Stderr = &errBuf

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", journalctlBin, err)
	}

	// Cancel journalctl promptly if the shipper hits 401/403 while blocked on Read.
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		for {
			s.mu.Lock()
			if s.authStop || s.closed {
				s.mu.Unlock()
				cancelCmd()
				return
			}
			ch := s.changed
			s.mu.Unlock()
			select {
			case <-ch:
			case <-cmdCtx.Done():
				return
			}
		}
	}()

	readErr := s.StreamJournaldReader(cmdCtx, stdout)
	if readErr != nil {
		cancelCmd()
	}
	waitErr := cmd.Wait()
	cancelCmd()
	<-watchDone

	if s.Unauthorized() || ctx.Err() != nil {
		return nil
	}
	if readErr != nil {
		return readErr
	}
	if waitErr != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg != "" {
			return fmt.Errorf("journalctl exited: %w: %s", waitErr, msg)
		}
		return fmt.Errorf("journalctl exited: %w", waitErr)
	}
	return nil
}

// readBoundedLine reads one newline-delimited line up to maxBytes.
// If the line exceeds maxBytes, the remainder up to '\n' is discarded without
// allocating unbounded memory and truncated is returned as true.
func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	truncated := false
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			if !truncated {
				if len(buf)+len(frag) <= maxBytes {
					buf = append(buf, frag...)
				} else {
					rem := maxBytes - len(buf)
					if rem > 0 {
						buf = append(buf, frag[:rem]...)
					}
					truncated = true
				}
			}
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(buf) == 0 && !truncated {
				return nil, false, io.EOF
			}
			break
		}
		return nil, truncated, err
	}
	buf = bytesTrimEOL(buf)
	return buf, truncated, nil
}

func bytesTrimEOL(b []byte) []byte {
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
	}
	if n := len(b); n > 0 && b[n-1] == '\r' {
		b = b[:n-1]
	}
	return b
}

type boundedWriter struct {
	limit int
	buf   []byte
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	rem := w.limit - len(w.buf)
	if rem > 0 {
		if len(p) > rem {
			w.buf = append(w.buf, p[:rem]...)
		} else {
			w.buf = append(w.buf, p...)
		}
	}
	return len(p), nil
}

func (w *boundedWriter) String() string {
	return string(w.buf)
}

func startStatsReporter(sh *Shipper, interval time.Duration, w io.Writer) func() {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				writeStatsLine(w, sh.Stats())
			case <-done:
				return
			}
		}
	}()
	stopped := false
	return func() {
		if !stopped {
			stopped = true
			close(done)
			<-finished
		}
	}
}

func writeStatsLine(w io.Writer, st Stats) {
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	fmt.Fprintf(w, "ledge ship stats: %s\n", b)
}

func redactToken(s, tok string) string {
	if tok == "" || s == "" {
		return s
	}
	return strings.ReplaceAll(s, tok, "[REDACTED]")
}

func printShipUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: ledge ship [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Tail systemd-journald (--unit) or newline-delimited logs (--stdin) and ship")
	fmt.Fprintln(w, "NATIVE-V1 batches to POST /api/v1/batches with pre-transmission redaction.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --url <URL>                Ledge ingest URL or base URL (or LEDGE_INGEST_URL / LEDGE_URL)")
	fmt.Fprintln(w, "  --token-file <PATH>        0600 file containing write token (or LEDGE_INGEST_TOKEN_FILE / LEDGE_INGEST_TOKEN)")
	fmt.Fprintln(w, "  --ca-cert <PATH>           Optional PEM CA bundle path for HTTPS")
	fmt.Fprintln(w, "  --unit <NAME>              systemd unit name to tail via journalctl (mutually exclusive with --stdin)")
	fmt.Fprintln(w, "  --stdin                    Read newline-delimited logs from stdin until EOF (mutually exclusive with --unit)")
	fmt.Fprintln(w, "  --cursor-file <PATH>       Atomically persist last acknowledged journald __CURSOR")
	fmt.Fprintln(w, "  --since <VALUE>            Initial journalctl --since value when --cursor-file does not exist")
	fmt.Fprintln(w, "  --min-level <LEVEL>        Minimum severity: trace|debug|info|warn|error|fatal (default info, or LEDGE_LEVEL)")
	fmt.Fprintln(w, "  --flush-interval <DUR>     Batch flush interval (default 250ms, range 50ms..30s)")
	fmt.Fprintln(w, "  --timeout <DUR>            Per-request HTTP timeout (default 5s, max 60s)")
	fmt.Fprintln(w, "  --retry-budget <DUR>       Per-batch retry budget (default 60s, max 10m)")
	fmt.Fprintln(w, "  --stats-interval <DUR>     Periodic payload-free stats summary to stderr (default 0, disabled)")
	fmt.Fprintln(w, "  --extra-secret <LITERAL>   Additional literal secret to scrub as [REDACTED] (repeatable)")
}
