package ship

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/cli"
)

// Protocol and resource bounds for the NATIVE-V1 log shipper.
const (
	NativePath = "/api/v1/batches"

	DefaultQueueEvents = 2048
	DefaultQueueBytes  = 8 << 20 // 8 MiB

	MaxBatchEvents  = 200
	MaxBatchBytes   = 256 << 10 // 256 KiB
	MaxEventBytes   = 32 << 10  // 32 KiB
	MaxMessageBytes = 16 << 10  // 16 KiB
	MaxStringBytes  = 8 << 10   // 8 KiB
	MaxKeyBytes     = 128
	MaxAttributes   = 128
	MaxNesting      = 8
	MaxArrayLength  = 128
	MaxLineBytes    = 256 << 10 // 256 KiB per input line
	MaxExtraSecrets = 32
	MaxSecretBytes  = 8 << 10 // 8 KiB
	MaxUnitBytes    = 256
	MaxSinceBytes   = 128

	DefaultFlushInterval   = 250 * time.Millisecond
	MinFlushInterval       = 50 * time.Millisecond
	MaxFlushInterval       = 30 * time.Second
	DefaultRequestTimeout  = 5 * time.Second
	MaxRequestTimeout      = 60 * time.Second
	DefaultRetryBudget     = 60 * time.Second
	MaxRetryBudget         = 10 * time.Minute
	MinBackoff             = 250 * time.Millisecond
	MaxBackoff             = 5 * time.Second
	DefaultShutdownTimeout = 5 * time.Second

	MaxInFlightDefault    = 2
	MaxInFlightWithCursor = 1

	maxReceiptBytes      = 4096
	maxRetryAfterSeconds = 3600

	envIngestURL       = "LEDGE_INGEST_URL"
	envFallbackURL     = "LEDGE_URL"
	envIngestTokenFile = "LEDGE_INGEST_TOKEN_FILE"
	envIngestToken     = "LEDGE_INGEST_TOKEN"
	envLevel           = "LEDGE_LEVEL"
)

var unitNameRe = regexp.MustCompile(`^[A-Za-z0-9._@:][A-Za-z0-9._@:-]{0,255}$`)

// Config configures a Shipper instance.
type Config struct {
	// Endpoint is normalized to https://<host>[:port]/api/v1/batches or
	// loopback http://127.0.0.1:<port>/api/v1/batches or http://[::1]:<port>/api/v1/batches.
	Endpoint string
	// Token is the write-only source token sent as Authorization: Bearer.
	Token string
	// ExtraSecrets are additional literal strings scrubbed to [REDACTED].
	ExtraSecrets []string
	// CACertPath is an optional PEM CA bundle path for HTTPS.
	CACertPath string
	// TLSConfig is an optional TLS configuration (mainly for tests);
	// MinVersion >= tls.VersionTLS12 is always enforced.
	TLSConfig *tls.Config
	// CursorFile, if non-empty, atomically persists the last acknowledged
	// journald __CURSOR and limits in-flight requests to 1 for monotonic commits.
	CursorFile string
	// MinSeverity is the minimum NATIVE-V1 severity number to ship (1..24).
	MinSeverity int

	FlushInterval   time.Duration
	RequestTimeout  time.Duration
	RetryBudget     time.Duration
	ShutdownTimeout time.Duration
	QueueEvents     int
	QueueBytes      int

	// OnCursorError is called (without lock held) if persisting the cursor fails.
	OnCursorError func(error)

	// Injectable clock for deterministic tests; defaults to realClock.
	clk clock
}

// ValidateIngestURL validates raw and normalizes it to the NATIVE-V1 batch endpoint URL.
//
// Security policy:
//   - https:// is accepted for any valid hostname or IP literal, with path "", "/", or "/api/v1/batches".
//   - http:// is accepted ONLY for loopback IP literals (127.0.0.1 or [::1]) with an explicit port,
//     with path "", "/", or "/api/v1/batches".
//   - Userinfo, query strings, fragments, opaque URLs, and other paths are rejected.
func ValidateIngestURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("endpoint URL required: pass --url or set %s (or %s)", envIngestURL, envFallbackURL)
	}
	if strings.Contains(raw, "#") {
		return "", errors.New("endpoint URL must not contain a fragment")
	}
	if strings.Contains(raw, "?") {
		return "", errors.New("endpoint URL must not contain a query string")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid endpoint URL: %w", err)
	}
	if u.User != nil {
		return "", errors.New("endpoint URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return "", errors.New("endpoint URL must not contain query, fragment, or escaped path")
	}
	switch u.Path {
	case "", "/", NativePath:
	default:
		return "", fmt.Errorf("endpoint URL path %q not allowed: use base URL or %s", u.Path, NativePath)
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", errors.New("endpoint URL has empty port")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("endpoint URL missing host")
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
			return "", errors.New("endpoint URL has invalid port")
		}
	}

	switch u.Scheme {
	case "http":
		if host != "127.0.0.1" && host != "::1" {
			return "", errors.New("http:// endpoint is only allowed for loopback IP literals (127.0.0.1 or [::1])")
		}
		if port == "" {
			return "", errors.New("http:// loopback endpoint requires an explicit port")
		}
		return u.Scheme + "://" + u.Host + NativePath, nil
	case "https":
		if !isValidHost(host) {
			return "", errors.New("endpoint URL has invalid host")
		}
		return u.Scheme + "://" + u.Host + NativePath, nil
	default:
		return "", errors.New("endpoint URL scheme must be https or loopback http")
	}
}

func isValidHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	return isValidHostname(host)
}

func isValidHostname(host string) bool {
	h := strings.TrimSuffix(host, ".")
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if !isAlphaNum(label[0]) || !isAlphaNum(label[len(label)-1]) {
			return false
		}
		for i := 1; i < len(label)-1; i++ {
			c := label[i]
			if !isAlphaNum(c) && c != '-' {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	for i := 0; i < len(last); i++ {
		if (last[i] >= 'a' && last[i] <= 'z') || (last[i] >= 'A' && last[i] <= 'Z') {
			return true
		}
	}
	return false
}

func isAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// LoadIngestToken loads the write-only source token from tokenFile,
// LEDGE_INGEST_TOKEN_FILE, or LEDGE_INGEST_TOKEN (in that precedence order).
func LoadIngestToken(tokenFile string) (string, error) {
	if strings.TrimSpace(tokenFile) != "" {
		return cli.LoadTokenFile(tokenFile)
	}
	if envFile := strings.TrimSpace(os.Getenv(envIngestTokenFile)); envFile != "" {
		return cli.LoadTokenFile(envFile)
	}
	tok := strings.TrimSpace(os.Getenv(envIngestToken))
	if tok == "" {
		return "", fmt.Errorf("ingest token required: pass --token-file or set %s or %s", envIngestTokenFile, envIngestToken)
	}
	if strings.ContainsAny(tok, "\r\n\x00") {
		return "", fmt.Errorf("%s contains invalid control characters", envIngestToken)
	}
	return tok, nil
}

// ValidateUnitName strictly validates a systemd unit name to prevent argument
// injection when invoking journalctl.
func ValidateUnitName(unit string) error {
	if unit == "" {
		return errors.New("--unit must not be empty")
	}
	if len(unit) > MaxUnitBytes {
		return fmt.Errorf("--unit exceeds maximum length of %d bytes", MaxUnitBytes)
	}
	if strings.HasPrefix(unit, "-") {
		return errors.New("--unit must not start with '-'")
	}
	if !unitNameRe.MatchString(unit) {
		return fmt.Errorf("invalid --unit %q: allowed characters are [A-Za-z0-9._@:-]", unit)
	}
	return nil
}

// ValidateSince validates an optional journalctl --since value against
// argument injection and control characters.
func ValidateSince(since string) error {
	if since == "" {
		return nil
	}
	if len(since) > MaxSinceBytes {
		return fmt.Errorf("--since exceeds maximum length of %d bytes", MaxSinceBytes)
	}
	if strings.HasPrefix(since, "-") {
		return errors.New("--since must not start with '-'")
	}
	for i := 0; i < len(since); i++ {
		c := since[i]
		if c < 0x20 || c == 0x7f {
			return errors.New("--since must not contain control characters")
		}
	}
	return nil
}

// ParseMinLevel parses a severity floor (trace|debug|info|warn|error|fatal)
// and returns the corresponding NATIVE-V1 severity number. Empty defaults to INFO (9).
func ParseMinLevel(raw string) (int, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "info":
		return 9, nil
	case "trace":
		return 1, nil
	case "debug":
		return 5, nil
	case "warn", "warning":
		return 13, nil
	case "error":
		return 17, nil
	case "fatal":
		return 21, nil
	default:
		return 0, fmt.Errorf("invalid --min-level %q: expected trace|debug|info|warn|error|fatal", raw)
	}
}

func buildTLSConfig(caCertPath string, base *tls.Config) (*tls.Config, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if base != nil {
		if base.MaxVersion != 0 && base.MaxVersion < tls.VersionTLS12 {
			return nil, errors.New("tls max version below TLS 1.2")
		}
		tlsCfg = base.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}
	if caCertPath != "" {
		pool, err := cli.LoadCACertPool(caCertPath)
		if err != nil {
			return nil, err
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}
