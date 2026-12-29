// Package sdk provides a zero-dependency Go client for shipping structured
// logs and tracked errors to a Ledge server over the NATIVE-V1 batch API.
package sdk

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// NativePath is the Ledge NATIVE-V1 batch ingestion route.
const NativePath = "/api/v1/batches"

// Operational bounds matching Ledge server admission limits.
const (
	DefaultQueueEvents   = 2048
	DefaultQueueBytes    = 8 << 20
	MaxEventBytes        = 32 << 10
	MaxNesting           = 8
	MaxAttributes        = 128
	MaxBatchEvents       = 200
	MaxBatchBytes        = 256 << 10
	DefaultFlushInterval = 250 * time.Millisecond
	MaxInFlight          = 2
	DefaultHTTPTimeout   = 5 * time.Second
	DefaultRetryBudget   = 60 * time.Second
	MinBackoff           = 250 * time.Millisecond
	MaxBackoff           = 5 * time.Second
	maxReceiptBytes      = 4096
	maxRetryAfterSeconds = 3600
	maxTokenFileBytes    = 4096
)

// Config configures a Ledge SDK Client.
type Config struct {
	// Endpoint is either an https URL (for example,
	// https://logs.example.com or https://logs.example.com/api/v1/batches)
	// or a loopback http URL with an explicit port (for local testing).
	Endpoint string

	// Token is the write-only source Bearer token. It is scrubbed from all
	// outgoing messages and string attributes before queueing.
	Token string

	// Service identifies the emitting application under attributes.app.name.
	Service string

	// Environment identifies the deployment environment under attributes.app.env
	// (for example, "prod" or "staging").
	Environment string

	// MinLevel sets the minimum slog.Level forwarded to Ledge. Nil defaults to slog.LevelInfo.
	MinLevel slog.Leveler

	// ExtraSecrets are additional literal strings scrubbed before transmission.
	ExtraSecrets []string

	// TLSConfig customizes TLS for https endpoints. MinVersion is always
	// clamped to at least tls.VersionTLS12.
	TLSConfig *tls.Config

	// OnDiagnostic receives payload-free drop/error notifications. It must not block.
	OnDiagnostic func(Diagnostic)

	// Optional lower overrides for queue and timing limits.
	QueueEvents   int
	QueueBytes    int
	FlushInterval time.Duration
	HTTPTimeout   time.Duration
	RetryBudget   time.Duration
}

// InitFromEnv builds a Client from standard environment variables:
//
//   - LEDGE_INGEST_URL: Ledge base URL or full /api/v1/batches endpoint.
//   - LEDGE_INGEST_TOKEN_FILE: Path to a file containing the source write token (preferred).
//   - LEDGE_INGEST_TOKEN: Source write token (fallback if LEDGE_INGEST_TOKEN_FILE is unset).
//   - LEDGE_ENV: Optional environment label (defaults to "prod").
//   - LEDGE_LEVEL: Optional minimum level ("debug", "info", "warn", "error").
//
// When LEDGE_INGEST_URL and both token variables are empty, InitFromEnv returns
// a disabled no-op Client and a nil error so local development and tests run
// without external dependencies.
//
// If configuration is partially set or invalid, InitFromEnv still returns a
// non-nil no-op Client alongside the error so callers can safely log the error
// and continue serving without nil checks.
func InitFromEnv(service string, extraSecrets ...string) (*Client, error) {
	rawURL := strings.TrimSpace(os.Getenv("LEDGE_INGEST_URL"))
	tokenFile := strings.TrimSpace(os.Getenv("LEDGE_INGEST_TOKEN_FILE"))
	rawToken := strings.TrimSpace(os.Getenv("LEDGE_INGEST_TOKEN"))

	if rawURL == "" && tokenFile == "" && rawToken == "" {
		return noopClient(), nil
	}
	if rawURL == "" {
		return noopClient(), errors.New("ledge sdk: LEDGE_INGEST_URL is required when a token is configured")
	}

	token := rawToken
	if tokenFile != "" {
		t, err := readTokenFile(tokenFile)
		if err != nil {
			return noopClient(), fmt.Errorf("ledge sdk: read LEDGE_INGEST_TOKEN_FILE: %w", err)
		}
		token = t
	}
	if token == "" {
		return noopClient(), errors.New("ledge sdk: LEDGE_INGEST_TOKEN_FILE or LEDGE_INGEST_TOKEN is required when LEDGE_INGEST_URL is set")
	}

	envName := strings.TrimSpace(os.Getenv("LEDGE_ENV"))
	if envName == "" {
		envName = "prod"
	}

	level, err := parseLevel(strings.TrimSpace(os.Getenv("LEDGE_LEVEL")))
	if err != nil {
		return noopClient(), err
	}

	c, err := New(Config{
		Endpoint:     rawURL,
		Token:        token,
		Service:      strings.TrimSpace(service),
		Environment:  envName,
		MinLevel:     level,
		ExtraSecrets: extraSecrets,
	})
	if err != nil {
		return noopClient(), err
	}
	return c, nil
}

func readTokenFile(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("token file must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxTokenFileBytes {
		return "", errors.New("token file too large")
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", errors.New("token file is empty")
	}
	return tok, nil
}

func parseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(s) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("ledge sdk: invalid LEDGE_LEVEL %q", s)
	}
}

func normalizeEndpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "#") {
		return "", errors.New("ledge sdk: invalid endpoint")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("ledge sdk: invalid endpoint")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return "", errors.New("ledge sdk: endpoint must not include query, fragment, or userinfo")
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", errors.New("ledge sdk: invalid endpoint host")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("ledge sdk: missing endpoint host")
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", errors.New("ledge sdk: invalid endpoint port")
		}
	}

	switch u.Path {
	case "", "/":
		u.Path = NativePath
	case NativePath:
	default:
		return "", errors.New("ledge sdk: endpoint path must be empty or " + NativePath)
	}

	switch u.Scheme {
	case "http":
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", errors.New("ledge sdk: http endpoints must use a loopback IP")
		}
		if port == "" {
			return "", errors.New("ledge sdk: http loopback endpoint requires an explicit port")
		}
	case "https":
		if !isValidHost(host) {
			return "", errors.New("ledge sdk: invalid https host")
		}
	default:
		return "", errors.New("ledge sdk: endpoint scheme must be https (or loopback http)")
	}
	return u.String(), nil
}

func isValidHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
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
