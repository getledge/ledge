package emitter

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SDKVersion identifies this in-repository slog SDK revision in evidence and docs.
const SDKVersion = "0.3.0-dev"

// Wire routes the SDK can target. The endpoint path selects the envelope.
const (
	SkeletonPath = "/api/experimental/skeleton/batches" // Slice 02 skeleton: version 0, one event per batch
	NativePath   = "/api/v1/batches"                    // NATIVE-V1 envelope: version 1, <=200 events per batch
)

// Provisional limits from docs/PLAN.md and issue #4. They are acceptance targets, not measurements.
const (
	DefaultQueueEvents   = 2048
	DefaultQueueBytes    = 8 << 20
	MaxEventBytes        = 32 << 10
	MaxNesting           = 8
	MaxAttributes        = 128
	MaxBatchEvents       = 200
	MaxBatchBytes        = 256 << 10
	BatchInterval        = 250 * time.Millisecond
	MaxInFlight          = 2
	RequestTimeout       = 5 * time.Second
	RetryBudget          = 60 * time.Second
	MinBackoff           = 250 * time.Millisecond
	MaxBackoff           = 5 * time.Second
	maxReceiptBytes      = 4096
	maxRetryAfterSeconds = 3600
)

// Config configures a Handler. Endpoint and Token are required; everything
// else defaults to the provisional limits above. Values must come from operator
// configuration outside version control.
type Config struct {
	// Endpoint is either a loopback http URL with an explicit port and
	// SkeletonPath or NativePath (e.g. http://127.0.0.1:<PORT>/api/v1/batches),
	// or an https URL with a valid non-empty host (DNS hostname or IP literal,
	// optional port defaulting to 443) and NativePath
	// (e.g. https://<PUBLIC_HOST>/api/v1/batches).
	Endpoint string
	// Token is the write-only source token sent as a Bearer credential. It is
	// also scrubbed from every message and string attribute.
	Token string
	// Secrets are additional literal values scrubbed before enqueue.
	Secrets []string
	// Level is the minimum enabled level; nil means slog.LevelInfo.
	Level slog.Leveler
	// TLSConfig, if set, customizes TLS for https endpoints (for example, a
	// private CA pool). It is cloned before use and always enforces
	// MinVersion >= tls.VersionTLS12.
	TLSConfig *tls.Config
	// OnDiagnostic, if set, receives payload-free loss/rejection notices. It is
	// never invoked recursively; calls that would nest are only counted.
	// It must not block.
	OnDiagnostic func(Diagnostic)

	// QueueEvents and QueueBytes may only lower the defaults (tests, small hosts).
	QueueEvents int
	QueueBytes  int
}

// Diagnostic is a payload-free notice. It never contains messages, attribute
// values, tokens or response bodies.
type Diagnostic struct {
	Reason   DropReason
	Severity string // TRACE..FATAL, or "" for batch-level notices
	Events   int
	Status   int // HTTP status for rejected batches, 0 otherwise
}

// New keeps the Slice 02 constructor shape.
func New(endpoint, token string, secrets []string) (*Handler, error) {
	return NewWithConfig(Config{Endpoint: endpoint, Token: token, Secrets: secrets})
}

// NewWithConfig validates cfg and starts the background sender.
func NewWithConfig(cfg Config) (*Handler, error) {
	return newHandler(cfg, realClock{}, defaultTuning)
}

// tuning holds the timing limits; tests shorten them, production uses the defaults.
type tuning struct {
	batchInterval time.Duration
	reqTimeout    time.Duration
	retryBudget   time.Duration
}

var defaultTuning = tuning{batchInterval: BatchInterval, reqTimeout: RequestTimeout, retryBudget: RetryBudget}

func newHandler(cfg Config, clk clock, tune tuning) (*Handler, error) {
	if cfg.Token == "" {
		return nil, errors.New("token required")
	}
	if len(cfg.Secrets) > 32 {
		return nil, errors.New("too many secrets")
	}
	for _, s := range cfg.Secrets {
		if len(s) > 8192 {
			return nil, errors.New("secret too long")
		}
	}
	native, err := validateEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	qe, qb := DefaultQueueEvents, DefaultQueueBytes
	if cfg.QueueEvents < 0 || cfg.QueueBytes < 0 || cfg.QueueEvents > qe || cfg.QueueBytes > qb {
		return nil, errors.New("queue limits may only be lowered")
	}
	if cfg.QueueEvents > 0 {
		qe = cfg.QueueEvents
	}
	if cfg.QueueBytes > 0 {
		qb = cfg.QueueBytes
	}
	var level slog.Leveler = slog.LevelInfo
	if cfg.Level != nil {
		level = cfg.Level
	}

	secrets := make([]string, 0, len(cfg.Secrets)+1)
	secrets = append(secrets, cfg.Token)
	for _, s := range cfg.Secrets {
		if s != "" {
			secrets = append(secrets, s)
		}
	}

	batchEvents := MaxBatchEvents
	if !native {
		batchEvents = 1
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.TLSConfig != nil {
		if cfg.TLSConfig.MaxVersion != 0 && cfg.TLSConfig.MaxVersion < tls.VersionTLS12 {
			return nil, errors.New("tls max version below TLS 1.2")
		}
		tlsCfg = cfg.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &state{
		client: &http.Client{
			Transport: &http.Transport{
				Proxy:               nil,
				MaxIdleConnsPerHost: MaxInFlight,
				TLSClientConfig:     tlsCfg,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		endpoint:    cfg.Endpoint,
		token:       cfg.Token,
		native:      native,
		secrets:     secrets,
		level:       level,
		onDiag:      cfg.OnDiagnostic,
		queueEvents: qe,
		queueBytes:  qb,
		batchEvents: batchEvents,
		clk:         clk,
		tune:        tune,
		life:        ctx,
		cancel:      cancel,
		wake:        make(chan struct{}, 1),
		done:        make(chan struct{}),
		changed:     make(chan struct{}),
		nextSeq:     1,
		inflight:    map[*batch]struct{}{},
	}
	s.wg.Add(1)
	go s.dispatch()
	go func() {
		s.wg.Wait()
		close(s.done)
	}()
	return &Handler{state: s}, nil
}

func validateEndpoint(endpoint string) (native bool, err error) {
	if strings.Contains(endpoint, "#") {
		return false, errors.New("invalid endpoint")
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return false, errors.New("invalid endpoint")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return false, errors.New("invalid endpoint")
	}
	if strings.HasSuffix(u.Host, ":") {
		return false, errors.New("invalid endpoint")
	}
	host := u.Hostname()
	if host == "" {
		return false, errors.New("missing host")
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return false, errors.New("invalid port")
		}
	}
	switch u.Scheme {
	case "http":
		switch u.Path {
		case SkeletonPath:
		case NativePath:
			native = true
		default:
			return false, errors.New("invalid endpoint")
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return false, errors.New("host must be loopback")
		}
		if port == "" {
			return false, errors.New("explicit port required")
		}
		return native, nil
	case "https":
		if u.Path != NativePath {
			return false, errors.New("invalid endpoint")
		}
		if !isValidHost(host) {
			return false, errors.New("invalid host")
		}
		return true, nil
	default:
		return false, errors.New("invalid endpoint")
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
	hasLetter := false
	for i := 0; i < len(last); i++ {
		if (last[i] >= 'a' && last[i] <= 'z') || (last[i] >= 'A' && last[i] <= 'Z') {
			hasLetter = true
			break
		}
	}
	return hasLetter
}

func isAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}
