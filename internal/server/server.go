package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/getledge/ledge/internal/alerts"
	"github.com/getledge/ledge/internal/storage/sqlite"
	"github.com/getledge/ledge/internal/update"
	"github.com/go-webauthn/webauthn/webauthn"
)

// OIDCConfig configures operator-chosen OIDC Authorization Code + PKCE identity.
type OIDCConfig struct {
	Issuer                string
	ClientID              string
	ClientSecret          string
	Audience              string
	RedirectURL           string
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSURL               string
	DiscoveryURL          string
	HTTPClient            *http.Client
}

// Config configures a Ledge HTTP server. Remote (non-loopback) origins
// strictly require TLS (directly or via a trusted loopback TLS reverse proxy)
// and authenticated login (OIDC and/or built-in owner password auth); loopback
// synthetic tokens are forbidden in remote mode.
type Config struct {
	Origin           string
	TLS              bool
	TrustTLSProxy    bool
	OwnerAuth        bool
	MCPAllowTriage   bool
	Version          string
	Commit           string
	BuildTime        string
	UpdateRepo       string
	UpdatePinnedMode string
	UpdateCachePath  string
	UpdateStatusPath string
	UpdateTrigger    string
	UpdateCheckFunc  func(context.Context) error
	UpdateApplyFunc  func(context.Context) error
	ReadToken        string
	WriteToken       string
	OIDC             *OIDCConfig
	Alerts           *alerts.Engine
	RateLimitPerSec  float64
	RateBurst        int
}

type diagCounters struct {
	ingestAccepted          atomic.Int64
	ingestRejected          atomic.Int64
	ingestDeduped           atomic.Int64
	ingestRateLimited       atomic.Int64
	storagePressureRejected atomic.Int64
	authDenied              atomic.Int64
}

type Server struct {
	store             *sqlite.Store
	alerts            *alerts.Engine
	hasLocal          bool
	hasOwnerAuth      bool
	readHash          [32]byte
	writeHash         [32]byte
	origin            string
	host              string
	isHTTPS           bool
	trustTLSProxy     bool
	mcpAllowTriage    bool
	version           string
	commit            string
	buildTime         string
	updateRepo        string
	updatePinnedMode  string
	updateCachePath   string
	updateStatusPath  string
	updateTrigger     string
	updateCheck       func(context.Context) error
	updateApply       func(context.Context) error
	updateCacheMu     sync.Mutex
	updateCacheEnt    updateCacheEntry
	updateCacheValid  bool
	oidc              *oidcClient
	wa                *webauthn.WebAuthn
	limiter           *rateLimiter
	authLimiter       *rateLimiter
	ownerLoginLimiter *rateLimiter
	apiLimiter        *rateLimiter
	semIngest         chan struct{}
	semUI             chan struct{}
	semPublic         chan struct{}
	diag              diagCounters
	diagMu            sync.Mutex
	wsDiags           map[string]*diagCounters
	diagOverflow      diagCounters
	mu                sync.Mutex
	live              liveHub
}

const maxDiagWorkspaces = 1024

func (s *Server) wsDiag(workspaceID string) *diagCounters {
	if workspaceID == "" {
		return &s.diag
	}
	s.diagMu.Lock()
	defer s.diagMu.Unlock()
	if s.wsDiags == nil {
		s.wsDiags = make(map[string]*diagCounters)
	}
	if d, ok := s.wsDiags[workspaceID]; ok {
		return d
	}
	if len(s.wsDiags) >= maxDiagWorkspaces {
		return &s.diagOverflow
	}
	d := &diagCounters{}
	s.wsDiags[workspaceID] = d
	return d
}

// New constructs a loopback synthetic-mode Server, preserving Slice 02–07 usage.
func New(store *sqlite.Store, readToken, writeToken, origin string) (*Server, error) {
	return NewWithConfig(store, Config{
		Origin:     origin,
		ReadToken:  readToken,
		WriteToken: writeToken,
	})
}

// NewWithConfig constructs a Server and enforces the remote TLS + OIDC guard.
func NewWithConfig(store *sqlite.Store, cfg Config) (*Server, error) {
	if store == nil {
		return nil, errors.New("store required")
	}
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Host == "" {
		return nil, errors.New("invalid origin")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return nil, errors.New("origin must be bare scheme://host[:port]")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("origin scheme must be http or https")
	}
	isHTTPS := u.Scheme == "https"

	host := u.Hostname()
	port := u.Port()
	ip := net.ParseIP(host)
	isLoopback := ip != nil && ip.IsLoopback()

	if cfg.TrustTLSProxy {
		if cfg.TLS {
			return nil, errors.New("TrustTLSProxy cannot be combined with direct TLS")
		}
		if !isHTTPS {
			return nil, errors.New("TrustTLSProxy requires https origin")
		}
		if cfg.OIDC == nil && !cfg.OwnerAuth {
			return nil, errors.New("TrustTLSProxy requires OIDC or OwnerAuth")
		}
		if cfg.ReadToken != "" || cfg.WriteToken != "" {
			return nil, errors.New("synthetic loopback tokens forbidden with TrustTLSProxy")
		}
	}
	hasTLS := cfg.TLS || cfg.TrustTLSProxy

	if !isLoopback {
		if !isHTTPS || !hasTLS {
			return nil, errors.New("remote mode requires https origin and TLS")
		}
		if cfg.OIDC == nil && !cfg.OwnerAuth {
			return nil, errors.New("remote mode requires OIDC or OwnerAuth")
		}
		if cfg.ReadToken != "" || cfg.WriteToken != "" {
			return nil, errors.New("synthetic loopback tokens forbidden in remote mode")
		}
	} else {
		if !isHTTPS {
			if port == "" {
				return nil, errors.New("origin must include port")
			}
		} else if !hasTLS {
			return nil, errors.New("https origin requires TLS")
		}
	}

	var srv Server
	srv.store = store
	srv.alerts = cfg.Alerts
	srv.origin = u.String()
	srv.host = u.Host
	srv.isHTTPS = isHTTPS
	srv.trustTLSProxy = cfg.TrustTLSProxy
	srv.hasOwnerAuth = cfg.OwnerAuth
	srv.mcpAllowTriage = cfg.MCPAllowTriage
	srv.version = cfg.Version
	srv.commit = cfg.Commit
	srv.buildTime = cfg.BuildTime
	srv.updateRepo = strings.TrimSpace(cfg.UpdateRepo)
	if srv.updateRepo == "" {
		srv.updateRepo = update.DefaultRepoSlug
	}
	srv.updatePinnedMode = strings.TrimSpace(cfg.UpdatePinnedMode)
	srv.updateCachePath = strings.TrimSpace(cfg.UpdateCachePath)
	srv.updateStatusPath = strings.TrimSpace(cfg.UpdateStatusPath)
	srv.updateTrigger = strings.TrimSpace(cfg.UpdateTrigger)
	srv.updateCheck = cfg.UpdateCheckFunc
	srv.updateApply = cfg.UpdateApplyFunc

	rate := cfg.RateLimitPerSec
	if rate <= 0 {
		rate = defaultRatePerSec
	}
	burst := cfg.RateBurst
	if burst <= 0 {
		burst = defaultRateBurst
	}
	srv.limiter = newRateLimiter(rate, burst)
	srv.authLimiter = newRateLimiter(defaultAuthRatePerSec, defaultAuthRateBurst)
	srv.ownerLoginLimiter = newRateLimiter(0.2, 5)
	srv.apiLimiter = newRateLimiter(defaultAPIRatePerSec, defaultAPIRateBurst)
	srv.semIngest = make(chan struct{}, maxConcurrentIngest)
	srv.semUI = make(chan struct{}, maxConcurrentUI)
	srv.semPublic = make(chan struct{}, maxConcurrentPublic)
	srv.wsDiags = make(map[string]*diagCounters)

	if cfg.OwnerAuth {
		wa, err := deriveWebAuthn(srv.origin)
		if err != nil {
			return nil, err
		}
		srv.wa = wa
	}

	if cfg.OIDC != nil {
		oc, err := newOIDCClient(*cfg.OIDC, srv.origin)
		if err != nil {
			return nil, err
		}
		oc.now = store.AuthNow
		srv.oidc = oc
	}

	if cfg.ReadToken != "" || cfg.WriteToken != "" {
		if isHTTPS {
			return nil, errors.New("synthetic tokens not allowed with https")
		}
		if len(cfg.ReadToken) < 32 || len(cfg.WriteToken) < 32 {
			return nil, errors.New("invalid token length")
		}
		if cfg.ReadToken == cfg.WriteToken {
			return nil, errors.New("tokens must differ")
		}
		srv.hasLocal = true
		srv.readHash = sha256.Sum256([]byte(cfg.ReadToken))
		srv.writeHash = sha256.Sum256([]byte(cfg.WriteToken))
	} else if srv.oidc == nil && !srv.hasOwnerAuth {
		return nil, errors.New("authentication required: configure OwnerAuth, OIDC, or loopback tokens")
	}

	return &srv, nil
}

// Close gracefully stops any attached background alert engine.
func (s *Server) Close() {
	if s.alerts != nil {
		s.alerts.Close()
	}
}

func (s *Server) allowLoopbackWebhooks() bool {
	if s.alerts != nil {
		return s.alerts.AllowLoopbackHTTP()
	}
	return s.hasLocal
}
