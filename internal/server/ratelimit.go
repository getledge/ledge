package server

import (
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultRatePerSec     = 50.0
	defaultRateBurst      = 100
	defaultAuthRatePerSec = 10.0
	defaultAuthRateBurst  = 20
	maxRateBuckets        = 1024
)

type tokenBucket struct {
	tokens float64
	last   time.Time
}

// rateLimiter enforces bounded token buckets (evicting the oldest bucket once
// maxRateBuckets is reached) for both authenticated ingest sources and per-IP
// auth endpoints.
type rateLimiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*tokenBucket
}

func clientIPKey(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil && host != "" {
		return host
	}
	if remoteAddr != "" {
		return remoteAddr
	}
	return "unknown"
}

// clientIPKeyForRequest returns the rate-limit client IP key. When the server
// runs behind a trusted loopback TLS reverse proxy (TrustTLSProxy=true) and the
// direct peer is loopback, a valid X-Real-IP header set by the proxy is used.
func (s *Server) clientIPKeyForRequest(r *http.Request) string {
	peer := clientIPKey(r.RemoteAddr)
	if s.trustTLSProxy {
		if peerIP := net.ParseIP(peer); peerIP != nil && peerIP.IsLoopback() {
			if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
				if ip := net.ParseIP(xri); ip != nil {
					return ip.String()
				}
			}
		}
	}
	return peer
}

func newRateLimiter(ratePerSec float64, burst int) *rateLimiter {
	return &rateLimiter{
		rate:    ratePerSec,
		burst:   float64(burst),
		buckets: make(map[string]*tokenBucket),
	}
}

func (l *rateLimiter) allow(key string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= maxRateBuckets {
			l.evictOldestLocked()
		}
		b = &tokenBucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	} else {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
			b.last = now
		}
	}
	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}
	need := 1.0 - b.tokens
	waitSec := int(math.Ceil(need / l.rate))
	if waitSec < 1 {
		waitSec = 1
	}
	return false, waitSec
}

func (l *rateLimiter) evictOldestLocked() {
	var oldestKey string
	var oldest time.Time
	for k, b := range l.buckets {
		if oldestKey == "" || b.last.Before(oldest) {
			oldestKey = k
			oldest = b.last
		}
	}
	if oldestKey != "" {
		delete(l.buckets, oldestKey)
	}
}
