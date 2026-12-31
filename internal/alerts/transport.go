package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/getledge/ledge/internal/storage/sqlite"
)

const (
	webhookRequestTimeout = 5 * time.Second
	webhookDialTimeout    = 3 * time.Second
	webhookMaxResponse    = 4096
	webhookMaxRetries     = 2
	defaultRetryBaseDelay = 150 * time.Millisecond
)

var (
	// ErrInvalidWebhookURL is returned when a webhook URL fails syntactic or policy validation.
	ErrInvalidWebhookURL = errors.New("invalid webhook URL")
	// ErrBlockedDestination is returned when a webhook target resolves to a disallowed IP or scheme.
	ErrBlockedDestination = errors.New("blocked webhook destination")
	// ErrRedirectBlocked is returned when a webhook endpoint responds with an HTTP redirect.
	ErrRedirectBlocked = errors.New("webhook redirects are not allowed")
)

var (
	ipv4LoopbackAddr = netip.MustParseAddr("127.0.0.1")
	ipv6LoopbackAddr = netip.MustParseAddr("::1")
)

var extraBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT / RFC 6598
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("64:ff9b::/96"),   // RFC 6052 Well-Known NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"), // RFC 8215 Local-Use NAT64
	netip.MustParsePrefix("100::/64"),       // Discard-only
	netip.MustParsePrefix("2001:db8::/32"),  // Documentation
}

// MaskWebhookURL hides the path, query, and fragment of a webhook URL so
// Slack/Discord bearer path tokens are not exposed to read-only viewers.
func MaskWebhookURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "***"
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return u.Scheme + "://" + u.Host + "/***"
	}
	return u.Scheme + "://" + u.Host
}

// ValidateWebhookURL validates a webhook URL under Ledge's strict SSRF policy.
// By default, only https:// URLs are permitted (no userinfo, no zoned IPv6
// literals, no private/loopback/link-local/NAT64 literal IPs). When
// allowLoopbackHTTP is true (local loopback dev mode / tests),
// http://127.0.0.1:<port> and http://[::1]:<port> are also permitted.
func ValidateWebhookURL(raw string, allowLoopbackHTTP bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > sqlite.MaxAlertWebhookURLBytes || !utf8.ValidString(raw) {
		return nil, ErrInvalidWebhookURL
	}
	if strings.ContainsAny(raw, "\r\n\x00") {
		return nil, ErrInvalidWebhookURL
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, ErrInvalidWebhookURL
	}
	if u.User != nil || u.Host == "" {
		return nil, ErrInvalidWebhookURL
	}
	host := u.Hostname()
	if host == "" {
		return nil, ErrInvalidWebhookURL
	}
	// Reject any zoned IPv6 literal (e.g. [fe80::1%25eth0]).
	if strings.Contains(host, "%") {
		return nil, ErrBlockedDestination
	}

	switch u.Scheme {
	case "https":
		if addr, err := netip.ParseAddr(host); err == nil {
			if isBlockedAddr(addr, allowLoopbackHTTP) {
				return nil, ErrBlockedDestination
			}
		}
		return u, nil
	case "http":
		if !allowLoopbackHTTP {
			return nil, ErrBlockedDestination
		}
		if u.Port() == "" {
			return nil, ErrBlockedDestination
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || addr.Zone() != "" {
			return nil, ErrBlockedDestination
		}
		if addr != ipv4LoopbackAddr && addr != ipv6LoopbackAddr {
			return nil, ErrBlockedDestination
		}
		return u, nil
	default:
		return nil, ErrInvalidWebhookURL
	}
}

func isBlockedIP(ip net.IP, allowLoopbackHTTP bool) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return isBlockedAddr(addr, allowLoopbackHTTP)
}

func isBlockedAddr(addr netip.Addr, allowLoopbackHTTP bool) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() {
		return !allowLoopbackHTTP
	}
	if addr.IsUnspecified() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range extraBlockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ComputeSignature returns the X-Ledge-Signature-256 header value ("sha256=<hex>").
func ComputeSignature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

type ipLookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

type webhookTransport struct {
	allowLoopbackHTTP bool
	retryBaseDelay    time.Duration
	lookupIP          ipLookupFunc
	client            *http.Client
	transport         *http.Transport
}

func newWebhookTransport(allowLoopbackHTTP bool, retryBaseDelay time.Duration, lookup ipLookupFunc) *webhookTransport {
	if retryBaseDelay <= 0 {
		retryBaseDelay = defaultRetryBaseDelay
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	wt := &webhookTransport{
		allowLoopbackHTTP: allowLoopbackHTTP,
		retryBaseDelay:    retryBaseDelay,
		lookupIP:          lookup,
	}
	dialer := &net.Dialer{
		Timeout:   webhookDialTimeout,
		KeepAlive: 15 * time.Second,
	}
	wt.transport = &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return wt.safeDialContext(ctx, dialer, network, addr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: webhookRequestTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	wt.client = &http.Client{
		Transport: wt.transport,
		Timeout:   webhookRequestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return ErrRedirectBlocked
		},
	}
	return wt
}

func (wt *webhookTransport) close() {
	if wt.transport != nil {
		wt.transport.CloseIdleConnections()
	}
}

func (wt *webhookTransport) safeDialContext(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" || strings.Contains(host, "%") {
		return nil, ErrBlockedDestination
	}

	// Literal IP path: validate directly without DNS lookup.
	if parsed, err := netip.ParseAddr(host); err == nil {
		if isBlockedAddr(parsed, wt.allowLoopbackHTTP) {
			return nil, ErrBlockedDestination
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(parsed.Unmap().String(), port))
	}

	// Hostname path: resolve once, validate EVERY returned IP to prevent DNS
	// rebinding or dual-record bypasses, then dial the validated literal IP.
	ips, err := wt.lookupIP(ctx, host)
	if err != nil || len(ips) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, ErrBlockedDestination
	}
	validated := make([]netip.Addr, 0, len(ips))
	for _, ipAddr := range ips {
		if ipAddr.Zone != "" {
			return nil, ErrBlockedDestination
		}
		parsed, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok || isBlockedAddr(parsed, wt.allowLoopbackHTTP) {
			return nil, ErrBlockedDestination
		}
		validated = append(validated, parsed.Unmap())
	}

	var lastErr error
	for _, targetAddr := range validated {
		target := net.JoinHostPort(targetAddr.String(), port)
		conn, dialErr := dialer.DialContext(ctx, network, target)
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrBlockedDestination
}

type sendResult struct {
	HTTPStatus   int
	ErrorSummary string
	OK           bool
}

func (wt *webhookTransport) send(ctx context.Context, targetURL, eventKind, deliveryID, signingSecret string, body []byte) sendResult {
	return wt.sendWithOptions(ctx, targetURL, eventKind, deliveryID, signingSecret, body, webhookMaxRetries, webhookRequestTimeout)
}

func (wt *webhookTransport) sendWithOptions(ctx context.Context, targetURL, eventKind, deliveryID, signingSecret string, body []byte, maxRetries int, reqTimeout time.Duration) sendResult {
	u, err := ValidateWebhookURL(targetURL, wt.allowLoopbackHTTP)
	if err != nil {
		return sendResult{ErrorSummary: sanitizeTransportError(err)}
	}
	if maxRetries < 0 {
		maxRetries = 0
	}
	if reqTimeout <= 0 {
		reqTimeout = webhookRequestTimeout
	}

	var lastRes sendResult
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			backoff := wt.retryBaseDelay * time.Duration(1<<(attempt-1))
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return sendResult{ErrorSummary: sanitizeTransportError(ctx.Err())}
			}
		}

		reqCtx, cancel := context.WithTimeout(ctx, reqTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, u.String(), bytes.NewReader(body))
		if err != nil {
			cancel()
			return sendResult{ErrorSummary: "request build failed"}
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("User-Agent", "Ledge-Webhook/1")
		req.Header.Set("X-Ledge-Event", eventKind)
		req.Header.Set("X-Ledge-Delivery", deliveryID)
		if signingSecret != "" {
			req.Header.Set("X-Ledge-Signature-256", ComputeSignature(signingSecret, body))
		}

		resp, err := wt.client.Do(req)
		if err != nil {
			var respStatus int
			if resp != nil {
				respStatus = resp.StatusCode
				if resp.Body != nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookMaxResponse))
					_ = resp.Body.Close()
				}
			}
			cancel()
			// Never retry blocked destinations, redirects, or caller cancellation.
			if errors.Is(err, ErrRedirectBlocked) {
				return sendResult{HTTPStatus: respStatus, ErrorSummary: "redirect blocked"}
			}
			if errors.Is(err, ErrBlockedDestination) || errors.Is(err, ErrInvalidWebhookURL) || ctx.Err() != nil {
				return sendResult{HTTPStatus: respStatus, ErrorSummary: sanitizeTransportError(err)}
			}
			lastRes = sendResult{HTTPStatus: respStatus, ErrorSummary: sanitizeTransportError(err)}
			continue
		}

		// Discard bounded response body; never log or store remote response content.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookMaxResponse))
		_ = resp.Body.Close()
		cancel()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return sendResult{HTTPStatus: resp.StatusCode, OK: true}
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return sendResult{HTTPStatus: resp.StatusCode, ErrorSummary: "redirect blocked"}
		}
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			return sendResult{HTTPStatus: resp.StatusCode, ErrorSummary: fmt.Sprintf("http status %d", resp.StatusCode)}
		}
		// 5xx: retry up to maxRetries.
		lastRes = sendResult{HTTPStatus: resp.StatusCode, ErrorSummary: fmt.Sprintf("http status %d", resp.StatusCode)}
	}
	return lastRes
}

// sanitizeTransportError returns a bounded, non-secret category string without
// echoing URLs, tokens, or remote response bodies.
func sanitizeTransportError(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrRedirectBlocked):
		return "redirect blocked"
	case errors.Is(err, ErrBlockedDestination):
		return "blocked destination"
	case errors.Is(err, ErrInvalidWebhookURL):
		return "invalid webhook URL"
	case errors.Is(err, context.DeadlineExceeded):
		return "request timeout"
	case errors.Is(err, context.Canceled):
		return "delivery cancelled"
	default:
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return "request timeout"
		}
		return "network error"
	}
}
