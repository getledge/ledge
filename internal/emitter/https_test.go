package emitter

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func newNativeTLSServer(t testing.TB) (*nativeServer, *tls.Config) {
	t.Helper()
	ns := &nativeServer{t: t, receipts: map[string][]byte{}, events: map[string]int{}}
	ns.srv = httptest.NewTLSServer(http.HandlerFunc(ns.handle))
	t.Cleanup(ns.srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ns.srv.Certificate())
	return ns, &tls.Config{RootCAs: pool}
}

func TestValidateEndpointHTTPS(t *testing.T) {
	accepted := []struct {
		name       string
		endpoint   string
		wantNative bool
	}{
		{"https_dns_default_port", "https://logs.example.invalid/api/v1/batches", true},
		{"https_dns_explicit_port", "https://logs.example.invalid:8443/api/v1/batches", true},
		{"https_loopback_v4_port", "https://127.0.0.1:8443/api/v1/batches", true},
		{"https_loopback_v4_default_port", "https://127.0.0.1/api/v1/batches", true},
		{"https_loopback_v6_port", "https://[::1]:8443/api/v1/batches", true},
		{"https_remote_ip_default_port", "https://203.0.113.10/api/v1/batches", true},
		{"http_loopback_native", "http://127.0.0.1:8080/api/v1/batches", true},
		{"http_loopback_skeleton", "http://127.0.0.1:8080/api/experimental/skeleton/batches", false},
	}
	for _, tc := range accepted {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			native, err := validateEndpoint(tc.endpoint)
			if err != nil {
				t.Fatalf("validateEndpoint(%q): unexpected error: %v", tc.endpoint, err)
			}
			if native != tc.wantNative {
				t.Fatalf("validateEndpoint(%q): native=%v, want %v", tc.endpoint, native, tc.wantNative)
			}
			h, err := NewWithConfig(Config{Endpoint: tc.endpoint, Token: testToken})
			if err != nil {
				t.Fatalf("NewWithConfig(%q): unexpected error: %v", tc.endpoint, err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = h.Close(ctx)
		})
	}

	rejected := []struct {
		name     string
		endpoint string
	}{
		{"http_remote_dns", "http://logs.example.invalid/api/v1/batches"},
		{"http_remote_dns_port", "http://logs.example.invalid:8080/api/v1/batches"},
		{"http_localhost_dns", "http://localhost:8080/api/v1/batches"},
		{"http_loopback_no_port", "http://127.0.0.1/api/v1/batches"},
		{"https_skeleton_remote", "https://logs.example.invalid/api/experimental/skeleton/batches"},
		{"https_skeleton_loopback", "https://127.0.0.1:8443/api/experimental/skeleton/batches"},
		{"https_userinfo", "https://user:pass@logs.example.invalid/api/v1/batches"},
		{"https_query", "https://logs.example.invalid/api/v1/batches?x=1"},
		{"https_empty_query", "https://logs.example.invalid/api/v1/batches?"},
		{"https_fragment", "https://logs.example.invalid/api/v1/batches#frag"},
		{"https_empty_fragment", "https://logs.example.invalid/api/v1/batches#"},
		{"https_missing_host", "https:///api/v1/batches"},
		{"https_missing_host_with_port", "https://:443/api/v1/batches"},
		{"https_empty_port", "https://logs.example.invalid:/api/v1/batches"},
		{"https_port_out_of_range", "https://logs.example.invalid:70000/api/v1/batches"},
		{"https_wrong_path", "https://logs.example.invalid/api/v2/batches"},
		{"https_opaque", "https:logs.example.invalid/api/v1/batches"},
		{"invalid_scheme", "ftp://logs.example.invalid/api/v1/batches"},
		{"https_malformed_ip", "https://999.999.999.999/api/v1/batches"},
	}
	for _, tc := range rejected {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			if _, err := validateEndpoint(tc.endpoint); err == nil {
				t.Errorf("validateEndpoint(%q): expected error, got nil", tc.endpoint)
			}
			if _, err := NewWithConfig(Config{Endpoint: tc.endpoint, Token: testToken}); err == nil {
				t.Errorf("NewWithConfig(%q): expected error, got nil", tc.endpoint)
			}
		})
	}
}

func TestTLSConfigClonedAndMinVersionEnforced(t *testing.T) {
	t.Run("default_transport_tls12", func(t *testing.T) {
		h := newTestHandler(t, Config{Endpoint: "https://logs.example.invalid/api/v1/batches"}, nil, tuning{})
		tr := h.state.client.Transport.(*http.Transport)
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Fatalf("default TLSClientConfig = %+v, want MinVersion TLS 1.2", tr.TLSClientConfig)
		}
	})

	t.Run("caller_tls_config_cloned_and_floored", func(t *testing.T) {
		callerCfg := &tls.Config{MinVersion: tls.VersionTLS10}
		h := newTestHandler(t, Config{
			Endpoint:  "https://logs.example.invalid/api/v1/batches",
			TLSConfig: callerCfg,
		}, nil, tuning{})
		tr := h.state.client.Transport.(*http.Transport)
		if tr.TLSClientConfig == callerCfg {
			t.Fatal("TLSClientConfig was not cloned")
		}
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Fatalf("MinVersion = %#x, want TLS 1.2 (%#x)", tr.TLSClientConfig.MinVersion, tls.VersionTLS12)
		}
		// Mutating caller's config after construction must not affect the handler.
		callerCfg.MinVersion = tls.VersionTLS10
		callerCfg.ServerName = "mutated.example.invalid"
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.ServerName != "" {
			t.Fatalf("handler TLSClientConfig mutated by caller: %+v", tr.TLSClientConfig)
		}
	})

	t.Run("preserves_tls13_min_version", func(t *testing.T) {
		h := newTestHandler(t, Config{
			Endpoint:  "https://logs.example.invalid/api/v1/batches",
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13},
		}, nil, tuning{})
		tr := h.state.client.Transport.(*http.Transport)
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("MinVersion = %#x, want TLS 1.3 (%#x)", tr.TLSClientConfig.MinVersion, tls.VersionTLS13)
		}
	})

	t.Run("rejects_max_version_below_tls12", func(t *testing.T) {
		_, err := NewWithConfig(Config{
			Endpoint:  "https://logs.example.invalid/api/v1/batches",
			Token:     testToken,
			TLSConfig: &tls.Config{MaxVersion: tls.VersionTLS11},
		})
		if err == nil {
			t.Fatal("expected error for MaxVersion < TLS 1.2, got nil")
		}
	})

	t.Run("handshake_rejects_tls11_server", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS11}
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		defer srv.Close()

		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		clk := newFakeClock()
		h := newTestHandler(t, Config{
			Endpoint:  srv.URL + NativePath,
			TLSConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS10},
		}, clk, tuning{batchInterval: BatchInterval, reqTimeout: 2 * time.Second, retryBudget: 1 * time.Second})

		slog.New(h).Info("should not negotiate tls 1.1")
		if err := flushWithin(t, h, 5*time.Second); !errors.Is(err, ErrUndelivered) {
			t.Fatalf("Flush: got %v, want ErrUndelivered", err)
		}
		if got := hits.Load(); got != 0 {
			t.Fatalf("TLS 1.1 server received %d requests, want 0", got)
		}
	})
}

func TestHTTPSDeliveryBatchingFlushClose(t *testing.T) {
	ns, tlsCfg := newNativeTLSServer(t)
	baseG := runtime.NumGoroutine() // includes the test server's accept loop

	h, err := NewWithConfig(Config{
		Endpoint:  ns.endpoint(),
		Token:     testToken,
		TLSConfig: tlsCfg,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}

	const totalEvents = 250 // exceeds MaxBatchEvents (200) to verify multi-batch delivery
	logger := slog.New(h)
	for i := 0; i < totalEvents; i++ {
		logger.Info("synthetic https event", "seq", i)
	}

	if err := flushWithin(t, h, 10*time.Second); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	closeCtx, cancelClose := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelClose()
	if err := h.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	bodies, committed, maxIn := ns.snapshot()
	gotTotal, fullBatches := 0, 0
	for _, b := range bodies {
		n := len(decodeNative(t, b).Events)
		gotTotal += n
		if n == MaxBatchEvents {
			fullBatches++
		}
	}
	st := h.Stats()
	if gotTotal != totalEvents || len(committed) != totalEvents || fullBatches == 0 || maxIn > MaxInFlight {
		t.Fatalf("gotTotal=%d committed=%d fullBatches=%d batches=%d maxIn=%d", gotTotal, len(committed), fullBatches, len(bodies), maxIn)
	}
	if st.AckedEvents != totalEvents || st.SentBatches < 2 || st.TotalDropped() != 0 || st.ShutdownUnsent != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	checkAccounting(t, st)
	ns.srv.CloseClientConnections()
	waitGoroutines(t, baseG)
}

func TestHTTPSRetryOn503(t *testing.T) {
	ns, tlsCfg := newNativeTLSServer(t)
	ns.respond = func(w http.ResponseWriter, r *http.Request, body []byte, attempt int) bool {
		if attempt == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}

	clk := newFakeClock()
	h := newTestHandler(t, Config{
		Endpoint:  ns.endpoint(),
		TLSConfig: tlsCfg,
	}, clk, tuning{})

	logger := slog.New(h)
	for i := 0; i < 5; i++ {
		logger.Info("synthetic https retry", "i", i)
	}

	if err := flushWithin(t, h, 5*time.Second); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	bodies, committed, _ := ns.snapshot()
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatalf("want 2 identical attempts, got %d (equal=%v)", len(bodies), len(bodies) == 2 && bytes.Equal(bodies[0], bodies[1]))
	}
	st := h.Stats()
	if st.Retries != 1 || st.AckedEvents != 5 || len(committed) != 5 || st.TotalDropped() != 0 {
		t.Fatalf("unexpected stats: %+v committed=%d", st, len(committed))
	}
	if sleeps := clk.slept(); len(sleeps) != 1 || sleeps[0] < MinBackoff || sleeps[0] > MaxBackoff {
		t.Fatalf("unexpected backoff sleeps: %v", sleeps)
	}
	checkAccounting(t, st)
}

func TestHTTPSRedirectRejectedNoTokenForward(t *testing.T) {
	var targetHits atomic.Int32
	var targetSawAuth atomic.Bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			targetSawAuth.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	var apiHits atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits.Add(1)
		w.Header().Set("Location", target.URL+NativePath)
		w.WriteHeader(http.StatusFound)
	}))
	defer api.Close()

	pool := x509.NewCertPool()
	pool.AddCert(api.Certificate())
	pool.AddCert(target.Certificate())

	diagCh := make(chan Diagnostic, 4)
	h, err := NewWithConfig(Config{
		Endpoint:  api.URL + NativePath,
		Token:     testToken,
		TLSConfig: &tls.Config{RootCAs: pool},
		OnDiagnostic: func(d Diagnostic) {
			diagCh <- d
		},
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}

	slog.New(h).Info("synthetic redirect probe")

	if err := flushWithin(t, h, 5*time.Second); !errors.Is(err, ErrUndelivered) {
		t.Fatalf("Flush: got %v, want ErrUndelivered", err)
	}

	closeCtx, cancelClose := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelClose()
	if err := h.Close(closeCtx); !errors.Is(err, ErrUndelivered) {
		t.Fatalf("Close: got %v, want ErrUndelivered", err)
	}

	if got := apiHits.Load(); got != 1 {
		t.Errorf("api hits = %d, want 1", got)
	}
	if got := targetHits.Load(); got != 0 {
		t.Errorf("target hits = %d, want 0 (redirect must not be followed)", got)
	}
	if targetSawAuth.Load() {
		t.Error("Authorization header was forwarded to redirect target")
	}

	st := h.Stats()
	if st.Retries != 0 || st.AckedEvents != 0 || st.Dropped["rejected"]["INFO"] != 1 || st.ShutdownUnsent != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	checkAccounting(t, st)

	select {
	case d := <-diagCh:
		if d.Reason != ReasonRejected || d.Status != http.StatusFound || d.Events != 1 {
			t.Fatalf("unexpected diagnostic: %+v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected rejection diagnostic")
	}
}
