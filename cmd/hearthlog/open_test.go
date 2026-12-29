package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"example.invalid/hearthlog/internal/storage/sqlite"
)

func TestOlderSliceOpenMessage(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logOpenFailure(logger, sqlite.ErrOlderSlice)
	got := buf.String()
	if !strings.Contains(got, "database is from an older slice and cannot be opened; start the service with a new -state directory") {
		t.Fatalf("log: %s", got)
	}
	buf.Reset()
	logOpenFailure(logger, errors.New("other"))
	if strings.Contains(buf.String(), "older slice") {
		t.Fatalf("unrelated open: %s", buf.String())
	}
}

func TestValidateStartupRemoteGuards(t *testing.T) {
	base := cliConfig{stateDir: "/tmp/hearthlog-test", listen: "127.0.0.1:8787"}
	isLoop, useTLS, err := validateStartupConfig(base)
	if err != nil || !isLoop || useTLS {
		t.Fatalf("loopback default: loop=%v tls=%v err=%v", isLoop, useTLS, err)
	}

	// Non-loopback without TLS must fail.
	remoteNoTLS := cliConfig{stateDir: "/tmp/hearthlog-test", listen: "0.0.0.0:8443"}
	if _, _, err := validateStartupConfig(remoteNoTLS); err == nil {
		t.Fatal("remote without TLS must fail")
	}

	// Non-loopback with TLS but no OIDC must fail.
	remoteNoOIDC := cliConfig{
		stateDir: "/tmp/hearthlog-test",
		listen:   "0.0.0.0:8443",
		origin:   "https://logs.example.invalid",
		tlsCert:  "/etc/hearthlog/cert.pem",
		tlsKey:   "/etc/hearthlog/key.pem",
	}
	if _, _, err := validateStartupConfig(remoteNoOIDC); err == nil {
		t.Fatal("remote without OIDC must fail")
	}

	// Non-loopback with TLS + https origin + OIDC succeeds.
	remoteOK := remoteNoOIDC
	remoteOK.oidcIssuer = "https://idp.example.invalid"
	remoteOK.oidcClientID = "hearthlog-client"
	isLoop, useTLS, err = validateStartupConfig(remoteOK)
	if err != nil || isLoop || !useTLS {
		t.Fatalf("valid remote: loop=%v tls=%v err=%v", isLoop, useTLS, err)
	}
}
