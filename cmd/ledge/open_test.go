package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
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
	base := cliConfig{stateDir: "/tmp/ledge-test", listen: "127.0.0.1:8787"}
	isLoop, useTLS, err := validateStartupConfig(base)
	if err != nil || !isLoop || useTLS {
		t.Fatalf("loopback default: loop=%v tls=%v err=%v", isLoop, useTLS, err)
	}

	// Non-loopback without TLS must fail.
	remoteNoTLS := cliConfig{stateDir: "/tmp/ledge-test", listen: "0.0.0.0:8443"}
	if _, _, err := validateStartupConfig(remoteNoTLS); err == nil {
		t.Fatal("remote without TLS must fail")
	}

	// Non-loopback with TLS but no OIDC must fail.
	remoteNoOIDC := cliConfig{
		stateDir: "/tmp/ledge-test",
		listen:   "0.0.0.0:8443",
		origin:   "https://logs.example.invalid",
		tlsCert:  "/etc/ledge/cert.pem",
		tlsKey:   "/etc/ledge/key.pem",
	}
	if _, _, err := validateStartupConfig(remoteNoOIDC); err == nil {
		t.Fatal("remote without OIDC must fail")
	}

	// Non-loopback with TLS + https origin + OIDC succeeds.
	remoteOK := remoteNoOIDC
	remoteOK.oidcIssuer = "https://idp.example.invalid"
	remoteOK.oidcClientID = "ledge-client"
	isLoop, useTLS, err = validateStartupConfig(remoteOK)
	if err != nil || isLoop || !useTLS {
		t.Fatalf("valid remote: loop=%v tls=%v err=%v", isLoop, useTLS, err)
	}

	// -trust-tls-proxy with loopback + https origin + OIDC succeeds (useTLS stays false).
	proxyOK := cliConfig{
		stateDir:      "/tmp/ledge-test",
		listen:        "127.0.0.1:8092",
		origin:        "https://logs.example.invalid",
		trustTLSProxy: true,
		oidcIssuer:    "https://idp.example.invalid",
		oidcClientID:  "ledge-client",
	}
	isLoop, useTLS, err = validateStartupConfig(proxyOK)
	if err != nil || !isLoop || useTLS {
		t.Fatalf("valid trust-tls-proxy: loop=%v tls=%v err=%v", isLoop, useTLS, err)
	}

	// -trust-tls-proxy must reject non-loopback listen.
	proxyNonLoop := proxyOK
	proxyNonLoop.listen = "0.0.0.0:8092"
	if _, _, err := validateStartupConfig(proxyNonLoop); err == nil {
		t.Fatal("trust-tls-proxy on non-loopback listen must fail")
	}

	// -trust-tls-proxy must reject http:// origin.
	proxyHTTP := proxyOK
	proxyHTTP.origin = "http://logs.example.invalid"
	if _, _, err := validateStartupConfig(proxyHTTP); err == nil {
		t.Fatal("trust-tls-proxy with http origin must fail")
	}

	// -trust-tls-proxy must reject missing OIDC.
	proxyNoOIDC := proxyOK
	proxyNoOIDC.oidcIssuer = ""
	proxyNoOIDC.oidcClientID = ""
	if _, _, err := validateStartupConfig(proxyNoOIDC); err == nil {
		t.Fatal("trust-tls-proxy without OIDC must fail")
	}

	// -trust-tls-proxy must reject simultaneous -tls-cert/-tls-key.
	proxyWithCert := proxyOK
	proxyWithCert.tlsCert = "/etc/ledge/cert.pem"
	proxyWithCert.tlsKey = "/etc/ledge/key.pem"
	if _, _, err := validateStartupConfig(proxyWithCert); err == nil {
		t.Fatal("trust-tls-proxy combined with direct TLS must fail")
	}

	// -trust-tls-proxy + -owner-auth works cleanly without OIDC.
	proxyOwnerOK := cliConfig{
		stateDir:      "/tmp/ledge-test",
		listen:        "127.0.0.1:8092",
		origin:        "https://logs.example.invalid",
		trustTLSProxy: true,
		ownerAuth:     true,
	}
	isLoop, useTLS, err = validateStartupConfig(proxyOwnerOK)
	if err != nil || !isLoop || useTLS {
		t.Fatalf("valid trust-tls-proxy + owner-auth: loop=%v tls=%v err=%v", isLoop, useTLS, err)
	}
}

func TestSetupOwnerCLI(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	var out bytes.Buffer
	err := runSetupOwnerCLI(
		[]string{"-state", stateDir, "-username", "scott", "-workspace", "ws_prod", "-origin", "https://logs.example.invalid"},
		&out,
	)
	if err != nil {
		t.Fatalf("runSetupOwnerCLI: %v", err)
	}
	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("parse json: %v (%s)", err, out.String())
	}
	setupURL, _ := resp["setup_url"].(string)
	if resp["status"] != "ok" || resp["username"] != "scott" || resp["workspace_id"] != "ws_prod" || !strings.HasPrefix(setupURL, "https://logs.example.invalid/setup/") {
		t.Fatalf("unexpected setup-owner output: %+v", resp)
	}
	tok := strings.TrimPrefix(setupURL, "https://logs.example.invalid/setup/")

	store, err := sqlite.Open(filepath.Join(stateDir, "ledge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	acct, err := store.ValidateOwnerSetupLink(context.Background(), tok)
	if err != nil || acct.Username != "scott" || acct.WorkspaceID != "ws_prod" {
		t.Fatalf("ValidateOwnerSetupLink: %+v err=%v", acct, err)
	}
}

func TestBackupAndRestoreCLISubcommands(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	backupDir := filepath.Join(base, "backups")
	restoreDir := filepath.Join(base, "restored")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Open a live Store (holding the DB ownership flock) and commit an event.
	store, err := sqlite.Open(filepath.Join(stateDir, "ledge.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	store.SetDiskStatFunc(func(string) (sqlite.DiskStat, error) {
		return sqlite.DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})
	now := time.Now().UTC().Truncate(time.Microsecond)
	raw, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "50000000-0000-4000-8000-000000000001",
		Events: []model.Event{{
			EventID:        "50000000-0000-4000-8000-000000000001",
			EventTime:      now.Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "cli backup sentinel",
			Attributes:     json.RawMessage(`{"cli":true}`),
		}},
	})
	b, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitNative(context.Background(), model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}, b, len(raw)); err != nil {
		t.Fatal(err)
	}

	// Create 0644 key file -> must fail closed.
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	badKeyFile := filepath.Join(base, "bad.key")
	if err := os.WriteFile(badKeyFile, []byte(hex.EncodeToString(keyBytes)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runBackupCLI([]string{"-state", stateDir, "-dest", backupDir, "-key-file", badKeyFile}, &out); err == nil {
		t.Fatal("expected insecure 0644 key file to fail")
	}

	// Create 0600 key file -> backup succeeds while live Store holds the lock!
	keyFile := filepath.Join(base, "backup.key")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(keyBytes)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runBackupCLI([]string{"-state", stateDir, "-dest", backupDir, "-key-file", keyFile, "-name", "cli-test"}, &out); err != nil {
		t.Fatalf("runBackupCLI failed: %v", err)
	}
	var man sqlite.BackupManifest
	if err := json.Unmarshal(out.Bytes(), &man); err != nil {
		t.Fatalf("parse backup cli json: %v (%s)", err, out.String())
	}
	if !man.Encrypted || man.Sentinels.Logs != 1 || man.Sentinels.Watermark != 1 {
		t.Fatalf("unexpected backup manifest: %+v", man)
	}

	// Run restore CLI into isolated directory -> succeeds and rotates cursor_epoch.
	out.Reset()
	manPath := filepath.Join(backupDir, man.ManifestFile)
	if err := runRestoreCLI([]string{"-manifest", manPath, "-target-state", restoreDir, "-key-file", keyFile}, &out); err != nil {
		t.Fatalf("runRestoreCLI failed: %v", err)
	}
	var rep sqlite.RestoreReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("parse restore cli json: %v (%s)", err, out.String())
	}
	if !rep.IntegrityOK || !rep.ForeignKeysOK || !rep.FTSOK || rep.Sentinels.Logs != 1 || rep.OldCursorEpoch == rep.NewCursorEpoch {
		t.Fatalf("unexpected restore report: %+v", rep)
	}

	// Re-running restore into the same non-empty directory must fail closed.
	out.Reset()
	if err := runRestoreCLI([]string{"-manifest", manPath, "-target-state", restoreDir, "-key-file", keyFile}, &out); err == nil {
		t.Fatal("expected restore onto non-empty dir to fail")
	}
}

func TestVersionCLIAndSQLiteFeatures(t *testing.T) {
	origVersion, origCommit, origBuildTime := Version, Commit, BuildTime
	t.Cleanup(func() {
		Version, Commit, BuildTime = origVersion, origCommit, origBuildTime
	})

	Version = "v0.11.0-test"
	Commit = "abc1234"
	BuildTime = "2026-12-29T00:00:00Z"

	var out bytes.Buffer
	if err := runVersionCLI(&out); err != nil {
		t.Fatalf("runVersionCLI failed: %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal raw version json: %v (%s)", err, out.String())
	}
	requiredKeys := []string{
		"version", "commit", "build_time", "go_version", "goos", "goarch",
		"sqlite_version", "sqlite_source_id", "fts5_enabled", "json_enabled", "cgo_enabled",
	}
	for _, k := range requiredKeys {
		if _, ok := raw[k]; !ok {
			t.Fatalf("missing required version json field %q in %s", k, out.String())
		}
	}

	var info VersionInfo
	if err := json.Unmarshal(out.Bytes(), &info); err != nil {
		t.Fatalf("unmarshal VersionInfo: %v", err)
	}
	if info.Version != "v0.11.0-test" || info.Commit != "abc1234" || info.BuildTime != "2026-12-29T00:00:00Z" {
		t.Fatalf("unexpected build metadata: %+v", info)
	}
	if info.SQLiteVersion != "3.54.1" {
		t.Fatalf("sqlite_version=%q want 3.54.1", info.SQLiteVersion)
	}
	if info.SQLiteSourceID == "" {
		t.Fatal("expected non-empty sqlite_source_id")
	}
	if !info.FTS5Enabled || !info.JSONEnabled || !info.CGOEnabled {
		t.Fatalf("expected fts5, json, and cgo enabled: %+v", info)
	}
	if info.GoVersion == "" || info.GOOS == "" || info.GOARCH == "" {
		t.Fatalf("expected non-empty go runtime fields: %+v", info)
	}
}
