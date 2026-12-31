package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getledge/ledge/internal/cli"
)

func writePrivateConfigFile(t *testing.T, dir, name string, cfg any) string {
	t.Helper()
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, append(raw, '\n'), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}
	return p
}

func TestLoadConfigFileValidation(t *testing.T) {
	dir := t.TempDir()

	// Valid config file (0600).
	validPath := writePrivateConfigFile(t, dir, "cli.json", cli.FileConfig{
		URL:       "https://logs.example.invalid",
		TokenFile: filepath.Join(dir, "read.token"),
		CACert:    filepath.Join(dir, "ca.pem"),
		Timeout:   "20s",
	})
	cfg, err := cli.LoadConfigFile(validPath)
	if err != nil {
		t.Fatalf("LoadConfigFile valid failed: %v", err)
	}
	if cfg.URL != "https://logs.example.invalid" || cfg.Timeout != "20s" {
		t.Fatalf("unexpected loaded config: %+v", cfg)
	}

	// Reject unknown fields (especially plaintext "token").
	tokInCfg := writePrivateConfigFile(t, dir, "bad-token.json", map[string]string{
		"url":   "https://logs.example.invalid",
		"token": "placeholder",
	})
	if _, err := cli.LoadConfigFile(tokInCfg); err == nil {
		t.Fatal("expected LoadConfigFile to reject unknown 'token' field")
	}

	// Reject insecure permissions (0644).
	worldPath := filepath.Join(dir, "world.json")
	if err := os.WriteFile(worldPath, []byte(`{"url":"https://logs.example.invalid"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.LoadConfigFile(worldPath); err == nil {
		t.Fatal("expected LoadConfigFile to reject 0644 permissions")
	}

	// Reject symlink.
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(validPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.LoadConfigFile(linkPath); err == nil {
		t.Fatal("expected LoadConfigFile to reject symlink")
	}

	// Reject invalid URL.
	badURL := writePrivateConfigFile(t, dir, "bad-url.json", cli.FileConfig{
		URL: "http://remote.example.invalid:8787",
	})
	if _, err := cli.LoadConfigFile(badURL); err == nil {
		t.Fatal("expected LoadConfigFile to reject non-loopback http URL")
	}

	// Reject invalid timeout.
	badTimeout := writePrivateConfigFile(t, dir, "bad-timeout.json", cli.FileConfig{
		URL:     "https://logs.example.invalid",
		Timeout: "-5s",
	})
	if _, err := cli.LoadConfigFile(badTimeout); err == nil {
		t.Fatal("expected LoadConfigFile to reject negative timeout")
	}
}

func TestCLIConfigFileAndEnvPrecedence(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	// 1. Default XDG_CONFIG_HOME/ledge/cli.json works with zero CLI flags or env vars.
	xdgDir := t.TempDir()
	ledgeCfgDir := filepath.Join(xdgDir, "ledge")
	if err := os.MkdirAll(ledgeCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writePrivateConfigFile(t, ledgeCfgDir, "cli.json", cli.FileConfig{
		URL:       env.tlsSrv.URL,
		TokenFile: env.readFile,
		CACert:    env.caCertPath,
		Timeout:   "10s",
	})
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	t.Setenv("LEDGE_CONFIG", "")
	t.Setenv("LEDGE_URL", "")
	t.Setenv("LEDGE_TOKEN_FILE", "")
	t.Setenv("LEDGE_READ_TOKEN", "")
	t.Setenv("LEDGE_CA_CERT", "")
	t.Setenv("LEDGE_TIMEOUT", "")

	var out, errBuf bytes.Buffer
	code := cli.Run(ctx, []string{"sources", "--format", "json"}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("sources via XDG cli.json failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "src_demo_api") {
		t.Fatalf("expected src_demo_api in output, got: %s", out.String())
	}

	// 2. Explicit --config flag overrides XDG default (e.g. operator_read token unlocks diagnostics).
	opCfgDir := t.TempDir()
	opCfgPath := writePrivateConfigFile(t, opCfgDir, "op-cli.json", cli.FileConfig{
		URL:       env.tlsSrv.URL,
		TokenFile: env.opFile,
		CACert:    env.caCertPath,
		Timeout:   "12s",
	})
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"diagnostics", "--config", opCfgPath}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("diagnostics via --config failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "\"store\"") {
		t.Fatalf("expected store diagnostics, got: %s", out.String())
	}

	// 3. Env vars (LEDGE_TOKEN_FILE, LEDGE_CA_CERT, LEDGE_TIMEOUT) override config file.
	t.Setenv("LEDGE_TOKEN_FILE", env.opFile)
	t.Setenv("LEDGE_TIMEOUT", "11s")
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"diagnostics"}, &out, &errBuf)
	if code != cli.ExitOK {
		t.Fatalf("diagnostics via LEDGE_TOKEN_FILE override failed: code=%d stderr=%s", code, errBuf.String())
	}

	// 4. Explicit CLI flag (--token-file) overrides env var (read token -> 403 on diagnostics).
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"diagnostics", "--token-file", env.readFile}, &out, &errBuf)
	if code != cli.ExitError {
		t.Fatalf("expected ExitError (403) when --token-file overrides LEDGE_TOKEN_FILE, got code=%d", code)
	}

	// 5. Explicit missing LEDGE_CONFIG fails closed with ExitUsage.
	t.Setenv("LEDGE_CONFIG", filepath.Join(t.TempDir(), "does-not-exist.json"))
	out.Reset()
	errBuf.Reset()
	code = cli.Run(ctx, []string{"sources"}, &out, &errBuf)
	if code != cli.ExitUsage {
		t.Fatalf("expected ExitUsage for explicit missing LEDGE_CONFIG, got code=%d stderr=%s", code, errBuf.String())
	}
}
