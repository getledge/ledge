package cli_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/getledge/ledge/internal/cli"
)

func repoRootFromCLI(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "scripts", "install-cli.sh")); err != nil {
		t.Fatalf("locate scripts/install-cli.sh from %s: %v", root, err)
	}
	return root
}

func buildPortableCLIBinary(t *testing.T, root string) string {
	t.Helper()
	outPath := filepath.Join(t.TempDir(), "ledge-cli-prebuilt")
	cmd := exec.Command("go", "build", "-trimpath", "-o", outPath, "./cmd/ledge-cli")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build ./cmd/ledge-cli: %v\n%s", err, string(out))
	}
	return outPath
}

func filteredBaseEnv(homeDir string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "LEDGE_") ||
			strings.HasPrefix(kv, "HOME=") ||
			strings.HasPrefix(kv, "XDG_CONFIG_HOME=") ||
			strings.HasPrefix(kv, "SHELL=") ||
			strings.HasPrefix(kv, "NO_COLOR=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HOME="+homeDir,
		"XDG_CONFIG_HOME="+filepath.Join(homeDir, ".config"),
		"SHELL=/bin/bash",
		"NO_COLOR=1",
	)
	return env
}

func TestInstallCLIScriptEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("install-cli.sh targets Linux and macOS")
	}

	env := setupTestEnv(t)
	root := repoRootFromCLI(t)
	scriptPath := filepath.Join(root, "scripts", "install-cli.sh")
	prebuiltBin := buildPortableCLIBinary(t, root)

	// Prepare SHA256SUMS for prebuilt binary verification tests.
	binBytes, err := os.ReadFile(prebuiltBin)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(binBytes)
	expectedSHA := hex.EncodeToString(digest[:])
	sumsPath := filepath.Join(t.TempDir(), "SHA256SUMS")
	if err := os.WriteFile(sumsPath, []byte(expectedSHA+"  "+filepath.Base(prebuiltBin)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("non-interactive-flags-stdin-and-shell-rc", func(t *testing.T) {
		homeDir := t.TempDir()
		binDir := filepath.Join(homeDir, ".local", "bin")
		cfgDir := filepath.Join(homeDir, ".config", "ledge")

		cmd := exec.Command("bash", scriptPath,
			"--binary", prebuiltBin,
			"--checksum-file", sumsPath,
			"--url", env.tlsSrv.URL,
			"--token-stdin",
			"--ca-cert", env.caCertPath,
			"--timeout", "12s",
			"--bin-dir", binDir,
			"--config-dir", cfgDir,
			"--update-shell-rc",
			"--verify",
			"--yes",
		)
		cmd.Env = filteredBaseEnv(homeDir)
		cmd.Stdin = strings.NewReader(env.readTok + "\n")
		outBytes, err := cmd.CombinedOutput()
		out := string(outBytes)
		if err != nil {
			t.Fatalf("install-cli.sh failed: %v\n%s", err, out)
		}
		if strings.Contains(out, env.readTok) {
			t.Fatalf("install output leaked plaintext token:\n%s", out)
		}
		if !strings.Contains(out, "src_demo_api") {
			t.Fatalf("expected verified sources output containing src_demo_api:\n%s", out)
		}

		// Verify file modes: 0700 config dir, 0600 cli.json, 0600 read.token.
		cfgDirInfo, err := os.Stat(cfgDir)
		if err != nil || cfgDirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("config dir perms=%#o err=%v (want 0700)", cfgDirInfo.Mode().Perm(), err)
		}
		tokPath := filepath.Join(cfgDir, "read.token")
		tokInfo, err := os.Stat(tokPath)
		if err != nil || tokInfo.Mode().Perm() != 0o600 {
			t.Fatalf("read.token perms=%#o err=%v (want 0600)", tokInfo.Mode().Perm(), err)
		}
		cfgPath := filepath.Join(cfgDir, "cli.json")
		cfgInfo, err := os.Stat(cfgPath)
		if err != nil || cfgInfo.Mode().Perm() != 0o600 {
			t.Fatalf("cli.json perms=%#o err=%v (want 0600)", cfgInfo.Mode().Perm(), err)
		}

		// Ensure cli.json does not contain plaintext token and loads cleanly.
		rawCfg, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rawCfg), env.readTok) {
			t.Fatal("cli.json must never contain plaintext token")
		}
		parsedCfg, err := cli.LoadConfigFile(cfgPath)
		if err != nil {
			t.Fatalf("LoadConfigFile on generated cli.json failed: %v", err)
		}
		if parsedCfg.URL != env.tlsSrv.URL || parsedCfg.TokenFile != tokPath || parsedCfg.CACert != env.caCertPath || parsedCfg.Timeout != "12s" {
			t.Fatalf("unexpected generated cli.json: %+v", parsedCfg)
		}

		// Run the installed binary with ZERO flags or LEDGE_* env vars.
		installedBin := filepath.Join(binDir, "ledge")
		runCmd := exec.Command(installedBin, "query", "--since", "15m", "--severity", "ERROR", "--format", "compact")
		runCmd.Env = filteredBaseEnv(homeDir)
		runOut, err := runCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("installed ledge query failed: %v\n%s", err, string(runOut))
		}
		if !strings.Contains(string(runOut), "upstream payment timeout") {
			t.Fatalf("expected seeded error in query output:\n%s", string(runOut))
		}

		// Check ~/.bashrc was updated cleanly without secrets and is idempotent on re-run.
		rcPath := filepath.Join(homeDir, ".bashrc")
		rcBytes, err := os.ReadFile(rcPath)
		if err != nil {
			t.Fatalf("expected .bashrc to be written: %v", err)
		}
		rcText := string(rcBytes)
		if strings.Contains(rcText, env.readTok) {
			t.Fatal(".bashrc must never contain plaintext token")
		}
		if strings.Count(rcText, "# >>> ledge cli >>>") != 1 {
			t.Fatalf("expected exactly one ledge block in .bashrc:\n%s", rcText)
		}

		// Re-run with --configure-only --update-shell-rc and confirm idempotency.
		cmd2 := exec.Command("bash", scriptPath,
			"--configure-only",
			"--bin-dir", binDir,
			"--config-dir", cfgDir,
			"--update-shell-rc",
			"--yes",
		)
		cmd2.Env = filteredBaseEnv(homeDir)
		if out2, err := cmd2.CombinedOutput(); err != nil {
			t.Fatalf("re-run configure-only failed: %v\n%s", err, string(out2))
		}
		rcBytes2, err := os.ReadFile(rcPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(rcBytes2), "# >>> ledge cli >>>") != 1 {
			t.Fatalf("expected idempotent .bashrc block after re-run:\n%s", string(rcBytes2))
		}
		if !strings.Contains(string(rcBytes2), `export PATH="`+binDir+`:$PATH"`) {
			t.Fatalf("expected PATH export to be preserved after --configure-only re-run:\n%s", string(rcBytes2))
		}
	})

	t.Run("non-interactive-env-vars-only", func(t *testing.T) {
		homeDir := t.TempDir()
		binDir := filepath.Join(homeDir, "bin")
		cfgDir := filepath.Join(homeDir, "custom-ledge-cfg")

		hostOnly := strings.TrimPrefix(env.httpSrv.URL, "http://")
		cmd := exec.Command("bash", scriptPath)
		cmd.Env = append(filteredBaseEnv(homeDir),
			"LEDGE_BINARY="+prebuiltBin,
			"LEDGE_CHECKSUM="+expectedSHA,
			"LEDGE_HOST="+hostOnly,
			"LEDGE_READ_TOKEN="+env.readTok,
			"LEDGE_INSTALL_DIR="+binDir,
			"LEDGE_CONFIG_DIR="+cfgDir,
			"LEDGE_TIMEOUT=9s",
		)
		outBytes, err := cmd.CombinedOutput()
		out := string(outBytes)
		if err != nil {
			t.Fatalf("env-driven install failed: %v\n%s", err, out)
		}
		if strings.Contains(out, env.readTok) {
			t.Fatalf("env-driven install leaked token:\n%s", out)
		}

		// Verify installed binary works when pointed via LEDGE_CONFIG.
		runCmd := exec.Command(filepath.Join(binDir, "ledge"), "sources", "--format", "json")
		runCmd.Env = append(filteredBaseEnv(homeDir), "LEDGE_CONFIG="+filepath.Join(cfgDir, "cli.json"))
		runOut, err := runCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sources via LEDGE_CONFIG failed: %v\n%s", err, string(runOut))
		}
		var resp cli.SourcesResponse
		if err := json.Unmarshal(runOut, &resp); err != nil {
			t.Fatalf("invalid sources JSON: %v\n%s", err, string(runOut))
		}
		if len(resp.Sources) == 0 {
			t.Fatalf("expected at least one source, got: %s", string(runOut))
		}
	})

	t.Run("interactive-tui-flow", func(t *testing.T) {
		homeDir := t.TempDir()
		binDir := filepath.Join(homeDir, ".local", "bin")
		cfgDir := filepath.Join(homeDir, ".config", "ledge")

		// Answers matching TUI prompts:
		// 1. Install dir (Enter -> default)
		// 2. Binary name (Enter -> ledge)
		// 3. Ledge URL/Host
		// 4. Token input method: 1 (paste)
		// 5. Token value
		// 6. Custom CA cert path
		// 7. Timeout
		// 8. Update shell RC? n
		// 9. Verify connection? y
		// 10. Proceed? y
		tuiInput := strings.Join([]string{
			binDir,
			"ledge",
			env.tlsSrv.URL,
			"1",
			env.readTok,
			env.caCertPath,
			"14s",
			"n",
			"y",
			"y",
		}, "\n") + "\n"

		cmd := exec.Command("bash", scriptPath, "--interactive", "--binary", prebuiltBin)
		cmd.Env = append(filteredBaseEnv(homeDir), "LEDGE_FORCE_TUI_STDIN=1")
		cmd.Stdin = strings.NewReader(tuiInput)
		outBytes, err := cmd.CombinedOutput()
		out := string(outBytes)
		if err != nil {
			t.Fatalf("interactive TUI failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, "Ledge CLI Installer & Configuration") {
			t.Fatalf("expected TUI banner in output:\n%s", out)
		}
		if strings.Contains(out, env.readTok) {
			t.Fatalf("interactive TUI output leaked plaintext token:\n%s", out)
		}
		if !strings.Contains(out, "Ledge CLI is ready.") {
			t.Fatalf("expected ready banner:\n%s", out)
		}
		cfg, err := cli.LoadConfigFile(filepath.Join(cfgDir, "cli.json"))
		if err != nil {
			t.Fatalf("load TUI-generated cli.json: %v", err)
		}
		if cfg.URL != env.tlsSrv.URL || cfg.Timeout != "14s" || cfg.CACert != env.caCertPath {
			t.Fatalf("unexpected TUI config: %+v", cfg)
		}
	})

	t.Run("interactive-tui-eof-exits-cleanly", func(t *testing.T) {
		homeDir := t.TempDir()
		cmd := exec.Command("bash", scriptPath, "--interactive", "--binary", prebuiltBin)
		cmd.Env = append(filteredBaseEnv(homeDir), "LEDGE_FORCE_TUI_STDIN=1")
		cmd.Stdin = strings.NewReader("")
		outBytes, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit on TUI EOF, got exit 0:\n%s", string(outBytes))
		}
		if !strings.Contains(string(outBytes), "Input closed (EOF)") {
			t.Fatalf("expected EOF cancellation message, got:\n%s", string(outBytes))
		}
	})

	t.Run("build-from-source-default", func(t *testing.T) {
		homeDir := t.TempDir()
		binDir := filepath.Join(homeDir, ".local", "bin")
		cfgDir := filepath.Join(homeDir, ".config", "ledge")

		cmd := exec.Command("bash", scriptPath,
			"--url", env.httpSrv.URL,
			"--token-file", env.readFile,
			"--bin-dir", binDir,
			"--config-dir", cfgDir,
			"--verify",
			"--yes",
		)
		cmd.Env = filteredBaseEnv(homeDir)
		outBytes, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("build-from-source install failed: %v\n%s", err, string(outBytes))
		}
		verOut, err := exec.Command(filepath.Join(binDir, "ledge"), "version").CombinedOutput()
		if err != nil {
			t.Fatalf("installed built binary version failed: %v\n%s", err, string(verOut))
		}
		if !strings.Contains(string(verOut), `"mode": "cli"`) || !strings.Contains(string(verOut), `"cgo_enabled": false`) {
			t.Fatalf("unexpected built binary version output:\n%s", string(verOut))
		}
	})

	t.Run("security-and-validation-rejections", func(t *testing.T) {
		homeDir := t.TempDir()
		badTokFile := filepath.Join(t.TempDir(), "world.token")
		if err := os.WriteFile(badTokFile, []byte(env.readTok+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		cases := []struct {
			name     string
			args     []string
			wantCode int
			wantSub  string
		}{
			{
				name:     "reject-plaintext-token-flag",
				args:     []string{"--url", env.httpSrv.URL, "--token", "secret", "--yes"},
				wantCode: 2,
				wantSub:  "Plaintext --token flag is disabled",
			},
			{
				name:     "reject-non-loopback-http",
				args:     []string{"--url", "http://remote.example.invalid:8787", "--token-file", env.readFile, "--configure-only", "--skip-verify", "--yes"},
				wantCode: 2,
				wantSub:  "loopback",
			},
			{
				name:     "reject-missing-token-non-interactive",
				args:     []string{"--url", env.httpSrv.URL, "--configure-only", "--skip-verify", "--yes"},
				wantCode: 2,
				wantSub:  "API read token is required",
			},
			{
				name:     "reject-insecure-token-file",
				args:     []string{"--url", env.httpSrv.URL, "--token-file", badTokFile, "--configure-only", "--skip-verify", "--yes"},
				wantCode: 2,
				wantSub:  "insecure permissions",
			},
			{
				name:     "reject-checksum-mismatch",
				args:     []string{"--binary", prebuiltBin, "--checksum", strings.Repeat("0", 64), "--url", env.httpSrv.URL, "--token-file", env.readFile, "--skip-verify", "--yes"},
				wantCode: 1,
				wantSub:  "SHA-256 mismatch",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cmd := exec.Command("bash", append([]string{scriptPath}, tc.args...)...)
				cmd.Env = filteredBaseEnv(homeDir)
				var buf bytes.Buffer
				cmd.Stdout = &buf
				cmd.Stderr = &buf
				err := cmd.Run()
				if err == nil {
					t.Fatalf("expected failure (exit %d), got exit 0:\n%s", tc.wantCode, buf.String())
				}
				exitErr, ok := err.(*exec.ExitError)
				if !ok {
					t.Fatalf("unexpected error type: %v", err)
				}
				if exitErr.ExitCode() != tc.wantCode {
					t.Fatalf("exit code=%d want %d\noutput:\n%s", exitErr.ExitCode(), tc.wantCode, buf.String())
				}
				if !strings.Contains(buf.String(), tc.wantSub) {
					t.Fatalf("output missing %q:\n%s", tc.wantSub, buf.String())
				}
			})
		}
	})
}
