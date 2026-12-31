package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getledge/ledge/internal/cli"
)

func TestCLIMCPFlagsSecurityAndConfigPrecedence(t *testing.T) {
	t.Setenv("LEDGE_URL", "")
	t.Setenv("LEDGE_TOKEN_FILE", "")
	t.Setenv("LEDGE_READ_TOKEN", "")
	t.Setenv("LEDGE_CA_CERT", "")
	t.Setenv("LEDGE_TIMEOUT", "")
	t.Setenv("LEDGE_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	tok := "ledge_ro_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var sawContextPOST bool
	var sawStatusPOST bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"bad token"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/sources":
			_, _ = w.Write([]byte(`{"sources":[{"source_id":"src_demo_api","service":"demo","environment":"dev","revoked":false}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/events/7/context":
			sawContextPOST = true
			_, _ = w.Write([]byte(`{"anchor":{"ingest_id":"7","message":"anchor"},"before":[],"after":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/errors/err_0123456789abcdef/status":
			sawStatusPOST = true
			_, _ = w.Write([]byte(`{"issue":{"issue_id":"err_0123456789abcdef","status":"resolved"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"not found"}}`))
		}
	}))
	t.Cleanup(ts.Close)

	dir := t.TempDir()
	tokFile := filepath.Join(dir, "read.token")
	if err := os.WriteFile(tokFile, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badPermsFile := filepath.Join(dir, "world.token")
	if err := os.WriteFile(badPermsFile, []byte(tok+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "cli.json")
	cfgJSON, _ := json.Marshal(cli.FileConfig{
		URL:       ts.URL,
		TokenFile: tokFile,
		Timeout:   "5s",
	})
	if err := os.WriteFile(cfgFile, cfgJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("help-exits-ok", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := cli.RunWithStdin(context.Background(), []string{"mcp", "--help"}, strings.NewReader(""), &out, &errBuf)
		if code != cli.ExitOK {
			t.Fatalf("code=%d want 0", code)
		}
		if out.Len() != 0 {
			t.Fatalf("mcp --help should not write non-JSON-RPC output to stdout: %q", out.String())
		}
	})

	t.Run("rejects-plaintext-token-flag", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := cli.RunWithStdin(context.Background(), []string{"mcp", "--url", ts.URL, "--token", "bad"}, strings.NewReader(""), &out, &errBuf)
		if code != cli.ExitUsage || !strings.Contains(errBuf.String(), "plaintext --token flag is disabled") {
			t.Fatalf("code=%d stderr=%q", code, errBuf.String())
		}
	})

	t.Run("rejects-insecure-token-file-and-non-loopback-http", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := cli.RunWithStdin(context.Background(), []string{"mcp", "--url", ts.URL, "--token-file", badPermsFile}, strings.NewReader(""), &out, &errBuf); code != cli.ExitUsage {
			t.Fatalf("bad perms code=%d want %d", code, cli.ExitUsage)
		}
		out.Reset()
		errBuf.Reset()
		if code := cli.RunWithStdin(context.Background(), []string{"mcp", "--url", "http://example.com:8787", "--token-file", tokFile}, strings.NewReader(""), &out, &errBuf); code != cli.ExitUsage {
			t.Fatalf("non-loopback http code=%d want %d", code, cli.ExitUsage)
		}
		out.Reset()
		errBuf.Reset()
		if code := cli.RunWithStdin(context.Background(), []string{"mcp", "unexpected-arg", "--config", cfgFile}, strings.NewReader(""), &out, &errBuf); code != cli.ExitUsage {
			t.Fatalf("positional arg code=%d want %d", code, cli.ExitUsage)
		}
	})

	t.Run("uses-config-file-and-context-post", func(t *testing.T) {
		in := strings.Join([]string{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledge_list_sources","arguments":{}}}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_get_event_context","arguments":{"ingest_id":"7"}}}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":"err_0123456789abcdef","status":"resolved"}}}`,
		}, "\n") + "\n"
		var out, errBuf bytes.Buffer
		code := cli.RunWithStdin(context.Background(), []string{"mcp", "--config", cfgFile}, strings.NewReader(in), &out, &errBuf)
		if code != cli.ExitOK {
			t.Fatalf("code=%d stderr=%s", code, errBuf.String())
		}
		if !sawContextPOST {
			t.Fatal("expected ledge_get_event_context to issue POST /api/v1/events/7/context")
		}
		if sawStatusPOST {
			t.Fatal("expected ledge_update_error_status to be blocked when --allow-triage is false")
		}
		if !strings.Contains(out.String(), "src_demo_api") || !strings.Contains(out.String(), "disabled") {
			t.Fatalf("unexpected stdout:\n%s", out.String())
		}
	})

	t.Run("allow-triage-enables-status-update", func(t *testing.T) {
		in := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledge_update_error_status","arguments":{"issue_id":"err_0123456789abcdef","status":"resolved"}}}` + "\n"
		var out, errBuf bytes.Buffer
		code := cli.RunWithStdin(context.Background(), []string{"mcp", "--config", cfgFile, "--allow-triage"}, strings.NewReader(in), &out, &errBuf)
		if code != cli.ExitOK {
			t.Fatalf("code=%d stderr=%s", code, errBuf.String())
		}
		if !sawStatusPOST || !strings.Contains(out.String(), `"resolved"`) {
			t.Fatalf("expected status update to succeed: saw=%v stdout=%s", sawStatusPOST, out.String())
		}
	})
}
