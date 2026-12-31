package main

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

func TestCLIBinaryVersionAndHelp(t *testing.T) {
	ctx := context.Background()

	for _, arg := range []string{"version", "-version", "--version"} {
		t.Run(arg, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := run(ctx, []string{arg}, &out, &errBuf)
			if code != cli.ExitOK {
				t.Fatalf("code=%d want 0 (stderr=%s)", code, errBuf.String())
			}
			var info cliVersionInfo
			if err := json.Unmarshal(out.Bytes(), &info); err != nil {
				t.Fatalf("invalid version json: %v\n%s", err, out.String())
			}
			if info.Mode != "cli" || info.CGOEnabled {
				t.Fatalf("unexpected version info: %+v", info)
			}
		})
	}

	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{"--help"}, &out, &errBuf); code != cli.ExitOK {
		t.Fatalf("--help code=%d want 0", code)
	}
	if strings.Contains(out.String(), "serve") {
		t.Fatalf("portable ledge-cli --help should not advertise server subcommands:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "mcp") {
		t.Fatalf("portable ledge-cli --help should list mcp subcommand:\n%s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, nil, &out, &errBuf); code != cli.ExitUsage {
		t.Fatalf("empty args code=%d want %d", code, cli.ExitUsage)
	}
}

func TestCLIBinaryMCPStdio(t *testing.T) {
	tok := "ledge_ro_fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sources":[{"source_id":"src_demo_cli","service":"demo","environment":"dev","revoked":false}]}`))
	}))
	t.Cleanup(ts.Close)

	tokFile := filepath.Join(t.TempDir(), "read.token")
	if err := os.WriteFile(tokFile, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"cli-test","version":"0.1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_list_sources","arguments":{}}}`,
	}, "\n") + "\n"

	var out, errBuf bytes.Buffer
	code := runWithStdin(
		context.Background(),
		[]string{"mcp", "--url", ts.URL, "--token-file", tokFile},
		strings.NewReader(in),
		&out,
		&errBuf,
	)
	if code != cli.ExitOK {
		t.Fatalf("mcp exit=%d want 0 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"2024-11-05"`) || !strings.Contains(out.String(), "src_demo_cli") {
		t.Fatalf("unexpected mcp stdout:\n%s", out.String())
	}
}
