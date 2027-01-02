package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/cli"
	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/server"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

func TestServeFlagCompatibility(t *testing.T) {
	rawArgs := []string{
		"-state", "/tmp/ledge-state",
		"-listen", "127.0.0.1:9797",
		"-retention-interval", "2m",
		"-checkpoint-interval", "10s",
		"-mcp-allow-triage",
	}

	// Bare server flags (legacy) and `ledge serve [flags]` must parse identically.
	bareCfg, bareVer, err := parseServeFlags(rawArgs, flag.ContinueOnError)
	if err != nil {
		t.Fatalf("parse bare flags: %v", err)
	}
	serveArgs := append([]string{"serve"}, rawArgs...)
	handled, _ := dispatchSubcommand(context.Background(), serveArgs, &bytes.Buffer{}, &bytes.Buffer{})
	if handled {
		t.Fatal("serve subcommand should delegate to runServe, not dispatchSubcommand")
	}
	serveCfg, serveVer, err := parseServeFlags(serveArgs[1:], flag.ContinueOnError)
	if err != nil {
		t.Fatalf("parse serve flags: %v", err)
	}
	if bareVer || serveVer || bareCfg != serveCfg {
		t.Fatalf("mismatch between bare and serve configs:\nbare:  %+v\nserve: %+v", bareCfg, serveCfg)
	}
	if bareCfg.stateDir != "/tmp/ledge-state" || bareCfg.listen != "127.0.0.1:9797" {
		t.Fatalf("unexpected parsed serve config: %+v", bareCfg)
	}
}

func TestMainCLISubcommandDispatch(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatalf("chmod stateDir: %v", err)
	}
	store, err := sqlite.Open(filepath.Join(stateDir, "ledge.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	store.SetDiskStatFunc(func(string) (sqlite.DiskStat, error) {
		return sqlite.DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	ctx := context.Background()
	_, readTok, err := store.CreateAPIToken(ctx, "ws_demo_a", "dispatch-ro", sqlite.APIScopeRead, "op", 0)
	if err != nil {
		t.Fatalf("create api token: %v", err)
	}
	_, opTok, err := store.CreateAPIToken(ctx, "ws_demo_a", "dispatch-op", sqlite.APIScopeOperatorRead, "op", 0)
	if err != nil {
		t.Fatalf("create op api token: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	rawBatch, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "77777777-0000-4000-8000-000000000001",
		Events: []model.Event{{
			EventID:        "77777777-0000-4000-8000-000000000101",
			EventTime:      now.Format(time.RFC3339Nano),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "dispatch test error",
			Attributes:     json.RawMessage(`{"k":"v"}`),
		}},
	})
	b, err := model.ValidateNative(rawBatch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}, b, len(rawBatch)); err != nil {
		t.Fatal(err)
	}

	randBuf := make([]byte, 32)
	_, _ = rand.Read(randBuf)
	localRead := hex.EncodeToString(randBuf)
	_, _ = rand.Read(randBuf)
	localWrite := hex.EncodeToString(randBuf)

	ts := httptest.NewUnstartedServer(nil)
	srv, err := server.NewWithConfig(store, server.Config{
		Origin:     "http://" + ts.Listener.Addr().String(),
		ReadToken:  localRead,
		WriteToken: localWrite,
	})
	if err != nil {
		t.Fatalf("server init: %v", err)
	}
	ts.Config.Handler = srv
	ts.Start()
	defer ts.Close()

	tokFile := filepath.Join(dir, "read.token")
	if err := os.WriteFile(tokFile, []byte(readTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opFile := filepath.Join(dir, "op.token")
	if err := os.WriteFile(opFile, []byte(opTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
	}{
		{
			name:     "query-fail-on-match",
			args:     []string{"query", "--url", ts.URL, "--token-file", tokFile, "--fail-on-match"},
			wantCode: cli.ExitMatch,
			wantOut:  "dispatch test error",
		},
		{
			name:     "tail-once",
			args:     []string{"tail", "--url", ts.URL, "--token-file", tokFile, "--once"},
			wantCode: cli.ExitOK,
			wantOut:  "dispatch test error",
		},
		{
			name:     "detail",
			args:     []string{"detail", "1", "--url", ts.URL, "--token-file", tokFile},
			wantCode: cli.ExitOK,
			wantOut:  "dispatch test error",
		},
		{
			name:     "context",
			args:     []string{"context", "1", "--url", ts.URL, "--token-file", tokFile},
			wantCode: cli.ExitOK,
			wantOut:  "> ",
		},
		{
			name:     "sources",
			args:     []string{"sources", "--url", ts.URL, "--token-file", tokFile},
			wantCode: cli.ExitOK,
			wantOut:  "src_demo_api",
		},
		{
			name:     "views",
			args:     []string{"views", "--url", ts.URL, "--token-file", tokFile},
			wantCode: cli.ExitOK,
			wantOut:  "NAME",
		},
		{
			name:     "diagnostics-op",
			args:     []string{"diagnostics", "--url", ts.URL, "--token-file", opFile},
			wantCode: cli.ExitOK,
			wantOut:  "\"store\"",
		},
		{
			name:     "diagnostics-read-forbidden",
			args:     []string{"diagnostics", "--url", ts.URL, "--token-file", tokFile},
			wantCode: cli.ExitError,
		},
		{
			name:     "version",
			args:     []string{"version"},
			wantCode: cli.ExitOK,
			wantOut:  "sqlite_version",
		},
		{
			name:     "update-missing-subcommand",
			args:     []string{"update"},
			wantCode: cli.ExitError,
		},
		{
			name:     "update-apply-invalid-repo",
			args:     []string{"update", "apply", "-repo", "not-a-slug"},
			wantCode: cli.ExitError,
		},
		{
			name:     "ship-help",
			args:     []string{"ship", "--help"},
			wantCode: cli.ExitOK,
		},
		{
			name:     "ship-reject-plaintext-token",
			args:     []string{"ship", "--url", ts.URL, "--token", "bad", "--stdin"},
			wantCode: cli.ExitUsage,
		},
		{
			name:     "ship-reject-unit-injection",
			args:     []string{"ship", "--url", ts.URL, "--token-file", tokFile, "--unit", "--bad"},
			wantCode: cli.ExitUsage,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			handled, code := dispatchSubcommand(ctx, tc.args, &out, &errBuf)
			if !handled {
				t.Fatalf("expected %v to be handled", tc.args)
			}
			if code != tc.wantCode {
				t.Fatalf("code=%d want %d (stdout=%s stderr=%s)", code, tc.wantCode, out.String(), errBuf.String())
			}
			if tc.wantOut != "" && !strings.Contains(out.String(), tc.wantOut) {
				t.Fatalf("stdout missing %q:\n%s", tc.wantOut, out.String())
			}
		})
	}

	t.Run("ship-stdin-e2e", func(t *testing.T) {
		writeFile := filepath.Join(dir, "write.token")
		if err := os.WriteFile(writeFile, []byte(localWrite+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		line := `{"level":"INFO","msg":"ship dispatch test event"}` + "\n"
		handled, code := dispatchSubcommandWithStdin(
			ctx,
			[]string{"ship", "--url", ts.URL, "--token-file", writeFile, "--stdin", "--flush-interval", "50ms"},
			strings.NewReader(line),
			&out,
			&errBuf,
		)
		if !handled {
			t.Fatal("expected ship subcommand to be handled")
		}
		if code != cli.ExitOK {
			t.Fatalf("ship stdin code=%d want 0 (stderr=%s)", code, errBuf.String())
		}
	})

	t.Run("mcp-stdin-e2e", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		in := strings.Join([]string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"dispatch","version":"1.0"}}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledge_query_logs","arguments":{"preset":"15m","limit":10}}}`,
		}, "\n") + "\n"
		handled, code := dispatchSubcommandWithStdin(
			ctx,
			[]string{"mcp", "--url", ts.URL, "--token-file", tokFile},
			strings.NewReader(in),
			&out,
			&errBuf,
		)
		if !handled {
			t.Fatal("expected mcp subcommand to be handled")
		}
		if code != cli.ExitOK {
			t.Fatalf("mcp code=%d want 0 (stderr=%s)", code, errBuf.String())
		}
		if !strings.Contains(out.String(), `"ledge-mcp"`) || !strings.Contains(out.String(), "dispatch test error") {
			t.Fatalf("unexpected mcp stdout:\n%s", out.String())
		}
		if strings.Contains(out.String(), readTok) || strings.Contains(errBuf.String(), readTok) {
			t.Fatal("mcp output leaked read token")
		}
	})

	t.Run("mcp-reject-plaintext-token", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		handled, code := dispatchSubcommandWithStdin(
			ctx,
			[]string{"mcp", "--url", ts.URL, "--token", "bad"},
			strings.NewReader(""),
			&out,
			&errBuf,
		)
		if !handled || code != cli.ExitUsage {
			t.Fatalf("handled=%v code=%d want true/%d", handled, code, cli.ExitUsage)
		}
	})
}
