package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/scott/ledge/internal/cli"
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
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, nil, &out, &errBuf); code != cli.ExitUsage {
		t.Fatalf("empty args code=%d want %d", code, cli.ExitUsage)
	}
}
