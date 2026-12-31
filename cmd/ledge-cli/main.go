package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/getledge/ledge/internal/cli"
)

// Build metadata injected at link time via:
//
//	-ldflags "-X main.Version=... -X main.Commit=... -X main.BuildTime=..."
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildTime = "unknown"
)

type cliVersionInfo struct {
	Version    string `json:"version"`
	Commit     string `json:"commit"`
	BuildTime  string `json:"build_time"`
	GoVersion  string `json:"go_version"`
	GOOS       string `json:"goos"`
	GOARCH     string `json:"goarch"`
	CGOEnabled bool   `json:"cgo_enabled"`
	Mode       string `json:"mode"`
}

func init() {
	cli.Version = Version
}

func printCLIUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: ledge <subcommand> [flags]")
	fmt.Fprintln(w, "Headless subcommands: query, tail, detail, context, sources, views, diagnostics, errors, mcp")
	fmt.Fprintln(w, "Utility subcommands:  version")
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWithStdin(ctx, args, os.Stdin, stdout, stderr)
}

func runWithStdin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printCLIUsage(stderr)
		return cli.ExitUsage
	}
	switch args[0] {
	case "-h", "--help", "help":
		printCLIUsage(stdout)
		return cli.ExitOK
	case "version", "-version", "--version":
		info := cliVersionInfo{
			Version:    Version,
			Commit:     Commit,
			BuildTime:  BuildTime,
			GoVersion:  runtime.Version(),
			GOOS:       runtime.GOOS,
			GOARCH:     runtime.GOARCH,
			CGOEnabled: false,
			Mode:       "cli",
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(info); err != nil {
			fmt.Fprintf(stderr, "ledge: %v\n", err)
			return cli.ExitError
		}
		return cli.ExitOK
	}
	return cli.RunWithStdin(ctx, args, stdin, stdout, stderr)
}

func main() {
	syscall.Umask(0o077)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if code := run(ctx, os.Args[1:], os.Stdout, os.Stderr); code != 0 {
		os.Exit(code)
	}
}
