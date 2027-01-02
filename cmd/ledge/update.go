package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/update"
)

func runUpdateCLI(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: ledge update [check|apply] [flags]")
	}
	switch args[0] {
	case "check":
		return runUpdateCheckCLI(ctx, args[1:], stdout)
	case "apply":
		return runUpdateApplyCLI(ctx, args[1:], stdout)
	default:
		return errors.New("usage: ledge update [check|apply] [flags]")
	}
}

func runUpdateCheckCLI(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("update check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var repo string
	fs.StringVar(&repo, "repo", update.DefaultRepoSlug, "GitHub release repository slug (owner/repo)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !update.IsValidRepoSlug(repo) {
		return errors.New("invalid -repo")
	}
	checker := update.Checker{RepoSlug: repo}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cache, err := checker.Check(cctx, Version)
	if err != nil {
		return err
	}
	out := map[string]any{
		"running":    update.DisplayVersion(Version),
		"available":  cache.Available,
		"version":    cache.Version,
		"notes":      cache.Notes,
		"checked_at": cache.CheckedAt,
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func runUpdateApplyCLI(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("update apply", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		stateDir      string
		binaryPath    string
		backupDir     string
		backupKeyFile string
		unit          string
		listenAddr    string
		origin        string
		repo          string
		healthTimeout time.Duration
	)
	fs.StringVar(&stateDir, "state", update.DefaultStateDir, "absolute private 0700 state directory")
	fs.StringVar(&binaryPath, "binary", update.DefaultBinaryPath, "absolute path to installed ledge binary")
	fs.StringVar(&backupDir, "backup-dir", update.DefaultBackupDir, "absolute backup directory for pre-upgrade snapshot")
	fs.StringVar(&backupKeyFile, "backup-key", update.DefaultBackupKeyFile, "0600 backup encryption key file (optional if absent)")
	fs.StringVar(&unit, "unit", update.DefaultUnit, "systemd service unit name")
	fs.StringVar(&listenAddr, "listen", update.DefaultListenAddr, "loopback listen address for /health readiness probe")
	fs.StringVar(&origin, "origin", "", "public origin URL for Host header on /health probe")
	fs.StringVar(&repo, "repo", update.DefaultRepoSlug, "GitHub release repository slug (owner/repo)")
	fs.DurationVar(&healthTimeout, "health-timeout", 30*time.Second, "max time to wait for restarted service health")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !filepath.IsAbs(stateDir) || !filepath.IsAbs(binaryPath) {
		return errors.New("-state and -binary must be absolute paths")
	}
	if backupDir != "" && !filepath.IsAbs(backupDir) {
		return errors.New("-backup-dir must be an absolute path")
	}
	if !update.IsValidRepoSlug(repo) {
		return errors.New("invalid -repo")
	}
	if unit == "" || strings.ContainsAny(unit, " \t\r\n/") || strings.HasPrefix(unit, "-") {
		return errors.New("invalid -unit")
	}

	cfg := update.ApplyConfig{
		Version:       Version,
		StateDir:      stateDir,
		BinaryPath:    binaryPath,
		BackupDir:     backupDir,
		BackupKeyFile: backupKeyFile,
		Unit:          unit,
		ListenAddr:    listenAddr,
		Origin:        origin,
		HealthFor:     healthTimeout,
		Checker:       update.Checker{RepoSlug: repo},
	}
	if err := update.Apply(ctx, cfg); err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]string{"status": "applied"})
}
