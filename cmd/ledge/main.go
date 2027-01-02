package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/getledge/ledge/internal/alerts"
	"github.com/getledge/ledge/internal/cli"
	"github.com/getledge/ledge/internal/server"
	"github.com/getledge/ledge/internal/ship"
	"github.com/getledge/ledge/internal/storage/sqlite"
	"github.com/getledge/ledge/internal/update"
)

type cliConfig struct {
	stateDir           string
	listen             string
	origin             string
	tlsCert            string
	tlsKey             string
	trustTLSProxy      bool
	ownerAuth          bool
	mcpAllowTriage     bool
	oidcIssuer         string
	oidcClientID       string
	oidcSecretFile     string
	oidcAudience       string
	oidcAuthURL        string
	oidcTokenURL       string
	oidcJWKSURL        string
	oidcDiscoveryURL   string
	bootstrapSub       string
	bootstrapWS        string
	retentionInterval  time.Duration
	checkpointInterval time.Duration
	diskReserveBytes   int64
	diskReservePercent float64
	updateMode         string
	updateTrigger      string
	updateRepo         string
}

func validateStartupConfig(cfg cliConfig) (isLoopback bool, useTLS bool, err error) {
	if cfg.stateDir == "" {
		return false, false, errors.New("state directory required")
	}
	if !filepath.IsAbs(cfg.stateDir) {
		return false, false, errors.New("state must be absolute")
	}
	host, port, err := net.SplitHostPort(cfg.listen)
	if err != nil || port == "" {
		return false, false, errors.New("listen format")
	}
	ip := net.ParseIP(host)
	isLoopback = ip != nil && ip.IsLoopback()
	useTLS = cfg.tlsCert != "" || cfg.tlsKey != ""
	if useTLS && (cfg.tlsCert == "" || cfg.tlsKey == "") {
		return false, false, errors.New("both tls-cert and tls-key are required")
	}
	hasOIDC := cfg.oidcIssuer != "" && cfg.oidcClientID != ""
	if cfg.oidcIssuer != "" && cfg.oidcClientID == "" || cfg.oidcIssuer == "" && cfg.oidcClientID != "" {
		return false, false, errors.New("both -oidc-issuer and -oidc-client-id are required")
	}
	if cfg.trustTLSProxy {
		if !isLoopback {
			return false, false, errors.New("-trust-tls-proxy requires a loopback -listen address")
		}
		if useTLS {
			return false, false, errors.New("-trust-tls-proxy cannot be combined with -tls-cert/-tls-key")
		}
		if cfg.origin == "" || !strings.HasPrefix(cfg.origin, "https://") {
			return false, false, errors.New("-trust-tls-proxy requires an https:// -origin")
		}
		if !hasOIDC && !cfg.ownerAuth {
			return false, false, errors.New("-trust-tls-proxy requires -owner-auth or OIDC (-oidc-issuer and -oidc-client-id)")
		}
	}
	if !isLoopback {
		if !useTLS {
			return false, false, errors.New("remote listen requires TLS (-tls-cert and -tls-key)")
		}
		if cfg.origin == "" || !strings.HasPrefix(cfg.origin, "https://") {
			return false, false, errors.New("remote listen requires https -origin")
		}
		if !hasOIDC && !cfg.ownerAuth {
			return false, false, errors.New("remote listen requires -owner-auth or OIDC (-oidc-issuer and -oidc-client-id)")
		}
	}
	return isLoopback, useTLS, nil
}

func init() {
	cli.Version = Version
}

func isHeadlessCLISubcommand(cmd string) bool {
	switch cmd {
	case "query", "tail", "detail", "context", "sources", "views", "diagnostics", "errors", "mcp":
		return true
	default:
		return false
	}
}

func dispatchSubcommand(ctx context.Context, args []string, stdout, stderr io.Writer) (handled bool, exitCode int) {
	return dispatchSubcommandWithStdin(ctx, args, os.Stdin, stdout, stderr)
}

func dispatchSubcommandWithStdin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (handled bool, exitCode int) {
	if len(args) == 0 {
		return false, 0
	}
	switch args[0] {
	case "version", "-version", "--version":
		if err := runVersionCLI(stdout); err != nil {
			slog.Error("version probe failed", "err", err.Error())
			return true, 1
		}
		return true, 0
	case "backup":
		if err := runBackupCLI(args[1:], stdout); err != nil {
			slog.Error("backup failed", "err", err.Error())
			return true, 1
		}
		return true, 0
	case "restore":
		if err := runRestoreCLI(args[1:], stdout); err != nil {
			slog.Error("restore failed", "err", err.Error())
			return true, 1
		}
		return true, 0
	case "setup-owner":
		if err := runSetupOwnerCLI(args[1:], stdout); err != nil {
			slog.Error("setup-owner failed", "err", err.Error())
			return true, 1
		}
		return true, 0
	case "update":
		if err := runUpdateCLI(ctx, args[1:], stdout, stderr); err != nil {
			slog.Error("update failed", "err", err.Error())
			return true, 1
		}
		return true, 0
	case "ship":
		return true, ship.Run(ctx, args[1:], stdin, stdout, stderr)
	case "serve":
		return false, 0
	default:
		if isHeadlessCLISubcommand(args[0]) {
			return true, cli.RunWithStdin(ctx, args, stdin, stdout, stderr)
		}
		return false, 0
	}
}

func main() {
	syscall.Umask(0o077)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if handled, code := dispatchSubcommand(ctx, os.Args[1:], os.Stdout, os.Stderr); handled {
		if code != 0 {
			os.Exit(code)
		}
		return
	}
	serveArgs := os.Args[1:]
	if len(serveArgs) > 0 && serveArgs[0] == "serve" {
		serveArgs = serveArgs[1:]
	}
	runServe(serveArgs)
}

func runBackupCLI(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		stateDir     string
		destDir      string
		stagingDir   string
		keyFile      string
		backupName   string
		timeout      time.Duration
		pagesPerStep int
	)
	fs.StringVar(&stateDir, "state", "", "absolute private 0700 state directory containing ledge.db")
	fs.StringVar(&destDir, "dest", "", "absolute private 0700 destination directory for encrypted backup")
	fs.StringVar(&stagingDir, "staging", "", "optional private 0700 staging directory (defaults to -dest)")
	fs.StringVar(&keyFile, "key-file", "", "private 0600 file containing 32-byte raw or 64-char hex encryption key")
	fs.StringVar(&backupName, "name", "", "optional snapshot base name")
	fs.DurationVar(&timeout, "timeout", 5*time.Minute, "overall backup timeout")
	fs.IntVar(&pagesPerStep, "pages-per-step", 64, "SQLite backup pages per incremental step")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if stateDir == "" || !filepath.IsAbs(stateDir) {
		return errors.New("-state must be an absolute path")
	}
	if destDir == "" || !filepath.IsAbs(destDir) {
		return errors.New("-dest must be an absolute path")
	}
	if stagingDir != "" && !filepath.IsAbs(stagingDir) {
		return errors.New("-staging must be an absolute path")
	}
	if keyFile == "" {
		return errors.New("-key-file is required")
	}
	key, err := sqlite.ParseBackupKeyFile(keyFile)
	if err != nil {
		return err
	}
	dbPath := filepath.Join(stateDir, "ledge.db")
	ctx, cancel := context.WithTimeout(context.Background(), timeout+5*time.Second)
	defer cancel()
	man, err := sqlite.OnlineBackupFile(ctx, dbPath, sqlite.BackupConfig{
		DestDir:      destDir,
		StagingDir:   stagingDir,
		Key:          key,
		PagesPerStep: pagesPerStep,
		Timeout:      timeout,
		BackupName:   backupName,
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(man)
}

func runRestoreCLI(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		manifestPath string
		snapshotPath string
		targetDir    string
		keyFile      string
	)
	fs.StringVar(&manifestPath, "manifest", "", "path to verified backup .manifest.json")
	fs.StringVar(&snapshotPath, "snapshot", "", "optional path to encrypted snapshot file (defaults to manifest snapshot_file)")
	fs.StringVar(&targetDir, "target-state", "", "absolute clean isolated 0700 state directory (must not contain existing DB/sidecars)")
	fs.StringVar(&keyFile, "key-file", "", "private 0600 file containing 32-byte raw or 64-char hex encryption key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if manifestPath == "" {
		return errors.New("-manifest is required")
	}
	if targetDir == "" || !filepath.IsAbs(targetDir) {
		return errors.New("-target-state must be an absolute path")
	}
	if keyFile == "" {
		return errors.New("-key-file is required")
	}
	key, err := sqlite.ParseBackupKeyFile(keyFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rep, err := sqlite.RestoreFromBackup(ctx, sqlite.RestoreConfig{
		ManifestPath: manifestPath,
		SnapshotPath: snapshotPath,
		TargetDir:    targetDir,
		Key:          key,
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

func runSetupOwnerCLI(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("setup-owner", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		stateDir      string
		username      string
		workspace     string
		origin        string
		resetPasskeys bool
	)
	fs.StringVar(&stateDir, "state", "", "absolute private 0700 state directory containing ledge.db")
	fs.StringVar(&username, "username", "", "owner username")
	fs.StringVar(&workspace, "workspace", "ws_prod", "workspace ID")
	fs.StringVar(&origin, "origin", "", "public origin URL (e.g., https://logs.example.com) for printing the setup link")
	fs.BoolVar(&resetPasskeys, "reset-passkeys", false, "clear existing passkeys and active owner sessions before issuing a new setup link")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if stateDir == "" || !filepath.IsAbs(stateDir) {
		return errors.New("-state must be an absolute path")
	}
	if !sqlite.IsValidOwnerUsername(username) {
		return errors.New("invalid -username")
	}
	if !sqlite.IsValidIdentifier(workspace) {
		return errors.New("invalid -workspace")
	}

	abs, err := filepath.Abs(stateDir)
	if err != nil {
		return errors.New("invalid state path")
	}
	if fi, err := os.Lstat(abs); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			return errors.New("state directory must be a non-symlink 0700 directory")
		}
	} else if os.IsNotExist(err) {
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return err
		}
	} else {
		return err
	}

	store, err := sqlite.Open(filepath.Join(abs, "ledge.db"))
	if err != nil {
		return err
	}
	defer store.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tok, err := store.EnsureOwnerAndCreateSetupLink(ctx, username, workspace, resetPasskeys)
	if err != nil {
		return err
	}

	setupPath := "/setup/" + tok
	setupURL := setupPath
	if o := strings.TrimRight(strings.TrimSpace(origin), "/"); o != "" {
		setupURL = o + setupPath
	}
	out := map[string]any{
		"status":         "ok",
		"username":       username,
		"workspace_id":   workspace,
		"reset_passkeys": resetPasskeys,
		"expires_in":     "15m",
		"setup_path":     setupPath,
		"setup_url":      setupURL,
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func parseServeFlags(args []string, errHandling flag.ErrorHandling) (cliConfig, bool, error) {
	var cfg cliConfig
	var showVersion bool
	fs := flag.NewFlagSet("ledge", errHandling)
	fs.BoolVar(&showVersion, "version", false, "print build and SQLite runtime version JSON and exit")
	fs.StringVar(&cfg.stateDir, "state", "", "absolute private 0700 state directory outside repo")
	fs.StringVar(&cfg.listen, "listen", "127.0.0.1:8787", "listen address (non-loopback requires TLS + OIDC)")
	fs.StringVar(&cfg.origin, "origin", "", "public origin (defaults to http://<listen> on loopback)")
	fs.StringVar(&cfg.tlsCert, "tls-cert", "", "TLS certificate file path")
	fs.StringVar(&cfg.tlsKey, "tls-key", "", "TLS private key file path")
	fs.BoolVar(&cfg.trustTLSProxy, "trust-tls-proxy", false, "trust local loopback reverse proxy for TLS termination (requires loopback -listen, https -origin, and -owner-auth or OIDC)")
	fs.BoolVar(&cfg.ownerAuth, "owner-auth", false, "enable built-in owner password + WebAuthn passkey 2FA sign-in")
	fs.BoolVar(&cfg.mcpAllowTriage, "mcp-allow-triage", false, "opt-in: enable ledge_update_error_status mutation tool on POST /mcp (still requires operator_read token)")
	fs.StringVar(&cfg.oidcIssuer, "oidc-issuer", "", "OIDC issuer https URL")
	fs.StringVar(&cfg.oidcClientID, "oidc-client-id", "", "OIDC client ID")
	fs.StringVar(&cfg.oidcSecretFile, "oidc-client-secret-file", "", "optional 0600 file containing OIDC client secret")
	fs.StringVar(&cfg.oidcAudience, "oidc-audience", "", "optional expected OIDC audience (defaults to client ID)")
	fs.StringVar(&cfg.oidcAuthURL, "oidc-auth-url", "", "optional explicit OIDC authorization endpoint")
	fs.StringVar(&cfg.oidcTokenURL, "oidc-token-url", "", "optional explicit OIDC token endpoint")
	fs.StringVar(&cfg.oidcJWKSURL, "oidc-jwks-url", "", "optional explicit OIDC JWKS endpoint")
	fs.StringVar(&cfg.oidcDiscoveryURL, "oidc-discovery-url", "", "optional explicit OIDC discovery URL")
	fs.StringVar(&cfg.bootstrapSub, "bootstrap-operator-sub", "", "optional OIDC subject to allowlist as workspace operator")
	fs.StringVar(&cfg.bootstrapWS, "bootstrap-workspace", "ws_demo_a", "workspace ID for bootstrap operator")
	fs.DurationVar(&cfg.retentionInterval, "retention-interval", time.Minute, "background retention worker interval")
	fs.DurationVar(&cfg.checkpointInterval, "checkpoint-interval", 5*time.Second, "background checkpoint worker interval")
	fs.Int64Var(&cfg.diskReserveBytes, "disk-reserve-bytes", 100<<20, "minimum free disk bytes before disk guard rejects ingest")
	fs.Float64Var(&cfg.diskReservePercent, "disk-reserve-percent", 20.0, "minimum free disk percentage before disk guard rejects ingest")
	fs.StringVar(&cfg.updateMode, "update-mode", "", "optional pinned update policy override: prompt, auto, or off (env LEDGE_UPDATE_MODE)")
	fs.StringVar(&cfg.updateTrigger, "update-trigger", "", "optional absolute trigger file path inside -state watched by systemd ledge-update.path")
	fs.StringVar(&cfg.updateRepo, "update-repo", update.DefaultRepoSlug, "GitHub release repository slug (owner/repo) for update checks")
	if err := fs.Parse(args); err != nil {
		return cliConfig{}, false, err
	}
	return cfg, showVersion, nil
}

func runServe(args []string) {
	cfg, showVersion, _ := parseServeFlags(args, flag.ExitOnError)
	if showVersion {
		if err := runVersionCLI(os.Stdout); err != nil {
			fatal("version probe")
		}
		return
	}

	isLoopback, useTLS, err := validateStartupConfig(cfg)
	if err != nil {
		fatal(err.Error())
	}

	abs, err := filepath.Abs(cfg.stateDir)
	if err != nil {
		fatal("state path")
	}
	if fi, err := os.Lstat(abs); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			fatal("state invalid")
		}
		if fi.Mode().Perm() != 0o700 {
			fatal("state perms")
		}
	} else if !os.IsNotExist(err) {
		fatal("state stat")
	} else if err := os.MkdirAll(abs, 0o700); err != nil {
		fatal("state mkdir")
	}

	dbPath := filepath.Join(abs, "ledge.db")
	store, err := sqlite.Open(dbPath)
	if err != nil {
		logOpenFailure(slog.Default(), err)
		os.Exit(1)
	}
	defer store.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := store.Probe(ctx); err != nil {
		fatal("db probe")
	}

	retCfg := sqlite.DefaultRetentionConfig()
	if cfg.retentionInterval > 0 {
		retCfg.Interval = cfg.retentionInterval
	}
	store.SetRetentionConfig(retCfg)

	cpCfg := sqlite.DefaultCheckpointConfig()
	if cfg.checkpointInterval > 0 {
		cpCfg.Interval = cfg.checkpointInterval
	}
	if cfg.diskReserveBytes >= 0 {
		cpCfg.MinFreeDiskBytes = cfg.diskReserveBytes
	}
	if cfg.diskReservePercent >= 0 {
		cpCfg.MinFreeDiskPercent = cfg.diskReservePercent
	}
	store.SetCheckpointConfig(cpCfg)
	store.StartBackgroundMaintenance()

	updateRepo := strings.TrimSpace(cfg.updateRepo)
	if updateRepo == "" {
		updateRepo = update.DefaultRepoSlug
	}
	if !update.IsValidRepoSlug(updateRepo) {
		fatal("invalid -update-repo")
	}
	pinnedUpdateMode := strings.TrimSpace(cfg.updateMode)
	if pinnedUpdateMode == "" {
		pinnedUpdateMode = strings.TrimSpace(os.Getenv("LEDGE_UPDATE_MODE"))
	}
	if pinnedUpdateMode != "" {
		if _, ok := update.ParseMode(pinnedUpdateMode); !ok {
			fatal("invalid update mode (must be prompt, auto, or off)")
		}
	}
	updateTrigger := strings.TrimSpace(cfg.updateTrigger)
	if updateTrigger != "" {
		if !filepath.IsAbs(updateTrigger) {
			fatal("-update-trigger must be an absolute path")
		}
		cleanTrigger := filepath.Clean(updateTrigger)
		rel, err := filepath.Rel(abs, cleanTrigger)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			fatal("-update-trigger must be inside -state")
		}
		updateTrigger = cleanTrigger
	}

	updateCachePath := filepath.Join(abs, update.DefaultCacheFileName)
	updateStatusPath := filepath.Join(abs, update.DefaultStatusFileName)
	updateRunCfg := update.RunConfig{
		Version:    Version,
		PinnedMode: pinnedUpdateMode,
		CachePath:  updateCachePath,
		StatusPath: updateStatusPath,
		StoredMode: func(c context.Context) (string, error) {
			return store.GetSetting(c, update.ModeKey)
		},
		Checker: update.Checker{RepoSlug: updateRepo},
	}
	var updateApplyFn func(context.Context) error
	if updateTrigger != "" {
		updateApplyFn = func(context.Context) error {
			return update.WriteTrigger(updateTrigger)
		}
		updateRunCfg.Apply = updateApplyFn
	}

	srvCfg := server.Config{
		Origin:           cfg.origin,
		TLS:              useTLS,
		TrustTLSProxy:    cfg.trustTLSProxy,
		OwnerAuth:        cfg.ownerAuth,
		MCPAllowTriage:   cfg.mcpAllowTriage,
		Version:          Version,
		Commit:           Commit,
		BuildTime:        BuildTime,
		UpdateRepo:       updateRepo,
		UpdatePinnedMode: pinnedUpdateMode,
		UpdateCachePath:  updateCachePath,
		UpdateStatusPath: updateStatusPath,
		UpdateTrigger:    updateTrigger,
		UpdateCheckFunc: func(c context.Context) error {
			_, err := update.Probe(c, updateRunCfg)
			return err
		},
		UpdateApplyFunc: updateApplyFn,
	}
	if srvCfg.Origin == "" {
		scheme := "http://"
		if useTLS {
			scheme = "https://"
		}
		srvCfg.Origin = scheme + cfg.listen
	}

	if cfg.oidcIssuer != "" {
		var secret string
		if cfg.oidcSecretFile != "" {
			s, err := readSecretFile(cfg.oidcSecretFile)
			if err != nil {
				fatal("oidc secret file")
			}
			secret = s
		}
		srvCfg.OIDC = &server.OIDCConfig{
			Issuer:                cfg.oidcIssuer,
			ClientID:              cfg.oidcClientID,
			ClientSecret:          secret,
			Audience:              cfg.oidcAudience,
			RedirectURL:           srvCfg.Origin + "/auth/callback",
			AuthorizationEndpoint: cfg.oidcAuthURL,
			TokenEndpoint:         cfg.oidcTokenURL,
			JWKSURL:               cfg.oidcJWKSURL,
			DiscoveryURL:          cfg.oidcDiscoveryURL,
		}
		if cfg.bootstrapSub != "" {
			if err := store.UpsertMembership(ctx, sqlite.Membership{
				Issuer:      cfg.oidcIssuer,
				Subject:     cfg.bootstrapSub,
				WorkspaceID: cfg.bootstrapWS,
				Role:        sqlite.RoleOperator,
				Active:      true,
			}); err != nil {
				fatal("bootstrap membership")
			}
		}
	}

	allowLoopbackWebhooks := isLoopback && !useTLS && !cfg.trustTLSProxy && !cfg.ownerAuth && srvCfg.OIDC == nil
	if allowLoopbackWebhooks {
		readTok, err := loadOrCreateToken(filepath.Join(abs, "read.token"))
		if err != nil {
			fatal("read token")
		}
		writeTok, err := loadOrCreateToken(filepath.Join(abs, "write.token"))
		if err != nil {
			fatal("write token")
		}
		srvCfg.ReadToken = readTok
		srvCfg.WriteToken = writeTok
	}

	alertEngine := alerts.NewEngine(store, alerts.Config{
		AllowLoopbackHTTP: allowLoopbackWebhooks,
	})
	defer alertEngine.Close()
	srvCfg.Alerts = alertEngine

	srv, err := server.NewWithConfig(store, srvCfg)
	if err != nil {
		fatal("server init")
	}

	httpSrv := &http.Server{
		Addr:              cfg.listen,
		Handler:           srv,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		ReadHeaderTimeout: 2 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    16384,
	}
	if useTLS {
		httpSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}

	updateCtx, cancelUpdates := context.WithCancel(context.Background())
	defer cancelUpdates()
	go update.Run(updateCtx, updateRunCfg)

	go func() {
		slog.Info("ready", "origin", srvCfg.Origin, "version", update.DisplayVersion(Version), "tls", useTLS)
		var serveErr error
		if useTLS {
			serveErr = httpSrv.ListenAndServeTLS(cfg.tlsCert, cfg.tlsKey)
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			fatal("http serve")
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	cancelUpdates()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		fatal("shutdown")
	}
	alertEngine.Close()
}

func readSecretFile(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("secret file invalid")
	}
	if fi.Mode().Perm()&0o177 != 0 {
		return "", errors.New("secret file perms must be private")
	}
	if fi.Size() > 4096 {
		return "", errors.New("secret file too large")
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return "", err
	}
	if len(data) > 4096 {
		return "", errors.New("secret file too large")
	}
	return strings.TrimSpace(string(data)), nil
}

func loadOrCreateToken(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err == nil {
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() {
			return "", errors.New("token file invalid")
		}
		if fi.Mode().Perm()&0o177 != 0 {
			return "", errors.New("token file perms")
		}
		if fi.Size() > 128 {
			return "", errors.New("token length")
		}
		data, err := io.ReadAll(io.LimitReader(f, 129))
		if err != nil {
			return "", err
		}
		if len(data) != 64 {
			return "", errors.New("token length")
		}
		if _, err := hex.DecodeString(string(data)); err != nil {
			return "", errors.New("token hex")
		}
		return string(data), nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}

	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	nf, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return "", err
	}
	if err := nf.Chmod(0o600); err != nil {
		nf.Close()
		return "", err
	}
	if _, err := nf.WriteString(tok); err != nil {
		nf.Close()
		return "", err
	}
	if err := nf.Close(); err != nil {
		return "", err
	}
	return tok, nil
}

func logOpenFailure(logger *slog.Logger, err error) {
	if errors.Is(err, sqlite.ErrOlderSlice) {
		logger.Error("database is from an older slice and cannot be opened; start the service with a new -state directory")
		return
	}
	logger.Error("fatal", "msg", "db open")
}

func fatal(msg string) {
	slog.Error("fatal", "msg", msg)
	os.Exit(1)
}
