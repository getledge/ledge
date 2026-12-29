package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"example.invalid/hearthlog/internal/server"
	"example.invalid/hearthlog/internal/storage/sqlite"
)

type cliConfig struct {
	stateDir         string
	listen           string
	origin           string
	tlsCert          string
	tlsKey           string
	oidcIssuer       string
	oidcClientID     string
	oidcSecretFile   string
	oidcAudience     string
	oidcAuthURL      string
	oidcTokenURL     string
	oidcJWKSURL      string
	oidcDiscoveryURL string
	bootstrapSub     string
	bootstrapWS      string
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
	if !isLoopback {
		if !useTLS {
			return false, false, errors.New("remote listen requires TLS (-tls-cert and -tls-key)")
		}
		if cfg.origin == "" || !strings.HasPrefix(cfg.origin, "https://") {
			return false, false, errors.New("remote listen requires https -origin")
		}
		if cfg.oidcIssuer == "" || cfg.oidcClientID == "" {
			return false, false, errors.New("remote listen requires OIDC (-oidc-issuer and -oidc-client-id)")
		}
	}
	if cfg.oidcIssuer != "" && cfg.oidcClientID == "" || cfg.oidcIssuer == "" && cfg.oidcClientID != "" {
		return false, false, errors.New("both -oidc-issuer and -oidc-client-id are required")
	}
	return isLoopback, useTLS, nil
}

func main() {
	var cfg cliConfig
	flag.StringVar(&cfg.stateDir, "state", "", "absolute private 0700 state directory outside repo")
	flag.StringVar(&cfg.listen, "listen", "127.0.0.1:8787", "listen address (non-loopback requires TLS + OIDC)")
	flag.StringVar(&cfg.origin, "origin", "", "public origin (defaults to http://<listen> on loopback)")
	flag.StringVar(&cfg.tlsCert, "tls-cert", "", "TLS certificate file path")
	flag.StringVar(&cfg.tlsKey, "tls-key", "", "TLS private key file path")
	flag.StringVar(&cfg.oidcIssuer, "oidc-issuer", "", "OIDC issuer https URL")
	flag.StringVar(&cfg.oidcClientID, "oidc-client-id", "", "OIDC client ID")
	flag.StringVar(&cfg.oidcSecretFile, "oidc-client-secret-file", "", "optional 0600 file containing OIDC client secret")
	flag.StringVar(&cfg.oidcAudience, "oidc-audience", "", "optional expected OIDC audience (defaults to client ID)")
	flag.StringVar(&cfg.oidcAuthURL, "oidc-auth-url", "", "optional explicit OIDC authorization endpoint")
	flag.StringVar(&cfg.oidcTokenURL, "oidc-token-url", "", "optional explicit OIDC token endpoint")
	flag.StringVar(&cfg.oidcJWKSURL, "oidc-jwks-url", "", "optional explicit OIDC JWKS endpoint")
	flag.StringVar(&cfg.oidcDiscoveryURL, "oidc-discovery-url", "", "optional explicit OIDC discovery URL")
	flag.StringVar(&cfg.bootstrapSub, "bootstrap-operator-sub", "", "optional OIDC subject to allowlist as workspace operator")
	flag.StringVar(&cfg.bootstrapWS, "bootstrap-workspace", "ws_demo_a", "workspace ID for bootstrap operator")
	flag.Parse()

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

	dbPath := filepath.Join(abs, "hearthlog.db")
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

	srvCfg := server.Config{
		Origin: cfg.origin,
		TLS:    useTLS,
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

	if isLoopback && !useTLS && srvCfg.OIDC == nil {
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

	go func() {
		slog.Info("ready", "origin", srvCfg.Origin, "tls", useTLS)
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

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		fatal("shutdown")
	}
}

func readSecretFile(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", errors.New("secret file invalid")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", errors.New("secret file perms must be private")
	}
	if fi.Size() > 4096 {
		return "", errors.New("secret file too large")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func loadOrCreateToken(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return "", errors.New("token file invalid")
		}
		if fi.Mode().Perm() != 0o600 {
			return "", errors.New("token file perms")
		}
		data, err := os.ReadFile(path)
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
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(tok); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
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
