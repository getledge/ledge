package cli

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	envURL       = "LEDGE_URL"
	envReadToken = "LEDGE_READ_TOKEN"

	maxTokenFileBytes  = 4096
	maxCACertFileBytes = 4 << 20
)

// ValidateBaseURL validates and normalizes the Ledge base URL.
//
// Security policy:
//   - https:// is accepted for any valid non-empty DNS hostname or IP literal.
//   - http:// is accepted ONLY for loopback IP literals (127.0.0.1 or [::1])
//     with an explicit port.
//   - Userinfo, query strings, fragments, and non-root paths are rejected.
func ValidateBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("endpoint URL required: pass --url or set %s", envURL)
	}
	if strings.Contains(raw, "#") {
		return "", errors.New("endpoint URL must not contain a fragment")
	}
	if strings.Contains(raw, "?") {
		return "", errors.New("endpoint URL must not contain a query string")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid endpoint URL: %w", err)
	}
	if u.User != nil {
		return "", errors.New("endpoint URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("endpoint URL must be bare scheme://host[:port]")
	}
	if u.Path != "" && u.Path != "/" || u.RawPath != "" {
		return "", errors.New("endpoint URL must not contain a path")
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", errors.New("endpoint URL has empty port")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("endpoint URL missing host")
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
			return "", errors.New("endpoint URL has invalid port")
		}
	}

	switch u.Scheme {
	case "http":
		if host != "127.0.0.1" && host != "::1" {
			return "", errors.New("http:// endpoint is only allowed for loopback IP literals (127.0.0.1 or [::1])")
		}
		if port == "" {
			return "", errors.New("http:// loopback endpoint requires an explicit port")
		}
		return u.Scheme + "://" + u.Host, nil
	case "https":
		if !isValidHost(host) {
			return "", errors.New("endpoint URL has invalid host")
		}
		return u.Scheme + "://" + u.Host, nil
	default:
		return "", errors.New("endpoint URL scheme must be https or loopback http")
	}
}

func isValidHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	return isValidHostname(host)
}

func isValidHostname(host string) bool {
	h := strings.TrimSuffix(host, ".")
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if !isAlphaNum(label[0]) || !isAlphaNum(label[len(label)-1]) {
			return false
		}
		for i := 1; i < len(label)-1; i++ {
			c := label[i]
			if !isAlphaNum(c) && c != '-' {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	for i := 0; i < len(last); i++ {
		if (last[i] >= 'a' && last[i] <= 'z') || (last[i] >= 'A' && last[i] <= 'Z') {
			return true
		}
	}
	return false
}

func isAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// LoadTokenFile safely reads a Bearer read token from a private regular file.
// Symlinks, non-regular files, and files with group/other/execute permissions
// (&0o177 != 0) are rejected.
func LoadTokenFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("token file path is empty")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("cannot open token file: %w", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("cannot stat token file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("token file must be a regular file")
	}
	if fi.Mode().Perm()&0o177 != 0 {
		return "", fmt.Errorf("insecure token file permissions %#o: must not allow group, other, or execute access (use 0600)", fi.Mode().Perm())
	}
	if fi.Size() > maxTokenFileBytes {
		return "", errors.New("token file exceeds maximum size")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("cannot read token file: %w", err)
	}
	if len(data) > maxTokenFileBytes {
		return "", errors.New("token file exceeds maximum size")
	}
	tok := strings.TrimSpace(string(data))
	if tok == "" {
		return "", errors.New("token file is empty")
	}
	if strings.ContainsAny(tok, "\r\n\x00") {
		return "", errors.New("token file contains invalid control characters")
	}
	return tok, nil
}

// LoadToken loads the read token using precedence:
// explicit tokenFile -> LEDGE_TOKEN_FILE -> LEDGE_READ_TOKEN.
func LoadToken(tokenFile string) (string, error) {
	return LoadTokenWithFallback(tokenFile, "")
}

// LoadTokenWithFallback loads the read token using precedence:
// explicit tokenFile -> LEDGE_TOKEN_FILE -> LEDGE_READ_TOKEN -> configTokenFile.
func LoadTokenWithFallback(tokenFile, configTokenFile string) (string, error) {
	if strings.TrimSpace(tokenFile) != "" {
		return LoadTokenFile(tokenFile)
	}
	if envPath := strings.TrimSpace(os.Getenv(envTokenFile)); envPath != "" {
		return LoadTokenFile(envPath)
	}
	if tok := strings.TrimSpace(os.Getenv(envReadToken)); tok != "" {
		if strings.ContainsAny(tok, "\r\n\x00") {
			return "", fmt.Errorf("%s contains invalid control characters", envReadToken)
		}
		return tok, nil
	}
	if strings.TrimSpace(configTokenFile) != "" {
		return LoadTokenFile(configTokenFile)
	}
	return "", fmt.Errorf("read token required: pass --token-file, set %s / %s, or configure token_file in cli.json", envTokenFile, envReadToken)
}

// LoadCACertPool loads a custom PEM CA certificate bundle from path.
func LoadCACertPool(path string) (*x509.CertPool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open ca-cert file: %w", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot stat ca-cert file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("ca-cert path must be a regular file")
	}
	if fi.Size() > maxCACertFileBytes {
		return nil, errors.New("ca-cert file exceeds maximum size")
	}
	pemBytes, err := io.ReadAll(io.LimitReader(f, maxCACertFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read ca-cert file: %w", err)
	}
	if len(pemBytes) > maxCACertFileBytes {
		return nil, errors.New("ca-cert file exceeds maximum size")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("ca-cert file contains no valid PEM certificates")
	}
	return pool, nil
}

func redactSecret(s, secret string) string {
	if secret == "" || s == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[REDACTED]")
}
