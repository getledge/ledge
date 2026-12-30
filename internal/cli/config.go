package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	envConfig    = "LEDGE_CONFIG"
	envTokenFile = "LEDGE_TOKEN_FILE"
	envCACert    = "LEDGE_CA_CERT"
	envTimeout   = "LEDGE_TIMEOUT"

	maxConfigFileBytes = 16 * 1024
)

// FileConfig holds non-secret default connection settings for the Ledge CLI.
// Plaintext tokens are intentionally forbidden in this file; point TokenFile
// at a separate 0600 token file instead.
type FileConfig struct {
	URL       string `json:"url"`
	TokenFile string `json:"token_file"`
	CACert    string `json:"ca_cert"`
	Timeout   string `json:"timeout"`
}

// DefaultConfigPath returns the default per-user CLI configuration path:
// $XDG_CONFIG_HOME/ledge/cli.json when XDG_CONFIG_HOME is set, otherwise
// $HOME/.config/ledge/cli.json.
func DefaultConfigPath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "ledge", "cli.json")
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".config", "ledge", "cli.json")
}

// LoadConfigFile safely reads and validates a private (0600) non-secret JSON
// CLI config file. Symlinks, non-regular files, files with group/other/execute
// permissions, oversized files, and unknown JSON keys (such as "token") are
// rejected.
func LoadConfigFile(path string) (FileConfig, error) {
	if strings.TrimSpace(path) == "" {
		return FileConfig{}, errors.New("config file path is empty")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return FileConfig{}, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return FileConfig{}, fmt.Errorf("cannot stat config file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return FileConfig{}, errors.New("config file must be a regular file")
	}
	if fi.Mode().Perm()&0o177 != 0 {
		return FileConfig{}, fmt.Errorf("insecure config file permissions %#o: must not allow group, other, or execute access (use 0600)", fi.Mode().Perm())
	}
	if fi.Size() > maxConfigFileBytes {
		return FileConfig{}, errors.New("config file exceeds maximum size")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return FileConfig{}, fmt.Errorf("cannot read config file: %w", err)
	}
	if len(data) > maxConfigFileBytes {
		return FileConfig{}, errors.New("config file exceeds maximum size")
	}

	var cfg FileConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return FileConfig{}, fmt.Errorf("invalid config file JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return FileConfig{}, errors.New("invalid config file JSON: trailing content")
	}

	cfg.URL = strings.TrimSpace(cfg.URL)
	cfg.TokenFile = strings.TrimSpace(cfg.TokenFile)
	cfg.CACert = strings.TrimSpace(cfg.CACert)
	cfg.Timeout = strings.TrimSpace(cfg.Timeout)

	if cfg.URL != "" {
		if _, err := ValidateBaseURL(cfg.URL); err != nil {
			return FileConfig{}, fmt.Errorf("invalid config url: %w", err)
		}
	}
	if strings.ContainsAny(cfg.TokenFile, "\r\n\x00") {
		return FileConfig{}, errors.New("invalid config token_file: contains control characters")
	}
	if strings.ContainsAny(cfg.CACert, "\r\n\x00") {
		return FileConfig{}, errors.New("invalid config ca_cert: contains control characters")
	}
	if cfg.Timeout != "" {
		d, err := time.ParseDuration(cfg.Timeout)
		if err != nil || d <= 0 {
			return FileConfig{}, fmt.Errorf("invalid config timeout %q: must be a positive duration", cfg.Timeout)
		}
	}
	return cfg, nil
}

func loadEffectiveConfig(explicitPath string) (FileConfig, error) {
	path := strings.TrimSpace(explicitPath)
	explicit := path != ""
	if !explicit {
		if envPath := strings.TrimSpace(os.Getenv(envConfig)); envPath != "" {
			path = envPath
			explicit = true
		}
	}
	if !explicit {
		path = DefaultConfigPath()
		if path == "" {
			return FileConfig{}, nil
		}
	}
	cfg, err := LoadConfigFile(path)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return FileConfig{}, nil
		}
		return FileConfig{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

type durationFlag struct {
	val time.Duration
	set bool
}

func (d *durationFlag) String() string {
	if d == nil {
		return DefaultTimeout.String()
	}
	return d.val.String()
}

func (d *durationFlag) Set(s string) error {
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.val = v
	d.set = true
	return nil
}
