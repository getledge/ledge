package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/getledge/ledge/internal/storage/sqlite"
)

const (
	DefaultStateDir      = "/var/lib/ledge"
	DefaultBinaryPath    = "/usr/local/bin/ledge"
	DefaultBackupDir     = "/var/backups/ledge"
	DefaultBackupKeyFile = "/etc/ledge/backup.key"
	DefaultUnit          = "ledge.service"
	DefaultListenAddr    = "127.0.0.1:8787"
	DefaultLockFile      = "/run/ledge-update.lock"
	defaultHealthWait    = 30 * time.Second
)

// BinaryProbeInfo is the subset of `ledge version` JSON checked before installing a candidate binary.
type BinaryProbeInfo struct {
	Version     string `json:"version"`
	FTS5Enabled bool   `json:"fts5_enabled"`
	JSONEnabled bool   `json:"json_enabled"`
	CGOEnabled  bool   `json:"cgo_enabled"`
}

// ApplyConfig configures one atomic in-place update run (typically executed as root
// by ledge-update.service via /usr/local/sbin/ledge-update).
type ApplyConfig struct {
	Version       string
	StateDir      string
	BinaryPath    string
	BackupDir     string
	BackupKeyFile string
	Unit          string
	ListenAddr    string
	Origin        string
	TriggerFile   string
	StatusFile    string
	CacheFile     string
	LockFile      string
	HealthFor     time.Duration
	Checker       Checker
	Now           func() time.Time

	// Test / operational overrides; nil uses production defaults.
	Free        func(string) (uint64, error)
	ProbeBinary func(ctx context.Context, binPath string) (BinaryProbeInfo, error)
	Backup      func(ctx context.Context) (string, error)
	Stop        func(ctx context.Context) error
	Start       func(ctx context.Context) error
	Health      func(ctx context.Context) error
}

// Apply downloads the latest verified release, runs a pre-upgrade online backup
// (when configured), atomically replaces the binary, restarts the service, and
// rolls back automatically if the new binary fails health checks.
func Apply(ctx context.Context, cfg ApplyConfig) error {
	cfg = cfg.withDefaults()

	unlock, err := acquireLock(cfg.LockFile)
	if err != nil {
		// Another update already holds the lock; clear any queued trigger file so
		// systemd.path (PathExists=) does not loop into trigger-limit-hit.
		if cfg.TriggerFile != "" {
			_ = os.Remove(cfg.TriggerFile)
		}
		return errors.New("another update is already running")
	}
	defer unlock()

	uid, gid := dirOwner(cfg.StateDir)
	writeStatus := func(st ApplyStatus) {
		st.UpdatedAt = cfg.Now().UTC().Format(time.RFC3339)
		if cfg.StatusFile != "" {
			_ = WriteStatus(cfg.StatusFile, st, uid, gid)
		}
	}

	if cfg.Version == "" || cfg.Version == "dev" {
		writeStatus(ApplyStatus{
			State:       "refused",
			FromVersion: DisplayVersion(cfg.Version),
			Message:     "In-place updates are disabled for dev builds.",
		})
		if cfg.TriggerFile != "" {
			_ = os.Remove(cfg.TriggerFile)
		}
		return errors.New("update refused: dev build")
	}

	// Write "running" status BEFORE removing TriggerFile so the UI poller never
	// observes TriggerPending==false alongside a stale prior failed/rolled_back status.
	writeStatus(ApplyStatus{
		State:       "running",
		FromVersion: DisplayVersion(cfg.Version),
		Message:     "Checking and downloading latest release...",
	})
	if cfg.TriggerFile != "" {
		_ = os.Remove(cfg.TriggerFile)
	}

	rel, err := cfg.Checker.FetchLatest(ctx)
	if err != nil {
		writeStatus(ApplyStatus{
			State:       "failed",
			FromVersion: DisplayVersion(cfg.Version),
			Message:     "Could not fetch latest release metadata.",
		})
		return fmt.Errorf("fetch release: %w", err)
	}
	if !Newer(cfg.Version, rel.Version) {
		if cfg.CacheFile != "" {
			_ = WriteCacheOwned(cfg.CacheFile, Cache{
				Available: false,
				CheckedAt: cfg.Now().UTC().Format(time.RFC3339),
			}, uid, gid)
		}
		writeStatus(ApplyStatus{
			State:         "refused",
			FromVersion:   DisplayVersion(cfg.Version),
			TargetVersion: rel.Version,
			Message:       "Already running the latest release.",
		})
		return errors.New("already up to date")
	}

	binDir := filepath.Dir(cfg.BinaryPath)
	if err := checkDiskSpace(cfg.Free, binDir, cfg.StateDir); err != nil {
		writeStatus(ApplyStatus{
			State:         "failed",
			FromVersion:   DisplayVersion(cfg.Version),
			TargetVersion: rel.Version,
			Message:       "Insufficient free disk space to apply update.",
		})
		return err
	}

	stagedPath := filepath.Join(binDir, ".ledge-staged-"+rel.Version)
	_ = os.Remove(stagedPath)
	defer os.Remove(stagedPath)

	if err := cfg.Checker.DownloadBinary(ctx, rel, stagedPath); err != nil {
		writeStatus(ApplyStatus{
			State:         "failed",
			FromVersion:   DisplayVersion(cfg.Version),
			TargetVersion: rel.Version,
			Message:       "Release binary download or SHA-256 verification failed.",
		})
		return fmt.Errorf("download binary: %w", err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(stagedPath, 0, 0); err != nil {
			writeStatus(ApplyStatus{
				State:         "failed",
				FromVersion:   DisplayVersion(cfg.Version),
				TargetVersion: rel.Version,
				Message:       "Failed to set ownership on staged binary.",
			})
			return err
		}
	}
	if err := os.Chmod(stagedPath, 0o755); err != nil {
		writeStatus(ApplyStatus{
			State:         "failed",
			FromVersion:   DisplayVersion(cfg.Version),
			TargetVersion: rel.Version,
			Message:       "Failed to set permissions on staged binary.",
		})
		return err
	}

	probe, err := cfg.ProbeBinary(ctx, stagedPath)
	if err != nil || !probe.CGOEnabled || !probe.FTS5Enabled || !probe.JSONEnabled || DisplayVersion(probe.Version) != rel.Version {
		writeStatus(ApplyStatus{
			State:         "failed",
			FromVersion:   DisplayVersion(cfg.Version),
			TargetVersion: rel.Version,
			Message:       "Downloaded binary failed runtime verification probe.",
		})
		return errors.New("staged binary probe failed")
	}

	backupName, err := cfg.runPreUpgradeBackup(ctx, uid, gid)
	if err != nil {
		writeStatus(ApplyStatus{
			State:         "failed",
			FromVersion:   DisplayVersion(cfg.Version),
			TargetVersion: rel.Version,
			Message:       "Pre-upgrade online backup failed; update aborted safely.",
		})
		return fmt.Errorf("pre-upgrade backup: %w", err)
	}

	prevPath := cfg.BinaryPath + ".prev"
	if err := copyBinaryAtomic(cfg.BinaryPath, prevPath); err != nil {
		writeStatus(ApplyStatus{
			State:         "failed",
			FromVersion:   DisplayVersion(cfg.Version),
			TargetVersion: rel.Version,
			BackupName:    backupName,
			Message:       "Could not preserve previous binary for rollback.",
		})
		return fmt.Errorf("preserve previous binary: %w", err)
	}

	if err := cfg.Stop(ctx); err != nil {
		writeStatus(ApplyStatus{
			State:         "failed",
			FromVersion:   DisplayVersion(cfg.Version),
			TargetVersion: rel.Version,
			BackupName:    backupName,
			Message:       "Failed to stop service before binary swap.",
		})
		return fmt.Errorf("stop service: %w", err)
	}

	if err := os.Rename(stagedPath, cfg.BinaryPath); err != nil {
		_ = cfg.Start(ctx)
		writeStatus(ApplyStatus{
			State:         "failed",
			FromVersion:   DisplayVersion(cfg.Version),
			TargetVersion: rel.Version,
			BackupName:    backupName,
			Message:       "Failed to install new binary; previous binary kept.",
		})
		return fmt.Errorf("swap binary: %w", err)
	}

	if err := cfg.Start(ctx); err != nil || cfg.Health(ctx) != nil {
		slog.Warn("update apply: new binary failed startup/health; rolling back", "target", rel.Version)
		rbErr := cfg.rollback(ctx, prevPath)
		if rbErr != nil {
			writeStatus(ApplyStatus{
				State:         "failed",
				FromVersion:   DisplayVersion(cfg.Version),
				TargetVersion: rel.Version,
				BackupName:    backupName,
				Message:       "New binary failed health check and automatic rollback failed.",
			})
			return fmt.Errorf("rollback failed: %w", rbErr)
		}
		writeStatus(ApplyStatus{
			State:         "rolled_back",
			FromVersion:   DisplayVersion(cfg.Version),
			TargetVersion: rel.Version,
			BackupName:    backupName,
			Message:       fmt.Sprintf("Update to %s failed health check and was rolled back to %s.", rel.Version, DisplayVersion(cfg.Version)),
		})
		return errors.New("update rolled back")
	}

	if cfg.CacheFile != "" {
		_ = WriteCacheOwned(cfg.CacheFile, Cache{
			Available: false,
			CheckedAt: cfg.Now().UTC().Format(time.RFC3339),
		}, uid, gid)
	}
	writeStatus(ApplyStatus{
		State:         "applied",
		FromVersion:   DisplayVersion(cfg.Version),
		TargetVersion: rel.Version,
		BackupName:    backupName,
		Message:       fmt.Sprintf("Updated from %s to %s.", DisplayVersion(cfg.Version), rel.Version),
	})
	slog.Info("update apply: installed", "from", DisplayVersion(cfg.Version), "to", rel.Version, "backup", backupName)
	return nil
}

func (cfg ApplyConfig) withDefaults() ApplyConfig {
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir
	}
	if cfg.BinaryPath == "" {
		cfg.BinaryPath = DefaultBinaryPath
	}
	if cfg.BackupDir == "" {
		cfg.BackupDir = DefaultBackupDir
	}
	if cfg.BackupKeyFile == "" {
		cfg.BackupKeyFile = DefaultBackupKeyFile
	}
	if cfg.Unit == "" {
		cfg.Unit = DefaultUnit
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.TriggerFile == "" {
		cfg.TriggerFile = filepath.Join(cfg.StateDir, DefaultTriggerFileName)
	}
	if cfg.StatusFile == "" {
		cfg.StatusFile = filepath.Join(cfg.StateDir, DefaultStatusFileName)
	}
	if cfg.CacheFile == "" {
		cfg.CacheFile = filepath.Join(cfg.StateDir, DefaultCacheFileName)
	}
	if cfg.LockFile == "" {
		if cfg.StateDir == DefaultStateDir {
			cfg.LockFile = DefaultLockFile
		} else {
			cfg.LockFile = filepath.Join(cfg.StateDir, ".update.lock")
		}
	}
	if cfg.HealthFor <= 0 {
		cfg.HealthFor = defaultHealthWait
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Free == nil {
		cfg.Free = statFreeBytes
	}
	if cfg.ProbeBinary == nil {
		cfg.ProbeBinary = probeBinaryDefault
	}
	if cfg.Stop == nil {
		cfg.Stop = func(ctx context.Context) error { return runSystemctl(ctx, "stop", cfg.Unit) }
	}
	if cfg.Start == nil {
		cfg.Start = func(ctx context.Context) error { return runSystemctl(ctx, "start", cfg.Unit) }
	}
	if cfg.Health == nil {
		cfg.Health = func(ctx context.Context) error {
			return pollHealth(ctx, cfg.ListenAddr, cfg.Origin, cfg.HealthFor)
		}
	}
	return cfg
}

func (cfg ApplyConfig) rollback(ctx context.Context, prevPath string) error {
	_ = cfg.Stop(ctx)
	if err := copyBinaryAtomic(prevPath, cfg.BinaryPath); err != nil {
		return err
	}
	if err := cfg.Start(ctx); err != nil {
		return err
	}
	return cfg.Health(ctx)
}

func (cfg ApplyConfig) runPreUpgradeBackup(ctx context.Context, uid, gid int) (string, error) {
	if cfg.Backup != nil {
		return cfg.Backup(ctx)
	}
	if cfg.BackupKeyFile == "" || cfg.BackupDir == "" {
		return "", nil
	}
	if _, err := os.Stat(cfg.BackupKeyFile); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	dbPath := filepath.Join(cfg.StateDir, "ledge.db")
	if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	key, err := sqlite.ParseBackupKeyFile(cfg.BackupKeyFile)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(cfg.BackupDir, 0o700); err != nil {
		return "", err
	}
	name := "pre-upgrade-" + cfg.Now().UTC().Format("20060102T150405Z")
	if os.Geteuid() == 0 && uid >= 0 && gid >= 0 {
		defer func() {
			_ = chownDirNoFollow(cfg.BackupDir, uid, gid)
			for _, p := range []string{
				filepath.Join(cfg.BackupDir, ".backup.lock"),
				dbPath,
				dbPath + "-wal",
				dbPath + "-shm",
			} {
				_ = chownRegularNoFollow(p, uid, gid)
			}
		}()
	}
	bctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	man, err := sqlite.OnlineBackupFile(bctx, dbPath, sqlite.BackupConfig{
		DestDir:    cfg.BackupDir,
		Key:        key,
		Timeout:    5 * time.Minute,
		BackupName: name,
	})
	if err != nil {
		return "", err
	}
	if os.Geteuid() == 0 && uid >= 0 && gid >= 0 {
		if man.SnapshotFile != "" {
			_ = chownRegularNoFollow(filepath.Join(cfg.BackupDir, filepath.Base(man.SnapshotFile)), uid, gid)
		}
		_ = chownRegularNoFollow(filepath.Join(cfg.BackupDir, name+".manifest.json"), uid, gid)
	}
	return name, nil
}

func probeBinaryDefault(ctx context.Context, binPath string) (BinaryProbeInfo, error) {
	if lddPath, err := exec.LookPath("ldd"); err == nil {
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		out, _ := exec.CommandContext(pctx, lddPath, binPath).CombinedOutput()
		cancel()
		if strings.Contains(string(out), "not found") {
			return BinaryProbeInfo{}, errors.New("shared library dependency missing")
		}
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pctx, binPath, "version").Output()
	if err != nil {
		return BinaryProbeInfo{}, err
	}
	var info BinaryProbeInfo
	if err := json.Unmarshal(out, &info); err != nil {
		return BinaryProbeInfo{}, err
	}
	return info, nil
}

func runSystemctl(ctx context.Context, action, unit string) error {
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(sctx, "systemctl", action, unit)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s %s: %v (%s)", action, unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func pollHealth(ctx context.Context, listenAddr, origin string, timeout time.Duration) error {
	hostHeader := listenAddr
	if origin != "" {
		if u, err := url.Parse(origin); err == nil && u.Host != "" {
			hostHeader = u.Host
		}
	}
	healthURL := "http://" + listenAddr + "/health"
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(timeout)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		if err != nil {
			return err
		}
		req.Host = hostHeader
		resp, err := client.Do(req)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == "ok" {
				return nil
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return errors.New("service health check timed out")
		}
		if !sleepCtx(ctx, 500*time.Millisecond) {
			return ctx.Err()
		}
	}
}

func checkDiskSpace(freeFn func(string) (uint64, error), dirs ...string) error {
	const minRequired uint64 = 128 << 20 // 128 MiB minimum free headroom
	for _, d := range dirs {
		if d == "" {
			continue
		}
		free, err := freeFn(d)
		if err != nil {
			return err
		}
		if free < minRequired {
			return errors.New("insufficient free disk space")
		}
	}
	return nil
}

func statFreeBytes(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

func dirOwner(path string) (int, int) {
	fi, err := os.Stat(path)
	if err != nil {
		return -1, -1
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid)
	}
	return -1, -1
}

func chownRegularNoFollow(path string, uid, gid int) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	return f.Chown(uid, gid)
}

func chownDirNoFollow(path string, uid, gid int) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.IsDir() {
		return errors.New("not a directory")
	}
	return f.Chown(uid, gid)
}

func acquireLock(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("lock file is not regular")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func copyBinaryAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".ledge-bin-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := tmp.Chown(0, 0); err != nil {
			return err
		}
	}
	if err := tmp.Chmod(0o755); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	ok = true
	return nil
}
