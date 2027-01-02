package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVersionNewerAndDisplay(t *testing.T) {
	cases := []struct {
		running   string
		candidate string
		want      bool
	}{
		{"v0.11.0", "v0.12.0", true},
		{"0.11.0", "v0.11.1", true},
		{"v0.11.0", "v1.0.0", true},
		{"v0.11.0", "v0.11.0", false},
		{"v0.12.0", "v0.11.0", false},
		{"dev", "v0.12.0", false},
		{"", "v0.12.0", false},
		{"v0.11.0", "v0.12.0-rc1", false}, // prereleases are never auto-offered
		{"v0.12.0-rc1", "v0.12.0", true},  // stable release is newer than same-version rc
		{"v0.11.0", "dev", false},
		{"v0.11.0", "v0.012.0", false}, // leading zero rejected
	}
	for _, tc := range cases {
		if got := Newer(tc.running, tc.candidate); got != tc.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", tc.running, tc.candidate, got, tc.want)
		}
	}

	if got := DisplayVersion(""); got != "dev" {
		t.Fatalf("DisplayVersion('') = %q, want dev", got)
	}
	if got := DisplayVersion("dev"); got != "dev" {
		t.Fatalf("DisplayVersion('dev') = %q, want dev", got)
	}
	if got := DisplayVersion("0.11.0"); got != "v0.11.0" {
		t.Fatalf("DisplayVersion('0.11.0') = %q, want v0.11.0", got)
	}
	if got := DisplayVersion("v0.11.0"); got != "v0.11.0" {
		t.Fatalf("DisplayVersion('v0.11.0') = %q, want v0.11.0", got)
	}
	if got := ShortCommit("abcdef123456"); got != "abcdef1" {
		t.Fatalf("ShortCommit = %q, want abcdef1", got)
	}
	if got := ShortCommit("unknown"); got != "" {
		t.Fatalf("ShortCommit('unknown') = %q, want empty", got)
	}
}

func TestModeResolve(t *testing.T) {
	if m := ResolveMode("", ""); m != ModePrompt {
		t.Fatalf("default mode = %q, want prompt", m)
	}
	if m := ResolveMode("", "auto"); m != ModeAuto {
		t.Fatalf("stored mode = %q, want auto", m)
	}
	if m := ResolveMode("off", "auto"); m != ModeOff {
		t.Fatalf("pinned mode should win: got %q, want off", m)
	}
	if _, ok := ParseMode("invalid"); ok {
		t.Fatal("invalid mode should be rejected")
	}
}

func TestCacheReadWriteAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, DefaultCacheFileName)

	// Missing cache returns zero value without error.
	c, err := ReadCache(path, DefaultRepoSlug)
	if err != nil || c.Available {
		t.Fatalf("missing cache: c=%+v err=%v", c, err)
	}

	valid := Cache{
		Available: true,
		Version:   "v0.12.0",
		Asset:     "ledge-v0.12.0-linux-amd64",
		SHA256:    strings.Repeat("a", 64),
		Notes:     "https://github.com/getledge/ledge/releases/tag/v0.12.0",
		CheckedAt: "2027-01-02T03:00:00Z",
	}
	if err := WriteCache(path, valid); err != nil {
		t.Fatalf("WriteCache: %v", err)
	}
	got, err := ReadCache(path, DefaultRepoSlug)
	if err != nil || got != valid {
		t.Fatalf("ReadCache: got=%+v err=%v want=%+v", got, err, valid)
	}

	// Tampered notes URL pointing to another domain must be rejected.
	tampered := valid
	tampered.Notes = "https://evil.example.com/releases/tag/v0.12.0"
	if err := WriteCache(path, tampered); err != nil {
		t.Fatalf("WriteCache tampered: %v", err)
	}
	if _, err := ReadCache(path, DefaultRepoSlug); err == nil {
		t.Fatal("expected tampered notes URL to be rejected")
	}

	// World-readable file permissions must be rejected.
	if err := WriteCache(path, valid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCache(path, DefaultRepoSlug); err == nil {
		t.Fatal("expected 0644 cache file to be rejected")
	}
}

func newMockReleaseServer(t *testing.T, tag string, binBytes []byte, corruptSum bool) (*httptest.Server, string) {
	t.Helper()
	sumBytes := sha256.Sum256(binBytes)
	sumHex := hex.EncodeToString(sumBytes[:])
	if corruptSum {
		sumHex = strings.Repeat("0", 64)
	}
	asset := fmt.Sprintf("ledge-%s-linux-amd64", tag)
	sumsBody := fmt.Sprintf("%s  %s\n", sumHex, asset)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			http.Redirect(w, r, "/releases/tag/"+tag, http.StatusFound)
		case "/releases/download/" + tag + "/SHA256SUMS":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(sumsBody))
		case "/releases/download/" + tag + "/" + asset:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(binBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, sumHex
}

func TestCheckerAndProbe(t *testing.T) {
	srv, sumHex := newMockReleaseServer(t, "v0.12.0", []byte("synthetic-binary-v0.12.0"), false)
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)

	checker := Checker{
		RepoSlug:    DefaultRepoSlug,
		ReleaseBase: srv.URL + "/releases",
		Client:      srv.Client(),
		Now:         func() time.Time { return now },
		GOOS:        "linux",
		GOARCH:      "amd64",
	}

	c, err := checker.Check(context.Background(), "v0.11.0")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !c.Available || c.Version != "v0.12.0" || c.SHA256 != sumHex || c.Notes != "https://github.com/getledge/ledge/releases/tag/v0.12.0" {
		t.Fatalf("unexpected cache: %+v", c)
	}

	// Same version is up to date.
	cSame, err := checker.Check(context.Background(), "v0.12.0")
	if err != nil {
		t.Fatalf("Check same: %v", err)
	}
	if cSame.Available || cSame.CheckedAt != "2027-01-02T03:04:05Z" {
		t.Fatalf("unexpected same-version cache: %+v", cSame)
	}

	// Probe writes cache and does not call Apply.
	dir := t.TempDir()
	cachePath := filepath.Join(dir, DefaultCacheFileName)
	applyCalled := false
	got, err := Probe(context.Background(), RunConfig{
		Version:   "v0.11.0",
		CachePath: cachePath,
		Checker:   checker,
		Apply: func(context.Context) error {
			applyCalled = true
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if !got.Available || applyCalled {
		t.Fatalf("Probe: got=%+v applyCalled=%v", got, applyCalled)
	}
	diskCache, err := ReadCache(cachePath, DefaultRepoSlug)
	if err != nil || !diskCache.Available || diskCache.Version != "v0.12.0" {
		t.Fatalf("diskCache: %+v err=%v", diskCache, err)
	}
}

func TestApplySuccessAndRollback(t *testing.T) {
	newBin := []byte("synthetic-ledge-v0.12.0-binary")
	oldBin := []byte("synthetic-ledge-v0.11.0-binary")
	srv, _ := newMockReleaseServer(t, "v0.12.0", newBin, false)
	now := time.Date(2027, 1, 2, 4, 0, 0, 0, time.UTC)

	t.Run("success", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		binDir := filepath.Join(root, "bin")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		binPath := filepath.Join(binDir, "ledge")
		if err := os.WriteFile(binPath, oldBin, 0o755); err != nil {
			t.Fatal(err)
		}
		triggerPath := filepath.Join(stateDir, DefaultTriggerFileName)
		if err := WriteTrigger(triggerPath); err != nil {
			t.Fatal(err)
		}

		var stopped, started, healthChecked, backedUp bool
		err := Apply(context.Background(), ApplyConfig{
			Version:       "v0.11.0",
			StateDir:      stateDir,
			BinaryPath:    binPath,
			BackupDir:     filepath.Join(root, "backups"),
			BackupKeyFile: "",
			TriggerFile:   triggerPath,
			Checker: Checker{
				RepoSlug:    DefaultRepoSlug,
				ReleaseBase: srv.URL + "/releases",
				Client:      srv.Client(),
				GOOS:        "linux",
				GOARCH:      "amd64",
			},
			Now:  func() time.Time { return now },
			Free: func(string) (uint64, error) { return 1 << 30, nil },
			ProbeBinary: func(context.Context, string) (BinaryProbeInfo, error) {
				return BinaryProbeInfo{Version: "v0.12.0", CGOEnabled: true, FTS5Enabled: true, JSONEnabled: true}, nil
			},
			Backup: func(context.Context) (string, error) {
				backedUp = true
				return "pre-upgrade-test", nil
			},
			Stop:   func(context.Context) error { stopped = true; return nil },
			Start:  func(context.Context) error { started = true; return nil },
			Health: func(context.Context) error { healthChecked = true; return nil },
		})
		if err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if !stopped || !started || !healthChecked || !backedUp {
			t.Fatalf("hooks not called: stopped=%v started=%v health=%v backup=%v", stopped, started, healthChecked, backedUp)
		}
		if TriggerPending(triggerPath) {
			t.Fatal("trigger file must be removed")
		}
		gotBin, err := os.ReadFile(binPath)
		if err != nil || string(gotBin) != string(newBin) {
			t.Fatalf("installed binary mismatch: got=%q err=%v", string(gotBin), err)
		}
		gotPrev, err := os.ReadFile(binPath + ".prev")
		if err != nil || string(gotPrev) != string(oldBin) {
			t.Fatalf("prev binary mismatch: got=%q err=%v", string(gotPrev), err)
		}
		st, err := ReadStatus(filepath.Join(stateDir, DefaultStatusFileName))
		if err != nil || st.State != "applied" || st.TargetVersion != "v0.12.0" || st.BackupName != "pre-upgrade-test" {
			t.Fatalf("unexpected apply status: %+v err=%v", st, err)
		}
	})

	t.Run("rollback_on_health_failure", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		binDir := filepath.Join(root, "bin")
		_ = os.MkdirAll(stateDir, 0o700)
		_ = os.MkdirAll(binDir, 0o755)
		binPath := filepath.Join(binDir, "ledge")
		_ = os.WriteFile(binPath, oldBin, 0o755)

		healthCalls := 0
		err := Apply(context.Background(), ApplyConfig{
			Version:    "v0.11.0",
			StateDir:   stateDir,
			BinaryPath: binPath,
			Checker: Checker{
				RepoSlug:    DefaultRepoSlug,
				ReleaseBase: srv.URL + "/releases",
				Client:      srv.Client(),
				GOOS:        "linux",
				GOARCH:      "amd64",
			},
			Now:  func() time.Time { return now },
			Free: func(string) (uint64, error) { return 1 << 30, nil },
			ProbeBinary: func(context.Context, string) (BinaryProbeInfo, error) {
				return BinaryProbeInfo{Version: "v0.12.0", CGOEnabled: true, FTS5Enabled: true, JSONEnabled: true}, nil
			},
			Backup: func(context.Context) (string, error) { return "pre-upgrade-rb", nil },
			Stop:   func(context.Context) error { return nil },
			Start:  func(context.Context) error { return nil },
			Health: func(context.Context) error {
				healthCalls++
				if healthCalls == 1 {
					return errors.New("unhealthy new binary")
				}
				return nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "rolled back") {
			t.Fatalf("expected rollback error, got %v", err)
		}
		gotBin, err := os.ReadFile(binPath)
		if err != nil || string(gotBin) != string(oldBin) {
			t.Fatalf("binary was not rolled back: got=%q err=%v", string(gotBin), err)
		}
		st, err := ReadStatus(filepath.Join(stateDir, DefaultStatusFileName))
		if err != nil || st.State != "rolled_back" {
			t.Fatalf("unexpected rollback status: %+v err=%v", st, err)
		}
	})

	t.Run("checksum_mismatch_aborts_before_stop", func(t *testing.T) {
		badSrv, _ := newMockReleaseServer(t, "v0.12.0", newBin, true)
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		binDir := filepath.Join(root, "bin")
		_ = os.MkdirAll(stateDir, 0o700)
		_ = os.MkdirAll(binDir, 0o755)
		binPath := filepath.Join(binDir, "ledge")
		_ = os.WriteFile(binPath, oldBin, 0o755)

		stopped := false
		err := Apply(context.Background(), ApplyConfig{
			Version:    "v0.11.0",
			StateDir:   stateDir,
			BinaryPath: binPath,
			Checker: Checker{
				RepoSlug:    DefaultRepoSlug,
				ReleaseBase: badSrv.URL + "/releases",
				Client:      badSrv.Client(),
				GOOS:        "linux",
				GOARCH:      "amd64",
			},
			Free:  func(string) (uint64, error) { return 1 << 30, nil },
			Stop:  func(context.Context) error { stopped = true; return nil },
			Start: func(context.Context) error { return nil },
		})
		if err == nil {
			t.Fatal("expected checksum mismatch error")
		}
		if stopped {
			t.Fatal("service must not be stopped when checksum fails")
		}
		gotBin, _ := os.ReadFile(binPath)
		if string(gotBin) != string(oldBin) {
			t.Fatalf("binary modified on checksum failure")
		}
	})

	t.Run("lock_contention_clears_trigger_file", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		_ = os.MkdirAll(stateDir, 0o700)
		lockPath := filepath.Join(stateDir, ".update.lock")
		unlock, err := acquireLock(lockPath)
		if err != nil {
			t.Fatalf("acquireLock: %v", err)
		}
		defer unlock()

		triggerPath := filepath.Join(stateDir, DefaultTriggerFileName)
		if err := WriteTrigger(triggerPath); err != nil {
			t.Fatal(err)
		}

		err = Apply(context.Background(), ApplyConfig{
			Version:     "v0.11.0",
			StateDir:    stateDir,
			LockFile:    lockPath,
			TriggerFile: triggerPath,
		})
		if err == nil || !strings.Contains(err.Error(), "already running") {
			t.Fatalf("expected lock contention error, got %v", err)
		}
		if TriggerPending(triggerPath) {
			t.Fatal("trigger file must be cleared on lock contention to prevent systemd.path trigger-limit-hit")
		}
	})

	t.Run("symlink_lock_and_chown_refused", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(root, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := acquireLock(link); err == nil {
			t.Fatal("expected symlink lock path to be rejected")
		}
		if err := chownRegularNoFollow(link, os.Getuid(), os.Getgid()); err == nil {
			t.Fatal("expected chownRegularNoFollow to reject symlink")
		}
	})
}

func TestAutoModeSkipsPreviouslyRolledBackVersion(t *testing.T) {
	srv, _ := newMockReleaseServer(t, "v0.12.0", []byte("synthetic-v0.12.0"), false)
	now := time.Date(2027, 1, 2, 5, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	cachePath := filepath.Join(dir, DefaultCacheFileName)
	statusPath := filepath.Join(dir, DefaultStatusFileName)

	// Record that v0.12.0 already rolled back.
	if err := WriteStatus(statusPath, ApplyStatus{
		State:         "rolled_back",
		FromVersion:   "v0.11.0",
		TargetVersion: "v0.12.0",
		UpdatedAt:     now.Format(time.RFC3339),
	}, -1, -1); err != nil {
		t.Fatal(err)
	}

	applyCalls := 0
	cfg := RunConfig{
		Version:    "v0.11.0",
		PinnedMode: ModeAuto,
		CachePath:  cachePath,
		StatusPath: statusPath,
		Checker: Checker{
			RepoSlug:    DefaultRepoSlug,
			ReleaseBase: srv.URL + "/releases",
			Client:      srv.Client(),
			Now:         func() time.Time { return now },
			GOOS:        "linux",
			GOARCH:      "amd64",
		},
		Apply: func(context.Context) error {
			applyCalls++
			return nil
		},
	}

	status, err := cfg.once(context.Background())
	if err != nil {
		t.Fatalf("once: %v", err)
	}
	if status != "available" || applyCalls != 0 {
		t.Fatalf("auto mode must skip rolled-back target v0.12.0: status=%q applyCalls=%d", status, applyCalls)
	}

	// A strictly newer release (v0.12.1) SHOULD trigger auto-apply.
	srv2, _ := newMockReleaseServer(t, "v0.12.1", []byte("synthetic-v0.12.1"), false)
	cfg.Checker.ReleaseBase = srv2.URL + "/releases"
	cfg.Checker.Client = srv2.Client()
	status, err = cfg.once(context.Background())
	if err != nil {
		t.Fatalf("once v0.12.1: %v", err)
	}
	if status != "installing" || applyCalls != 1 {
		t.Fatalf("auto mode should install newer v0.12.1: status=%q applyCalls=%d", status, applyCalls)
	}
}
