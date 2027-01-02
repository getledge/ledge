package update

import (
	"context"
	"log/slog"
	"time"
)

// RunConfig configures periodic update checks for a running Ledge server.
type RunConfig struct {
	Version      string
	PinnedMode   string
	CachePath    string
	StatusPath   string
	StoredMode   func(context.Context) (string, error)
	Startup      time.Duration
	SuccessEvery time.Duration
	RetryEvery   time.Duration
	Checker      Checker
	// Apply triggers an in-place update when ModeAuto is active. Nil disables auto-install.
	Apply func(context.Context) error
}

// Run checks once shortly after startup, then every SuccessEvery (default 6h),
// retrying transient failures after RetryEvery (default 15m).
// ModeOff and dev builds skip all outbound requests.
func Run(ctx context.Context, cfg RunConfig) {
	startup := cfg.Startup
	if startup <= 0 {
		startup = 20 * time.Second
	}
	successEvery := cfg.SuccessEvery
	if successEvery <= 0 {
		successEvery = 6 * time.Hour
	}
	retryEvery := cfg.RetryEvery
	if retryEvery <= 0 {
		retryEvery = 15 * time.Minute
	}
	if !sleepCtx(ctx, startup) {
		return
	}
	for {
		status, err := cfg.once(ctx)
		wait := successEvery
		if err != nil {
			slog.Warn("update check failed", "err", err.Error())
			wait = retryEvery
		} else {
			switch status {
			case "available":
				slog.Info("update check: newer release available")
			case "installing":
				slog.Info("update check: triggering automatic in-place update")
			case "current":
				slog.Debug("update check: up to date")
			}
		}
		if !sleepCtx(ctx, wait) {
			return
		}
	}
}

// Probe performs a single immediate update check and persists the cache without installing.
func Probe(ctx context.Context, cfg RunConfig) (Cache, error) {
	_, _, cache, err := cfg.record(ctx)
	return cache, err
}

func (cfg RunConfig) once(ctx context.Context) (string, error) {
	mode, status, cache, err := cfg.record(ctx)
	if err != nil || status != "available" || mode != ModeAuto || cfg.Apply == nil {
		return status, err
	}
	// Prevent infinite rollback/downtime loops in auto mode if a release already
	// failed, rolled back, was refused, or is actively running.
	if cfg.StatusPath != "" {
		if st, serr := ReadStatus(cfg.StatusPath); serr == nil {
			if st.State == "running" && isRecentStatusTime(st.UpdatedAt, cfg.Checker.now(), 10*time.Minute) {
				return "available", nil
			}
			if st.TargetVersion == cache.Version && (st.State == "rolled_back" || st.State == "failed" || st.State == "refused") {
				slog.Warn("update check: skipping auto-apply for previously failed release", "target", cache.Version, "last_state", st.State)
				return "available", nil
			}
		}
	}
	if err := cfg.Apply(ctx); err != nil {
		return "", err
	}
	return "installing", nil
}

func isRecentStatusTime(raw string, now time.Time, window time.Duration) bool {
	if raw == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return false
	}
	age := now.Sub(t)
	return age >= -time.Minute && age <= window
}

func (cfg RunConfig) record(ctx context.Context) (mode, status string, cache Cache, err error) {
	mode, err = cfg.resolveMode(ctx)
	if err != nil {
		return "", "", Cache{}, err
	}
	if mode == ModeOff || cfg.Version == "" || cfg.Version == "dev" {
		return mode, "skipped", Cache{}, nil
	}
	cache, err = cfg.Checker.Check(ctx, cfg.Version)
	if err != nil {
		return mode, "", Cache{}, err
	}
	if cfg.CachePath != "" {
		if err := WriteCache(cfg.CachePath, cache); err != nil {
			return mode, "", Cache{}, err
		}
	}
	if cache.Available {
		return mode, "available", cache, nil
	}
	return mode, "current", cache, nil
}

func (cfg RunConfig) resolveMode(ctx context.Context) (string, error) {
	if pinned, ok := ParseMode(cfg.PinnedMode); ok {
		return pinned, nil
	}
	var stored string
	if cfg.StoredMode != nil {
		var err error
		stored, err = cfg.StoredMode(ctx)
		if err != nil {
			return "", err
		}
	}
	return ResolveMode("", stored), nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
