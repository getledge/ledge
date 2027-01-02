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
	mode, status, _, err := cfg.record(ctx)
	if err != nil || status != "available" || mode != ModeAuto || cfg.Apply == nil {
		return status, err
	}
	if err := cfg.Apply(ctx); err != nil {
		return "", err
	}
	return "installing", nil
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
