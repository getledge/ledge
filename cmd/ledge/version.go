package main

import (
	"context"
	"encoding/json"
	"io"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/getledge/ledge/internal/storage/sqlite"
)

// Build metadata injected at link time via:
//
//	-ldflags "-X main.Version=... -X main.Commit=... -X main.BuildTime=..."
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildTime = "unknown"
)

// VersionInfo is the safe, non-secret JSON output of `ledge version` and `ledge -version`.
type VersionInfo struct {
	Version        string `json:"version"`
	Commit         string `json:"commit"`
	BuildTime      string `json:"build_time"`
	GoVersion      string `json:"go_version"`
	GOOS           string `json:"goos"`
	GOARCH         string `json:"goarch"`
	SQLiteVersion  string `json:"sqlite_version"`
	SQLiteSourceID string `json:"sqlite_source_id"`
	FTS5Enabled    bool   `json:"fts5_enabled"`
	JSONEnabled    bool   `json:"json_enabled"`
	CGOEnabled     bool   `json:"cgo_enabled"`
}

func collectVersionInfo(ctx context.Context) (VersionInfo, error) {
	probe, err := sqlite.ProbeRuntime(ctx)
	if err != nil {
		return VersionInfo{}, err
	}
	cgoEnabled := true
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "CGO_ENABLED" {
				cgoEnabled = s.Value == "1"
				break
			}
		}
	}
	return VersionInfo{
		Version:        Version,
		Commit:         Commit,
		BuildTime:      BuildTime,
		GoVersion:      runtime.Version(),
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
		SQLiteVersion:  probe.SQLiteVersion,
		SQLiteSourceID: probe.SQLiteSourceID,
		FTS5Enabled:    probe.FTS5Enabled,
		JSONEnabled:    probe.JSONEnabled,
		CGOEnabled:     cgoEnabled,
	}, nil
}

func runVersionCLI(stdout io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	info, err := collectVersionInfo(ctx)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(info)
}
