package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/getledge/ledge/internal/update"
)

type updateView struct {
	Running       string
	RawVersion    string
	Commit        string
	BuildTime     string
	Target        string
	IsDev         bool
	Mode          string
	Pinned        bool
	Ready         bool
	Offer         string
	Notes         string
	CheckedAt     string
	CanCheck      bool
	CanApply      bool
	Updating      bool
	LastState     string
	LastMessage   string
	LastBackup    string
	LastUpdatedAt string
	CheckError    string
}

type updateCacheEntry struct {
	ino  uint64
	mod  time.Time
	size int64
	data update.Cache
}

func (s *Server) readCachedUpdate() (update.Cache, error) {
	path := s.updateCachePath
	if path == "" {
		return update.Cache{}, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		s.updateCacheMu.Lock()
		s.updateCacheValid = false
		s.updateCacheMu.Unlock()
		if errors.Is(err, os.ErrNotExist) {
			return update.Cache{}, nil
		}
		return update.Cache{}, err
	}
	var ino uint64
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		ino = st.Ino
	}
	s.updateCacheMu.Lock()
	if s.updateCacheValid && s.updateCacheEnt.ino == ino && s.updateCacheEnt.mod.Equal(info.ModTime()) && s.updateCacheEnt.size == info.Size() {
		data := s.updateCacheEnt.data
		s.updateCacheMu.Unlock()
		return data, nil
	}
	s.updateCacheMu.Unlock()
	data, err := update.ReadCache(path, s.updateRepo)
	if err != nil {
		return update.Cache{}, err
	}
	s.updateCacheMu.Lock()
	s.updateCacheEnt = updateCacheEntry{ino: ino, mod: info.ModTime(), size: info.Size(), data: data}
	s.updateCacheValid = true
	s.updateCacheMu.Unlock()
	return data, nil
}

func (s *Server) appVersion() string {
	return update.DisplayVersion(s.version)
}

func (s *Server) hasAvailableUpdate(ctx context.Context, isOperator bool) bool {
	if !isOperator {
		return false
	}
	return s.loadUpdateView(ctx).Ready
}

func (s *Server) loadUpdateView(ctx context.Context) updateView {
	running := s.appVersion()
	isDev := running == "dev"
	stored, err := s.store.GetSetting(ctx, update.ModeKey)
	if err != nil {
		stored = ""
	}
	mode := update.ResolveMode(s.updatePinnedMode, stored)
	_, pinned := update.ParseMode(s.updatePinnedMode)

	buildTime := strings.TrimSpace(s.buildTime)
	if buildTime == "unknown" {
		buildTime = ""
	}

	uv := updateView{
		Running:    running,
		RawVersion: s.version,
		Commit:     update.ShortCommit(s.commit),
		BuildTime:  buildTime,
		Target:     runtime.GOOS + "/" + runtime.GOARCH,
		IsDev:      isDev,
		Mode:       mode,
		Pinned:     pinned,
		CanCheck:   !isDev && mode != update.ModeOff && s.updateCheck != nil,
		CanApply:   !isDev && mode != update.ModeOff && (s.updateApply != nil || s.updateTrigger != ""),
	}

	if s.updateStatusPath != "" {
		if st, serr := update.ReadStatus(s.updateStatusPath); serr == nil && st.State != "" {
			uv.LastState = st.State
			uv.LastMessage = st.Message
			uv.LastBackup = st.BackupName
			uv.LastUpdatedAt = st.UpdatedAt
			if st.State == "running" && isRecentTimestamp(st.UpdatedAt, 10*time.Minute) {
				uv.Updating = true
			}
		}
	}
	if update.TriggerPending(s.updateTrigger) {
		uv.Updating = true
	}

	if isDev || mode == update.ModeOff {
		return uv
	}

	cache, cerr := s.readCachedUpdate()
	if cerr != nil {
		return uv
	}
	uv.CheckedAt = cache.CheckedAt
	if cache.Available && update.Newer(s.version, cache.Version) {
		uv.Ready = true
		uv.Offer = update.DisplayVersion(cache.Version)
		uv.Notes = cache.Notes
	}
	return uv
}

func isRecentTimestamp(raw string, window time.Duration) bool {
	if raw == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return false
	}
	age := time.Since(t)
	return age >= -time.Minute && age <= window
}

func (s *Server) triggerUpdateApply(ctx context.Context) error {
	if s.updateApply != nil {
		return s.updateApply(ctx)
	}
	if s.updateTrigger != "" {
		return update.WriteTrigger(s.updateTrigger)
	}
	return errors.New("in-place updater not configured")
}

func (s *Server) adminUpdatesGET(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	s.renderAdminPage(w, r, sess, adminView{Section: "updates"}, http.StatusOK)
}

func (s *Server) adminUpdatesModePOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperatorPostForm(w, r)
	if !ok {
		return
	}
	if _, pinned := update.ParseMode(s.updatePinnedMode); pinned {
		s.renderAdminPage(w, r, sess, adminView{
			Section: "updates",
			Notice:  "Update policy is pinned by server configuration.",
		}, http.StatusOK)
		return
	}
	mode, valid := update.ParseMode(r.PostFormValue("mode"))
	if !valid {
		safeError(w, http.StatusBadRequest, "invalid_query", "Invalid update mode", false)
		return
	}
	if err := s.store.SetSetting(r.Context(), update.ModeKey, mode); err != nil {
		s.writeAdminStoreErr(w, err)
		return
	}
	s.renderAdminPage(w, r, sess, adminView{
		Section: "updates",
		Notice:  "Update policy saved.",
	}, http.StatusOK)
}

func (s *Server) adminUpdatesCheckPOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperatorPostForm(w, r)
	if !ok {
		return
	}
	uv := s.loadUpdateView(r.Context())
	if !uv.CanCheck {
		safeError(w, http.StatusBadRequest, "invalid_query", "Update check is unavailable for this build or mode", false)
		return
	}
	// Cap synchronous check inside the server's 5s HTTP write timeout.
	checkCtx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	if err := s.updateCheck(checkCtx); err != nil {
		s.renderAdminPage(w, r, sess, adminView{
			Section:        "updates",
			UpdateCheckErr: "Update check did not finish. Showing the last cached result.",
		}, http.StatusBadGateway)
		return
	}
	refreshed := s.loadUpdateView(r.Context())
	notice := "You are running the latest release (" + refreshed.Running + ")."
	if refreshed.Ready {
		notice = "Ledge " + refreshed.Offer + " is ready."
	}
	s.renderAdminPage(w, r, sess, adminView{
		Section: "updates",
		Notice:  notice,
	}, http.StatusOK)
}

func (s *Server) adminUpdatesApplyPOST(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireOperatorPostForm(w, r)
	if !ok {
		return
	}
	uv := s.loadUpdateView(r.Context())
	if uv.IsDev || !uv.Ready || !uv.CanApply || uv.Mode == update.ModeOff {
		safeError(w, http.StatusBadRequest, "invalid_query", "No installable update is ready", false)
		return
	}
	if err := s.triggerUpdateApply(context.Background()); err != nil {
		s.renderAdminPage(w, r, sess, adminView{
			Section:        "updates",
			UpdateCheckErr: "Could not start the in-place updater.",
		}, http.StatusBadGateway)
		return
	}
	s.renderAdminPage(w, r, sess, adminView{
		Section:        "updates",
		UpdateApplying: true,
		Notice:         "Update triggered. Ledge will restart shortly.",
	}, http.StatusOK)
}

func (s *Server) adminUpdatesStatusGET(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireOperator(w, r); !ok {
		return
	}
	uv := s.loadUpdateView(r.Context())
	payload := map[string]any{
		"version":      uv.Running,
		"commit":       uv.Commit,
		"updating":     uv.Updating,
		"ready":        uv.Ready,
		"offer":        uv.Offer,
		"last_state":   uv.LastState,
		"last_message": uv.LastMessage,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(payload)
}
