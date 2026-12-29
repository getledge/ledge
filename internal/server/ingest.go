package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/scott/ledge/internal/model"
	"github.com/scott/ledge/internal/storage/sqlite"
)

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		skeletonError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed", false)
		return
	}

	scope, _, ok := s.authenticateWrite(r)
	if !ok {
		s.diag.authDenied.Add(1)
		skeletonError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return
	}

	if !jsonMedia(r.Header.Get("Content-Type")) || r.Header.Get("Content-Encoding") != "" {
		skeletonError(w, http.StatusUnsupportedMediaType, "unsupported_media", "Unsupported media type", false)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			skeletonError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Payload too large", false)
			return
		}
		skeletonError(w, http.StatusBadRequest, "invalid_event", "Event validation failed", false)
		return
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	batch, err := model.ValidateBatch(raw, now)
	if err != nil {
		skeletonError(w, http.StatusBadRequest, "invalid_event", "Event validation failed", false)
		return
	}

	receipt, err := s.store.Commit(r.Context(), scope, batch)
	if err != nil {
		switch {
		case errors.Is(err, sqlite.ErrDiskGuard), errors.Is(err, sqlite.ErrStoragePressure):
			s.diag.storagePressureRejected.Add(1)
			w.Header().Set("Retry-After", "5")
			skeletonError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		case errors.Is(err, sqlite.ErrBusy):
			w.Header().Set("Retry-After", "5")
			skeletonError(w, http.StatusServiceUnavailable, "busy", "Service busy", true)
		case errors.Is(err, sqlite.ErrReplayUnsupported):
			skeletonError(w, http.StatusNotImplemented, "replay_not_supported", "Replay not supported", false)
		default:
			skeletonError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(receipt)
}

func safeError(w http.ResponseWriter, code int, errCode, msg string, retryable bool) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{
		"version": 1,
		"error": map[string]any{
			"code":      errCode,
			"message":   msg,
			"retryable": retryable,
		},
	})
}
