package server

import (
	"errors"
	"mime"
	"net/http"
	"strconv"

	"github.com/scott/ledge/internal/model"
	"github.com/scott/ledge/internal/otlp"
	"github.com/scott/ledge/internal/storage/sqlite"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

func protoMedia(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return mediaType == "application/x-protobuf" && len(params) == 0
}

// otlpIngest implements the scoped logs-only OTLP/HTTP protobuf endpoint
// (POST /v1/logs). Workspace and source identity come exclusively from the
// Bearer write-only source token. Unlike POST /api/v1/batches, OTLP has no
// 48h batch receipt deduplication and provides at-least-once semantics only.
func (s *Server) otlpIngest(w http.ResponseWriter, r *http.Request) {
	scope, tokenHash, ok := s.authenticateWrite(r)
	if !ok {
		s.diag.authDenied.Add(1)
		safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		return
	}
	if allowed, waitSec := s.limiter.allow(scope.WorkspaceID+"/"+scope.SourceID, s.store.AuthNow()); !allowed {
		s.diag.ingestRateLimited.Add(1)
		w.Header().Set("Retry-After", strconv.Itoa(waitSec))
		safeError(w, http.StatusTooManyRequests, "rate_limited", "Rate limit exceeded", true)
		return
	}
	if !protoMedia(r.Header.Get("Content-Type")) {
		s.diag.ingestRejected.Add(1)
		safeError(w, http.StatusUnsupportedMediaType, "unsupported_media", "Unsupported media type", false)
		return
	}
	body, err := readNativeBody(r)
	if err != nil {
		s.diag.ingestRejected.Add(1)
		switch {
		case errors.Is(err, errPayloadTooLarge):
			safeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Payload too large", false)
		case errors.Is(err, errUnsupportedMedia):
			safeError(w, http.StatusUnsupportedMediaType, "unsupported_media", "Unsupported media type", false)
		default:
			safeError(w, http.StatusBadRequest, "invalid_event", "OTLP payload unreadable", false)
		}
		return
	}
	events, materializedBytes, err := otlp.DecodeExportLogsRequestWithSize(body, s.store.Now())
	if err != nil {
		s.diag.ingestRejected.Add(1)
		if errors.Is(err, otlp.ErrBatchTooLarge) {
			safeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Payload too large", false)
			return
		}
		safeError(w, http.StatusBadRequest, "invalid_event", "Event validation failed", false)
		return
	}
	accepted, err := s.store.CommitOTLP(r.Context(), scope, tokenHash, events, materializedBytes)
	if err != nil {
		switch {
		case errors.Is(err, sqlite.ErrUnauthorized):
			s.diag.authDenied.Add(1)
			safeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required", false)
		case errors.Is(err, sqlite.ErrDiskGuard), errors.Is(err, sqlite.ErrStoragePressure):
			s.diag.storagePressureRejected.Add(1)
			w.Header().Set("Retry-After", "5")
			safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		case errors.Is(err, sqlite.ErrBusy):
			w.Header().Set("Retry-After", "5")
			safeError(w, http.StatusServiceUnavailable, "busy", "Service busy", true)
		case errors.Is(err, model.ErrValidation):
			s.diag.ingestRejected.Add(1)
			safeError(w, http.StatusBadRequest, "invalid_event", "Event validation failed", false)
		default:
			w.Header().Set("Retry-After", "5")
			safeError(w, http.StatusServiceUnavailable, "storage_unavailable", "Storage unavailable", true)
		}
		return
	}
	s.diag.ingestAccepted.Add(int64(accepted))
	respBytes, err := proto.Marshal(&collogspb.ExportLogsServiceResponse{})
	if err != nil {
		safeError(w, http.StatusInternalServerError, "internal", "Internal error", false)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}
