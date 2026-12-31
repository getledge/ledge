package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

func TestHTTPStoragePressureDiskGuardAndDiagnostics(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	freeBytes := int64(50 << 30)
	totalBytes := int64(100 << 30)
	store.SetDiskStatFunc(func(string) (sqlite.DiskStat, error) {
		return sqlite.DiskStat{FreeBytes: freeBytes, TotalBytes: totalBytes}, nil
	})

	readTok := strings.Repeat("a", 64)
	writeTok := strings.Repeat("b", 64)

	var srv *Server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.ServeHTTP(w, r)
	}))
	defer ts.Close()
	origin := ts.URL

	srv, err = NewWithConfig(store, Config{
		Origin:     origin,
		ReadToken:  readTok,
		WriteToken: writeTok,
	})
	if err != nil {
		t.Fatal(err)
	}

	postNative := func(batchID string) *http.Response {
		t.Helper()
		raw, _ := json.Marshal(model.Batch{
			Version: model.NativeVersion,
			BatchID: batchID,
			Events: []model.Event{{
				EventID:        batchID,
				EventTime:      now.Format(time.RFC3339Nano),
				SeverityNumber: 9,
				SeverityText:   "INFO",
				Message:        "disk guard http test",
				Attributes:     json.RawMessage(`{}`),
			}},
		})
		req, _ := http.NewRequest(http.MethodPost, origin+"/api/v1/batches", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+writeTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Healthy disk -> 200 OK.
	resp := postNative("40000000-0000-4000-8000-000000000001")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthy ingest: got %d want 200", resp.StatusCode)
	}

	// Trigger disk guard (<20% free) -> 503 storage_unavailable with Retry-After.
	freeBytes = 10 << 30
	resp = postNative("40000000-0000-4000-8000-000000000002")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("disk guard ingest: got %d want 503 body=%s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("Retry-After") != "5" {
		t.Fatalf("expected Retry-After: 5, got %q", resp.Header.Get("Retry-After"))
	}
	if !strings.Contains(string(body), `"storage_unavailable"`) {
		t.Fatalf("expected storage_unavailable error code, got %s", string(body))
	}

	// Restore disk headroom -> ingest recovers to 200 OK.
	freeBytes = 50 << 30
	resp = postNative("40000000-0000-4000-8000-000000000003")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("recovered ingest: got %d want 200", resp.StatusCode)
	}

	// Sign in via local operator login to verify /admin/diagnostics exposes Slice 10 fields.
	opClient, _ := loginLocalOperator(t, ts, origin, readTok)
	diagResp, err := opClient.Get(origin + "/admin/diagnostics")
	if err != nil {
		t.Fatal(err)
	}
	diagBody, _ := io.ReadAll(diagResp.Body)
	diagResp.Body.Close()
	if diagResp.StatusCode != http.StatusOK {
		t.Fatalf("admin diagnostics: got %d body=%s", diagResp.StatusCode, string(diagBody))
	}
	var doc map[string]any
	if err := json.Unmarshal(diagBody, &doc); err != nil {
		t.Fatalf("unmarshal diagnostics: %v", err)
	}
	if doc["storage_pressure_rejected"].(float64) < 1 {
		t.Fatalf("expected storage_pressure_rejected >= 1, got %v", doc["storage_pressure_rejected"])
	}
	storeDoc, ok := doc["store"].(map[string]any)
	if !ok {
		t.Fatalf("missing store object in diagnostics: %v", doc)
	}
	for _, field := range []string{
		"retention_lag_seconds",
		"retention_alarm",
		"wal_size_bytes",
		"wal_busy",
		"wal_log_frames",
		"wal_checkpointed_frames",
		"checkpoint_lag_seconds",
		"last_checkpoint_ok",
		"oldest_active_reader_age_ms",
		"freelist_pages",
		"db_size_bytes",
		"free_disk_bytes",
		"disk_guard_active",
		"wal_hard_cap_active",
		"last_backup_ok",
		"backup_age_seconds",
		"backup_age_alarm",
	} {
		if _, exists := storeDoc[field]; !exists {
			t.Fatalf("diagnostics store missing required Slice 10 field %q", field)
		}
	}
	// Ensure no secrets or state directory paths leak into diagnostics.
	if bytes.Contains(diagBody, []byte(readTok)) || bytes.Contains(diagBody, []byte(writeTok)) || bytes.Contains(diagBody, []byte(dir)) {
		t.Fatalf("diagnostics leaked token or local path")
	}

	// Also verify retention lag alarm maps to HTTP 503 storage_unavailable.
	store.SetClock(func() time.Time { return now.Add(7*24*time.Hour + 20*time.Minute) })
	if _, _, err := store.RefreshRetentionLag(context.Background()); err != nil {
		t.Fatal(err)
	}
	resp = postNative("40000000-0000-4000-8000-000000000004")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "5" || !strings.Contains(string(body), `"storage_unavailable"`) {
		t.Fatalf("retention alarm ingest: status=%d retry=%q body=%s", resp.StatusCode, resp.Header.Get("Retry-After"), string(body))
	}
}

func loginLocalOperator(t *testing.T, ts *httptest.Server, origin, readTok string) (*http.Client, string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	form := "token=" + readTok
	req, _ := http.NewRequest(http.MethodPost, origin+"/login", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("local login status: %d", resp.StatusCode)
	}
	return client, ""
}
