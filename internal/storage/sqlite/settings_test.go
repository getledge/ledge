package sqlite

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/getledge/ledge/internal/model"
)

func TestStoreSettingsAllowlistAndPersistence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	store, err := Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	ctx := context.Background()

	// Unset setting returns empty string with no error.
	got, err := store.GetSetting(ctx, "update_mode")
	if err != nil || got != "" {
		t.Fatalf("initial GetSetting = (%q, %v), want ('', nil)", got, err)
	}

	if err := store.SetSetting(ctx, "update_mode", "auto"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	got, err = store.GetSetting(ctx, "update_mode")
	if err != nil || got != "auto" {
		t.Fatalf("GetSetting after set = (%q, %v), want ('auto', nil)", got, err)
	}

	// Internal metadata keys must be rejected.
	for _, forbidden := range []string{"watermark", "receipt_hi", "cursor_mac", "cursor_epoch", "other"} {
		if err := store.SetSetting(ctx, forbidden, "x"); !errors.Is(err, model.ErrValidation) {
			t.Fatalf("SetSetting(%q) err = %v, want ErrValidation", forbidden, err)
		}
		if _, err := store.GetSetting(ctx, forbidden); !errors.Is(err, model.ErrValidation) {
			t.Fatalf("GetSetting(%q) err = %v, want ErrValidation", forbidden, err)
		}
	}
}
