package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTOTPCodeRFC6238Vectors(t *testing.T) {
	// RFC 6238 Appendix B SHA1 test secret: ASCII "12345678901234567890"
	secret := []byte("12345678901234567890")
	cases := []struct {
		unix int64
		want string // last 6 digits of RFC 6238 8-digit vectors
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}
	for _, tc := range cases {
		got, err := TOTPCodeAt(secret, tc.unix/30)
		if err != nil {
			t.Fatalf("TOTPCodeAt(%d): %v", tc.unix, err)
		}
		if got != tc.want {
			t.Fatalf("TOTPCodeAt(unix=%d) = %q, want %q", tc.unix, got, tc.want)
		}
	}
}

func TestNormalizeAndVerifyTOTPCode(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1234567890, 0).UTC()
	curStep := now.Unix() / 30

	codeCur, _ := TOTPCodeAt(secret, curStep)
	codePrev, _ := TOTPCodeAt(secret, curStep-1)
	codeNext, _ := TOTPCodeAt(secret, curStep+1)
	codeOld, _ := TOTPCodeAt(secret, curStep-2)

	// Accepts formatted code with space/hyphen.
	if step, ok := VerifyTOTPCode(secret, codeCur[:3]+"-"+codeCur[3:], now, -1); !ok || step != curStep {
		t.Fatalf("current step failed: step=%d ok=%v", step, ok)
	}
	if step, ok := VerifyTOTPCode(secret, codePrev[:3]+" "+codePrev[3:], now, -1); !ok || step != curStep-1 {
		t.Fatalf("prev step failed: step=%d ok=%v", step, ok)
	}
	if step, ok := VerifyTOTPCode(secret, codeNext, now, -1); !ok || step != curStep+1 {
		t.Fatalf("next step failed: step=%d ok=%v", step, ok)
	}
	// Rejects code outside ±1 step window.
	if _, ok := VerifyTOTPCode(secret, codeOld, now, -1); ok {
		t.Fatal("expected code from curStep-2 to be rejected")
	}
	// Rejects replay of already-used step or older step.
	if _, ok := VerifyTOTPCode(secret, codeCur, now, curStep); ok {
		t.Fatal("expected replay of curStep to be rejected")
	}
	if _, ok := VerifyTOTPCode(secret, codePrev, now, curStep); ok {
		t.Fatal("expected older step than lastStep to be rejected")
	}
	// Rejects malformed inputs.
	for _, bad := range []string{"", "12345", "1234567", "12a456"} {
		if _, ok := NormalizeTOTPCode(bad); ok {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestStoreOwnerTOTPLifecycleAndReplayProtection(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	base := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	now := base
	store.SetAuthClock(func() time.Time { return now })

	ctx := context.Background()
	tok, err := store.EnsureOwnerAndCreateSetupLink(ctx, "owner_demo", "ws_prod", false)
	if err != nil {
		t.Fatalf("EnsureOwnerAndCreateSetupLink: %v", err)
	}
	hash, err := HashOwnerPassword("synthetic-password-1234")
	if err != nil {
		t.Fatalf("HashOwnerPassword: %v", err)
	}
	if _, err := store.ConsumeOwnerSetupLink(ctx, tok, hash); err != nil {
		t.Fatalf("ConsumeOwnerSetupLink: %v", err)
	}

	has, err := store.HasConfirmedOwnerTOTP(ctx, "owner_demo")
	if err != nil || has {
		t.Fatalf("expected no confirmed TOTP yet, got has=%v err=%v", has, err)
	}

	// EnsurePendingOwnerTOTP is idempotent across page reloads before confirmation.
	sec1, err := store.EnsurePendingOwnerTOTP(ctx, "owner_demo")
	if err != nil || len(sec1) != totpSecretBytes {
		t.Fatalf("EnsurePendingOwnerTOTP 1: len=%d err=%v", len(sec1), err)
	}
	sec2, err := store.EnsurePendingOwnerTOTP(ctx, "owner_demo")
	if err != nil || FormatTOTPSecret(sec1) != FormatTOTPSecret(sec2) {
		t.Fatalf("EnsurePendingOwnerTOTP 2 changed secret: %v", err)
	}

	// Wrong code fails confirmation.
	if err := store.ConfirmOwnerTOTP(ctx, "owner_demo", "000000"); err == nil {
		// Edge case: if 000000 happened to match, try 999999
		if err2 := store.ConfirmOwnerTOTP(ctx, "owner_demo", "999999"); err2 == nil {
			t.Fatal("expected bad TOTP confirmation to fail")
		}
	}

	// Valid code confirms TOTP.
	step0 := now.Unix() / 30
	code0, _ := TOTPCodeAt(sec1, step0)
	if err := store.ConfirmOwnerTOTP(ctx, "owner_demo", code0); err != nil {
		t.Fatalf("ConfirmOwnerTOTP: %v", err)
	}
	has, err = store.HasConfirmedOwnerTOTP(ctx, "owner_demo")
	if err != nil || !has {
		t.Fatalf("expected confirmed TOTP, got has=%v err=%v", has, err)
	}

	// Replaying the same confirmation code for login MUST fail.
	if err := store.VerifyAndConsumeOwnerTOTP(ctx, "owner_demo", code0); err != ErrTOTPInvalid {
		t.Fatalf("expected replay of step0 to fail with ErrTOTPInvalid, got %v", err)
	}

	// Next 30s window succeeds once, then rejects replay.
	now = base.Add(30 * time.Second)
	code1, _ := TOTPCodeAt(sec1, step0+1)
	if err := store.VerifyAndConsumeOwnerTOTP(ctx, "owner_demo", code1); err != nil {
		t.Fatalf("VerifyAndConsumeOwnerTOTP step1: %v", err)
	}
	if err := store.VerifyAndConsumeOwnerTOTP(ctx, "owner_demo", code1); err != ErrTOTPInvalid {
		t.Fatalf("expected replay of step1 to fail with ErrTOTPInvalid, got %v", err)
	}

	// resetPasskeys=true clears owner_totp too.
	if _, err := store.EnsureOwnerAndCreateSetupLink(ctx, "owner_demo", "ws_prod", true); err != nil {
		t.Fatalf("EnsureOwnerAndCreateSetupLink reset: %v", err)
	}
	has, err = store.HasConfirmedOwnerTOTP(ctx, "owner_demo")
	if err != nil || has {
		t.Fatalf("expected reset to clear confirmed TOTP, got has=%v err=%v", has, err)
	}
}
