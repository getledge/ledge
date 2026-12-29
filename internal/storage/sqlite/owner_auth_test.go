package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOwnerPasswordHash(t *testing.T) {
	if _, err := HashOwnerPassword("short"); err == nil {
		t.Fatal("short password must be rejected")
	}
	if _, err := HashOwnerPassword(strings.Repeat("x", MaxOwnerPassLen+1)); err == nil {
		t.Fatal("overlong password must be rejected")
	}
	hash, err := HashOwnerPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("HashOwnerPassword: %v", err)
	}
	if !VerifyOwnerPassword(hash, "correct-horse-battery-staple") {
		t.Fatal("valid password rejected")
	}
	if VerifyOwnerPassword(hash, "wrong-password-12345") {
		t.Fatal("wrong password accepted")
	}
	if VerifyOwnerPassword("not-a-hash", "correct-horse-battery-staple") {
		t.Fatal("malformed hash accepted")
	}
}

func TestOwnerSetupLinkPasskeysChallengesAndStagedSessions(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()
	ctx := context.Background()

	// 1. Setup link creation, validation, single-use consumption.
	tok, err := store.EnsureOwnerAndCreateSetupLink(ctx, "scott", "ws_prod", false)
	if err != nil || len(tok) != 64 {
		t.Fatalf("EnsureOwnerAndCreateSetupLink: len=%d err=%v", len(tok), err)
	}
	acct, err := store.ValidateOwnerSetupLink(ctx, tok)
	if err != nil || acct.Username != "scott" || acct.WorkspaceID != "ws_prod" || len(acct.WebAuthnHandle) != 32 {
		t.Fatalf("ValidateOwnerSetupLink: %+v err=%v", acct, err)
	}
	hash, err := HashOwnerPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	acct2, err := store.ConsumeOwnerSetupLink(ctx, tok, hash)
	if err != nil || acct2.PasswordHash != hash {
		t.Fatalf("ConsumeOwnerSetupLink: %+v err=%v", acct2, err)
	}
	if _, err := store.ConsumeOwnerSetupLink(ctx, tok, hash); err != ErrSetupInvalid {
		t.Fatalf("replayed setup link: got %v want ErrSetupInvalid", err)
	}

	// 2. Passkey add, list, record use, last-passkey guard, remove.
	id1, err := store.AddOwnerPasskey(ctx, OwnerPasskey{
		Username:  "scott",
		CredID:    []byte("cred-1"),
		PublicKey: []byte("pub-1"),
		Name:      "MacBook",
	})
	if err != nil || id1 <= 0 {
		t.Fatalf("AddOwnerPasskey 1: id=%d err=%v", id1, err)
	}
	if err := store.RemoveOwnerPasskey(ctx, "scott", id1); err != ErrLastPasskey {
		t.Fatalf("removing only passkey: got %v want ErrLastPasskey", err)
	}
	id2, err := store.AddOwnerPasskey(ctx, OwnerPasskey{
		Username:  "scott",
		CredID:    []byte("cred-2"),
		PublicKey: []byte("pub-2"),
		Name:      "iPhone",
	})
	if err != nil || id2 <= 0 {
		t.Fatalf("AddOwnerPasskey 2: id=%d err=%v", id2, err)
	}
	if err := store.RecordOwnerPasskeyUse(ctx, id1, 7, true); err != nil {
		t.Fatalf("RecordOwnerPasskeyUse: %v", err)
	}
	keys, err := store.ListOwnerPasskeys(ctx, "scott")
	if err != nil || len(keys) != 2 || keys[0].SignCount != 7 || keys[0].LastUsedAt == nil {
		t.Fatalf("ListOwnerPasskeys: %+v err=%v", keys, err)
	}
	if err := store.RemoveOwnerPasskey(ctx, "scott", id2); err != nil {
		t.Fatalf("RemoveOwnerPasskey 2: %v", err)
	}

	// 3. Staged session cannot be read by GetSession until promoted.
	now := store.AuthNow().UTC()
	oldHash := strings.Repeat("a", 64)
	newHash := strings.Repeat("b", 64)
	if err := store.CreateStagedSession(ctx, Session{
		SessionHash: oldHash,
		WorkspaceID: "ws_prod",
		Role:        RoleOperator,
		Issuer:      "owner",
		Subject:     "scott",
		CSRF:        strings.Repeat("c", 64),
		CreatedAt:   now.UnixMicro(),
		ExpiresAt:   now.Add(5 * time.Minute).UnixMicro(),
	}, SessionStagePasskeyLogin, false); err != nil {
		t.Fatalf("CreateStagedSession: %v", err)
	}
	if _, err := store.GetSession(ctx, oldHash); err != ErrUnauthorized {
		t.Fatalf("staged session must not pass GetSession, got %v", err)
	}
	if _, err := store.GetStagedSession(ctx, oldHash, SessionStagePasskeyLogin); err != nil {
		t.Fatalf("GetStagedSession: %v", err)
	}

	// 4. WebAuthn challenge single-use & session binding.
	chalTok := strings.Repeat("1", 64)
	if err := store.SaveWebAuthnChallenge(ctx, chalTok, PurposePasskeyLogin, oldHash, `{"c":1}`); err != nil {
		t.Fatalf("SaveWebAuthnChallenge: %v", err)
	}
	if _, err := store.TakeWebAuthnChallenge(ctx, chalTok, PurposePasskeyLogin, newHash); err != ErrChallenge {
		t.Fatalf("wrong session must not take challenge: %v", err)
	}
	data, err := store.TakeWebAuthnChallenge(ctx, chalTok, PurposePasskeyLogin, oldHash)
	if err != nil || data != `{"c":1}` {
		t.Fatalf("TakeWebAuthnChallenge: %q err=%v", data, err)
	}
	if _, err := store.TakeWebAuthnChallenge(ctx, chalTok, PurposePasskeyLogin, oldHash); err != ErrChallenge {
		t.Fatalf("replayed challenge must fail: %v", err)
	}

	// 5. Promote staged session atomically revokes staged session and activates full session.
	if err := store.PromoteStagedSession(ctx, oldHash, Session{
		SessionHash: newHash,
		WorkspaceID: "ws_prod",
		Role:        RoleOperator,
		Issuer:      "owner",
		Subject:     "scott",
		CSRF:        strings.Repeat("d", 64),
		CreatedAt:   now.UnixMicro(),
		ExpiresAt:   now.Add(12 * time.Hour).UnixMicro(),
	}); err != nil {
		t.Fatalf("PromoteStagedSession: %v", err)
	}
	if _, err := store.GetStagedSession(ctx, oldHash, SessionStagePasskeyLogin); err != ErrUnauthorized {
		t.Fatalf("old staged session must be revoked after promote, got %v", err)
	}
	if full, err := store.GetSession(ctx, newHash); err != nil || full.Subject != "scott" {
		t.Fatalf("promoted full session: %+v err=%v", full, err)
	}
}
