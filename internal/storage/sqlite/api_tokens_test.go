package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
)

func TestAPITokensLifecycleHashStorageAndIsolation(t *testing.T) {
	store, dbPath := freshStore(t)
	ctx := context.Background()

	// Verify PRAGMA user_version remains 1 and api_tokens + idx_api_tokens_ws exist.
	var ver int
	if err := store.writer.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil {
		t.Fatalf("user_version: %v", err)
	}
	if ver != 1 {
		t.Fatalf("user_version = %d, want 1", ver)
	}
	var idxCnt int
	if err := store.writer.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_api_tokens_ws'`,
	).Scan(&idxCnt); err != nil || idxCnt != 1 {
		t.Fatalf("idx_api_tokens_ws count=%d err=%v", idxCnt, err)
	}

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetAuthClock(func() time.Time { return now })

	// Validation errors.
	if _, _, err := store.CreateAPIToken(ctx, "ws_demo_a", "", APIScopeRead, "op_a", 0); !errors.Is(err, model.ErrValidation) {
		t.Fatalf("empty name: got %v want ErrValidation", err)
	}
	if _, _, err := store.CreateAPIToken(ctx, "ws_demo_a", strings.Repeat("a", 65), APIScopeRead, "op_a", 0); !errors.Is(err, model.ErrValidation) {
		t.Fatalf("too long name: got %v want ErrValidation", err)
	}
	if _, _, err := store.CreateAPIToken(ctx, "ws_demo_a", "bad\nname", APIScopeRead, "op_a", 0); !errors.Is(err, model.ErrValidation) {
		t.Fatalf("control char name: got %v want ErrValidation", err)
	}
	if _, _, err := store.CreateAPIToken(ctx, "ws_demo_a", "cli", "write", "op_a", 0); !errors.Is(err, model.ErrValidation) {
		t.Fatalf("invalid scope: got %v want ErrValidation", err)
	}
	if _, _, err := store.CreateAPIToken(ctx, "ws_demo_a", "cli", APIScopeRead, "op_a", -time.Minute); !errors.Is(err, model.ErrValidation) {
		t.Fatalf("negative ttl: got %v want ErrValidation", err)
	}

	// Mint read token in ws_demo_a and operator_read token in ws_demo_b.
	tokA, plainA, err := store.CreateAPIToken(ctx, "ws_demo_a", "agent-ro", APIScopeRead, "op_a", 24*time.Hour)
	if err != nil {
		t.Fatalf("create token A: %v", err)
	}
	if !strings.HasPrefix(plainA, "ledge_ro_") || len(plainA) != len("ledge_ro_")+64 {
		t.Fatalf("unexpected plaintext format: %q (len %d)", plainA, len(plainA))
	}
	if tokA.WorkspaceID != "ws_demo_a" || tokA.Name != "agent-ro" || tokA.Scope != APIScopeRead || tokA.ExpiresAt == nil {
		t.Fatalf("unexpected metadata A: %+v", tokA)
	}

	tokB, plainB, err := store.CreateAPIToken(ctx, "ws_demo_b", "ops-diag", APIScopeOperatorRead, "op_b", 0)
	if err != nil {
		t.Fatalf("create token B: %v", err)
	}
	if tokB.ExpiresAt != nil || tokB.Scope != APIScopeOperatorRead {
		t.Fatalf("unexpected metadata B: %+v", tokB)
	}

	// Verify only SHA-256 hash is persisted; plaintext never appears in DB or WAL.
	var storedHash string
	if err := store.writer.QueryRowContext(ctx, `SELECT token_hash FROM api_tokens WHERE token_id = ?`, tokA.TokenID).Scan(&storedHash); err != nil {
		t.Fatalf("query token_hash: %v", err)
	}
	if storedHash != shaHex(plainA) {
		t.Fatalf("stored hash = %q want %q", storedHash, shaHex(plainA))
	}
	for _, p := range []string{dbPath, dbPath + "-wal"} {
		raw, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("read %s: %v", p, err)
		}
		if bytes.Contains(raw, []byte(plainA)) || bytes.Contains(raw, []byte(plainB)) {
			t.Fatalf("plaintext API token leaked in %s", p)
		}
	}

	// ListAPITokens is strictly workspace-isolated and returns metadata only.
	listA, err := store.ListAPITokens(ctx, "ws_demo_a")
	if err != nil || len(listA) != 1 || listA[0].TokenID != tokA.TokenID {
		t.Fatalf("list A: %+v err=%v", listA, err)
	}
	listB, err := store.ListAPITokens(ctx, "ws_demo_b")
	if err != nil || len(listB) != 1 || listB[0].TokenID != tokB.TokenID {
		t.Fatalf("list B: %+v err=%v", listB, err)
	}

	// AuthenticateAPIToken returns expected principals.
	pA, err := store.AuthenticateAPIToken(ctx, plainA)
	if err != nil || pA.WorkspaceID != "ws_demo_a" || pA.Scope != APIScopeRead || pA.TokenID != tokA.TokenID {
		t.Fatalf("auth A: %+v err=%v", pA, err)
	}
	pB, err := store.AuthenticateAPIToken(ctx, plainB)
	if err != nil || pB.WorkspaceID != "ws_demo_b" || pB.Scope != APIScopeOperatorRead || pB.TokenID != tokB.TokenID {
		t.Fatalf("auth B: %+v err=%v", pB, err)
	}

	// Malformed, unknown, and 64-hex write-token strings must return ErrUnauthorized.
	for _, bad := range []string{"", "not-a-token", strings.Repeat("a", 64), "ledge_ro_" + strings.Repeat("0", 64), "ledge_ro_UPPER" + strings.Repeat("0", 59)} {
		if _, err := store.AuthenticateAPIToken(ctx, bad); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("auth %q: got %v want ErrUnauthorized", bad, err)
		}
	}

	// Cross-workspace revoke must fail with ErrNotFound and leave token active.
	if err := store.RevokeAPIToken(ctx, "ws_demo_b", tokA.TokenID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-ws revoke: got %v want ErrNotFound", err)
	}
	if _, err := store.AuthenticateAPIToken(ctx, plainA); err != nil {
		t.Fatalf("token A should remain valid after cross-ws revoke attempt: %v", err)
	}

	// Expiry check on tokA (24h TTL).
	store.SetAuthClock(func() time.Time { return now.Add(24 * time.Hour) })
	if _, err := store.AuthenticateAPIToken(ctx, plainA); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired token A: got %v want ErrUnauthorized", err)
	}
	// tokB has no expiry, stays valid.
	if _, err := store.AuthenticateAPIToken(ctx, plainB); err != nil {
		t.Fatalf("non-expiring token B failed: %v", err)
	}

	// Revoke tokB in its workspace -> immediately invalid.
	if err := store.RevokeAPIToken(ctx, "ws_demo_b", tokB.TokenID); err != nil {
		t.Fatalf("revoke B: %v", err)
	}
	if _, err := store.AuthenticateAPIToken(ctx, plainB); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked token B: got %v want ErrUnauthorized", err)
	}
	// Second revoke returns ErrNotFound.
	if err := store.RevokeAPIToken(ctx, "ws_demo_b", tokB.TokenID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double revoke B: got %v want ErrNotFound", err)
	}
}

func TestAPITokensPerWorkspaceCapAndTransientError(t *testing.T) {
	store, _ := freshStore(t)
	ctx := context.Background()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetAuthClock(func() time.Time { return now })

	var firstID string
	var firstPlain string
	for i := 0; i < maxAPITokensPerWorkspace; i++ {
		tok, plain, err := store.CreateAPIToken(ctx, "ws_demo_a", fmt.Sprintf("tok-%02d", i), APIScopeRead, "op_a", 0)
		if err != nil {
			t.Fatalf("create token %d: %v", i, err)
		}
		if i == 0 {
			firstID = tok.TokenID
			firstPlain = plain
		}
	}

	// 65th active token in ws_demo_a must be rejected.
	if _, _, err := store.CreateAPIToken(ctx, "ws_demo_a", "tok-overflow", APIScopeRead, "op_a", 0); !errors.Is(err, ErrAPITokenLimit) {
		t.Fatalf("65th token: got %v want ErrAPITokenLimit", err)
	}

	// ws_demo_b has an independent cap.
	if _, _, err := store.CreateAPIToken(ctx, "ws_demo_b", "tok-b-0", APIScopeRead, "op_b", 0); err != nil {
		t.Fatalf("ws_demo_b token should succeed: %v", err)
	}

	// Revoking one token in ws_demo_a frees a slot.
	if err := store.RevokeAPIToken(ctx, "ws_demo_a", firstID); err != nil {
		t.Fatalf("revoke first: %v", err)
	}
	tokReplacement, plainReplacement, err := store.CreateAPIToken(ctx, "ws_demo_a", "tok-replacement", APIScopeRead, "op_a", 0)
	if err != nil {
		t.Fatalf("replacement token after revoke: %v", err)
	}
	if _, err := store.AuthenticateAPIToken(ctx, firstPlain); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked token still accepted: %v", err)
	}
	if p, err := store.AuthenticateAPIToken(ctx, plainReplacement); err != nil || p.TokenID != tokReplacement.TokenID {
		t.Fatalf("replacement auth failed: %+v err=%v", p, err)
	}

	// Transient timeout error during AuthenticateAPIToken must NOT be masked as ErrUnauthorized.
	expiredCtx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	_, err = store.AuthenticateAPIToken(expiredCtx, plainReplacement)
	if err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired ctx auth: got %v, want non-ErrUnauthorized error", err)
	}
}

func TestAPITokensIdempotentUpgradeOnExistingV1DB(t *testing.T) {
	store, dbPath := freshStore(t)
	ctx := context.Background()

	// Simulate an older user_version=1 DB that predates api_tokens by dropping api_tokens and reopening.
	if _, err := store.writer.ExecContext(ctx, `DROP TABLE api_tokens`); err != nil {
		t.Fatalf("drop api_tokens: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()

	var ver int
	if err := reopened.writer.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil || ver != 1 {
		t.Fatalf("user_version after reopen: %d err=%v", ver, err)
	}
	tok, plain, err := reopened.CreateAPIToken(ctx, "ws_demo_a", "post-upgrade", APIScopeRead, "op_a", 0)
	if err != nil {
		t.Fatalf("create after reopen: %v", err)
	}
	if p, err := reopened.AuthenticateAPIToken(ctx, plain); err != nil || p.TokenID != tok.TokenID {
		t.Fatalf("auth after reopen: %+v err=%v", p, err)
	}

	// Ensure closed DB surfaces storage error (not ErrUnauthorized) on AuthenticateAPIToken.
	_ = reopened.Close()
	if _, err := reopened.AuthenticateAPIToken(ctx, plain); err == nil || errors.Is(err, ErrUnauthorized) || errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("closed store auth: got %v want transient storage error", err)
	}
}

func TestHeadlessTailAndPollIsolationAndFilters(t *testing.T) {
	store, _ := freshStore(t)
	ctx := context.Background()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	traceA := "0123456789abcdef0123456789abcdef"
	batchA := model.Batch{
		Version: model.NativeVersion,
		BatchID: "11111111-0000-4000-8000-000000000001",
		Events: []model.Event{
			{
				EventID:        "11111111-0000-4000-8000-000000000101",
				EventTime:      now.Add(-3 * time.Second).Format(time.RFC3339Nano),
				SeverityNumber: 9,
				SeverityText:   "INFO",
				Message:        "alpha startup",
				Attributes:     json.RawMessage(`{"env":"prod"}`),
			},
			{
				EventID:        "11111111-0000-4000-8000-000000000102",
				EventTime:      now.Add(-2 * time.Second).Format(time.RFC3339Nano),
				SeverityNumber: 17,
				SeverityText:   "ERROR",
				Message:        "alpha db timeout",
				Attributes:     json.RawMessage(`{"env":"prod","attempt":2}`),
				TraceID:        &traceA,
			},
		},
	}
	rawA, _ := json.Marshal(batchA)
	validA, err := model.ValidateNative(rawA)
	if err != nil {
		t.Fatalf("validate A: %v", err)
	}
	if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}, validA, len(rawA)); err != nil {
		t.Fatalf("commit A: %v", err)
	}

	batchB := makeNativeBatch(t, 2, now.Add(-time.Second), "beta secret workspace b")
	if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}, batchB, 256); err != nil {
		t.Fatalf("commit B: %v", err)
	}

	rows, wm, gap, err := store.HeadlessTail(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, LiveFilter{MinSeverity: 17, TraceID: traceA}, 50)
	if err != nil || gap {
		t.Fatalf("tail A: err=%v gap=%v", err, gap)
	}
	if len(rows) != 1 || rows[0].Message != "alpha db timeout" || wm < 3 {
		t.Fatalf("tail A rows=%+v wm=%d", rows, wm)
	}

	// Commit another event in ws_demo_a and poll after wm.
	batchA2 := makeNativeBatch(t, 3, now, "alpha new poll event")
	if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}, batchA2, 256); err != nil {
		t.Fatalf("commit A2: %v", err)
	}
	polled, wm2, gap, err := store.HeadlessPoll(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, wm, LiveFilter{}, 50)
	if err != nil || gap {
		t.Fatalf("poll A: err=%v gap=%v", err, gap)
	}
	if len(polled) != 1 || polled[0].Message != "alpha new poll event" || wm2 <= wm {
		t.Fatalf("poll A rows=%+v wm2=%d (prev %d)", polled, wm2, wm)
	}

	// ws_demo_b poll after 0 must never see ws_demo_a rows.
	polledB, _, gap, err := store.HeadlessPoll(ctx, model.Scope{WorkspaceID: "ws_demo_b"}, 0, LiveFilter{}, 50)
	if err != nil || gap || len(polledB) != 1 || polledB[0].SourceID != "src_demo_worker" {
		t.Fatalf("poll B isolation failed: rows=%+v gap=%v err=%v", polledB, gap, err)
	}
}
