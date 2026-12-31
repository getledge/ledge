package sqlite

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
)

func shaHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func makeNativeBatch(t *testing.T, batchSeed int, when time.Time, msg string) model.Batch {
	t.Helper()
	b := model.Batch{
		Version: model.NativeVersion,
		BatchID: fmt.Sprintf("%08x-0000-4000-8000-%012d", batchSeed, batchSeed),
		Events: []model.Event{{
			EventID:        fmt.Sprintf("%08x-0000-4000-8000-%012d", batchSeed+10000, batchSeed),
			EventTime:      when.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        msg,
			Attributes:     json.RawMessage(`{"task":{"attempt":1}}`),
		}},
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	out, err := model.ValidateNative(raw)
	if err != nil {
		t.Fatalf("validate native: %v", err)
	}
	return out
}

func TestAuthMembershipSessionAndOIDCState(t *testing.T) {
	store, dbPath := freshStore(t)
	ctx := context.Background()

	// File permissions on DB and sidecars must be 0600.
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm", dbPath + ".lock"} {
		fi, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("lstat %s: %v", p, err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Fatalf("%s perm %o want 0600", p, fi.Mode().Perm())
		}
	}

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetAuthClock(func() time.Time { return now })

	const issuer = "https://idp.example.invalid"
	if _, err := store.LookupMembership(ctx, issuer, "sub_unknown"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown member: got %v want ErrForbidden", err)
	}

	if err := store.UpsertMembership(ctx, Membership{
		Issuer:      issuer,
		Subject:     "sub_alice",
		WorkspaceID: "ws_demo_a",
		Role:        RoleOperator,
		Active:      true,
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	m, err := store.LookupMembership(ctx, issuer, "sub_alice")
	if err != nil || m.WorkspaceID != "ws_demo_a" || m.Role != RoleOperator || !m.Active {
		t.Fatalf("lookup: %+v %v", m, err)
	}

	sessHash := shaHex("session-raw-token-alice")
	csrf := shaHex("csrf-alice")
	if err := store.CreateSession(ctx, Session{
		SessionHash: sessHash,
		WorkspaceID: "ws_demo_a",
		Role:        RoleOperator,
		Issuer:      issuer,
		Subject:     "sub_alice",
		CSRF:        csrf,
		ExpiresAt:   now.Add(15 * time.Minute).UnixMicro(),
	}, false); err != nil {
		t.Fatalf("create session: %v", err)
	}

	got, err := store.GetSession(ctx, sessHash)
	if err != nil || got.WorkspaceID != "ws_demo_a" || got.CSRF != csrf {
		t.Fatalf("get session: %+v %v", got, err)
	}

	// Cross-workspace revoke must not touch ws_demo_a membership.
	if err := store.RevokeMembership(ctx, "ws_demo_b", issuer, "sub_alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-ws revoke membership: %v", err)
	}

	// Revoking membership immediately invalidates the active session.
	if err := store.RevokeMembership(ctx, "ws_demo_a", issuer, "sub_alice"); err != nil {
		t.Fatalf("revoke membership: %v", err)
	}
	if _, err := store.GetSession(ctx, sessHash); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("session after member revoke: got %v want ErrUnauthorized", err)
	}

	// OIDC state is single-use and expires.
	stHash := shaHex("oidc-state-1")
	if err := store.SaveOIDCState(ctx, stHash, "nonce1", "verifier1", now.Add(5*time.Minute).UnixMicro()); err != nil {
		t.Fatalf("save state: %v", err)
	}
	nonce, verifier, err := store.ConsumeOIDCState(ctx, stHash)
	if err != nil || nonce != "nonce1" || verifier != "verifier1" {
		t.Fatalf("consume state: %q %q %v", nonce, verifier, err)
	}
	if _, _, err := store.ConsumeOIDCState(ctx, stHash); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("replay state: got %v want ErrUnauthorized", err)
	}

	stExp := shaHex("oidc-state-exp")
	if err := store.SaveOIDCState(ctx, stExp, "nonce2", "verifier2", now.Add(time.Minute).UnixMicro()); err != nil {
		t.Fatalf("save exp state: %v", err)
	}
	store.SetAuthClock(func() time.Time { return now.Add(2 * time.Minute) })
	if _, _, err := store.ConsumeOIDCState(ctx, stExp); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired state: got %v want ErrUnauthorized", err)
	}
}

func TestSourceTokenLifecycleAndQueuedRevocation(t *testing.T) {
	store, _ := freshStore(t)
	ctx := context.Background()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	tok1 := shaHex("write-tok-1")
	tok2 := shaHex("write-tok-2")
	if err := store.CreateSourceWithToken(ctx, "ws_demo_a", "src_demo_billing", "demo-billing", "staging", "tok_0001", tok1, "initial"); err != nil {
		t.Fatalf("create source: %v", err)
	}

	scope, err := store.AuthenticateSourceToken(ctx, tok1)
	if err != nil || scope.WorkspaceID != "ws_demo_a" || scope.SourceID != "src_demo_billing" {
		t.Fatalf("auth tok1: %+v %v", scope, err)
	}

	// Rotate with 10-minute overlap.
	overlapExp := now.Add(10 * time.Minute).UnixMicro()
	if err := store.RotateSourceToken(ctx, "ws_demo_a", "src_demo_billing", "tok_0002", tok2, "rotated", &overlapExp); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := store.AuthenticateSourceToken(ctx, tok1); err != nil {
		t.Fatalf("tok1 should work during overlap: %v", err)
	}
	if _, err := store.AuthenticateSourceToken(ctx, tok2); err != nil {
		t.Fatalf("tok2 should work: %v", err)
	}

	// Cross-workspace revoke fails with ErrNotFound.
	if err := store.RevokeSourceToken(ctx, "ws_demo_b", "tok_0001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-ws revoke token: %v", err)
	}
	if err := store.RevokeSource(ctx, "ws_demo_b", "src_demo_billing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-ws revoke source: %v", err)
	}

	// Advance past overlap expiry: tok1 expires, tok2 still works.
	store.SetAuthClock(func() time.Time { return now.Add(11 * time.Minute) })
	if _, err := store.AuthenticateSourceToken(ctx, tok1); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired tok1: got %v want ErrUnauthorized", err)
	}
	if _, err := store.AuthenticateSourceToken(ctx, tok2); err != nil {
		t.Fatalf("tok2 after tok1 expiry: %v", err)
	}

	// Queued-job revocation recheck inside BEGIN IMMEDIATE:
	// Hold writer with a barrier job, queue a CommitNativeWithToken while tok2 is
	// valid, then revoke tok2 right inside the barrier before CommitNativeWithToken executes.
	entered := make(chan struct{})
	release := make(chan struct{})
	go func() {
		_ = store.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
			close(entered)
			<-release
			_, err := store.writer.ExecContext(ctx,
				`UPDATE source_tokens SET revoked_at = ? WHERE workspace_id = 'ws_demo_a' AND token_id = 'tok_0002'`,
				store.authNow().UTC().UnixMicro())
			return err
		})
	}()
	<-entered

	b := makeNativeBatch(t, 501, now, "synthetic queued after revoke")
	commitDone := make(chan error, 1)
	go func() {
		_, err := store.CommitNativeWithToken(ctx, scope, tok2, b, 128)
		commitDone <- err
	}()
	// Give submit a moment to enqueue behind the held maintenance job.
	time.Sleep(30 * time.Millisecond)
	close(release)

	if err := <-commitDone; !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("queued commit after revoke: got %v want ErrUnauthorized", err)
	}

	// Verify zero rows were written for that rejected batch.
	q := model.Query{
		Sources:     []string{"src_demo_billing"},
		From:        now.Add(-time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Limit:       200,
	}
	rows, err := store.Search(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, q)
	if err != nil || len(rows) != 0 {
		t.Fatalf("expected 0 rows after revoked queued commit, got %d err=%v", len(rows), err)
	}
}

func TestTwoWorkspacePooledReaderIsolation(t *testing.T) {
	store, _ := freshStore(t)
	ctx := context.Background()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	scopeA := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	scopeB := model.Scope{WorkspaceID: "ws_demo_b", SourceID: "src_demo_worker"}

	// Commit identical batch_id in both workspaces with distinct markers.
	bA := makeNativeBatch(t, 700, now, "sharedtoken alpha_only_secret_ws_a")
	bB := makeNativeBatch(t, 700, now, "sharedtoken beta_only_secret_ws_b")
	if _, err := store.CommitNative(ctx, scopeA, bA, 256); err != nil {
		t.Fatalf("commit A: %v", err)
	}
	if _, err := store.CommitNative(ctx, scopeB, bB, 256); err != nil {
		t.Fatalf("commit B: %v", err)
	}

	// Add second page worth of rows to A so we get a signed cursor for A.
	bA2 := makeNativeBatch(t, 701, now.Add(time.Millisecond), "sharedtoken alpha_page2")
	if _, err := store.CommitNative(ctx, scopeA, bA2, 256); err != nil {
		t.Fatalf("commit A2: %v", err)
	}

	qPage := model.Query{
		From:        now.Add(-time.Minute).Format(time.RFC3339Nano),
		To:          now.Add(time.Minute).Format(time.RFC3339Nano),
		MinSeverity: 1,
		Terms:       []string{"sharedtoken"},
		Limit:       1,
	}
	pageA, err := store.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_a"}, qPage)
	if err != nil || pageA.Next == "" {
		t.Fatalf("page A: %v next=%q", err, pageA.Next)
	}

	// Cursor from A must be denied for B with ErrCursorScope.
	qCross := qPage
	qCross.Cursor = pageA.Next
	if _, err := store.ReadPage(ctx, model.Scope{WorkspaceID: "ws_demo_b"}, qCross); !errors.Is(err, ErrCursorScope) {
		t.Fatalf("cross cursor read: got %v want ErrCursorScope", err)
	}
	if _, err := store.FiltersFromCursor(ctx, model.Scope{WorkspaceID: "ws_demo_b"}, pageA.Next); !errors.Is(err, ErrCursorScope) {
		t.Fatalf("cross cursor filters: got %v want ErrCursorScope", err)
	}

	// Hammer concurrent pooled readers across both workspaces (more goroutines than maxReaders=4).
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		ws := "ws_demo_a"
		forbid := "beta_only_secret_ws_b"
		if g%2 == 1 {
			ws = "ws_demo_b"
			forbid = "alpha_only_secret_ws_a"
		}
		go func(ws, forbid string) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				q := model.Query{
					From:        now.Add(-time.Minute).Format(time.RFC3339Nano),
					To:          now.Add(time.Minute).Format(time.RFC3339Nano),
					MinSeverity: 1,
					Terms:       []string{"sharedtoken"},
					Limit:       200,
				}
				p, err := store.ReadPage(ctx, model.Scope{WorkspaceID: ws}, q)
				if err != nil {
					errCh <- err
					return
				}
				for _, r := range p.Rows {
					if r.Message == "sharedtoken "+forbid {
						errCh <- fmt.Errorf("workspace %s leaked %s", ws, forbid)
						return
					}
				}
				lp, err := store.Poll(ctx, model.Scope{WorkspaceID: ws}, LiveCursor{}, LiveFilter{}, 0)
				if err != nil {
					errCh <- err
					return
				}
				for _, r := range lp.Rows {
					if r.Message == "sharedtoken "+forbid {
						errCh <- fmt.Errorf("live workspace %s leaked %s", ws, forbid)
						return
					}
				}
			}
		}(ws, forbid)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestWorkspaceSourceAndTokenLimits(t *testing.T) {
	store, _ := freshStore(t)
	ctx := context.Background()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	// Create sources up to MaxSourcesPerWorkspace in ws_cap_test.
	for i := 0; i < MaxSourcesPerWorkspace; i++ {
		srcID := fmt.Sprintf("src_cap_%04d", i)
		tokID := fmt.Sprintf("tok_cap_%04d", i)
		tokHash := shaHex(fmt.Sprintf("cap-token-%04d", i))
		if err := store.CreateSourceWithToken(ctx, "ws_cap_test", srcID, "svc", "prod", tokID, tokHash, ""); err != nil {
			t.Fatalf("create source #%d: %v", i, err)
		}
	}
	// Exceeding MaxSourcesPerWorkspace fails with ErrSourceLimit.
	if err := store.CreateSourceWithToken(ctx, "ws_cap_test", "src_cap_over", "svc", "prod", "tok_cap_over", shaHex("over"), ""); !errors.Is(err, ErrSourceLimit) {
		t.Fatalf("over source limit: got %v want ErrSourceLimit", err)
	}
	// Another workspace is unaffected by ws_cap_test's cap.
	if err := store.CreateSourceWithToken(ctx, "ws_cap_other", "src_other_0", "svc", "prod", "tok_other_0", shaHex("other-0"), ""); err != nil {
		t.Fatalf("other workspace create: %v", err)
	}

	// Rotate tokens on src_other_0 up to MaxTokensPerSource (1 initial + 63 rotations = 64).
	for i := 1; i < MaxTokensPerSource; i++ {
		tokID := fmt.Sprintf("tok_rot_%04d", i)
		tokHash := shaHex(fmt.Sprintf("rot-token-%04d", i))
		if err := store.RotateSourceToken(ctx, "ws_cap_other", "src_other_0", tokID, tokHash, "rot", nil); err != nil {
			t.Fatalf("rotate #%d: %v", i, err)
		}
	}
	// 65th token fails with ErrTokenLimit.
	if err := store.RotateSourceToken(ctx, "ws_cap_other", "src_other_0", "tok_rot_over", shaHex("rot-over"), "over", nil); !errors.Is(err, ErrTokenLimit) {
		t.Fatalf("over token limit: got %v want ErrTokenLimit", err)
	}

	// Revoke one token, advance clock past 24h grace, and confirm opportunistic prune allows rotation again.
	if err := store.RevokeSourceToken(ctx, "ws_cap_other", "tok_other_0"); err != nil {
		t.Fatalf("revoke old token: %v", err)
	}
	// Within 24h grace it is NOT pruned yet.
	store.SetAuthClock(func() time.Time { return now.Add(23 * time.Hour) })
	if err := store.RotateSourceToken(ctx, "ws_cap_other", "src_other_0", "tok_rot_early", shaHex("rot-early"), "early", nil); !errors.Is(err, ErrTokenLimit) {
		t.Fatalf("within 24h grace: got %v want ErrTokenLimit", err)
	}
	// Past 24h grace it IS pruned and rotation succeeds.
	store.SetAuthClock(func() time.Time { return now.Add(25 * time.Hour) })
	if err := store.RotateSourceToken(ctx, "ws_cap_other", "src_other_0", "tok_rot_after", shaHex("rot-after"), "after", nil); err != nil {
		t.Fatalf("after 24h prune: %v", err)
	}
}

func TestSkeletonCommitWithTokenQueuedRevocation(t *testing.T) {
	store, _ := freshStore(t)
	ctx := context.Background()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	tokHash := shaHex("skel-write-tok-1")
	if err := store.CreateSourceWithToken(ctx, "ws_demo_a", "src_skel_rev", "demo-skel", "staging", "tok_skel_1", tokHash, "skel"); err != nil {
		t.Fatal(err)
	}
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_skel_rev"}

	entered := make(chan struct{})
	release := make(chan struct{})
	go func() {
		_ = store.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
			close(entered)
			<-release
			_, err := store.writer.ExecContext(ctx,
				`UPDATE source_tokens SET revoked_at = ? WHERE workspace_id = 'ws_demo_a' AND token_id = 'tok_skel_1'`,
				store.authNow().UTC().UnixMicro())
			return err
		})
	}()
	<-entered

	b := model.Batch{
		Version: model.SkeletonVersion,
		BatchID: "00000000-0000-4000-8000-000000000901",
		Events: []model.Event{{
			EventID:         "00000000-0000-4000-8000-000000000902",
			EventTime:       now.Format(time.RFC3339Nano),
			EventTimeMicros: now.UnixMicro(),
			SeverityNumber:  9,
			SeverityText:    "INFO",
			Message:         "skeleton queued after revoke",
			Attributes:      json.RawMessage(`{}`),
		}},
	}
	done := make(chan error, 1)
	go func() {
		_, err := store.CommitWithToken(ctx, scope, tokHash, b, 256)
		done <- err
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)

	if err := <-done; !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("queued skeleton commit after revoke: got %v want ErrUnauthorized", err)
	}
}
