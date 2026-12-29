# Slice 08 evidence: identity, workspace scope and source lifecycle

Synthetic fixtures only. All OIDC identities, workspaces (`ws_demo_a`,
`ws_demo_b`), sources (`src_demo_orders`, `src_demo_jobs`), and tokens below
are generated per-test and never persisted. `user_version` remains 1 with
additive idempotent auth tables (`memberships`, `sessions`, `oidc_states`,
`source_tokens`, and `sources.revoked_at`).

## Test profile

| Item | Value |
|---|---|
| Target | linux/amd64, `CGO_ENABLED=1`, build tags `fts5 sqlite_omit_load_extension` |
| SQLite | 3.54.1 bundled with `github.com/mattn/go-sqlite3` v1.14.53 |

## How to run

```bash
go mod verify
test -z "$(gofmt -l .)"
CGO_ENABLED=1 go test -race -count=1 -tags "fts5 sqlite_omit_load_extension" ./...
CGO_ENABLED=1 go vet -tags "fts5 sqlite_omit_load_extension" ./...
node --test internal/server/web/app.test.js
gitleaks dir --redact --no-banner
```

## Done when

| Acceptance | Proof |
|---|---|
| Operator-chosen OIDC code+PKCE, issuer/audience/redirect checks, explicit membership allowlist, secure server sessions and CSRF; no remote mode without configured TLS/identity | `TestRemoteModeConfigGuard`, `TestValidateStartupRemoteGuards` reject non-loopback/remote startup without TLS, HTTPS origin, and OIDC (and forbid synthetic tokens in remote mode). `TestOIDCAndAbuseCases` verifies RS256 and ES256 discovery + PKCE S256 login, rejects unlisted subjects (403), `alg=none`, `HS256`, wrong `iss`, wrong `aud`, multi-`aud` missing `azp`, wrong `nonce`, expired `exp`, missing state cookie, and verifies immediate logout revocation. |
| Every repository method requires authenticated workspace scope; FTS joins/detail/full pages/partials/live/views/source writes enforce it without assuming DB row policies | All handlers derive scope from SQLite-backed `Session.WorkspaceID`. `TestTwoWorkspaceHTTPMatrixAndSourceLifecycle` and `TestTwoWorkspacePooledReaderIsolation` prove isolation across full page, HX partial, FTS search, Detail, signed cursors (`ErrCursorScope` -> 403), Live polling, saved views, receipts, and source admin. |
| Write-only hashed source tokens bind exactly one source/workspace; one-time display, overlap rotation/revoke and payload-spoof rejection work; never token in URLs/assets/logs | `TestSourceTokenLifecycleAndQueuedRevocation` and `TestTwoWorkspaceHTTPMatrixAndSourceLifecycle` verify SHA-256 hashed tokens, one-time display (absent from subsequent GET and diagnostics), overlap rotation + expiry, immediate token/source revoke, writer-transaction recheck rejecting queued batches after revoke (`ErrUnauthorized` -> 401), payload workspace spoof rejection (400), and per-source bounded rate limiting (429 + `Retry-After`). |
| Auth/session/admin writes use bounded writer scheduler and fail closed on overload; filesystem DB/sidecar/backup permissions and encrypted-volume requirement documented, private diagnostic endpoints | All session/OIDC-state/membership/source-token writes route through `SubmitMaintenance` returning `ErrBusy` -> 503 under overload. `enforceSidecarPerms` enforces `0600` on DB, `-wal`, `-shm`, `.lock` in `0700` dir (`TestAuthMembershipSessionAndOIDCState`). `/admin/diagnostics` is operator-only (401 anon, 403 reader) and leaks zero secrets/payloads. Documented in [AUTH.md](../AUTH.md). |
| Two-workspace negative matrix passes with pooled reader reuse, expired/revoked sessions and credentials; reader is workspace-wide, no per-source ACL promise | `TestTwoWorkspacePooledReaderIsolation` runs 16 concurrent goroutines across `ws_demo_a` and `ws_demo_b` over the 4-reader pool with zero cross-workspace leaks; `TestTwoWorkspaceHTTPMatrixAndSourceLifecycle` verifies reader vs operator RBAC, cross-workspace 404/403 denial, and expired/revoked credentials. |
