# Identity, Workspace Scope, and Source Lifecycle (Slice 08)

All examples and configuration values below use generic placeholders. Supply
real endpoints, OIDC credentials, TLS material, and tokens outside version
control.

## Operating modes and remote guard

| Mode | Listener | Origin | Identity | Synthetic tokens |
|---|---|---|---|---|
| Local synthetic development | Loopback only (`127.0.0.1:<PORT>`) | `http://127.0.0.1:<PORT>` | Local `read.token` / `write.token` (`0600` in `<STATE_DIRECTORY>`) | Allowed on loopback HTTP only |
| Remote / TLS | Any bind address with TLS | `https://<PUBLIC_HOST>` | Operator-chosen OIDC Authorization Code + PKCE (`S256`) + explicit membership allowlist | Forbidden; startup fails closed |

Starting Hearthlog on a non-loopback address without `-tls-cert`, `-tls-key`,
an `https://` `-origin`, `-oidc-issuer`, and `-oidc-client-id` fails closed
before opening the listener.

## Generic configuration table (placeholders only)

| Flag | Purpose | Placeholder example |
|---|---|---|
| `-state` | Absolute private `0700` state directory on local durable storage | `<STATE_DIRECTORY>` |
| `-listen` | Bind address | `0.0.0.0:8443` (remote) or `127.0.0.1:8787` (local) |
| `-origin` | Exact public scheme + host (+ port if non-default) | `https://<PUBLIC_ORIGIN>` |
| `-tls-cert` | PEM certificate path (`0644` or `0600`, private to service) | `<TLS_CERT_PATH>` |
| `-tls-key` | PEM private key path (`0600`, owned by service user) | `<TLS_KEY_PATH>` |
| `-oidc-issuer` | Exact OIDC `iss` HTTPS URL | `<OIDC_ISSUER>` |
| `-oidc-client-id` | OIDC client identifier | `<OIDC_CLIENT_ID>` |
| `-oidc-client-secret-file` | Optional `0600` file for confidential client secret | `<OIDC_SECRET_FILE>` |
| `-oidc-audience` | Expected `aud` claim (defaults to client ID) | `<OIDC_AUDIENCE>` |
| `-oidc-auth-url` / `-oidc-token-url` / `-oidc-jwks-url` | Optional explicit HTTPS endpoints (otherwise discovered from `<OIDC_ISSUER>/.well-known/openid-configuration`) | `<OIDC_ENDPOINT>` |
| `-bootstrap-operator-sub` | Optional OIDC `sub` to allowlist as initial operator | `<OPERATOR_SUBJECT>` |
| `-bootstrap-workspace` | Workspace ID for bootstrap operator | `ws_demo_a` |

## OIDC verification and server sessions

- Authorization uses Authorization Code + PKCE (`S256`) with random `state` and
  `nonce`. Pending states are stored hashed in SQLite (`oidc_states`), capped
  at 256 entries, bound to an `HttpOnly; SameSite=Lax; Secure` cookie, and
  consumed atomically (single-use) with a 5-minute TTL.
- ID tokens must be signed with `RS256` or `ES256` matching the IdP JWKS;
  `none`, `HS256`, unknown algorithms, wrong `iss`, wrong `aud` (or multi-`aud`
  missing `azp == client_id`), wrong `nonce`, or expired `exp` fail closed
  (`401`).
- Explicit membership allowlist: `(issuer, subject)` must exist and be active
  in `memberships`. Unlisted OIDC users receive `403 Forbidden`; there is no
  public signup or implicit workspace provisioning.
- Sessions are stored hashed in SQLite (`sessions`, 15-minute TTL) via the
  bounded writer scheduler (failing closed with `503` under overload) and sent
  via `hl_session` (`HttpOnly; SameSite=Strict; Secure` on HTTPS). Every
  request re-checks session validity and active membership; revoking a
  membership or calling `POST /logout` immediately invalidates sessions.
- All state-changing requests (`POST /investigate/*`, `POST /admin/sources`,
  `POST /logout`) require exact `Host`, exact `Origin`, and session-bound CSRF.

## Roles and workspace isolation

- **Reader (`reader`)**: read access to all sources in their workspace
  (search, detail, Live, saved views). No per-source ACLs in v1. Denied `403`
  on `/admin/sources` and `/admin/diagnostics`.
- **Operator (`operator`)**: reader capabilities plus workspace-scoped source
  lifecycle (`/admin/sources`) and bounded non-secret operational diagnostics
  (`/admin/diagnostics`).
- Every storage query and mutation requires authenticated workspace scope
  (`workspace_id = ?`), including FTS5 joins, detail lookups, signed cursors,
  Live polls, saved views, source admin, and receipts. SQLite does not enforce
  database-level row policies; this is single-operator deployment isolation.

## Source token lifecycle and rate limiting

- Source tokens are random 256-bit write-only credentials stored only as
  SHA-256 hashes in `source_tokens` and bound to exactly one
  `(workspace_id, source_id)`.
- Creating a source or rotating a token displays the plaintext token **once**
  with `Cache-Control: no-store`. Tokens never appear in URLs, assets, logs,
  diagnostics, or subsequent page loads.
- Overlapping rotation mints a new token while setting an optional expiry on
  prior active tokens for that source. Revoking a token or source takes effect
  immediately; `CommitNativeWithToken` re-verifies source and token status
  inside `BEGIN IMMEDIATE` so queued batches cannot bypass revocation.
- Authenticated sources are rate-limited by bounded per-source token buckets
  (returning `429 rate_limited` + `Retry-After` without logging payloads).

## Filesystem permissions and encryption at rest

- `<STATE_DIRECTORY>` must be an absolute non-symlink directory with mode
  `0700`, owned by the dedicated nonprivileged service user.
- Database (`hearthlog.db`), WAL (`-wal`), SHM (`-shm`), lock (`.lock`),
  secret files, and backup snapshots must be mode `0600`.
- SQLite database files are **not** encrypted by default. Deployments storing
  sensitive operational logs must place `<STATE_DIRECTORY>` on an encrypted
  local filesystem volume (e.g., LUKS/dm-crypt) and encrypt backups off-host.
