# Ledge System Analysis, Security Audit & Enhancement Plan

Baseline audited: Slices 00–11 (`main`, `github.com/scott/ledge`).
Goal: Harden Ledge against every finding discovered during our adversarial security & concurrency audit, and close the remaining gaps toward replacing **BetterStack Log Management + Error Tracking** combined with **Headless Observability** — strictly within Ledge's single-node Go + SQLite + htmx architecture.

---

## Part 1: Security & Concurrency Audit Summary (29 Findings)

Core invariants verified clean during audit:
- Parameterized SQL everywhere; FTS5 `MATCH` quotes literal phrases; JSON paths strictly bound with `^[A-Za-z_][A-Za-z0-9_]*$`.
- `html/template` contextual escaping + strict CSP (`script-src 'self'`, `allowEval: false`, `allowScriptTags: false`, `hx-history="false"`, `Referrer-Policy: strict-origin`).
- Double-bounded gzip decompression (256 KiB compressed and decompressed).
- Workspace-scoped `logs`, `saved_views`, `receipts`, `sources`, and `source_tokens` queries; atomic watermark & `receipt_hi` preservation.

Findings to remediate via scoped PRs:

### Security PR 1 — OTLP Pre-Transmission Redaction & Fan-Out Hardening (`sec-otlp-redaction-fanout`)
- **HIGH:** `otlp.safeResolve` called `slog.Value.Resolve()`, which catches panics as `!PANIC:` strings instead of failing closed; `WithAttrs`/`WithGroup` deferred snapshot & depth accounting bugs; zero `slog.Attr{}` emission; `RedactingProcessor` missing `NaN`/`Inf` rejection, top-level key secret check, and `r.Resource()` secret check.
- **MEDIUM:** OTLP `Resource.Attributes` fan-out across 200 log records could expand 32 KiB protobuf to ~5.6 MiB and bypass `writeSched`'s 16 MiB cap (`len(body)` accounting).
- **MEDIUM (Slice 10 delta):** `otlpIngest` omitted `storagePressureRejected` counter increment on `ErrDiskGuard`/`ErrStoragePressure`.

### Security PR 2 — OIDC, Session & Cookie Hardening (`sec-oidc-session-hardening`)
- **HIGH:** Unauthenticated `GET /auth/login` and `/auth/callback` wrote/deleted SQLite `oidc_states` (256-row cap enabled login DoS and single-writer saturation). Fix: stateless AES-256-GCM sealed state cookie + bounded in-memory single-use replay cache + per-IP rate limiting.
- **MEDIUM:** Missing `__Host-` cookie prefix on HTTPS and duplicate cookie rejection (subdomain cookie tossing protection).
- **MEDIUM:** Leftover `local` sessions in DB not rejected when running in remote TLS+OIDC mode (`!s.hasLocal`).
- **MEDIUM:** OIDC discovery overwrote explicitly configured endpoints; `jwk.Alg` not enforced; RSA modulus bit-length bounds (`2048..8192`) and odd exponent checks; duplicate `kid` rejection; single-flight JWKS refresh with failure backoff; reject query/fragment in `validateHTTPSURL`.

### Security PR 3 — SQLite Retention, Checkpoint, Backup/Restore, Files & Scheduler (`sec-sqlite-ops-hardening`)
- **HIGH (Slice 10 delta):** Retention lag refresh skipped when `RetainOnce` hit writer contention or during startup sleep; burst-checkpoint spin loop without cooldown when busy; un-`defer`red `unpause()` in `CheckpointOnce` and direct `s.reader` bypasses in `ListSources`/`ListViews`/`Watermark`; non-streaming whole-DB backup/restore encryption causing 2× RAM amplification; `os.Rename` across filesystems (`EXDEV`) and overwrite hazard on backup publish; restore left `cursor_mac` unchanged (allowing epoch collision), missed `-journal` refusal, and unchecked truncate result.
- **MEDIUM:** Symlink/TOCTOU/`os.Chmod` hardening (`O_NOFOLLOW`, `f.Stat()`, `f.Chmod()`); unbounded `budgetByID`/`budgetByPtr` leak in `progress.go`; unindexed `receipts` expiry scan (`idx_receipts_expiry`); canonical JSON AAD binding all manifest fields & exact byte lengths; `WithCancelCause(context.DeadlineExceeded)` in `readerGate`.
- **LOW:** Scheduler maintenance slot reservation (4 slots in `maxWriteJobs`), lazy admission timer, nil popped slice slots; `WALSoftLimitBytes <= WALHardLimitBytes` validation; write-generation guard on `dirtySince`; `ReceiptsRetained` accounting; default `MaxRestarts`.

### Security PR 4 — Server Auth, Concurrency Partitioning, RBAC, Live & DOM Cleanup (`sec-server-concurrency-rbac`)
- **HIGH:** Legacy `/api/experimental/skeleton/batches` active in remote mode bypassing rate limits, in-tx revocation rechecks, and scheduler byte accounting (gate to loopback-only and enforce full controls).
- **HIGH:** Transient reader-pool timeout/storage error in `authenticateWrite` misreported as `401 Unauthorized`, permanently halting native `emitter` SDK clients (return retryable `503` instead).
- **HIGH:** `liveHub.begin` executed blocking SQLite queries under global `liveHub.mu`, stalling all workspaces and misclassifying transient errors as revoked sessions.
- **MEDIUM:** Package-global `sem64` shared across instances and exhaustible by unauthenticated requests (move to per-`Server` partitioned semaphores); `RoleReader` able to overwrite/delete workspace `saved_views`; unbounded `sources`/`source_tokens` hitting 2 MiB render cap on `/admin/sources`.
- **LOW:** `syscall.Umask(0o077)` at startup + `O_NOFOLLOW`/`f.Stat()` in `cmd/ledge/main.go`; `ingest_deduped` counter accuracy & workspace-scoped diagnostics/watermark; `dec.More()` trailing-token fix in `internal/model/query.go`; full multi-form DOM cleanup in `clearProtected()` + `/assets/admin.js` `pagehide` scrub of `#minted-token-value` + remove redundant catalog queries in `livePoll`.

---

## Part 2: BetterStack Log Management, Headless Observability & Error Tracking Roadmap

Each item ships as an independent, test-verified PR preserving Go + SQLite + htmx invariants:

1. **Feature PR 1 — Remote HTTPS Support in Native `slog` SDK (`feat-emitter-https`)**
   - Allow `https://` endpoints (TLS >= 1.2, optional `TLSConfig`, no redirects) on `/api/v1/batches` in `internal/emitter` so remote Go services can use the native redacting SDK directly.
2. **Feature PR 2 — End-to-End Trace & Span Correlation (`feat-trace-correlation`)**
   - Surface `trace_id`/`span_id` on `model.Record`, filter in `model.Query`/signed cursors/`LiveFilter`, add partial index `idx_logs_ws_trace`, and render one-click "Filter by trace" in `detail.html`.
3. **Feature PR 3 — Scoped Read-Only API Tokens & Headless JSON Read API (`feat-headless-api`)**
   - Add hashed `api_tokens` (`read`, `operator_read`), operator token management UI, and `/api/v1/query`, `/api/v1/events/{id}`, `/api/v1/live/tail`, `/api/v1/live/poll`, `/api/v1/sources`, `/api/v1/views`, `/api/v1/diagnostics` with strict write/read credential separation.
4. **Feature PR 4 — Headless `ledge` CLI Client (`feat-headless-cli`)**
   - Add `ledge query` (including `--view`, `--trace-id`, `--format compact|jsonl|json`, `--fail-on-match`), `ledge tail`, `ledge detail`, `ledge sources`, `ledge views`, `ledge diagnostics` with `0600` token file / env loading and deterministic exit codes for AI agents and CI.
5. **Feature PR 5 — Investigation UI Polish, Navigation, Dense Log Table & Live Details (`feat-ui-polish`)**
   - Role-aware header nav (`Investigate`, `Sources`, workspace badge, CSRF `POST /logout`), wider dense monospace log table with severity badges, taller `#live-rows` with "Open details", OOB `#filters` sync on Filter-on-Value, `neq`/`exists` predicate operators, and progressive `j`/`k`/`Enter`/`Esc` keyboard navigation.
6. **Feature PR 6 — Surrounding-Log Context, Bounded Export & Volume Histogram (`feat-context-export-histogram`)**
   - `Store.Surrounding` (`POST /investigate/context`, `GET /api/v1/events/{id}/context`, `ledge context`), bounded `POST /investigate/export` (`jsonl`/`csv` with formula neutralization, `<=200` rows / `2 MiB`), "Copy CLI query", and bounded server-rendered stacked severity volume histogram (honest omission on VM-step budget trip).
7. **Feature PR 7 — Error Tracking & Issue Grouping (`feat-error-tracking`)**
   - BetterStack Error Tracking replacement: automatic fingerprinting and grouping of `ERROR`/`FATAL` logs and structured exceptions into workspace-scoped `error_issues` inside the single writer, automatic regression reopening on recurrence, `/errors` & `/errors/detail` server-rendered htmx triage UI (Open/Resolved/Ignored, stack trace view, jump to correlated logs), and headless `/api/v1/errors*` API + `ledge errors list|show|resolve|ignore` CLI subcommands.
