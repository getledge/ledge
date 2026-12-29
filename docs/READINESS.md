# Ledge SQLite/htmx MVP Readiness Report (Slice 11)

This report summarizes the measured low-volume MVP readiness evidence for Ledge
(`github.com/scott/ledge`) across Slices 00–11, the explicitly supported build
and runtime target, the separation between required baseline gates, optional
stress diagnostics, and PostgreSQL architecture review triggers, unresolved
operator prerequisites, and the generic opt-in rollout and rollback proposal.

**Scope notice:** All measurements below come from deterministic synthetic
fixtures on a single declared local `linux/amd64` test host. This report does
**not** authorize production deployment, paid infrastructure, or real-application
rollout; those require separate operator approval after closing the
prerequisites in Section 5.

## 1. MVP Baseline Pass/Fail Summary (Measured)

Profile from [docs/PLAN.md](PLAN.md): **50,000 synthetic events** across **3
generic sources** (`src_demo_api`, `src_demo_worker`, `src_demo_orders`, average
`1,026 B` per event) in `ws_demo_a`, plus `50` isolation events in `ws_demo_b`,
exercised via `TestReadinessMVPBaseline` in
[`internal/server/readiness_baseline_test.go`](../internal/server/readiness_baseline_test.go)
and an independent docs-only clean-install dry run (see
[docs/evidence/SLICE11.md](evidence/SLICE11.md)).

| Gate (PLAN.md) | Target | Measured (non-race) | Measured (`-race`) | Status |
|---|---|---|---|---|
| Historical first-page latency (source + time + FTS + typed attrs, 20 HTTP queries, non-empty matches) | `p95 < 1s`, `max <= 5s` | `p95 = 13.37 ms`, `max = 14.63 ms` | `p95 = 100.29 ms`, `max = 105.98 ms` | **PASS** |
| Broad query VM-step budget (`100,000` steps) | Honest `422 query_too_broad`, `<= 5s` | `422 query_too_broad` in `31.96 ms` | `422 query_too_broad` in `57.85 ms` | **PASS** |
| Native SDK `slog` handler overhead (bounded values, 500-event burst) | `p95 < 1 ms` (non-race) | `p95 = 45.06 µs`, `max = 3.08 ms` | `p95 = 2.33 ms` (`-race` instrumentation) | **PASS** |
| Native 500-event burst (50/s × 10s equivalent) + 48h HTTP batch replay dedup | `0` unexplained loss/dups, `0` drops | `500/500` acked (3 batches), `0` dropped, `0` unsent, idempotent replay | `500/500` acked (3 batches), `0` dropped, `0` unsent, idempotent replay | **PASS** |
| Live polling visibility & DOM bound | `p95 < 2s`, `<= 1,000` rows, explicit gaps | Poll `10.48 ms` (`118.81 ms` end-to-end) | Poll `51.25 ms` (`716.89 ms` end-to-end) | **PASS** |
| 5 deterministic crash/replay cycles (before-commit, post-commit/pre-response, restart+conflict, UTC midnight, 48h expiry) | Atomic rollback, idempotent replay, conflict reject, bounded 48h expiry, FTS OK | `5/5` passed | `5/5` passed | **PASS** |
| Bounded retention & idle checkpoint recovery | `<= 1,000` delete/tx, `lag <= 10m`, idle WAL clear `<= 10s` | Deleted `500` rows in `27.22 ms` (`lag=0s`); `TRUNCATE` cleared `85.4 MiB -> 0 B` in `78.74 ms` | Deleted `500` rows in `11.12 ms` (`lag=0s`); `TRUNCATE` cleared `85.4 MiB -> 0 B` in `31.23 ms` | **PASS** |
| Online backup under active concurrent writes (`AES-256-GCM`) | Completion `<= 5m`, encrypted + checksummed | `2.83 s` (`84.9 MiB`, 12 active writes, 11 restarts, `50,063` logs) | `3.87 s` (`84.9 MiB`, 12 active writes, 12 restarts, `50,063` logs) | **PASS** |
| Isolated restore + integrity + FTS `rank=1` + cursor invalidation | Exact sentinels, `integrity_check`/`FK`/`FTS rank=1`, pre-restore cursor `410` | `2.91 s`, exact sentinels (`50,063` logs, wm `50,563`), epoch `1 -> 2`, old cursor `410` | `3.44 s`, exact sentinels (`50,063` logs, wm `50,563`), epoch `1 -> 2`, old cursor `410` | **PASS** |
| Security, workspace isolation & canary secret absence | Zero cross-workspace leak; canary absent from DB, WAL, SHM, HTML, Live, backup, manifest | Passed (`ws_demo_b` isolated; canary absent everywhere; positive marker verified) | Passed (`ws_demo_b` isolated; canary absent everywhere; positive marker verified) | **PASS** |
| Independent docs-only clean install dry run (`v0.11.0`) | Checksum + `version` + `ldd`, `0700` dir, `slogservice` + `otlpservice`, search/detail/Live, restart persistence, backup/restore, safe disable | All 8 steps passed in disposable `/tmp` dir (`11` logs persisted & restored; `remote=disabled` / `otlp=disabled`) | N/A (release binary dry run) | **PASS** |

> [!NOTE]
> **Recovery readiness caveat:** Online backup and isolated restore are proven
> locally against a disposable directory (`2.83 s` / `2.91 s` for ~85 MiB). Per
> [docs/PLAN.md](PLAN.md), provisional recovery targets (`<= 5 min` backup,
> `<= 2 h` verified off-host capture-start age, intended `RPO <= 2 h` /
> `RTO <= 60 min`) are **measured targets, not guarantees**, and production
> recovery remains **unready** until an operator provisions and verifies an
> off-host encrypted backup destination and key-custody process. Similarly,
> process-kill tests do not prove hardware power-loss immunity; durability
> assumes honest local filesystem/storage `fsync` semantics.

## 2. Supported Target, Toolchain, and Reproducible Build Manifest

| Component | Tested and Supported Value |
|---|---|
| Target `GOOS/GOARCH` | `linux/amd64` **only** (macOS, Windows, ARM, and other architectures are untested and unsupported) |
| Go toolchain | `go1.27.5 linux/amd64` (`go.mod` pinned `go 1.27.3`; built with `GOTOOLCHAIN=local`) |
| CGO & C compiler | `CGO_ENABLED=1`; `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0` |
| C runtime / dynamic linker | `Ubuntu GLIBC 2.39-0ubuntu8.14` (`libc.so.6`, `libm.so.6`, `/lib64/ld-linux-x86-64.so.2`) — **dynamically linked ELF binary, NOT a universal static binary** |
| Bundled SQLite | `3.54.1` (`2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76`) via pinned `github.com/mattn/go-sqlite3 v1.14.53` |
| Required build tags | `fts5 sqlite_omit_load_extension` (never `-tags libsqlite3`) |
| Embedded frontend assets | Self-hosted pinned htmx 2.x (`internal/server/web/htmx.min.js`, license in `HTMX-LICENSE.txt`), `app.js`, `style.css` |
| Reproducible build script | [`scripts/build-release.sh`](../scripts/build-release.sh) (`go mod verify`, `-trimpath`, `-ldflags "-s -w -buildid= -X ..."`, `-ffile-prefix-map`, two isolated clean `GOCACHE` builds verified byte-for-byte identical by SHA-256) |

### Reproducible build and verification commands

```bash
# Writes ledge-v0.11.0-linux-amd64 and SHA256SUMS into an output directory OUTSIDE the git repo:
scripts/build-release.sh v0.11.0 <RELEASE_OUTPUT_DIR>

# Independently verify checksum, SQLite 3.54.1 + FTS5 + JSON probe, and dynamic glibc links:
(cd <RELEASE_OUTPUT_DIR> && sha256sum -c SHA256SUMS)
<RELEASE_OUTPUT_DIR>/ledge-v0.11.0-linux-amd64 version
ldd <RELEASE_OUTPUT_DIR>/ledge-v0.11.0-linux-amd64
```

## 3. Normal-Load PostgreSQL Review Triggers (Architecture Gate)

Per [docs/PLAN.md](PLAN.md) and [ADR 0001](adr/0001-sqlite-target.md), SQLite
remains the single-node MVP store. Open a documented architecture review (new
ADR + benchmark proposal — **not** an automatic migration) if **any** of the
following occurs under normal expected load (excluding intentional stress or
outage drills):

1. **Multi-node / HA requirement:** Need for a second active service node,
   shared remote database access, or active-active high availability (SQLite WAL
   is single-node local storage only).
2. **Sustained write contention:** Across **three representative 15-minute
   observation windows**, normal load produces `> 1%` ingest busy/admission
   rejections (`503`) OR writer queue wait `p95 > 100 ms` despite bounded
   batching, checkpoint, and index tuning.
3. **Sustained query or checkpoint contention:** Across **three 15-minute
   windows**, representative bounded queries show `p95 > 1 s` OR `> 1%`
   VM-step budget rejections (`422`) despite evidence-backed index/time-window
   tuning, OR checkpoint reader-gap pauses become recurrent (`> 1/min` for
   `15 min`).
4. **Retention, storage, or recovery limits:** Retention cleanup lag `> 10 min`,
   recurring checkpoint lag `> 30 s`, projected 7-day footprint (DB + FTS +
   indexes + WAL + backup staging space) exceeding `70%` of provisioned local
   storage, OR verified off-host backup capture-age / RPO misses **twice
   consecutively** under normal load after bounded remediation.
5. **Recovery model mismatch:** Measured operational or compliance requirements
   exceed single-node hourly encrypted snapshots (e.g., continuous point-in-time
   recovery).

## 4. Optional Stress Diagnostics (Not an MVP Release Gate)

The optional 1M-event stress envelope defined in [docs/PLAN.md](PLAN.md)
(`1,000,000` events across `10` synthetic sources, `100/s` for `30 min`,
`1,000/s` burst for `60 s`, two concurrent readers + retention/checkpoint/backup,
and `20` crash/replay cycles) is a **capacity-planning diagnostic only** and is
**not** run or claimed as part of Slice 11 MVP readiness. Reaching or failing
that optional envelope does not waive baseline safety or accepted-data
durability gates.

## 5. Unresolved Operator Deployment Prerequisites (Placeholders Only)

Before authorizing any staging or real-application deployment, the operator must
supply and document decisions for each item outside version control:

- [ ] **Observed workload & sizing:** Confirm real expected steady rate
  (`<EVENTS_PER_SEC>`), burst rate (`<BURST_EVENTS_PER_SEC>`), and average event
  payload size (`<AVG_EVENT_BYTES>`); re-validate baseline if materially above
  the synthetic `50,000`-event / `~1 KiB` profile.
- [ ] **Host, target glibc, and local durable storage:** Confirm target host
  matches `linux/amd64` with compatible glibc, dedicated local SSD/NVMe volume
  (no NFS/SMB), honest filesystem `fsync` semantics, encrypted volume at rest
  (e.g., LUKS/dm-crypt for `<STATE_DIRECTORY>`), and disk reserve sizing
  (`-disk-reserve-bytes` / `-disk-reserve-percent`).
- [ ] **TLS and OIDC identity:** Provision `<TLS_CERT_PATH>`, `0600`
  `<TLS_KEY_PATH>`, exact HTTPS `<PUBLIC_ORIGIN>`, `<OIDC_ISSUER>`,
  `<OIDC_CLIENT_ID>`, optional `0600` `<OIDC_SECRET_FILE>`, and explicit
  workspace membership allowlist (`operator` vs `reader` subjects).
- [ ] **Redaction policy & retention/backup custody:** Review application-specific
  secret/PII scrubbing rules and `Secrets` lists, confirm 7-day retention and
  7-day off-host encrypted backup expiry fit data-handling policy, and provision
  off-host encrypted backup transport plus separate `<BACKUP_KEY_FILE>` custody
  and post-compromise credential-rotation procedures.
- [ ] **Pre-acknowledgment loss tolerance:** Confirm callers accept that
  in-memory SDK queues (`<= 2,048` events / `8 MiB`) and unacknowledged
  in-flight batches may be lost on `SIGKILL` or shutdown deadline expiry (no
  durable client spool in v1), and that OTLP `/v1/logs` is at-least-once without
  48h batch deduplication.

## 6. Generic Opt-In Rollout and Rollback Proposal

**Approval boundary:** Execution of any phase below requires separate operator
rollout approval after closing Section 5. No real application is modified by
Slice 11.

### Phased opt-in adoption

1. **Phase 0 — Pre-flight verification:** Build or obtain the versioned
   `linux/amd64` release artifact, verify `SHA256SUMS`, `ledge version`, and
   `ldd`, deploy under `systemd` (`0700` `<STATE_DIRECTORY>` on encrypted local
   storage, TLS + OIDC enforced), confirm `/health`, `/admin/diagnostics`, and
   one verified off-host backup + isolated restore drill.
2. **Phase 1 — Staging observation (`24 h`):** Enable Ledge remote logging on one
   staging service (`slog.NewMultiHandler(existingLocalHandler, ledgeHandler)`)
   while keeping prior safe local logging untouched. Observe for `24 h`:
   - Compare application-emitted counts (`Stats().Handled`, `AckedEvents`,
     `Dropped`, `Retries`, `ShutdownUnsent`) against ingested counts in Ledge.
   - Verify handler overhead (`p95 < 1 ms`), application RSS delta, and server
     `/admin/diagnostics` (`wal_size_bytes`, `checkpoint_lag_seconds`,
     `retention_lag_seconds`, `disk_guard_active`, `last_backup_ok`).
   - Verify zero secret leakage via synthetic canary checks.
3. **Phase 2 — Single low-risk application (`48 h`):** Only after Phase 1 meets
   every baseline check with zero unexplained loss or safety regressions, enable
   for one low-risk production service for `48 h` while retaining prior safe
   local logging. Compare known generated counts, latency overhead, drop
   counters, and backup/retention stability before considering any broader
   adoption.

### Immediate rollback path

- **Instant service-side disable:** Remove or clear `<LEDGE_ENDPOINT>` in the
  caller's external configuration and reload/restart the caller; the service
  continues emitting to its existing local `slog` handler with zero dependency
  on Ledge (verified by safe-disable dry run).
- **Instant server-side cut-off:** Revoke the source's write token (or revoke
  the source) in `/admin/sources`; the SDK stops transmitting on `401` and
  counts subsequent events as `unauthorized` while prior local logging remains
  unaffected.
- **Server upgrade rollback:** Follow the stopped-service rollback procedure in
  [docs/OPERATIONS.md](OPERATIONS.md) using the verified pre-upgrade encrypted
  snapshot.
