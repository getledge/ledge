# Slice 11 evidence: SQLite/htmx readiness proof and clean-install dry run

Synthetic disposable fixtures only. All builds, state directories, keys,
tokens, and backup artifacts during the clean-install dry run were created
inside a disposable `/tmp/ledge-dryrun-*` directory outside the repository and
deleted upon completion. All local temporary paths below are sanitized as
`<DRY_DIR>`.

## 1. Declared Test Host and Toolchain

| Item | Observed value |
|---|---|
| Target `GOOS/GOARCH` | `linux/amd64` (only declared/tested target) |
| Go toolchain | `go1.27.5 linux/amd64` (`go.mod` pinned `1.27.3`, `GOTOOLCHAIN=local`) |
| C compiler | `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0` |
| C runtime / glibc | `Ubuntu GLIBC 2.39-0ubuntu8.14` |
| Node.js (UI unit tests) | `v22.24.0` |
| Bundled SQLite | `3.54.1` (`2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76`) via `github.com/mattn/go-sqlite3 v1.14.53` |
| Build tags | `fts5 sqlite_omit_load_extension` |

## 2. Reproducible Two-Build SHA-256, `ledge version`, and `ldd`

Executed via `scripts/build-release.sh v0.11.0 <DRY_DIR>/release` (which runs
`go mod verify`, executes two completely clean builds with isolated `GOCACHE`
directories and `-a -trimpath`, compares SHA-256 digests, writes `SHA256SUMS`,
runs `ledge version`, and runs `ldd`):

```text
==> Verifying Go module checksums
all modules verified
==> Clean build 1/2 (v0.11.0, commit 7eabc22b5b27, build_time 2026-12-29T04:01:53Z)
==> Clean build 2/2 (v0.11.0, commit 7eabc22b5b27, build_time 2026-12-29T04:01:53Z)
Build 1 SHA-256: 32e578b31de376d1490f690af432c4d58247bc60e5af29be737f647ecfa3184b
Build 2 SHA-256: 32e578b31de376d1490f690af432c4d58247bc60e5af29be737f647ecfa3184b
==> Byte-for-byte reproducibility verified (SHA-256 identical)
ledge-v0.11.0-linux-amd64: OK
==> Verifying binary version and SQLite runtime features
{
  "version": "v0.11.0",
  "commit": "7eabc22b5b27",
  "build_time": "2026-12-29T04:01:53Z",
  "go_version": "go1.27.5",
  "goos": "linux",
  "goarch": "amd64",
  "sqlite_version": "3.54.1",
  "sqlite_source_id": "2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76",
  "fts5_enabled": true,
  "json_enabled": true,
  "cgo_enabled": true
}
==> Dynamic linker dependencies (ldd — dynamically linked to target glibc, not a universal static binary)
	linux-vdso.so.1 (0x00007ffcb85fc000)
	libm.so.6 => /lib/x86_64-linux-gnu/libm.so.6 (0x000073150702a000)
	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x0000731506e00000)
	/lib64/ld-linux-x86-64.so.2 (0x000073150711d000)
```

`ledge-v0.11.0-linux-amd64 -version` returned the identical JSON object and exit
code `0` without creating any database files.

## 3. Independent Docs-Only Clean Install Dry Run (Sanitized Transcript)

Following only [docs/OPERATIONS.md](../OPERATIONS.md), [docs/SDK.md](../SDK.md),
and [docs/OTLP.md](../OTLP.md) inside a disposable `0700` temp directory
`<DRY_DIR>`:

```text
=== STEP 1: Reproducible release build & checksum/version/ldd verification ===
ledge-v0.11.0-linux-amd64: OK
=== STEP 2: Build synthetic demo services ===
(built <DRY_DIR>/slogservice and <DRY_DIR>/otlpservice)
=== STEP 3: Start ledge in 0700 state dir & verify /health ===
health=ok
0700 <DRY_DIR>/state
600 <DRY_DIR>/state/ledge.db
600 <DRY_DIR>/state/read.token
600 <DRY_DIR>/state/write.token
=== STEP 4: Emit marked redacted events via slogservice and otlpservice ===
{"acked":6,"close_ok":true,"dropped":{},"flush_ok":true,"handled":6,"remote":"enabled","retries":0,"sdk_version":"0.3.0-dev","sent_batches":1,"shutdown_unsent":0}
{"dropped":0,"flush_ok":true,"otlp":"enabled","redacted":3,"shut_ok":true}
=== STEP 5: Query /investigate/search, /investigate/detail, and /investigate/live ===
search_slog=OK (redacted=OK)
search_otlp=OK (redacted=OK)
detail_id=5 OK (redacted=OK)
{"acked":2,"close_ok":true,"dropped":{},"flush_ok":true,"handled":2,"remote":"enabled","retries":0,"sdk_version":"0.3.0-dev","sent_batches":1,"shutdown_unsent":0}
live_poll=OK (cursor_start=9, marker=dryrun_live_sentinel, redacted=OK)
=== STEP 6: Stop & restart ledge and verify event persistence ===
post_restart_persisted=dryrun_slog_sentinel OK
post_restart_persisted=dryrun_otlp_sentinel OK
post_restart_persisted=dryrun_live_sentinel OK
=== STEP 7: Online backup (while running) & isolated restore ===
{
  "version": 1,
  "capture_start_utc": "2026-12-29T04:16:55.516215Z",
  "capture_end_utc": "2026-12-29T04:16:55.539643Z",
  "schema_version": 1,
  "sentinels": {
    "logs": 11,
    "receipts": 2,
    "watermark": 11,
    "sources": 2,
    "memberships": 0
  },
  "watermark": 11,
  "plaintext_bytes": 151552,
  "plaintext_sha256": "481495566fff066fa4feef957495a8b6cb26d6e4783da6b91b3c8c9f06382b82",
  "ciphertext_bytes": 151568,
  "ciphertext_sha256": "3cfaf081d8afeaa8e3988ec33ba62ba9e078c7d3585092f96dddb5beb0a571f6",
  "encrypted": true,
  "cipher": "AES-256-GCM",
  "nonce_hex": "057d6781276f945c58d6fb3d",
  "snapshot_file": "dryrun-snap.enc",
  "manifest_file": "dryrun-snap.manifest.json",
  "restarts": 0
}
canary_absence_db_wal_enc=OK
{
  "target_db_path": "<DRY_DIR>/restored/ledge.db",
  "schema_version": 1,
  "sentinels": {
    "logs": 11,
    "receipts": 2,
    "watermark": 11,
    "sources": 2,
    "memberships": 0
  },
  "old_cursor_epoch": "1",
  "new_cursor_epoch": "2",
  "integrity_ok": true,
  "foreign_keys_ok": true,
  "fts_ok": true,
  "verified_sha256": "481495566fff066fa4feef957495a8b6cb26d6e4783da6b91b3c8c9f06382b82"
}
post_restore_search=dryrun_slog_sentinel OK
post_restore_search=dryrun_otlp_sentinel OK
post_restore_search=dryrun_live_sentinel OK
=== STEP 8: Safe disable verification (no -endpoint) ===
{"sdk_version":"0.3.0-dev","remote":"disabled"}
{"otlp":"disabled"}
=== DRY RUN COMPLETE ===
```

Documentation gaps identified and fixed before executing the dry run:
- Added Section 1a (reproducible build, `SHA256SUMS`, `ledge version`, `ldd`)
  and local loopback clean-install verification commands to
  [docs/OPERATIONS.md](../OPERATIONS.md).
- Updated [docs/SDK.md](../SDK.md) to target `/api/v1/batches`, reference
  `scripts/build-release.sh` and Slice 08 `/admin/sources` token rotation, and
  document `-marker` and pre-transmission `password` redaction in
  `examples/slogservice`.
- Updated [docs/OTLP.md](../OTLP.md) to reference `scripts/build-release.sh`
  and `-marker` in `examples/otlpservice`.

## 4. `TestReadinessMVPBaseline` Raw Measurements

### Non-race run (`CGO_ENABLED=1 go test -count=1 -v -tags "fts5 sqlite_omit_load_extension" ./internal/server -run TestReadinessMVPBaseline`)

```text
baseline_seed: events=50000 isolation=50 avg_bytes=1026 watermark=50050 elapsed=7.341971865s
historical_queries: samples=20 p95=13.36624ms max=14.627038ms
broad_query: status=422 notice="query_too_broad" elapsed=31.961848ms
sdk_burst: race=false events=500 handle_p95=45.06µs handle_max=3.076829ms sent_batches=3 acked=500 dropped=0 retries=0 shutdown_unsent=0
live_visibility: status=200 poll_elapsed=10.48214ms since_burst_start=118.808599ms
crash_cycle_1=before_commit_rollback_and_retry_ok
crash_cycle_2=post_commit_pre_response_idempotent_replay_ok
crash_cycle_3=restart_replay_and_conflict_ok
crash_cycle_4=midnight_boundary_receipt_stable_ok
crash_cycle_5=receipt_expiry_after_48h_ok
retention_step: deleted_logs=500 deleted_receipts=0 has_more=false lag_s=0 alarm=false elapsed=27.224941ms
checkpoint_idle: ok=true mode=TRUNCATE busy=false wal_before=85415872 wal_after=0 elapsed=78.744553ms
online_backup: elapsed=2.828736768s active_writes=12 restarts=11 logs=50063 receipts=16 watermark=50563 sources=4 memberships=1 plain_bytes=84938752 cipher_bytes=84938768
isolated_restore: elapsed=2.905736811s integrity=true fk=true fts_rank1=true old_epoch=1 new_epoch=2 logs=50063 receipts=16 watermark=50563
post_restore_old_cursor: status=410 notice="cursor_expired"
--- PASS: TestReadinessMVPBaseline (14.66s)
```

### Race-detector run (`CGO_ENABLED=1 go test -race -count=1 -v -tags "fts5 sqlite_omit_load_extension" ./internal/server -run TestReadinessMVPBaseline`)

```text
baseline_seed: events=50000 isolation=50 avg_bytes=1026 watermark=50050 elapsed=11.055509588s
historical_queries: samples=20 p95=100.29439ms max=105.983333ms
broad_query: status=422 notice="query_too_broad" elapsed=57.851515ms
sdk_burst: race=true events=500 handle_p95=2.326671ms handle_max=22.920809ms sent_batches=3 acked=500 dropped=0 retries=0 shutdown_unsent=0
live_visibility: status=200 poll_elapsed=51.251548ms since_burst_start=716.886049ms
crash_cycle_1=before_commit_rollback_and_retry_ok
crash_cycle_2=post_commit_pre_response_idempotent_replay_ok
crash_cycle_3=restart_replay_and_conflict_ok
crash_cycle_4=midnight_boundary_receipt_stable_ok
crash_cycle_5=receipt_expiry_after_48h_ok
retention_step: deleted_logs=500 deleted_receipts=0 has_more=false lag_s=0 alarm=false elapsed=11.117635ms
checkpoint_idle: ok=true mode=TRUNCATE busy=false wal_before=85415872 wal_after=0 elapsed=31.227868ms
online_backup: elapsed=3.871109604s active_writes=12 restarts=12 logs=50063 receipts=16 watermark=50563 sources=4 memberships=1 plain_bytes=84938752 cipher_bytes=84938768
isolated_restore: elapsed=3.43572398s integrity=true fk=true fts_rank1=true old_epoch=1 new_epoch=2 logs=50063 receipts=16 watermark=50563
post_restore_old_cursor: status=410 notice="cursor_expired"
--- PASS: TestReadinessMVPBaseline (23.36s)
```

## 5. Full Verification Gate Summary

Reproducible verification commands executed on the final Slice 11 tree:

```bash
$(go env GOROOT)/bin/gofmt -w .
go mod verify
CGO_ENABLED=1 go vet -tags "fts5 sqlite_omit_load_extension" ./...
CGO_ENABLED=1 go test -race -count=1 -tags "fts5 sqlite_omit_load_extension" ./cmd/ledge ./internal/server -run 'TestReadinessMVPBaseline|TestVersion|TestValidateStartupRemoteGuards|TestOlderSliceOpenMessage'
CGO_ENABLED=1 go test -race -count=1 -tags "fts5 sqlite_omit_load_extension" ./examples/slogservice ./examples/otlpservice
node --test internal/server/web/app.test.js
$(go env GOPATH)/bin/gitleaks dir --redact --no-banner
```

| Gate | Outcome |
|---|---|
| `gofmt -l .` | Clean (no unformatted files) |
| `go mod verify` | `all modules verified` |
| `go vet -tags "fts5 sqlite_omit_load_extension" ./...` | Exit `0` |
| `go test -race` (`cmd/ledge` + `internal/server` Slice 11 suite) | Pass |
| `go test -race` (`examples/slogservice` + `examples/otlpservice`) | Pass |
| `node --test internal/server/web/app.test.js` | Pass |
| `gitleaks dir --redact --no-banner` | `no leaks found` |
