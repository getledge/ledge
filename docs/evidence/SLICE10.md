# Slice 10 evidence: SQLite retention, checkpoint, and online recovery

Synthetic disposable fixtures only. All keys, workspaces (`ws_demo_a`,
`ws_demo_b`), sources (`src_demo_api`), identities (`op-demo-1`), and temporary
SQLite/backup directories are generated per test inside `t.TempDir()` and never
persisted in the repository. `PRAGMA user_version` remains `1`.

## Observed test environment

| Item | Observed value |
|---|---|
| Target | `linux/amd64`, `CGO_ENABLED=1`, build tags `fts5 sqlite_omit_load_extension` |
| Go toolchain | `go1.27.5 linux/amd64` (`go.mod` pinned `1.27.3`) |
| C compiler | `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0` |
| C runtime | `Ubuntu GLIBC 2.39-0ubuntu8.14` |
| SQLite | Bundled `3.54.1` via pinned `github.com/mattn/go-sqlite3 v1.14.53` |

## Reproducible commands

```bash
$(go env GOROOT)/bin/gofmt -w .
go mod verify
CGO_ENABLED=1 go vet -tags "fts5 sqlite_omit_load_extension" ./...
CGO_ENABLED=1 go test -race -count=1 -tags "fts5 sqlite_omit_load_extension" ./cmd/ledge ./internal/storage/sqlite
CGO_ENABLED=1 go test -race -count=1 -tags "fts5 sqlite_omit_load_extension" ./internal/server
$(go env GOPATH)/bin/gitleaks dir --redact --no-banner
```

## Measured test results

### Targeted Slice 10 tests (`-race`)

| Test | Package | Observed duration | Key observed measurements |
|---|---|---|---|
| `TestRetention7DayCutoffWatermarkAnd48hReceipts` | `internal/storage/sqlite` | `1.07s` | `EXPLAIN QUERY PLAN` uses `idx_logs_retention`; 0 receipts deleted at `47h59m`; 7 expired receipts deleted at `48h01m`; immediate 7d search exclusion before delete; chunk 1 deleted `1,000` logs (capped `<=1,000`), leaving 250 with lag `>=900s`, `AlarmActive=true`, throttling ingest with `ErrStoragePressure`; chunk 2 drained remaining 250 (`LagSeconds=0`, alarm cleared); deleting all logs left `metadata.watermark=1275` and `metadata.receipt_hi` intact; FTS integrity passed on partial, empty, and post-empty inserts. |
| `TestRetentionBackgroundLoopStartStop` | `internal/storage/sqlite` | `0.19s` | Background retention loop drained expired rows in bounded chunks with yields and stopped cleanly under `-race`. |
| `TestIncrementalVacuumAndFTSMaintenance` | `internal/storage/sqlite` | `1.53s` | `IncrementalVacuumStep(ctx, 999)` clamped request to `256` pages; reclaimed `163` freelist pages (`freelist 163 -> 0`, `page_count 211 -> 48` in `3.50ms`); bounded FTS merge (`64` pages) + `VerifyFTSIntegrity` (`integrity_check`, `foreign_key_check`, FTS5 `integrity-check` `rank=1`) passed. |
| `TestCheckpointPassivePressureAndReaderStarvation` | `internal/storage/sqlite` | `0.76s` | Held external read transaction blocked checkpoint; `CheckpointOnce` at `35s` lag triggered reader pause (`<=1s`), reported `OK=false`, exposed `last_checkpoint_ok=false` and `reader_pause_count >= 1` without deleting `-wal`/`-shm`; after blocker release, coordinated `TRUNCATE` cleared WAL (`WALBytesAfter=0`, `last_checkpoint_ok=true`, `checkpoint_lag_seconds=0`); concurrent writers + readers + checkpoint loop passed with zero errors under `-race`. |
| `TestDiskGuardAndWALHardCapStopIngestWithoutEarlyDelete` | `internal/storage/sqlite` | `0.13s` | Injected disk probe `<20%` free and `<100 MiB` reserve (even at `50%` free) both returned `ErrDiskGuard` while preserving existing logs and search availability; WAL growth past configured hard cap returned `ErrDiskGuard` (`wal_hard_cap_active=true`) and recovered after `TRUNCATE` checkpoint without early deletion. |
| `TestOnlineBackupConcurrentWritesAndRestoreIsolation` | `internal/storage/sqlite` | `0.46s` | `OnlineBackup` completed under concurrent writes with `AES-256-GCM` encryption, `0600` perms, authenticated manifest + SHA-256 checksums, max-1 concurrent guard (`ErrBackupInProgress`); timed-out backup deleted temp files, retained prior verified snapshot byte-for-byte, and raised `backup_age_alarm=true`; `RestoreFromBackup` refused live DB dir and stale `-wal` dir (`ErrRestoreTargetNotEmpty`), rejected wrong key and tampered manifest AAD (`ErrRestoreVerification`), and isolated restore verified `integrity_check`/`foreign_key_check`/FTS/sentinels, rotated `cursor_epoch`, and invalidated pre-restore cursors (`ErrCursorExpired`). |
| `TestHTTPStoragePressureDiskGuardAndDiagnostics` | `internal/server` | `0.10s` | `POST /api/v1/batches` returned HTTP `503` `storage_unavailable` with `Retry-After: 5` under both `ErrDiskGuard` and `ErrStoragePressure`, recovering to `200` when cleared; operator-only `GET /admin/diagnostics` exposed all Slice 10 metrics without leaking tokens or local paths. |
| `TestBackupAndRestoreCLISubcommands` | `cmd/ledge` | `0.10s` | Rejected `0644` key file; `ledge backup` succeeded against live open `Store` (holding `.lock`); `ledge restore` verified integrity/sentinels and rotated `cursor_epoch` into a clean `0700` dir and refused re-restore onto a non-empty dir. |

### Full package verification runs

- `go mod verify`: `all modules verified`
- `CGO_ENABLED=1 go vet -tags "fts5 sqlite_omit_load_extension" ./...`: exit `0`
- `CGO_ENABLED=1 go test -race -count=1 -tags "fts5 sqlite_omit_load_extension" ./cmd/ledge ./internal/storage/sqlite`:
  - `ok github.com/scott/ledge/cmd/ledge 1.615s`
  - `ok github.com/scott/ledge/internal/storage/sqlite 57.683s`
- `CGO_ENABLED=1 go test -race -count=1 -tags "fts5 sqlite_omit_load_extension" ./internal/server`:
  - `ok github.com/scott/ledge/internal/server 134.859s`
- `gitleaks dir --redact --no-banner`: `no leaks found`

## Acceptance checklist

| Requirement | Proof |
|---|---|
| Bounded retention worker (`<=1,000` IDs via `idx_logs_retention`, transactional FTS delete, `>=48h` receipt cleanup, watermark/`receipt_hi` preserved at 0 rows, `retention_lag_seconds` + `ErrStoragePressure` throttle) | [retention.go](../../internal/storage/sqlite/retention.go), `TestRetention7DayCutoffWatermarkAnd48hReceipts`, `TestRetentionBackgroundLoopStartStop` |
| Checkpoint manager (`PASSIVE` after bursts and every 5s while active, never concurrent, `64 MiB`/`30s` `<=1s` reader-gap pause, `256 MiB` WAL & disk reserve guard returning `ErrDiskGuard` -> `503`, observable `last_checkpoint_ok=false`, no sidecar deletion) | [checkpoint.go](../../internal/storage/sqlite/checkpoint.go), `TestCheckpointPassivePressureAndReaderStarvation`, `TestDiskGuardAndWALHardCapStopIngestWithoutEarlyDelete`, `TestHTTPStoragePressureDiskGuardAndDiagnostics` |
| Incremental auto-vacuum (`<=256` pages) and bounded FTS maintenance (`integrity-check` rank=1, `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, `merge` 64 pages; no live `VACUUM`) | [maintenance.go](../../internal/storage/sqlite/maintenance.go), `TestIncrementalVacuumAndFTSMaintenance` |
| Online Backup API (`SQLiteConn.Backup` incremental steps, max-1 source conn, busy/restart/timeout bounds, offline verify, AES-256-GCM encrypted atomic publish, failed backup retains last snapshot & raises alarm) and isolated `RestoreFromBackup` (refuses existing DB/sidecars, verifies checksums/integrity/FTS/sentinels, rotates `cursor_epoch`, `0600` perms) | [backup.go](../../internal/storage/sqlite/backup.go), `TestOnlineBackupConcurrentWritesAndRestoreIsolation`, `TestBackupAndRestoreCLISubcommands` |
| Operator diagnostics, HTTP 503 mapping, CLI `backup`/`restore`, and generic Markdown operations runbook | [admin.go](../../internal/server/admin.go), [native_ingest.go](../../internal/server/native_ingest.go), [main.go](../../cmd/ledge/main.go), [OPERATIONS.md](../OPERATIONS.md) |
