# Ledge

A self-hosted structured-log investigation tool for Go applications (`github.com/scott/ledge`), implemented across Slices 00–11.

SQLite intentionally keeps a low-volume single-node MVP simple. PostgreSQL can be evaluated later if measured normal-load workload or operating requirements trigger a documented architecture review (see [docs/READINESS.md](docs/READINESS.md)); no second backend is implemented for the MVP.

**Stack:** Go, bundled SQLite `3.54.1` (`WAL`, `synchronous=FULL`, FTS5, JSON1), server-rendered `html/template`, and embedded self-hosted htmx 2.x. Logs only: no metrics/traces platform, billing, or public signup.

## Documentation & Guides

### Architecture & Planning
- [Brief](docs/BRIEF.md)
- [Implementation plan](docs/PLAN.md)
- [Implementation slices and GitHub issues](docs/SLICES.md)
- [Slice 00 native v1 contract](docs/contracts/NATIVE-V1.md)
- [Security/public-content contract](docs/contracts/SECURITY-V1.md)
- [SQLite/target ADR](docs/adr/0001-sqlite-target.md)
- [Investigation Flow](docs/ui/INVESTIGATION.md)

### Integration, Security, Operations & Readiness
- [Journald & stdin log shipper (`ledge ship`)](docs/SHIPPER.md)
- [Headless CLI client (`ledge query`, `tail`, `errors`, ...)](docs/CLI.md)
- [Go slog SDK integration guide](docs/SDK.md) (`examples/slogservice`)
- [Scoped OpenTelemetry Go logs guide](docs/OTLP.md) (`examples/otlpservice`)
- [Identity, workspace scope, and source lifecycle (OIDC/TLS/RBAC)](docs/AUTH.md)
- [Operations, reproducible builds, backup, restore, and upgrades](docs/OPERATIONS.md)
- [SQLite/htmx MVP readiness report & rollout proposal](docs/READINESS.md)

### Slice Evidence (00–11)
- [Slice 00 capability and review evidence](docs/evidence/SLICE00.md)
- [Slice 02 local run/test guide](docs/SLICE02.md) and [scope notes](docs/SLICE02-SCOPE.md)
- [Slice 03 slog SDK evidence](docs/evidence/SLICE03.md)
- [Slice 04 single-writer replay evidence](docs/evidence/SLICE04.md)
- [Slice 05 search and keyset cursor evidence](docs/evidence/SLICE05.md)
- [Slice 06 investigation UI evidence](docs/evidence/SLICE06.md)
- [Slice 07 Live polling evidence](docs/evidence/SLICE07.md)
- [Slice 08 identity, workspace scope, and source lifecycle evidence](docs/evidence/SLICE08.md)
- [Slice 09 scoped OTel Go logs evidence](docs/evidence/SLICE09.md)
- [Slice 10 retention, checkpoint, and online recovery evidence](docs/evidence/SLICE10.md)
- [Slice 11 readiness proof and clean-install dry-run evidence](docs/evidence/SLICE11.md)

## Quick Build & Runtime Verification (`linux/amd64`)

Supported target: `linux/amd64` only with `CGO_ENABLED=1`, `GOTOOLCHAIN=local`, build tags `fts5 sqlite_omit_load_extension`, and native glibc dynamic linking (not a universal static binary). See [docs/OPERATIONS.md](docs/OPERATIONS.md) for full install, supervision, backup, restore, and upgrade procedures.

```bash
# Reproducible versioned build into an output directory outside the git repo:
scripts/build-release.sh v0.11.0 <RELEASE_OUTPUT_DIR>

# Verify checksum, bundled SQLite 3.54.1 + FTS5 + JSON probe, and dynamic glibc links:
(cd <RELEASE_OUTPUT_DIR> && sha256sum -c SHA256SUMS)
<RELEASE_OUTPUT_DIR>/ledge-v0.11.0-linux-amd64 version
ldd <RELEASE_OUTPUT_DIR>/ledge-v0.11.0-linux-amd64
```

## Operational Notes

- A database written before the receipts schema will not open. The process logs that the database is from an older slice and exits; start it with a new `-state` directory. Databases with a newer `PRAGMA user_version` than supported also fail closed on startup.
- The HTTP server admits at most 64 in-flight requests. The writer queue separately admits at most 64 jobs and 16 MiB. Ingest takes an HTTP slot and then a writer-queue slot; a full HTTP limit returns `503` before the writer queue sees the request. Search uses the bounded 4-connection query-only reader pool and does not enter the writer queue.
- The investigation workflow takes inspiration from Better Stack Telemetry while using original UI design and self-hosted assets.
- All examples and test evidence are synthetic. Never commit real application configuration, credentials, environment files, database/WAL/SHM files, backup snapshots, or production log captures. Production deployment and real-app adoption require separate operator approval (see [docs/READINESS.md](docs/READINESS.md)).
