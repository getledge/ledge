# Ledge Error Tracking & Issue Grouping

All examples below use generic synthetic placeholders (`<PUBLIC_HOST>`,
`<API_READ_TOKEN>`, `<API_OPERATOR_READ_TOKEN>`, `ws_demo_a`, `src_demo_api`,
`err_0123456789abcdef`). Keep real tokens, hostnames, and runtime secrets
outside version control.

Ledge groups recurring application errors into workspace-scoped issues inside
SQLite's single writer transaction during log ingestion (native JSON batches,
OTLP `/v1/logs`, and local loopback batches) without requiring a separate
telemetry pipeline or secondary database.

---

## Automatic Extraction & Deterministic Fingerprinting

An incoming log event is tracked as an error issue when either:

- `severity_number >= 17` (`ERROR` or `FATAL`), **or**
- Structured attributes contain any of `exception.type`, `exception.message`,
  `exception.stacktrace`, `error.type`, `error.stack`, `err.type`, or
  `err.stack` (supported as either nested JSON objects or flat dotted keys).

### Extracted Fields

- **`exception_type`**: `exception.type`, else `error.type`, else `err.type`,
  else `FATAL` (`severity >= 21`) or `ERROR` (`<= 128` bytes).
- **`title`**: first non-empty line of `exception.message`, else
  `error.message`, else `err.message`, else log `message`, else
  `exception_type` (`<= 256` bytes).
- **`stacktrace`**: `exception.stacktrace`, else `error.stack`, else
  `err.stack`.
- **`culprit`**: top application stack frame parsed from `stacktrace`
  (supports Go, Node.js/TypeScript, Python innermost frame, Rust `.rs:`
  backtraces, Ruby `.rb:`, PHP `.php(line)`, and Java, skipping common
  runtime/vendor frames when an application frame exists), else
  `code.function`, `logger`, `code.filepath`, `target` (Rust `tracing`), or
  `channel` (PHP Monolog), else `source_id` (`<= 256` bytes).

### Volatile Token Normalization

Before hashing, Ledge normalizes volatile runtime tokens in `culprit` and
`title` so identical failures with different request IDs or host IPs collapse
into a single issue:

| Token Type | Placeholder |
| --- | --- |
| RFC3339 timestamps (`2026-07-01T12:34:56.789Z`) | `<TS>` |
| UUIDs (`550e8400-e29b-41d4-a716-446655440000`) | `<UUID>` |
| IPv4 addresses (`192.0.2.42`) | `<IP>` |
| Hex tokens (`0x1a2b3c4d` or `>= 8` hex chars containing `a-f`) | `<HEX>` |
| Numeric IDs (`12345`) | `<NUM>` |

The deterministic fingerprint and issue ID are computed as:

```text
fingerprint = sha256(source_id + "|" + exception_type + "|" + normalized_culprit + "|" + normalized_title)
issue_id    = "err_" + fingerprint[0:16]
```

---

## Lifecycle, Regression Reopening & Bounds

- **New issue**: inserted with `status = "open"`, `occurrence_count = 1`,
  `regression_count = 0`, and `sample_ingest_id` / `sample_trace_id`.
- **Recurrence on `open`**: increments `occurrence_count`, updates `last_seen`,
  `sample_ingest_id`, `sample_trace_id`, and escalates `severity = MAX(...)`.
- **Automatic regression reopening (`resolved -> open`)**: when a matching
  error recurs after an operator marked the issue `resolved`, Ledge atomically
  reopens the issue (`status = "open"`), increments `regression_count`, and
  clears `resolved_at`.
- **Ignored issues (`ignored`)**: stay `ignored` on recurrence while continuing
  to track `occurrence_count` and `last_seen`.
- **Per-workspace cap (`2048` issues)**: when a workspace reaches `2048` issues
  and a new distinct fingerprint arrives, Ledge evicts the oldest non-open
  (`resolved`/`ignored`) issue first, or the oldest `last_seen` issue if all
  are open.
- **Retention**: background retention prunes `error_issues` whose `last_seen`
  is older than the 7-day retention cutoff in bounded chunks.
- **Backup & Restore**: encrypted online backups record `error_issues` counts
  in `BackupSentinels` (`manifest.sentinels.error_issues`) and verify them on
  offline restore.

---

## Web Triage UI (`/errors`)

Authenticated workspace sessions (`reader` and `operator`) can open **Errors**
from the top navigation bar (`/errors`):

- **Status views** (clean paths with zero URL query strings):
  - `/errors` (Open)
  - `/errors/resolved`
  - `/errors/ignored`
  - `/errors/all`
- **Issue inspection** (`POST /errors/detail`, htmx + zero-JS fallback):
  displays escaped stack trace, redacted attributes, sample event metadata,
  regression badge (`Regressed ×N`), and a one-click CSRF-protected
  **View correlated logs** button jumping to `/investigate/search`
  (pre-filtered by `trace_id` if present, otherwise `source` + `severity >= 17`).
- **Triage actions** (`POST /errors/status`, CSRF + Origin protected):
  - **Operator (`RoleOperator`)**: Resolve, Ignore, and Reopen issues.
  - **Reader (`RoleReader`)**: read-only; status mutation requests receive
    `403 Forbidden`.

---

## Headless JSON API (`/api/v1/errors*`)

Uses the same read-only API token authentication, strict credential separation,
rate limits, and workspace isolation as [docs/API.md](API.md):

| Endpoint | Scopes | Purpose |
| --- | --- | --- |
| `GET /api/v1/errors` | `read`, `operator_read` | List open issues for workspace |
| `POST /api/v1/errors/query` | `read`, `operator_read` | Filter issues by `status`, `source_id`, `limit` (`1..200`) |
| `GET /api/v1/errors/{id}` | `read`, `operator_read` | Fetch issue detail, latest retained `sample_event`, and `stacktrace` |
| `POST /api/v1/errors/{id}/status` | `operator_read` **only** | Update issue status (`open`, `resolved`, `ignored`); `read` scope gets `403 forbidden` |

```bash
# Query open error issues for one source
curl -sS -X POST "https://<PUBLIC_HOST>/api/v1/errors/query" \
  -H "Authorization: Bearer <API_READ_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"status":"open","source_id":"src_demo_api","limit":50}'

# Inspect one issue with stack trace and sample event
curl -sS "https://<PUBLIC_HOST>/api/v1/errors/err_0123456789abcdef" \
  -H "Authorization: Bearer <API_READ_TOKEN>"

# Resolve an issue (operator_read token required)
curl -sS -X POST "https://<PUBLIC_HOST>/api/v1/errors/err_0123456789abcdef/status" \
  -H "Authorization: Bearer <API_OPERATOR_READ_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"status":"resolved"}'
```

---

## Headless CLI (`ledge errors`)

```bash
export LEDGE_URL="https://<PUBLIC_HOST>"

# List open issues
ledge errors list --token-file /etc/ledge/read.token --status open --source src_demo_api --limit 50 --format table

# Machine-readable JSONL / JSON output
ledge errors list --token-file /etc/ledge/read.token --status all --format jsonl

# Show issue detail, stack trace, and sample event
ledge errors show err_0123456789abcdef --token-file /etc/ledge/read.token --format pretty

# Triage status changes (requires operator_read token)
ledge errors resolve err_0123456789abcdef --token-file /etc/ledge/operator-read.token
ledge errors ignore  err_0123456789abcdef --token-file /etc/ledge/operator-read.token
ledge errors reopen  err_0123456789abcdef --token-file /etc/ledge/operator-read.token
```
