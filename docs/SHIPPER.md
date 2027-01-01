# Ledge Log Shipper (`ledge ship`)

All examples below use generic synthetic placeholders (`<PUBLIC_HOST>`,
`<SOURCE_WRITE_TOKEN>`, `demo-app.service`, `/etc/ledge/ship-write.token`,
`/var/lib/ledge-shipper/demo-app.cursor`). Never commit real tokens, hostnames,
or deployment configuration to version control.

`ledge ship` tails a local `systemd-journald` unit (`--unit <name>`) or reads
newline-delimited logs from stdin (`--stdin`), parses structured JSON logs with
plain-text fallback, enforces Ledge's pre-transmission redaction and NATIVE-V1
bounds, batches events to `POST /api/v1/batches` with 48-hour idempotent
`batch_id` retries, and atomically checkpoints the last acknowledged journald
`__CURSOR` so restarts do not drop logs.

---

## Shared Structured JSON Log Line Contract (v1)

`ledge ship` matches Go `slog.NewJSONHandler` output and works cleanly for any
service that emits one JSON object per line to journald or stdout.

### Input Modes

- **Journald JSON mode (`--unit <name>`)**: spawns
  `journalctl --unit <name> --output json --follow` plus:
  - `--after-cursor <cursor>` when `--cursor-file` exists and contains a saved
    cursor, or
  - `--since <value>` when `--since` is set and no saved cursor exists yet, or
  - `--lines 0` on a fresh start without cursor or `--since`.
  - Reads both string `MESSAGE` and uint8 byte-array `MESSAGE` values (emitted
    by journald for non-UTF-8 payloads), replacing invalid UTF-8 with U+FFFD.
  - Attaches compact metadata under `attributes.systemd` (`unit`, `pid`) when
    within the 128-attribute limit and without overwriting an existing app
    `systemd` attribute.
- **Stdin mode (`--stdin`)**: reads newline-delimited lines from stdin up to
  256 KiB per line until EOF, drains all queued batches, and exits cleanly.
  Lines exceeding 256 KiB are drained without unbounded allocation and dropped
  with a counted diagnostic (`event_too_large`).

### JSON Object Mapping

When a payload decodes as a single JSON object (preserving `int64` vs `float64`
numeric subtypes):

| Input Field | NATIVE-V1 Mapping |
| --- | --- |
| `time` (or `timestamp`, `datetime`) | Parsed as RFC3339Nano UTC (or Unix epoch ms/s for `time`/`timestamp`, such as Pino defaults) and truncated to microseconds. Missing, invalid, or zero timestamps fall back to journald `__REALTIME_TIMESTAMP`, else current UTC time. Events outside Ledge's admission window (`-7d` to `+5m`) fall back to an in-window journald timestamp or are dropped cleanly (`invalid_event`) so one stale entry cannot reject a whole batch. |
| `level` (or `level_name`, `severity`) | Accepts `TRACE`, `DEBUG`, `INFO`/`NOTICE`, `WARN`/`WARNING`, `ERROR`/`ERR`, `FATAL`/`CRITICAL`, Go `slog` offset syntax (`ERROR+4` → `FATAL`, `DEBUG-4` → `TRACE`), Pino numeric levels (`10`..`60`), and Monolog/PSR-3 numeric levels (`100`..`600`). Maps to `(severity_number, severity_text)`: `TRACE=1`, `DEBUG=5`, `INFO=9`, `WARN=13`, `ERROR=17`, `FATAL=21`. Absent levels fall back to journald `PRIORITY` or `INFO`. |
| `msg` (or `message`, `event`, `fields.message`) | Mapped to NATIVE-V1 `message`, scrubbed of secrets, coerced to valid UTF-8, and truncated to 16 KiB. Supports `structlog` (`event`) and Rust `tracing-subscriber` JSON (`fields.message`) out of the box. |
| `trace_id` (or `span.trace_id`) | When valid 32-character lowercase hex (non-all-zero), promoted to top-level `trace_id` and removed from `attributes`. |
| `span_id` (or `span.span_id`) | When valid 16-character lowercase hex (non-all-zero) AND `trace_id` is valid, promoted to top-level `span_id` and removed from `attributes`. `span_id` is never sent without a valid `trace_id`. |
| Remaining keys | Mapped to NATIVE-V1 `attributes`: preserves nested objects, arrays, booleans, nulls, `int64` integers, and finite `float64` reals (integral-looking floats such as `1.0` stay real; `NaN`, `Inf`, and underflow-to-zero are omitted). Flat or nested error tracking keys (`exception.*`, `error.*`, and Pino's `err.*`) are preserved intact for Ledge `/errors` fingerprinting. |

See [docs/INTEGRATIONS.md](INTEGRATIONS.md) for copy-pasteable recipes covering
Node.js/TypeScript (Pino, Winston, Express, Fastify, Hono, Next.js), Python
(`logging`, `structlog`, FastAPI, Django, Flask), Rust (`tracing-subscriber`,
Axum), Ruby/Rails, and PHP (Monolog, Laravel, Symfony).

### Plain-Text Fallback

Lines that are not JSON objects are shipped as plain-text events:
- `message`: trimmed line, scrubbed, valid UTF-8, <= 16 KiB.
- `event_time`: journald `__REALTIME_TIMESTAMP` when present, else current UTC.
- `severity`: inferred from journald `PRIORITY` (`0..2` FATAL, `3` ERROR, `4`
  WARN, `5..6` INFO, `7` DEBUG; default `INFO`) and escalated upward by line
  text (`panic:` / `fatal` -> `FATAL`, `error` / `failed` -> `ERROR`, `warn` ->
  `WARN`).
- `attributes`: `{"format":"text"}` plus optional `systemd` metadata.

---

## Pre-Transmission Redaction & Bounds

Before any event enters the queue:

- Reserved NATIVE-V1 root keys (`workspace_id`, `source_id`, `received_at`,
  `ingest_id`, `service`, `environment`) are prefixed with `attr_` at the root
  of `attributes` (nested keys with the same names remain untouched).
- Any key at any nesting depth containing `password`, `secret`, `token`,
  `authorization`, `cookie`, `header`, `body`, or `credential`
  (case-insensitive) is recursively dropped.
- The write token and any `--extra-secret` literals are replaced with
  `[REDACTED]` in `message`, attribute keys, and string values (including inside
  arrays).
- NATIVE-V1 bounds are enforced client-side:
  - `<= 128` recursive object members (prioritizing error tracking keys),
  - container nesting depth `<= 8`,
  - array length `<= 128` elements,
  - key length `<= 128` UTF-8 bytes,
  - scalar string length `<= 8 KiB`,
  - `message` length `<= 16 KiB`,
  - total serialized event `<= 32 KiB` (events still exceeding 32 KiB after
    truncation are dropped as `event_too_large`).

---

## CLI Flags & Environment Variables

| Flag | Env Fallback | Default | Description |
| --- | --- | --- | --- |
| `--url <URL>` | `LEDGE_INGEST_URL`, then `LEDGE_URL` | required | `https://<host>[:port]` (optional `/api/v1/batches`) or loopback `http://127.0.0.1:<port>` / `http://[::1]:<port>` |
| `--token-file <PATH>` | `LEDGE_INGEST_TOKEN_FILE`, then `LEDGE_INGEST_TOKEN` | required | Private `0600`/`0400` regular file with write-only source token (no `--token` flag) |
| `--ca-cert <PATH>` | none | system roots | Optional PEM CA bundle for HTTPS (TLS 1.2+ enforced) |
| `--unit <NAME>` | none | none | systemd unit name (`[A-Za-z0-9._@:-]+`, no leading `-`, max 256 bytes); mutually exclusive with `--stdin` |
| `--stdin` | none | `false` | Read newline-delimited logs from stdin until EOF; mutually exclusive with `--unit` |
| `--cursor-file <PATH>` | none | none | Atomically persist last acknowledged journald `__CURSOR` (`--unit` mode only) |
| `--since <VALUE>` | none | none | Initial `journalctl --since` value used only when `--cursor-file` does not exist yet |
| `--min-level <LEVEL>` | `LEDGE_LEVEL` | `info` | Minimum severity to ship: `trace`, `debug`, `info`, `warn`, `error`, `fatal` |
| `--flush-interval <DUR>` | none | `250ms` | Batch flush interval (`50ms` to `30s`) |
| `--timeout <DUR>` | none | `5s` | Per-request HTTP timeout (up to `60s`) |
| `--retry-budget <DUR>` | none | `60s` | Per-batch retry budget (up to `10m`) |
| `--stats-interval <DUR>` | none | `0` (off) | Periodic payload-free counter JSON summary to `stderr` |
| `--extra-secret <LITERAL>` | none | none | Additional literal secret to scrub as `[REDACTED]` (repeatable, max 32) |

---

## Security, Batching, Retries & Cursor Checkpointing

- **Endpoint & TLS**: `https://` enforces TLS 1.2 or newer. Plaintext `http://`
  is allowed only for loopback IP literals (`127.0.0.1` or `[::1]`) with an
  explicit port. Userinfo, query strings, fragments, non-native paths, and HTTP
  redirects (`3xx`) are rejected so Bearer credentials are never forwarded.
- **Credentials**: Plaintext `--token` CLI flags are rejected with exit code
  `2`. `--token-file` is opened with `O_NOFOLLOW | O_CLOEXEC`, verified to be a
  regular file, and rejected if group, other, or execute permission bits are set.
- **Bounded Queue & Batching**: Queue is bounded to `2,048` events and `8 MiB`.
  Each batch contains at most `200` events and `256 KiB` serialized JSON.
  Up to 2 batches are sent in flight by default, or strictly 1 in flight when
  `--cursor-file` is configured so cursor advancement is strictly monotonic.
- **Idempotent Retries**: Network errors, timeouts, `429`, `500`, `502`, `503`,
  and `504` resend the exact same bytes and UUIDv4 `batch_id` with jittered
  exponential backoff (`250ms`..`5s`) honoring `Retry-After` (clamped >=
  `250ms`) within `--retry-budget`. Ledge deduplicates replays for 48 hours.
- **Immediate Auth Stop**: HTTP `401` or `403` stops delivery immediately,
  leaves the cursor unchanged, and exits with code `1`.
- **Atomic Cursor Commit**: `--cursor-file` is written via a temporary file in
  the same directory (`0600`), `fsync`, and atomic `rename` ONLY after Ledge
  returns HTTP `200` with a validated NATIVE-V1 receipt (`version == 1`,
  matching `batch_id`, and `accepted == len(events)`).
- **Graceful Shutdown**: On `SIGINT`/`SIGTERM` or stdin EOF, `ledge ship` stops
  reading new lines, drains queued and in-flight batches for up to `5s`,
  persists the final acknowledged cursor, and exits (`0` ok, `1` runtime/auth
  error, `2` usage/security error).

---

## Synthetic Systemd Unit Example

Create a private `0600` token file containing the source write token from Ledge:

```bash
install -d -m 0700 /etc/ledge /var/lib/ledge-shipper
install -m 0600 /dev/null /etc/ledge/ship-write.token
printf '%s\n' '<SOURCE_WRITE_TOKEN>' > /etc/ledge/ship-write.token
```

Example `/etc/systemd/system/ledge-ship-demo.service`:

```ini
[Unit]
Description=Ledge journald log shipper for demo-app
After=network-online.target demo-app.service
Wants=network-online.target

[Service]
Type=simple
User=ledge-shipper
Group=systemd-journal
ExecStart=/usr/local/bin/ledge ship \
  --url https://<PUBLIC_HOST> \
  --token-file /etc/ledge/ship-write.token \
  --unit demo-app.service \
  --cursor-file /var/lib/ledge-shipper/demo-app.cursor \
  --min-level info \
  --stats-interval 5m
Restart=always
RestartSec=5s
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/ledge-shipper

[Install]
WantedBy=multi-user.target
```

Quick one-shot stdin test against a local loopback Ledge instance:

```bash
printf '%s\n' '{"level":"INFO","msg":"synthetic startup check","attempt":1}' | \
  ledge ship \
    --url http://127.0.0.1:8787 \
    --token-file /tmp/ledge-state/write.token \
    --stdin
```
