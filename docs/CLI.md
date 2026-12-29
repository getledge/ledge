# Ledge Headless CLI Client

All examples below use generic synthetic placeholders (`<PUBLIC_HOST>`,
`<API_READ_TOKEN>`, `<API_OPERATOR_READ_TOKEN>`, `/etc/ledge/read.token`,
`src_demo_api`, `ws_demo_a`). Never commit real tokens, hostnames, or
deployment configuration to version control.

The `ledge` binary runs the server (`ledge serve [flags]` or legacy bare
flags like `ledge -state /var/lib/ledge`), the journald/stdin log shipper
(`ledge ship`, see [docs/SHIPPER.md](SHIPPER.md)), and the headless CLI client
(`query`, `tail`, `detail`, `context`, `sources`, `views`, `diagnostics`,
`errors`) backed by the `/api/v1/*` JSON API documented in
[docs/API.md](API.md) and [docs/ERRORS.md](ERRORS.md).

---

## Endpoint, TLS, and Token Security

- **Base URL**: Pass `--url <BASE_URL>` or set `LEDGE_URL`.
  - `https://` is accepted for any valid hostname or IP literal and enforces
    TLS 1.2 or newer. Pass `--ca-cert <PATH>` for a custom PEM CA bundle.
  - `http://` is accepted **only** for loopback IP literals (`127.0.0.1` or
    `[::1]`) with an explicit port (for example `http://127.0.0.1:8787`).
  - Non-loopback `http://`, userinfo, query strings, fragments, and non-root
    paths are rejected with exit code `2`.
  - HTTP redirects (`3xx`) are never followed so `Authorization: Bearer`
    credentials are never forwarded.
  - Response bodies are strictly bounded to `2 MiB` and requests honor
    `--timeout` (default `15s`).
- **Read Token**: Pass `--token-file <PATH>` or set `LEDGE_READ_TOKEN`.
  - There is intentionally **no** plaintext `--token` CLI flag so tokens are
    not exposed in process listings (`ps`).
  - `--token-file` is opened with `O_NOFOLLOW | O_CLOEXEC`, verified to be a
    regular file, and rejected with exit code `2` if group, other, or execute
    permission bits are set (use `chmod 0600 /etc/ledge/read.token`).
  - The token is never echoed to `stdout` or `stderr`.

```bash
install -m 0600 /dev/null /etc/ledge/read.token
printf '%s\n' '<API_READ_TOKEN>' > /etc/ledge/read.token

export LEDGE_URL="https://<PUBLIC_HOST>"
```

---

## Deterministic Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Success (or zero matched events when `--fail-on-match` is set) |
| `1` | API, HTTP, network, TLS, or server error (including `401`, `403`, `404`, `422`, `429`, `503`, `302`) |
| `2` | Invalid CLI usage, bad flags, invalid URL, invalid predicate/severity, or insecure/missing token file |
| `3` | `ledge query --fail-on-match` matched one or more events |

---

## Subcommands

All headless subcommands accept the common connection flags:
`--url`, `--token-file`, `--ca-cert`, and `--timeout`.

### `ledge query`

Runs a bounded historical search via `POST /api/v1/query`.

Key flags:
- Time window: `--since <duration>` (default `15m` when `--from`/`--to`/`--view`/`--preset`/`--cursor` are not set), `--from <RFC3339>`, `--to <RFC3339>`, `--preset <5m|15m|1h|24h>`
- Saved view & pagination: `--view <name>`, `--limit <1..200>` (default `50`), `--cursor <token>`
- Filters: `--source <id>` (repeatable), `--severity <TRACE|DEBUG|INFO|WARN|ERROR|FATAL|1..24>`, `--term <phrase>` (repeatable), `--trace-id <32-hex>`, `--pred <expr>` (repeatable)
  - `--pred` supports both string shorthand (`env=staging`, `http.method=GET`) and explicit typed forms (`task.attempt:eq:integer:1`, `http.ok:eq:boolean:true`, `latency:eq:real:1.5`, `err:eq:null:`, `optional.key:missing`)
- Output & gating: `--format <compact|jsonl|json>` (default `compact`), `--fail-on-match`

```bash
ledge query \
  --url "https://<PUBLIC_HOST>" \
  --token-file /etc/ledge/read.token \
  --since 1h \
  --source src_demo_api \
  --severity ERROR \
  --pred "task.attempt:eq:integer:2" \
  --term "payment timeout" \
  --format compact
```

Cursor pagination (pass `--cursor` alone to preserve the cursor's bound filters):

```bash
ledge query --token-file /etc/ledge/read.token --view recent-errors --limit 25 --format json
ledge query --token-file /etc/ledge/read.token --cursor "<NEXT_CURSOR>" --format json
```

### `ledge tail`

Streams recent and newly committed matching events via `POST /api/v1/live/tail`
followed by `POST /api/v1/live/poll`. Prints a notice to `stderr` if the server
reports `gap: true` and backs off automatically on `429` or `503` responses.
Exits cleanly with `0` on `SIGINT`/`SIGTERM`.

Key flags:
- Filters: `--source` (repeatable), `--severity`, `--term` (repeatable), `--pred` (repeatable), `--trace-id`
- Polling: `--limit <1..200>` (default `50`), `--interval <duration>` (default `1s`, minimum `250ms`), `--once` (initial tail only then exit `0`), `--max-polls <N>` (`0` = unlimited)
- Output: `--format <compact|jsonl>` (default `compact`)

```bash
# Follow live errors until Ctrl-C
ledge tail \
  --url "https://<PUBLIC_HOST>" \
  --token-file /etc/ledge/read.token \
  --source src_demo_api \
  --severity ERROR \
  --interval 1s

# Snapshot recent matching rows once as JSONL
ledge tail --token-file /etc/ledge/read.token --once --format jsonl
```

### `ledge detail`

Fetches a single retained event by `ingest_id` via `GET /api/v1/events/{id}`.

Key flags:
- `<ingest_id>` positional argument or `--id <ingest_id>`
- `--format <pretty|json>` (default `pretty`)

```bash
ledge detail 42 --token-file /etc/ledge/read.token
ledge detail --id 42 --token-file /etc/ledge/read.token --format json
```

### `ledge context`

Fetches chronological surrounding events from the same `(workspace_id, source_id)`
around a retained anchor event via `GET` / `POST /api/v1/events/{id}/context`.
In `compact` output, the anchor line is prefixed with `> ` and neighboring
events are indented with two spaces.

Key flags:
- `<ingest_id>` positional argument or `--id <ingest_id>`
- `--before <0..25>` (default `10`)
- `--after <0..25>` (default `10`)
- `--format <compact|jsonl|json>` (default `compact`)

```bash
ledge context 42 \
  --url "https://<PUBLIC_HOST>" \
  --token-file /etc/ledge/read.token

ledge context 42 \
  --url "https://<PUBLIC_HOST>" \
  --token-file /etc/ledge/read.token \
  --before 5 \
  --after 5 \
  --format jsonl
```

### `ledge sources`

Lists registered workspace sources via `GET /api/v1/sources`.

```bash
ledge sources --token-file /etc/ledge/read.token --format table
ledge sources --token-file /etc/ledge/read.token --format json
```

### `ledge views`

Lists saved workspace investigation views via `GET /api/v1/views`.

```bash
ledge views --token-file /etc/ledge/read.token --format table
ledge views --token-file /etc/ledge/read.token --format json
```

### `ledge diagnostics`

Fetches non-secret operational diagnostics via `GET /api/v1/diagnostics` and
prints indented JSON. Requires an `operator_read`-scoped token (`read`-scoped
tokens receive `403 forbidden` and exit with code `1`).

```bash
ledge diagnostics \
  --url "https://<PUBLIC_HOST>" \
  --token-file /etc/ledge/operator-read.token
```

### `ledge errors`

Lists, inspects, and triages grouped error issues via `/api/v1/errors*` (see
[docs/ERRORS.md](ERRORS.md)):

- `ledge errors list [--status open|resolved|ignored|all] [--source <id>] [--limit 50] [--format table|jsonl|json]`
- `ledge errors show <issue_id> [--format pretty|json]`
- `ledge errors resolve <issue_id>` / `ignore <issue_id>` / `reopen <issue_id>` (requires `operator_read` token)

```bash
ledge errors list --token-file /etc/ledge/read.token --status open --format table
ledge errors show err_0123456789abcdef --token-file /etc/ledge/read.token
ledge errors resolve err_0123456789abcdef --token-file /etc/ledge/operator-read.token
```

### `ledge ship`

Tails a `systemd-journald` unit (`--unit <name>`) or newline-delimited logs
from `--stdin`, enforces pre-transmission redaction and NATIVE-V1 bounds,
batches events to `POST /api/v1/batches` with 48h idempotent retries, and
atomically checkpoints the last acknowledged journald `__CURSOR`. See
[docs/SHIPPER.md](SHIPPER.md) for the full JSON log contract, flags, security
model, and systemd unit example.

```bash
ledge ship \
  --url "https://<PUBLIC_HOST>" \
  --token-file /etc/ledge/ship-write.token \
  --unit demo-app.service \
  --cursor-file /var/lib/ledge-shipper/demo-app.cursor
```

---

## AI Agent and CI Recipes

### CI Deploy Smoke Gate (`--fail-on-match`)

Fail a pipeline step (exit code `3`) if any `ERROR` or `FATAL` logs appear for
`src_demo_api` in the last 10 minutes:

```bash
LEDGE_URL="https://<PUBLIC_HOST>" \
  ledge query \
    --token-file /etc/ledge/read.token \
    --since 10m \
    --source src_demo_api \
    --severity ERROR \
    --format compact \
    --fail-on-match
```

### Trace Investigation in Scripts / AI Agents (`jsonl`)

Pull every event for a W3C trace ID as newline-delimited JSON for downstream
parsing with `jq` or an AI coding assistant:

```bash
LEDGE_URL="https://<PUBLIC_HOST>" \
  ledge query \
    --token-file /etc/ledge/read.token \
    --since 24h \
    --trace-id 0123456789abcdef0123456789abcdef \
    --limit 200 \
    --format jsonl
```

### Local Loopback Development

When running `ledge serve` locally on loopback HTTP with generated `read.token`:

```bash
ledge query \
  --url http://127.0.0.1:8787 \
  --token-file /tmp/ledge-state/read.token \
  --since 15m
```
