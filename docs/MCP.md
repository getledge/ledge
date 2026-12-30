# Ledge Built-in MCP Server (`ledge mcp`)

All examples below use generic synthetic placeholders (`<PUBLIC_HOST>`,
`<API_READ_TOKEN>`, `<API_OPERATOR_READ_TOKEN>`, `/etc/ledge/read.token`,
`/etc/ledge/operator-read.token`, `src_demo_api`, `err_0123456789abcdef`). Keep
real tokens, hostnames, and deployment configuration outside version control.

Ledge ships a built-in, zero-dependency **Model Context Protocol (MCP)** stdio
server directly inside both the full `ledge` binary (`./cmd/ledge`) and the
portable pure-Go CLI binary (`./cmd/ledge-cli`, `CGO_ENABLED=0`).

AI coding assistants and MCP hosts launch `ledge mcp` as a local stdio process.
The server speaks newline-delimited JSON-RPC 2.0 over `stdin`/`stdout`
(protocol versions `2025-03-26` and `2024-11-05`), keeps all diagnostic output
strictly on `stderr`, and proxies every tool call over Ledge's authenticated
`/api/v1/*` JSON API ([docs/API.md](API.md), [docs/ERRORS.md](ERRORS.md)).

---

## Security Model & Defaults

`ledge mcp` reuses the exact same hardened connection and credential controls
as the headless CLI ([docs/CLI.md](CLI.md)):

- **Read-only by default**: Only the 9 read-only investigation tools are
  registered unless `--allow-triage` is explicitly passed.
- **No plaintext `--token` flag**: Provide credentials via `--token-file`
  (mode `0600`), `LEDGE_TOKEN_FILE`, `LEDGE_READ_TOKEN`, or `token_file` in a
  `0600` `~/.config/ledge/cli.json`.
- **Configuration precedence**:
  1. Explicit CLI flags (`--url`, `--token-file`, `--ca-cert`, `--timeout`, `--config`)
  2. Environment variables (`LEDGE_URL`, `LEDGE_TOKEN_FILE`, `LEDGE_READ_TOKEN`, `LEDGE_CA_CERT`, `LEDGE_TIMEOUT`, `LEDGE_CONFIG`)
  3. Private `0600` config file (`${XDG_CONFIG_HOME:-~/.config}/ledge/cli.json`)
  4. Built-in defaults (`--timeout 15s`)
- **Transport safety**: `https://` enforces TLS 1.2+ (with optional
  `--ca-cert`), `http://` is restricted to loopback IP literals
  (`127.0.0.1` or `[::1]`) with an explicit port, HTTP redirects are never
  followed, responses are capped at `2 MiB`, and incoming JSON-RPC frames on
  `stdin` are bounded to `1 MiB`.
- **Strict secret redaction**: The configured read API token is scrubbed from
  all error messages emitted on `stdout` or `stderr`.
- **Least-privilege scopes**:
  - A `read`-scoped API token (`ledge_ro_...`) works for all log search, event,
    context, tail, source, view, and error-inspection tools.
  - `ledge_get_diagnostics` and opt-in `ledge_update_error_status` require an
    `operator_read`-scoped API token; calling them with a `read` token returns a
    clear tool error (`isError: true`) without terminating the MCP session.

---

## Tool Catalog

### Read-Only Tools (Always Registered)

| Tool Name | Ledge API Endpoint | Description |
| --- | --- | --- |
| `ledge_query_logs` | `POST /api/v1/query` | Bounded historical log search (`preset`, `from`, `to`, `view`, `sources`, `min_severity`, `terms`, `predicates`, `trace_id`, `limit`, `cursor`, `include_histogram`). Pass `cursor` alone to paginate with bound filters. |
| `ledge_get_event` | `GET /api/v1/events/{id}` | Fetch one retained log event by canonical positive integer `ingest_id`. |
| `ledge_get_event_context` | `POST /api/v1/events/{id}/context` | Fetch chronological surrounding events from the same `(workspace_id, source_id)` (`ingest_id`, `before`, `after` clamped `0..25`, default `10`). |
| `ledge_tail_logs` | `POST /api/v1/live/tail` | Fetch recent matching log events in ascending `ingest_id` order plus committed `watermark` (`sources`, `min_severity`, `terms`, `predicates`, `trace_id`, `limit`). |
| `ledge_list_sources` | `GET /api/v1/sources` | List registered log sources in the token's workspace. |
| `ledge_list_views` | `GET /api/v1/views` | List saved investigation views in the token's workspace. |
| `ledge_list_errors` | `POST /api/v1/errors/query` | List grouped error issues (`status`: `open\|resolved\|ignored\|all`, `source_id`, `limit`). |
| `ledge_get_error` | `GET /api/v1/errors/{id}` | Inspect one grouped error issue (`issue_id`: `err_<16-hex>`), including latest retained `sample_event` and `stacktrace`. |
| `ledge_get_diagnostics` | `GET /api/v1/diagnostics` | Fetch non-secret server and SQLite diagnostics (requires `operator_read` scope). |

All 9 read-only tools advertise MCP annotations:
`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`.

### Opt-In Triage Tool (`--allow-triage`)

| Tool Name | Ledge API Endpoint | Description |
| --- | --- | --- |
| `ledge_update_error_status` | `POST /api/v1/errors/{id}/status` | Update a grouped error issue's status (`issue_id`: `err_<16-hex>`, `status`: `open\|resolved\|ignored`). Requires both `--allow-triage` and an `operator_read`-scoped token. |

When `--allow-triage` is omitted (`false`), `ledge_update_error_status` is **not**
advertised in `tools/list`, and calling it fails with an explicit JSON-RPC
`-32602` disabled-tool error.

---

## Host Configuration Examples

First store your read-only API token in a private `0600` file outside any Git
repository:

```bash
install -m 0600 /dev/null /etc/ledge/read.token
printf '%s\n' '<API_READ_TOKEN>' > /etc/ledge/read.token
```

If you already configured `~/.config/ledge/cli.json` via
`scripts/install-cli.sh`, you can omit `--url` and `--token-file` from the MCP
host arguments and let `ledge mcp` load them automatically.

### Claude Code

Register `ledge` as a read-only stdio MCP server with `claude mcp add`:

```bash
claude mcp add --transport stdio ledge -- \
  ledge mcp \
  --url "https://<PUBLIC_HOST>" \
  --token-file /etc/ledge/read.token
```

Or in `.mcp.json` (using placeholders — keep real paths/hostnames outside
public repos):

```json
{
  "mcpServers": {
    "ledge": {
      "command": "ledge",
      "args": [
        "mcp",
        "--url",
        "https://<PUBLIC_HOST>",
        "--token-file",
        "/etc/ledge/read.token"
      ]
    }
  }
}
```

### Cursor

Add an entry under `mcpServers` in `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "ledge": {
      "command": "ledge",
      "args": [
        "mcp",
        "--url",
        "https://<PUBLIC_HOST>",
        "--token-file",
        "/etc/ledge/read.token"
      ]
    }
  }
}
```

### Generic MCP Stdio Host (With Opt-In Triage)

Only pass `--allow-triage` when you explicitly want the MCP host to resolve,
ignore, or reopen error issues using an `operator_read`-scoped token:

```json
{
  "mcpServers": {
    "ledge": {
      "command": "/usr/local/bin/ledge",
      "args": [
        "mcp",
        "--url",
        "https://<PUBLIC_HOST>",
        "--token-file",
        "/etc/ledge/operator-read.token",
        "--allow-triage"
      ]
    }
  }
}
```

### Local Loopback Verification

Verify the stdio handshake locally against a dev Ledge server:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"0.1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | \
  ledge mcp --url http://127.0.0.1:8787 --token-file /tmp/ledge-state/read.token
```
