# Ledge Headless JSON Read API (`v1`)

All examples below use generic synthetic placeholders (`<PUBLIC_HOST>`,
`<API_READ_TOKEN>`, `<API_OPERATOR_READ_TOKEN>`, `ws_demo_a`, `src_demo_api`).
Keep real tokens and hostnames outside version control.

## Authentication and Credential Separation

All headless read endpoints authenticate with an `Authorization: Bearer` header:

```text
Authorization: Bearer <API_READ_TOKEN>
```

- **Read-only API tokens (`api_tokens`)**: Minted by a workspace operator on
  `/admin/sources` (`POST /admin/api-tokens/create`). Format is
  `ledge_ro_<64-hex>`. Only the SHA-256 hash is stored in SQLite; plaintext is
  shown once at creation time with `Cache-Control: no-store`.
- **Scopes**:
  - `read`: workspace-scoped read access to `/api/v1/query`,
    `/api/v1/events/{id}`, `/api/v1/events/{id}/context`, `/api/v1/live/tail`,
    `/api/v1/live/poll`, `/api/v1/sources`, `/api/v1/views`, `/api/v1/errors`,
    `/api/v1/errors/query`, `/api/v1/errors/{id}`, `/api/v1/alerts`, and
    `/api/v1/alerts/deliveries`. Denied `403 forbidden` on
    `/api/v1/diagnostics`, `/api/v1/errors/{id}/status`, and
    `/api/v1/alerts/{id}/test`.
  - `operator_read`: all `read` endpoints plus `GET /api/v1/diagnostics`,
    `POST /api/v1/errors/{id}/status`, and `POST /api/v1/alerts/{id}/test`.
- **Local loopback convenience**: When running in local loopback HTTP mode
  with `read.token`, the server also accepts `read.token` as `ws_demo_a` with
  `operator_read` scope. Loopback tokens are forbidden in remote TLS+OIDC mode.
- **Strict credential separation**:
  - Write `source_tokens` and loopback `write.token` are always rejected with
    `401 unauthorized` on every `/api/v1/*` read endpoint.
  - Read `api_tokens` are always rejected with `401` on ingest endpoints
    (`POST /api/v1/batches`, `POST /v1/logs`, and
    `POST /api/experimental/skeleton/batches`).
- **Workspace isolation**: Every query, event lookup, live poll, saved view
  lookup, source listing, and signed pagination cursor is strictly bound to
  the token's `workspace_id`.
- **Per-workspace cap**: Up to `64` active (unrevoked, unexpired) read-only
  API tokens per workspace.

## Common Headers, Bounds, Rate Limits, and Errors

- **No URL query parameters**: All filter parameters are sent in JSON request
  bodies (`POST`) or path segments (`/api/v1/events/{id}`). URL query strings
  are rejected with `400`.
- **Request bounds**: `POST` bodies require `Content-Type: application/json`,
  are capped at `64 KiB` (`413 payload_too_large`), and use strict JSON
  decoding (unknown fields and trailing tokens return `400 invalid_request`).
- **Response bounds and headers**: Responses are capped at `2 MiB` and always
  include:
  - `Content-Type: application/json; charset=utf-8`
  - `Cache-Control: no-store`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
- **Rate limiting**: Bounded per-token token bucket (`20 req/s`, burst `40`).
  Exceeding the limit returns `429 rate_limited` with `Retry-After`.
- **Structured error format**:

```json
{
  "error": {
    "code": "invalid_query",
    "message": "Query validation failed"
  }
}
```

Transient storage or timeout failures during authentication return
`503 storage_unavailable` with `Retry-After: 5` (never `401`).

---

## Endpoints

### `POST /api/v1/query` (`read`, `operator_read`)

Runs one bounded historical search page (preserving the 100k SQLite VM-step
budget and signed keyset pagination cursors).

**Request fields** (all optional):
- `q` (`string`, unified query-bar expression merged with explicit fields before validation — supports bare words / `"quoted phrases"`, `-word` / `-"phrase"`, `level:WARN,ERROR`, `level>=WARN`, `source:src_demo_api`, `trace:<32-hex>`, and typed attribute predicates `=`, `!=`, `>`, `>=`, `<`, `<=`, `^=`, `~=`, `:*`, `-path:*`)
- `from`, `to` (RFC3339 UTC timestamps, max 7-day window)
- `preset` (`"5m"`, `"15m"`, `"1h"`, `"12h"`, `"24h"`; default `"15m"` when `from`/`to` omitted)
- `view` (name of a saved view in the token's workspace; returns `404 not_found` if absent)
- `sources` (`[]string`, max 32)
- `min_severity` (`int`, `1..24`, default `1`; used when `severities` is empty)
- `severities` (`[]int`, max 6 values in `1..24`; matches each selected OTel severity band: `TRACE` 1..4, `DEBUG` 5..8, `INFO` 9..12, `WARN` 13..16, `ERROR` 17..20, `FATAL` 21..24)
- `terms` (`[]string`, positive FTS5 phrase terms; `len(terms) + len(exclude_terms) <= 8`)
- `exclude_terms` (`[]string`, excluded FTS5 phrase terms; `len(terms) + len(exclude_terms) <= 8`)
- `predicates` (`[]Predicate`, max 8 typed attribute predicates: `eq`, `neq`, `gt`, `gte`, `lt`, `lte` for `integer`/`real` only, `prefix`/`contains` for non-empty `string` `<= 128` bytes, `exists`, `missing`)
- `trace_id` (32 lowercase hex W3C trace ID)
- `limit` (`int`, `1..200`, default `200`)
- `cursor` (opaque signed `next_cursor` from a previous page; may be sent alone)
- `include_histogram` (`bool`, optional; when `true`, includes a bounded 24-bucket severity volume histogram across `[from, to)` under the 100k VM-step cap)

```bash
curl -sS -X POST "https://<PUBLIC_HOST>/api/v1/query" \
  -H "Authorization: Bearer <API_READ_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "preset": "15m",
    "sources": ["src_demo_api"],
    "severities": [13, 17],
    "terms": ["timeout"],
    "exclude_terms": ["healthcheck"],
    "predicates": [
      {"path": ["http", "status"], "op": "gte", "type": "integer", "value": 500},
      {"path": ["http", "path"], "op": "prefix", "type": "string", "value": "/api/"}
    ],
    "limit": 50,
    "include_histogram": true
  }'

# Or using the unified query bar field `q`:
curl -sS -X POST "https://<PUBLIC_HOST>/api/v1/query" \
  -H "Authorization: Bearer <API_READ_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "preset": "15m",
    "q": "source:src_demo_api level:WARN,ERROR http.status>=500 http.path^=/api/ -healthcheck \"db timeout\""
  }'
```

**Response (`200 OK`)**:

```json
{
  "rows": [],
  "next_cursor": "",
  "has_more": false,
  "watermark": 42,
  "histogram": {
    "buckets": [],
    "omitted": false
  }
}
```

When `include_histogram` is `true` and the 100k SQLite VM-step budget trips on
a broad window, the query still succeeds and returns
`"histogram": {"buckets": [], "omitted": true}`.

**Error mapping**: `400` (`invalid_query`, `cursor_invalid`, `unsupported_path`),
`403` (`forbidden` on cross-workspace cursor), `404` (`not_found` for unknown
saved view), `410` (`cursor_expired`), `422` (`query_too_broad`), `429`
(`rate_limited`), `503` (`storage_unavailable` / `busy`), `504` (`query_timeout`).

---

### `GET /api/v1/events/{id}` (`read`, `operator_read`)

Fetches a single retained event by positive integer `ingest_id` within the
token's workspace.

```bash
curl -sS "https://<PUBLIC_HOST>/api/v1/events/42" \
  -H "Authorization: Bearer <API_READ_TOKEN>"
```

**Response (`200 OK`)**:

```json
{
  "event": {
    "event_id": "00000000-0000-4000-8000-000000000001",
    "ingest_id": "42",
    "source_id": "src_demo_api",
    "event_time": "2026-07-01T12:00:00Z",
    "received_at": "2026-07-01T12:00:00.1Z",
    "severity_number": 9,
    "severity_text": "INFO",
    "message": "synthetic event",
    "attributes": {}
  }
}
```

Returns `400 invalid_event_id` for non-positive or malformed IDs and
`404 not_found` when the event does not exist in the token's workspace or is
past retention.

---

### `GET /api/v1/events/{id}/context` and `POST /api/v1/events/{id}/context` (`read`, `operator_read`)

Fetches chronological surrounding events from the same `(workspace_id, source_id)`
immediately preceding and following the retained anchor event identified by
positive integer `ingest_id`.

- `GET /api/v1/events/{id}/context` uses defaults `before=10`, `after=10` (no
  URL query strings are permitted).
- `POST /api/v1/events/{id}/context` accepts a JSON body
  `{"before": 10, "after": 10}` with each count clamped to `0..25`.

```bash
curl -sS "https://<PUBLIC_HOST>/api/v1/events/42/context" \
  -H "Authorization: Bearer <API_READ_TOKEN>"

curl -sS -X POST "https://<PUBLIC_HOST>/api/v1/events/42/context" \
  -H "Authorization: Bearer <API_READ_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"before": 5, "after": 5}'
```

**Response (`200 OK`)**:

```json
{
  "anchor": {
    "event_id": "00000000-0000-4000-8000-000000000001",
    "ingest_id": "42",
    "source_id": "src_demo_api",
    "event_time": "2026-07-01T12:00:00Z",
    "received_at": "2026-07-01T12:00:00.1Z",
    "severity_number": 17,
    "severity_text": "ERROR",
    "message": "synthetic anchor event",
    "attributes": {}
  },
  "before": [],
  "after": []
}
```

Returns `400 invalid_event_id` for malformed IDs and `404 not_found` when the
anchor does not exist in the token's workspace or is past retention.

---

### `POST /api/v1/live/tail` (`read`, `operator_read`)

Returns up to `limit` (clamped `1..200`, default `50`) recent retained matching
events in ascending `ingest_id` order along with the committed `watermark` to
hand off to `POST /api/v1/live/poll`. Accepts the same `q`, `sources`,
`min_severity`, `severities`, `terms`, `exclude_terms`, `predicates`, and
`trace_id` filters as `/api/v1/query`.

```bash
curl -sS -X POST "https://<PUBLIC_HOST>/api/v1/live/tail" \
  -H "Authorization: Bearer <API_READ_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "sources": ["src_demo_api"],
    "min_severity": 9,
    "limit": 50
  }'
```

**Response (`200 OK`)**:

```json
{
  "rows": [],
  "watermark": 42,
  "gap": false
}
```

---

### `POST /api/v1/live/poll` (`read`, `operator_read`)

Polls committed matching events strictly after `after_id` (`>= 0`) in ascending
`ingest_id` order.

```bash
curl -sS -X POST "https://<PUBLIC_HOST>/api/v1/live/poll" \
  -H "Authorization: Bearer <API_READ_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "after_id": 42,
    "sources": ["src_demo_api"],
    "limit": 50
  }'
```

**Response (`200 OK`)**:

```json
{
  "rows": [],
  "watermark": 45,
  "gap": false
}
```

If `gap` is `true` (catch-up cap or reader VM-step budget tripped), resync by
calling `POST /api/v1/live/tail` or running a bounded `POST /api/v1/query`.

---

### `GET /api/v1/sources` (`read`, `operator_read`)

Lists registered sources for the token's workspace.

```bash
curl -sS "https://<PUBLIC_HOST>/api/v1/sources" \
  -H "Authorization: Bearer <API_READ_TOKEN>"
```

**Response (`200 OK`)**:

```json
{
  "sources": [
    {
      "source_id": "src_demo_api",
      "service": "demo-api",
      "environment": "staging",
      "revoked": false
    }
  ]
}
```

---

### `GET /api/v1/views` (`read`, `operator_read`)

Lists saved investigation views for the token's workspace.

```bash
curl -sS "https://<PUBLIC_HOST>/api/v1/views" \
  -H "Authorization: Bearer <API_READ_TOKEN>"
```

**Response (`200 OK`)**:

```json
{
  "views": [
    {
      "name": "recent-errors",
      "preset": "15m",
      "min_severity": 17,
      "sources": ["src_demo_api"],
      "terms": []
    }
  ]
}
```

---

### `GET /api/v1/diagnostics` (`operator_read` only)

Returns bounded non-secret server and SQLite operational diagnostics.
Tokens with `read` scope receive `403 forbidden`.

```bash
curl -sS "https://<PUBLIC_HOST>/api/v1/diagnostics" \
  -H "Authorization: Bearer <API_OPERATOR_READ_TOKEN>"
```

---

### Error Tracking Endpoints (`/api/v1/errors*`)

See [docs/ERRORS.md](ERRORS.md) for full schemas, fingerprinting rules, and examples:

- `GET /api/v1/errors` (`read`, `operator_read`): list open grouped error issues (`{"issues":[...]}`).
- `POST /api/v1/errors/query` (`read`, `operator_read`): filter by `{"status":"open|resolved|ignored|all","source_id":"...","limit":50}`.
- `GET /api/v1/errors/{id}` (`read`, `operator_read`): fetch issue detail, latest retained `sample_event`, and `stacktrace`.
- `POST /api/v1/errors/{id}/status` (`operator_read` only; `read` receives `403 forbidden`): update status with `{"status":"open|resolved|ignored"}`.

---

### Webhook Alert Endpoints (`/api/v1/alerts*`)

See [docs/ALERTS.md](ALERTS.md) for rule schemas, SSRF/HMAC signing details, and payload formats:

- `GET /api/v1/alerts` (`read`, `operator_read`): list workspace alert rules (`{"rules":[...]}`; `signing_secret` is write-only and never returned, only `has_signing_secret`).
- `GET /api/v1/alerts/deliveries` (`read`, `operator_read`): list recent workspace alert deliveries (`{"deliveries":[...]}`).
- `POST /api/v1/alerts/{id}/test` (`operator_read` only; `read` receives `403 forbidden`): send a synthetic test webhook for one rule (`{"delivery":{...}}`).
