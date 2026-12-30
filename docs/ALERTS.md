# Ledge Webhook Alerts (Error & Saved-View)

All examples below use generic synthetic placeholders (`<PUBLIC_HOST>`,
`<WEBHOOK_URL>`, `<SIGNING_SECRET>`, `<API_READ_TOKEN>`,
`<API_OPERATOR_READ_TOKEN>`, `ws_demo_a`, `src_demo_api`,
`alr_0123456789abcdef`, `ald_0123456789abcdef`). Keep real webhook URLs,
signing secrets, tokens, and hostnames outside version control.

Ledge supports workspace-scoped webhook alerts for both real-time error issue
transitions and scheduled saved-view checks, backed by SQLite without
requiring an external queue or alerting service.

---

## Alert Rule Kinds

Each workspace may configure up to **32 alert rules** (with unique rule names
matching `^[a-z][a-z0-9_-]{0,63}$`):

| Kind | Trigger | Scope / Parameters |
| --- | --- | --- |
| `error_new` | Fires when a new grouped error issue is created | Optional `source_id`, `min_severity` (`1..24`, default `17`) |
| `error_regression` | Fires when a `resolved` error issue recurs and reopens (`resolved -> open`); `ignored` issues never trigger | Optional `source_id`, `min_severity` (`1..24`, default `17`) |
| `saved_view_threshold` | Fires when a saved view returns `count >= threshold` events within `window_minutes` | Required `view_name`, `threshold` (`1..200`), `window_minutes` (`1..60`, default `5`) |
| `saved_view_absence` | Fires when a saved view returns `0` events within `window_minutes` | Required `view_name`, `window_minutes` (`1..60`, default `5`) |

All rules support:
- `cooldown_seconds` (`60..86400`, default `300`): suppresses duplicate
  deliveries per `(workspace_id, rule_id, dedup_key)` and records a
  `skipped_cooldown` entry in `alert_deliveries`.
- `webhook_format`: `json`, `slack`, or `discord`.
- `signing_secret` (optional, **write-only**): HMAC-SHA256 signing secret.
  Never returned in list/get responses, HTML UI, JSON API, diagnostics, or
  logs — only `has_signing_secret: true|false` is exposed.

---

## Architecture & Bounded Execution

- **No network I/O inside SQLite transactions**: Error-issue transitions
  (`error_new` and `error_regression`) are collected during the writer
  transaction and emitted only *after* `tx.Commit()` succeeds, into a
  non-blocking bounded notification queue (`128` pending transitions). On
  overflow, newest transitions are dropped and `alerts_dropped` is incremented
  so log ingestion is never blocked.
- **Bounded saved-view evaluation**: A background evaluator ticks every `30s`
  and runs saved-view rules through `Store.ReadPage`, strictly preserving the
  100k SQLite VM-step budget and 3-second query timeout per workspace.
- **Bounded delivery history & retention**: `alert_deliveries` is capped at
  `500` rows per workspace on insert and pruned after 7 days by background
  retention (`RetainOnce`).
- **Backup & Restore**: Encrypted online backups include `alert_rules` counts
  in `manifest.sentinels.alert_rules` and verify them on offline restore.

---

## SSRF Hardening & Delivery Transport

Every webhook creation and delivery enforces strict transport controls:

- **HTTPS required by default**: Only `https://` URLs are allowed in remote /
  TLS / Owner Auth / OIDC deployments. Loopback `http://127.0.0.1:<port>` and
  `http://[::1]:<port>` targets are permitted **only** when running in local
  loopback dev mode (`AllowLoopbackHTTP`).
- **No userinfo or redirects**: URLs containing userinfo (`user:pass@`) or
  non-`http(s)` schemes are rejected. HTTP `3xx` redirects fail delivery
  immediately and are never followed.
- **DNS-rebinding SSRF defense**: A custom `DialContext` resolves the target
  host once, validates **every** resolved IP before connecting, and blocks
  loopback, RFC1918 private, link-local (`169.254.0.0/16`, `fe80::/10`),
  zoned IPv6 literals, unique-local (`fc00::/7`), NAT64 (`64:ff9b::/96`,
  `64:ff9b:1::/48`), CGNAT, multicast, and unspecified addresses
  (except loopback when `AllowLoopbackHTTP` is enabled), then dials the
  validated literal IP directly while preserving TLS SNI verification.
- **Bounded timeout & retries**: 5-second request timeout, response bodies
  discarded after at most `4 KiB` (never logged), up to `2` retries with
  bounded exponential backoff on `5xx` or transient network errors, and zero
  retries on `4xx`, redirects, or blocked destinations. Synchronous test
  deliveries (`POST /alerts/test` and `POST /api/v1/alerts/{id}/test`) run a
  single 3-second attempt with no retries so timeouts return a clean delivery
  result within the 5-second HTTP request deadline.

---

## Webhook Headers, HMAC-SHA256 Signing & Formats

Every delivery sends `POST <WEBHOOK_URL>` with `Content-Type: application/json; charset=utf-8` and:

- `X-Ledge-Event`: `error_new`, `error_regression`, `saved_view_threshold`,
  `saved_view_absence`, or `alert_test`
- `X-Ledge-Delivery`: `ald_<16-hex>` unique delivery ID
- `X-Ledge-Signature-256`: `sha256=<64-hex>` (present when `signing_secret` is
  configured; HMAC-SHA256 over the raw UTF-8 JSON request body)

### Verifying `X-Ledge-Signature-256` (Go example)

```go
mac := hmac.New(sha256.New, []byte(signingSecret))
mac.Write(rawBody)
expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
valid := hmac.Equal([]byte(expected), []byte(r.Header.Get("X-Ledge-Signature-256")))
```

### Example `json` Payload (`error_new`)

```json
{
  "version": 1,
  "delivery_id": "ald_0123456789abcdef",
  "event": "error_new",
  "fired_at": "2026-08-05T12:00:00Z",
  "workspace_id": "ws_demo_a",
  "rule": {
    "rule_id": "alr_0123456789abcdef",
    "name": "prod_new_errors",
    "kind": "error_new"
  },
  "summary": "[Ledge] New ERROR issue in src_demo_api (RuntimeError): checkout failed",
  "error": {
    "issue_id": "err_0123456789abcdef",
    "source_id": "src_demo_api",
    "exception_type": "RuntimeError",
    "title": "checkout failed",
    "culprit": "handleOrder(checkout.go:42)",
    "severity": 17,
    "severity_text": "ERROR",
    "occurrence_count": 1,
    "regression_count": 0
  }
}
```

`slack` formats a Slack Incoming Webhook JSON body (`text` + `blocks`), and
`discord` formats a Discord Webhook JSON body (`content` + `embeds`). Raw
tokens, signing secrets, and webhook URLs are never included in payloads or
error summaries.

---

## Web UI (`/alerts`) & RBAC

Authenticated sessions can open **Alerts** from the top navigation bar:

- **Readers (`reader`)**: read-only view of workspace rules (with signing
  secrets withheld and webhook URL path/query masked to `scheme://host/***`)
  and recent deliveries. Mutation requests (`POST /alerts/create`,
  `/alerts/toggle`, `/alerts/delete`, `/alerts/test`) return `403 Forbidden`.
- **Operators (`operator`)**: full rule creation, enable/disable toggling,
  deletion, and synthetic test delivery (all protected by CSRF, exact `Origin`,
  and strict CSP with zero inline scripts).

---

## Headless JSON API (`/api/v1/alerts*`) & Diagnostics

Uses the same read-only API token authentication, credential separation, rate
limits, and workspace isolation as [docs/API.md](API.md):

| Endpoint | Scopes | Purpose |
| --- | --- | --- |
| `GET /api/v1/alerts` | `read`, `operator_read` | List workspace alert rules (`has_signing_secret` boolean only; `read` scope masks webhook URL path/query to `scheme://host/***`) |
| `GET /api/v1/alerts/deliveries` | `read`, `operator_read` | List recent alert deliveries for the workspace |
| `POST /api/v1/alerts/{id}/test` | `operator_read` **only** | Send a synthetic test webhook for one rule (`read` scope receives `403 forbidden`) |

```bash
# List alert rules
curl -sS "https://<PUBLIC_HOST>/api/v1/alerts" \
  -H "Authorization: Bearer <API_READ_TOKEN>"

# List recent deliveries
curl -sS "https://<PUBLIC_HOST>/api/v1/alerts/deliveries" \
  -H "Authorization: Bearer <API_READ_TOKEN>"

# Trigger a synthetic test webhook (operator_read token required)
curl -sS -X POST "https://<PUBLIC_HOST>/api/v1/alerts/alr_0123456789abcdef/test" \
  -H "Authorization: Bearer <API_OPERATOR_READ_TOKEN>"
```

Operational delivery counters (`alerts_sent`, `alerts_failed`, and
`alerts_dropped`) are surfaced in `GET /admin/diagnostics` and
`GET /api/v1/diagnostics`.
