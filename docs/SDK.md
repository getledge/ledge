# Go slog SDK integration (Slices 03–11)

Status: in-repository SDK revision `0.3.0-dev` (`emitter.SDKVersion`) in
`internal/emitter`; the compilable synthetic service lives at
[`examples/slogservice`](../examples/slogservice/main.go). All names, endpoints
and values below are synthetic placeholders. Remote/TLS production rollout
requires separate approval (see [READINESS.md](READINESS.md)).

## What the handler guarantees

| Area | Behavior (provisional limits from PLAN.md) |
|---|---|
| slog API | `Enabled`, `Handle`, `WithAttrs`, `WithGroup` are safe for concurrent use; derived handlers are immutable snapshots. Passes `testing/slogtest` except "zero time is ignored" (the native contract requires `event_time`, so the SDK stamps the current time). |
| Redaction before enqueue | Records are resolved (including `LogValuer`, bounded, panic-safe), redacted and serialized synchronously inside `Handle`; no application value is retained. Keys containing `password`, `secret`, `token`, `authorization`, `cookie`, `header`, `body`, `credential` are removed at every level; the write token and configured literal secrets are replaced with `[REDACTED]` in messages, string values and keys. Arbitrary objects (`slog.Any` of non-nil non-LogValuer values) fail closed. |
| Fail closed | Redaction/conversion failures, >128 attributes, nesting >8, events >32KiB, reserved root keys (`service`, `environment`, ...) and event times outside the server window drop that event with a counted reason. Nothing is written to stderr. |
| Bounded queue | 2,048 events AND 8MiB serialized bytes; overflow drops the newest event and counts it by reason and severity. `Handle` never waits for the network. |
| Batching | <=200 events or <=256KiB per request, sent when full or 250ms after the oldest queued event; at most 2 requests in flight; 5s per request. The skeleton route sends 1 event per batch. |
| Retry | Network errors, timeouts, 429, 500/502/503/504 resend the identical bytes and `batch_id` with jittered exponential backoff (250ms..5s) or `Retry-After`, bounded by a 60s budget per batch. `Retry-After` is clamped to at least 250ms, so `0` or a past HTTP-date cannot cause a tight loop. A `Retry-After` beyond the remaining budget ends the batch immediately. Only 500/502/503/504 are retried among 5xx, on purpose: other 5xx (for example 501, 505, 507) are treated as terminal. Batches are never split or re-identified. |
| Terminal | 400/404/409/413/415/422/501 and redirects (never followed) drop the batch as `rejected`. 401/403 stop the sender: queued and later events count as `unauthorized` until a new handler is built with a valid token. |
| Flush / Close | `Flush(ctx)` waits for events accepted before the call; on deadline it returns `*DeliveryError` with `Unsent`. `Close(ctx)` stops acceptance, drains, and at the deadline cancels in-flight work and counts abandoned events as `shutdown_unsent`. Close is idempotent and leaves no goroutines. Both also report `ErrUndelivered` if any event was dropped since start. |
| Diagnostics | `Stats()` counters plus an optional `OnDiagnostic` hook that receives only reason, severity, count and HTTP status. The hook never recurses (nested or concurrent calls are counted as `DiagnosticsSuppressed`) and is never called while the SDK holds its lock. |

Errors: `slog.Any("err", err)` passes an arbitrary object, which fails closed
and drops the whole event (`redaction_failed`). Log the text instead:
`slog.String("err", err.Error())` or `"err", err.Error()`. The string is still
scrubbed of the token and configured secrets, but free text is not guaranteed
PII-free, so only log error text you would accept on the wire.

Non-goals: no durable spool, no local replay fallback, no delivery guarantee.
SIGKILL or a Close deadline can lose queued and in-flight events; they are
counted when the process lives long enough to count them.

Drop reasons (bounded labels): `redaction_failed`, `attribute_limit`,
`event_too_large`, `invalid_event`, `queue_full`, `queue_bytes`, `closed`,
`unauthorized`, `rejected`, `invalid_receipt`, `retry_exhausted`,
`shutdown_unsent`. Accounting invariant:
`Handled == AckedEvents + TotalDropped() + QueuedEvents + InFlightEvents`.

## Endpoint

The endpoint path selects the envelope:

| Endpoint | Envelope | Server support today |
|---|---|---|
| `https://<PUBLIC_HOST>/api/v1/batches` (optional `:<PORT>`, default `443`) | NATIVE-V1 `version: 1`, <=200 events | Served over TLS >= 1.2 (remote or loopback). Receipt replay is idempotent for 48h; `first_ingest_id`, `last_ingest_id` and `replay_until` are JSON strings |
| `http://127.0.0.1:<PORT>/api/v1/batches` | NATIVE-V1 `version: 1`, <=200 events | Served on loopback with an explicit port. Receipt replay is idempotent for 48h; `first_ingest_id`, `last_ingest_id` and `replay_until` are JSON strings |
| `http://127.0.0.1:<PORT>/api/experimental/skeleton/batches` | Slice 02 skeleton `version: 0`, 1 event | Served by the local loopback skeleton only (rejected over `https://`) |

- `https://` endpoints accept any valid non-empty host (DNS hostname or IP
  literal, optional port defaulting to `443`) on `/api/v1/batches` only, and
  enforce TLS 1.2+ (`tls.VersionTLS12`). Set optional `Config.TLSConfig` (cloned
  before use with `MinVersion >= tls.VersionTLS12` enforced) when targeting a
  private CA.
- Plaintext `http://` endpoints remain restricted strictly to loopback IP
  literals with an explicit port.
- Both schemes reject userinfo, query strings, fragments, opaque URLs, and HTTP
  redirects (`http.ErrUseLastResponse`, so Bearer tokens are never forwarded
  across redirects).

## Integrate

```go
h, err := emitter.NewWithConfig(emitter.Config{
    Endpoint:  "<LEDGE_ENDPOINT>",      // e.g. https://<PUBLIC_HOST>/api/v1/batches or http://127.0.0.1:<PORT>/api/v1/batches
    Token:     tokenFromFile,           // read from a 0600 file outside the repo, never a flag/env literal in source
    Secrets:   extraLiteralsToScrub,    // optional
    Level:     slog.LevelInfo,
    TLSConfig: customTLSConfig,         // optional; cloned and enforced to MinVersion >= tls.VersionTLS12
    OnDiagnostic: func(d emitter.Diagnostic) { /* increment your own metric; must not block */ },
})
if err != nil {
    // keep the existing local handler only (safe fallback)
}
logger := slog.New(slog.NewMultiHandler(existingLocalHandler, h))
...
flushCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
_ = h.Flush(flushCtx); cancel()
closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
err = h.Close(closeCtx); cancel()       // *emitter.DeliveryError reports Unsent / Dropped
```

## Reproduce locally (synthetic)

Prerequisites: `linux/amd64`, Go 1.27.3+ (`GOTOOLCHAIN=local`), `CGO_ENABLED=1`,
build tags `fts5 sqlite_omit_load_extension`. See [OPERATIONS.md](OPERATIONS.md)
for reproducible versioned release builds (`scripts/build-release.sh`).

```bash
umask 077
BUILD_DIR=$(mktemp -d); STATE_DIR=$(mktemp -d); chmod 700 "$STATE_DIR"
scripts/build-release.sh v0.11.0 "$BUILD_DIR"
go build -o "$BUILD_DIR/slogservice" ./examples/slogservice

# Provision: the server creates a 0600 write.token in STATE_DIR on first start.
"$BUILD_DIR/ledge-v0.11.0-linux-amd64" -state "$STATE_DIR" -listen 127.0.0.1:<PORT> &
"$BUILD_DIR/slogservice" \
  -endpoint http://127.0.0.1:<PORT>/api/v1/batches \
  -token-file "$STATE_DIR/write.token" \
  -marker "<MARKER_TOKEN>" \
  -events 5      # prints counters JSON, exit 0; strips "password" before enqueue

# Safe disable: omit -endpoint. Local logging continues unchanged.
"$BUILD_DIR/slogservice" -events 2

# Source token rotation & revocation: operator-only /admin/sources supports
# one-time token display, overlapping rotation with bounded expiry, and
# immediate token/source revocation (see docs/AUTH.md). On revocation the old
# token receives 401, the SDK stops sending and counts events as "unauthorized",
# while prior local slog output continues unaffected.
```

## Rollout

Stage with remote logging disabled, then enable for one synthetic or staging
service while its prior local handler stays in the `MultiHandler`. Watch
`Stats()` (drops by reason, retries, shutdown_unsent). Disable immediately by
removing the endpoint setting or revoking the token; prior safe local logging
is unaffected either way. Real-application rollout needs separate approval.
