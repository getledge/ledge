# Ledge Go SDK (`github.com/scott/ledge/sdk`)

Zero-dependency pure-Go client for shipping structured logs, HTTP request traces, and grouped errors to a Ledge server over `POST /api/v1/batches`.

## Features

- Pure standard library (`go 1.22`, zero CGO, zero external dependencies).
- Safe no-op when `LEDGE_INGEST_URL` and token environment variables are unset.
- Pre-transmission redaction: drops keys containing `password`, `secret`, `token`, `authorization`, `cookie`, `header`, `body`, or `credential`, and scrubs configured tokens and extra secrets from messages and strings.
- Bounded async batching (`<= 200` events, `<= 256 KiB`), TLS 1.2+ enforcement, no HTTP redirects, jittered retry with 48-hour idempotent `batch_id`, immediate stop on `401`/`403`, and graceful drain on `Shutdown`.
- `InstallDefault()` bridges both `log/slog` and standard library `log` without changing existing `stderr` formatting.
- `WrapHTTP(next)` propagates W3C `traceparent` (`trace_id`/`span_id`), strips query strings, records `5xx` responses and recovered panics (with stack traces) into Ledge Error Tracking (`/errors`).

## Quick Start

```go
ledgeClient, err := sdk.InitFromEnv("my-service")
if err != nil {
    log.Printf("ledge disabled: %v", err)
}
restoreLogs := ledgeClient.InstallDefault()
defer restoreLogs()
defer func() {
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()
    _ = ledgeClient.Shutdown(ctx)
}()

handler := ledgeClient.WrapHTTP(myMux)
```

## Environment Variables

Keep real values outside version control (for example, in `/etc/<service>/env` and a `0600` token file):

```bash
LEDGE_INGEST_URL=https://logs.example.com/api/v1/batches
LEDGE_INGEST_TOKEN_FILE=/etc/my-service/ledge.token
# Optional:
LEDGE_ENV=prod
LEDGE_LEVEL=info
```
