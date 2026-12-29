# Slice 09 evidence: scoped OTel Go logs interoperability

Synthetic fixtures only. `user_version` remains 1; added
`idx_logs_ws_received ON logs(workspace_id, received_at, ingest_id)`.

## Test profile

| Item | Value |
|---|---|
| Target | linux/amd64, `CGO_ENABLED=1`, build tags `fts5 sqlite_omit_load_extension` |
| SQLite | 3.54.1 bundled with `github.com/mattn/go-sqlite3` v1.14.53 |
| OTel Go modules | `otel v1.43.0`, `sdk/log v0.19.0`, `otlploghttp v0.19.0`, `otelslog v0.18.0`, `proto/otlp v1.10.0`, `protobuf v1.36.11` |

## How to run

```bash
go mod verify
test -z "$(gofmt -l .)"
CGO_ENABLED=1 go test -race -count=1 -tags "fts5 sqlite_omit_load_extension" ./internal/otlp ./examples/otlpservice
CGO_ENABLED=1 go test -race -count=1 -tags "fts5 sqlite_omit_load_extension" -run 'TestOTLP' ./internal/server
CGO_ENABLED=1 go vet -tags "fts5 sqlite_omit_load_extension" ./...
gitleaks dir --redact --no-banner
```

## Done when

| Acceptance | Proof |
|---|---|
| Pinned `slog`→OTel log bridge→OTLP/HTTP protobuf example + bounded logs-only adapter preserving typed attrs/resource/severity/trace-span without trace ingestion | `internal/otlp/decode.go`, `internal/server/otlp_ingest.go`, `examples/otlpservice/main.go`. `TestDecodeExportLogsRequestValidAndTyped`, `TestOTLPGoExporterEndToEndCanaryAndTypedQuery`, and `TestOTLPServiceEndToEnd` verify official `otlploghttp` + `otelslog` end-to-end with typed `integer`/`real`/`boolean` predicates, `trace_id`/`span_id` correlation, and `404` on `/v1/metrics` and `/v1/traces`. |
| Redact in app before OTel batching/export; token binds workspace/source and claimed resources cannot override identity; canary absent from wire/DB/FTS/HTML | `internal/otlp/redact.go` (`RedactingSlogHandler` + `RedactingProcessor`). `TestOTLPGoExporterEndToEndCanaryAndTypedQuery` spoofs `service.name`, `workspace_id`, and `source_id` in OTel `Resource` and emits a canary across message, `WithAttrs`, group, and sensitive key: asserts zero rows in `ws_demo_b`, registered `demo-api (staging)` in HTML, and canary absent from wire bytes, SQLite DB/WAL/SHM, FTS search, and HTML detail. |
| Validate supported encoding/value subset and whole-request error semantics; adapter feeds same bounded SQLite writer and FULL commit-before-success path | `internal/storage/sqlite/commit_otlp.go` routes through `s.submit(..., classIngest, ...)` with `BEGIN IMMEDIATE` + writer-tx source/token recheck + `FULL` commit before HTTP `200`. `TestDecodeExportLogsRequestRejectsUnsupportedAndInvalid` and `TestOTLPProtocolBoundsErrorsAndAtLeastOnce` verify `401`, `415` (JSON/`br`), `413` (>256 KiB, >200 records), `400` (`BytesValue`, `NaN`, non-string body, reserved root keys, span without trace, whole-request rollback), and bounded outage shutdown (`TestOTLPOutageBoundedShutdown`). |
| Document OTLP at-least-once/possible duplicates separate from native 48h batch guarantee, pinned version/subset matrix, and compilable logs-only OTLP guide | [OTLP.md](../OTLP.md) documents pinned versions, supported/rejected matrix, native-vs-OTLP guarantee table, explicit at-least-once duplicate proof (`TestOTLPProtocolBoundsErrorsAndAtLeastOnce`), and compilable synthetic setup + safe disable (`TestOTLPServiceSafeDisable`). |
