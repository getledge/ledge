# Scoped OpenTelemetry Go Logs Interoperability (Slice 09)

Ledge implements a bounded **logs-only** OTLP/HTTP protobuf ingestion subset on
`POST /v1/logs`. It is **not** a general OpenTelemetry Collector, metrics
backend, or distributed tracing backend. `/v1/metrics` and `/v1/traces` return
`404 Not Found`.

All examples use synthetic placeholders (`<LEDGE_ORIGIN>`, `<INGEST_TOKEN>`,
`demo-otlp-worker`). Supply real endpoints and tokens outside version control.

## Tested and pinned dependency matrix

| Module | Pinned version | Role |
|---|---|---|
| `go.opentelemetry.io/otel` | `v1.43.0` | Core attributes and `trace.SpanContext` correlation |
| `go.opentelemetry.io/otel/log` | `v0.19.0` | OTel logs API |
| `go.opentelemetry.io/otel/sdk/log` | `v0.19.0` | Batch processor and `LoggerProvider` |
| `go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp` | `v0.19.0` | OTLP/HTTP protobuf exporter |
| `go.opentelemetry.io/contrib/bridges/otelslog` | `v0.18.0` | `log/slog` → OTel log bridge |
| `go.opentelemetry.io/proto/otlp` | `v1.10.0` | `ExportLogsServiceRequest` / `ExportLogsServiceResponse` |
| `google.golang.org/protobuf` | `v1.36.11` | Protobuf marshaling/unmarshaling |

Other OTLP exporters, collectors, OTLP/gRPC, and OTLP/HTTP JSON are untested
and unsupported.

## Supported vs unsupported protocol subset

| Dimension | Supported | Rejected / Unsupported |
|---|---|---|
| Route & method | `POST /v1/logs` | `/v1/metrics`, `/v1/traces`, OTLP/gRPC |
| Auth | `Authorization: Bearer <INGEST_TOKEN>` (write-only hashed source token) | Query tokens, anonymous, session cookies |
| `Content-Type` | `application/x-protobuf` (exact, no extra params) | `application/json`, `text/plain` → `415` |
| `Content-Encoding` | empty, `identity`, `gzip` (bounded ≤256 KiB compressed and ≤256 KiB decompressed) | `br`, `deflate` → `415`; excess bytes → `413` |
| Batch & event limits | ≤200 log records/request, ≤32 KiB converted event, depth ≤8, ≤128 attrs | >200 records → `413`; whole-request reject (`400`) on any invalid record |
| Body type | Empty or UTF-8 `StringValue` ≤16 KiB | `BytesValue`, `IntValue`, `KvlistValue`, `ArrayValue` body → `400` |
| Attribute types | `StringValue` (≤8 KiB), `BoolValue`, `IntValue` (int64), finite `DoubleValue`, `ArrayValue`, `KvlistValue`, empty (`null`) | `BytesValue`, `NaN`/`Inf`, duplicate keys, reserved root keys (`workspace_id`, `source_id`, `service`, `environment`, `received_at`, `ingest_id`) → `400` |
| Resource & scope | Preserved as metadata under `attributes.otel_resource` and `attributes.otel_scope` | Cannot override server-registered `workspace_id`, `source_id`, `service`, or `environment` |
| Correlation | 16-byte `trace_id` and 8-byte `span_id` (requires non-zero `trace_id`) stored as log correlation fields | Span without trace, bad byte length → `400`; no trace/span ingestion |
| Error semantics | Whole-request validation; atomic `BEGIN IMMEDIATE` + `FULL`-sync commit before `200` | Partial acceptance is never performed |

## Native v1 vs OTLP logs guarantees

| Guarantee | Native `POST /api/v1/batches` | OTLP `POST /v1/logs` |
|---|---|---|
| Storage durability | Single-writer SQLite `WAL` + `synchronous=FULL` commit before HTTP `200` | Same single-writer SQLite `WAL` + `synchronous=FULL` commit before HTTP `200` |
| Source isolation & rate limit | Token-bound `(workspace_id, source_id)`, writer-tx revocation recheck, per-source token bucket | Identical token binding, writer-tx revocation recheck, and per-source token bucket |
| Pre-transmission redaction | Synchronous redaction in `internal/emitter` before enqueue | Synchronous redaction in `otlp.RedactingSlogHandler` + `otlp.RedactingProcessor` before OTel batching/export |
| Retry deduplication | **48h idempotent batch receipt** (`UNIQUE(workspace_id, source_id, batch_id)` + canonical payload hash; `409` on conflict) | **None — at-least-once only.** Network ambiguity or exporter retries may insert duplicate log rows |
| Exactly-once claim | No global event exactly-once; batch retry idempotency within 48h only | No deduplication guarantee |

## Compilable synthetic example

See [`examples/otlpservice/main.go`](../examples/otlpservice/main.go):

- Wraps `otelslog.NewHandler` with `otlp.NewRedactingSlogHandler` AND wraps `sdklog.NewBatchProcessor` with `otlp.NewRedactingProcessor`, scrubbing the write token, extra configured secrets, and sensitive keys (`password`, `secret`, `token`, `authorization`, `cookie`, `header`, `body`, `credential`) synchronously before batching or wire transmission.
- Attaches `trace.SpanContext` for log correlation without exporting traces.
- Flushes and shuts down with bounded deadlines (`ForceFlush` 3 s, `Shutdown` 5 s).
- Safe disable: omitting `-endpoint` leaves the application's prior local `slog` handler running unchanged.

### Run locally (synthetic)

```bash
umask 077
BUILD_DIR=$(mktemp -d); STATE_DIR=$(mktemp -d); chmod 700 "$STATE_DIR"
scripts/build-release.sh v0.11.0 "$BUILD_DIR"
go build -o "$BUILD_DIR/otlpservice" ./examples/otlpservice

"$BUILD_DIR/ledge-v0.11.0-linux-amd64" -state "$STATE_DIR" -listen 127.0.0.1:<PORT> &
"$BUILD_DIR/otlpservice" \
  -endpoint http://127.0.0.1:<PORT> \
  -token-file "$STATE_DIR/write.token" \
  -marker "<MARKER_TOKEN>" \
  -events 5

# Safe disable (local logging only):
"$BUILD_DIR/otlpservice" -events 2
```
