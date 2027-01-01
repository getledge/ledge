# Language & Framework Integration Guides

All examples below use generic synthetic placeholders (`<PUBLIC_HOST>`,
`<SOURCE_WRITE_TOKEN>`, `demo-api`, `/etc/ledge/ship-write.token`). Keep real
tokens, hostnames, and runtime secrets outside version control.

---

## Recommended Pattern: Structured JSON + `ledge ship`

For any language other than Go (which also has the zero-dependency
[`getledge.dev/sdk`](../sdk/README.md)), the recommended way to integrate with
Ledge is to emit **one UTF-8 JSON object per line** to `stdout`/`stderr` and
deliver it with [`ledge ship`](SHIPPER.md):

- **Zero Ledge SDK dependencies** in your application.
- **Crash-safe delivery**: `systemd-journald` + `ledge ship --cursor-file`
  survives application crashes and restarts without losing buffered logs.
- **Stronger secret isolation**: the application process never holds a Ledge
  write token; only the `ledge-shipper` service reads the `0600` token file.
- **Built-in redaction, bounds & 48h idempotent retries**: `ledge ship` drops
  sensitive keys (`password`, `secret`, `token`, `authorization`, `cookie`,
  `header`, `body`, `credential`), enforces `NATIVE-V1` limits, enforces
  TLS 1.2+ with redirects disabled, and retries with a stable `batch_id`.

> **Pre-stdout note:** `ledge ship` redacts before events leave the host, not
> before they hit local `stdout`/journald. Never log raw secrets, and enable
> your logger's built-in redaction if local logs are shared.

### Recognized JSON Dialects in `ledge ship`

`ledge ship` accepts the canonical v1 contract (`time`, `level`, `msg`,
`trace_id`, `span_id`, `exception.*`) **and** common stock logger aliases out
of the box:

| Concept | Canonical Key | Built-in Aliases Recognized by `ledge ship` / `/errors` |
| --- | --- | --- |
| Timestamp | `time` (RFC3339) | `time` (epoch ms/s, e.g. Pino), `timestamp` (Rust `tracing`, `structlog`, Ruby), `datetime` (PHP Monolog) |
| Severity | `level` (`TRACE`..`FATAL`) | Pino numeric `level` (`10`..`60`), Monolog numeric `level` (`100`..`600`), `level_name` (Monolog), `severity` (Ruby/Rails) |
| Message | `msg` | `message`, `event` (`structlog`), `fields.message` (Rust `tracing-subscriber` JSON) |
| Correlation | `trace_id`, `span_id` | `span.trace_id` / `span.span_id` (Rust `tracing-subscriber` JSON); valid 32/16 lowercase non-zero hex |
| Error Grouping | `exception.type`, `exception.message`, `exception.stacktrace` | `error.type` / `error.message` / `error.stack`, `err.type` / `err.message` / `err.stack` (Pino default), nested or flat dotted |

### Running `ledge ship` Alongside Any Service

```bash
# systemd unit (recommended on Linux):
ledge ship \
  --url "https://<PUBLIC_HOST>" \
  --token-file /etc/ledge/ship-write.token \
  --unit demo-api.service \
  --cursor-file /var/lib/ledge-shipper/demo-api.cursor

# Or pipe stdout/stderr directly (containers, local dev, one-shot jobs):
./start-demo-api 2>&1 | ledge ship \
  --url "http://127.0.0.1:8787" \
  --token-file /tmp/ledge-state/write.token \
  --stdin
```

See [docs/SHIPPER.md](SHIPPER.md) for the hardened `systemd` unit template and
full CLI reference.

---

## Node.js & TypeScript

### Pino (Works Out of the Box)

Stock Pino JSON (`level` 10..60, epoch-ms `time`, `msg`, `err: {type, message, stack}`)
is parsed directly by `ledge ship` and grouped automatically in Ledge `/errors`.
Add `AsyncLocalStorage` in a `mixin` for automatic W3C `trace_id`/`span_id`
correlation and `redact` to strip sensitive keys before `stdout`:

```ts
import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";
import pino from "pino";

export type TraceCtx = { trace_id: string; span_id: string };
export const traceStore = new AsyncLocalStorage<TraceCtx>();

export const logger = pino({
  level: process.env.LOG_LEVEL ?? "info",
  timestamp: pino.stdTimeFunctions.isoTime,
  redact: ["req.headers.authorization", "req.headers.cookie", "*.password", "*.token"],
  mixin() {
    const ctx = traceStore.getStore();
    return ctx ? { trace_id: ctx.trace_id, span_id: ctx.span_id } : {};
  },
});

const TRACEPARENT_RE = /^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$/;
const ZERO_TRACE = "00000000000000000000000000000000";

export function parseTraceparent(header?: string | null): TraceCtx {
  const m = header?.trim().toLowerCase().match(TRACEPARENT_RE);
  const trace_id = m && m[1] !== ZERO_TRACE ? m[1] : crypto.randomBytes(16).toString("hex");
  const span_id = crypto.randomBytes(8).toString("hex");
  return { trace_id, span_id };
}
```

### Winston

```ts
import winston from "winston";
import { traceStore } from "./logger";

const ledgeFormat = winston.format((info) => {
  const ctx = traceStore.getStore();
  if (ctx) {
    info.trace_id = ctx.trace_id;
    info.span_id = ctx.span_id;
  }
  if (typeof info.stack === "string") {
    info["exception.type"] ??= typeof info.name === "string" ? info.name : "Error";
    info["exception.message"] ??= typeof info.message === "string" ? info.message : "";
    info["exception.stacktrace"] = info.stack.slice(0, 6000);
    delete info.stack;
  }
  return info;
});

export const logger = winston.createLogger({
  level: process.env.LOG_LEVEL ?? "info",
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.errors({ stack: true }),
    ledgeFormat(),
    winston.format.json(),
  ),
  transports: [new winston.transports.Console()],
});
```

### Express, Fastify, Hono & Next.js

Strip query strings (`req.path` / `url.pathname`), propagate W3C `traceparent`,
and log `5xx` responses or thrown errors with `err` or `exception.*`:

**Express:**
```ts
import type { Request, Response, NextFunction } from "express";
import { logger, parseTraceparent, traceStore } from "./logger";

const QUIET = new Set(["/health", "/healthz", "/favicon.ico", "/robots.txt"]);

export function ledgeMiddleware(req: Request, res: Response, next: NextFunction) {
  const start = Date.now();
  const ctx = parseTraceparent(req.header("traceparent"));
  traceStore.run(ctx, () => {
    res.on("finish", () => {
      if (res.statusCode < 400 && QUIET.has(req.path)) return;
      const fields = {
        "http.method": req.method,
        "http.path": req.path, // never log req.originalUrl query strings
        "http.status": res.statusCode,
        "http.duration_ms": Date.now() - start,
      };
      if (res.statusCode >= 500) {
        logger.error({ ...fields, "exception.type": "HTTP5xxError" }, `${req.method} ${req.path} ${res.statusCode}`);
      } else if (res.statusCode >= 400) {
        logger.warn(fields, `${req.method} ${req.path} ${res.statusCode}`);
      } else {
        logger.info(fields, `${req.method} ${req.path} ${res.statusCode}`);
      }
    });
    next();
  });
}

export function ledgeErrorMiddleware(err: Error, req: Request, _res: Response, next: NextFunction) {
  logger.error({ err, "http.method": req.method, "http.path": req.path }, err.message);
  next(err);
}
```

- **Fastify**: Pass `logger` directly (`Fastify({ loggerInstance: logger })`)
  and bind `traceStore.enterWith(parseTraceparent(req.headers.traceparent))` in
  an `onRequest` hook.
- **Hono (Node.js)**: Wrap `await next()` inside `traceStore.run(parseTraceparent(c.req.header("traceparent")), ...)`,
  logging `new URL(c.req.url).pathname` (without search params) and catching
  errors with `logger.error({ err }, err.message)`.
- **Next.js (Node.js runtime)**: In `instrumentation.ts`, export
  `onRequestError(err, request, context)` (Next.js 15+) and call
  `logger.error({ err, "http.method": request.method, "http.path": request.path.split("?")[0], "nextjs.route": context.routePath }, err.message)`.

---

## Python

Ledge's error grouper parses Python tracebacks **innermost-first** and skips
`site-packages/` and stdlib frames when an application frame exists, so
`/errors` points directly at your raising function rather than Uvicorn or WSGI.

### Standard Library `logging`

```python
import contextvars
import json
import logging
import os
import re
import traceback
from datetime import datetime, timezone

trace_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("trace_id", default="")
span_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("span_id", default="")

_TRACEPARENT_RE = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$")
_ZERO_TRACE = "0" * 32


def parse_traceparent(header: str | None) -> tuple[str, str]:
    m = _TRACEPARENT_RE.match((header or "").strip().lower())
    tid = m.group(1) if (m and m.group(1) != _ZERO_TRACE) else os.urandom(16).hex()
    return tid, os.urandom(8).hex()


class LedgeJsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "time": datetime.fromtimestamp(record.created, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "level": record.levelname,
            "msg": record.getMessage(),
            "logger": record.name,
        }
        if tid := trace_id_var.get():
            payload["trace_id"] = tid
            if sid := span_id_var.get():
                payload["span_id"] = sid
        if record.exc_info and record.exc_info[0] is not None:
            exc_type, exc_val, _ = record.exc_info
            payload["exception.type"] = exc_type.__qualname__
            payload["exception.message"] = str(exc_val)
            payload["exception.stacktrace"] = "".join(traceback.format_exception(*record.exc_info))[:6000]
        return json.dumps(payload, ensure_ascii=False, allow_nan=False, default=str)


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(LedgeJsonFormatter())
    logging.basicConfig(level=level, handlers=[handler], force=True)
```

### `structlog`

`ledge ship` recognizes `structlog`'s default `timestamp`, `level`, and `event`
keys directly:

```python
import traceback
import structlog
from .ledge_logging import span_id_var, trace_id_var


def add_ledge_fields(_, __, event_dict):
    if tid := trace_id_var.get():
        event_dict["trace_id"] = tid
        if sid := span_id_var.get():
            event_dict["span_id"] = sid
    exc_info = event_dict.pop("exc_info", None)
    if exc_info:
        if isinstance(exc_info, BaseException):
            exc_tuple = (type(exc_info), exc_info, exc_info.__traceback__)
        elif exc_info is True:
            import sys
            exc_tuple = sys.exc_info()
        else:
            exc_tuple = exc_info
        if exc_tuple and exc_tuple[0] is not None:
            event_dict["exception.type"] = exc_tuple[0].__qualname__
            event_dict["exception.message"] = str(exc_tuple[1])
            event_dict["exception.stacktrace"] = "".join(traceback.format_exception(*exc_tuple))[:6000]
    return event_dict


structlog.configure(
    processors=[
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.add_log_level,
        add_ledge_fields,
        structlog.processors.JSONRenderer(),
    ]
)
```

### FastAPI / ASGI, Django & Flask

**FastAPI / Starlette (ASGI middleware):**
```python
import logging
import time
from starlette.types import ASGIApp, Message, Receive, Scope, Send
from .ledge_logging import parse_traceparent, span_id_var, trace_id_var

log = logging.getLogger("demo.http")
QUIET = {"/health", "/healthz", "/favicon.ico", "/robots.txt"}


class LedgeASGIMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        tp = headers.get(b"traceparent", b"").decode("ascii", "ignore")
        tid, sid = parse_traceparent(tp)
        t_tok, s_tok = trace_id_var.set(tid), span_id_var.set(sid)
        start = time.monotonic()
        status = 500
        path = scope.get("path", "/")  # excludes query_string

        async def send_wrapper(msg: Message) -> None:
            nonlocal status
            if msg["type"] == "http.response.start":
                status = msg["status"]
            await send(msg)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception:
            log.exception("unhandled exception on %s %s", scope["method"], path)
            raise
        else:
            if status >= 400 or path not in QUIET:
                lvl = logging.ERROR if status >= 500 else (logging.WARNING if status >= 400 else logging.INFO)
                log.log(lvl, "%s %s %d (%dms)", scope["method"], path, status, int((time.monotonic() - start) * 1000))
        finally:
            trace_id_var.reset(t_tok)
            span_id_var.reset(s_tok)
```

- **Django**: Wire `LedgeJsonFormatter` in `settings.LOGGING`, set
  `trace_id_var` / `span_id_var` in a middleware `__call__` (reading
  `request.META.get("HTTP_TRACEPARENT")` and `request.path`), and log unhandled
  errors via `process_exception` (`log.exception(...)`).
- **Flask**: Set `trace_id_var` / `span_id_var` in `@app.before_request`
  (resetting tokens in `@app.teardown_request`), log status in
  `@app.after_request` using `request.path`, and hook `got_request_exception`.

---

## Rust

Stock `tracing-subscriber` JSON output (`timestamp`, `level`,
`fields.message`, `target`, and `span.trace_id` / `span.span_id`) is natively
understood by `ledge ship`. Ledge `/errors` also recognizes `.rs:` backtraces,
skips `std::backtrace` / `core::panicking` unwind frames, and falls back to
`target` for stackless `ERROR` events.

### `tracing-subscriber` + Panic Hook

```rust
use std::backtrace::Backtrace;
use tracing_subscriber::EnvFilter;

pub fn init_logging() {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_current_span(true)
        .with_span_list(false)
        .init();

    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let bt = Backtrace::force_capture().to_string();
        let stack: String = bt.chars().take(6000).collect();
        tracing::error!(
            "exception.type" = "panic",
            "exception.message" = %info,
            "exception.stacktrace" = %stack,
            "application panic"
        );
        prev(info);
    }));
}
```

### Axum / Tower Request Span & W3C `traceparent`

```rust
use axum::{body::Body, http::Request, middleware::Next, response::Response};
use rand::RngCore;
use tracing::Instrument;

fn random_hex<const N: usize>() -> String {
    let mut buf = [0u8; N];
    rand::thread_rng().fill_bytes(&mut buf);
    if buf.iter().all(|&b| b == 0) {
        buf[N - 1] = 1;
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_traceparent(val: Option<&str>) -> (String, String) {
    let trace_id = val
        .and_then(|s| s.trim().split('-').nth(1))
        .map(str::to_ascii_lowercase)
        .filter(|t| t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit()) && t.bytes().any(|b| b != b'0'))
        .unwrap_or_else(random_hex::<16>);
    (trace_id, random_hex::<8>())
}

pub async fn ledge_trace_middleware(req: Request<Body>, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_owned(); // strips query string
    let tp = req.headers().get("traceparent").and_then(|v| v.to_str().ok());
    let (trace_id, span_id) = parse_traceparent(tp);

    let span = tracing::info_span!(
        "http_request",
        trace_id = %trace_id,
        span_id = %span_id,
        http.method = %method,
        http.path = %path,
    );

    async move {
        let start = std::time::Instant::now();
        let res = next.run(req).await;
        let status = res.status().as_u16();
        let dur_ms = start.elapsed().as_millis() as u64;
        if status >= 500 {
            tracing::error!(
                http.status = status,
                http.duration_ms = dur_ms,
                "exception.type" = "HTTP5xxError",
                "{method} {path} {status}"
            );
        } else if status >= 400 {
            tracing::warn!(http.status = status, http.duration_ms = dur_ms, "{method} {path} {status}");
        } else if path != "/health" && path != "/healthz" {
            tracing::info!(http.status = status, http.duration_ms = dur_ms, "{method} {path} {status}");
        }
        res
    }
    .instrument(span)
    .await
}
```

---

## Ruby & Rails

Ledge's error grouper recognizes `.rb:` backtraces and skips `/gems/` and
`<internal:` frames so `/errors` surfaces your application file and method.
`ledge ship` also accepts Ruby's `severity` and `timestamp` keys natively.

### Rails JSON Logger, W3C `traceparent` & `Rails.error` Subscriber

Create `config/initializers/ledge_logging.rb`:

```ruby
# frozen_string_literal: true
require "json"
require "securerandom"

class LedgeCurrent < ActiveSupport::CurrentAttributes
  attribute :trace_id, :span_id
end

class LedgeJsonFormatter < ActiveSupport::Logger::Formatter
  def call(severity, time, _progname, msg)
    base = {
      time: time.utc.iso8601(6),
      level: severity.to_s,
    }
    if LedgeCurrent.trace_id
      base[:trace_id] = LedgeCurrent.trace_id
      base[:span_id] = LedgeCurrent.span_id if LedgeCurrent.span_id
    end

    case msg
    when Hash
      base.merge!(msg)
    when Exception
      base[:msg] = msg.message
      base["exception.type"] = msg.class.name
      base["exception.message"] = msg.message
      base["exception.stacktrace"] = Array(msg.backtrace).join("\n")[0, 6000]
    else
      base[:msg] = msg.to_s
    end

    "#{JSON.generate(base)}\n"
  end
end

class LedgeTraceMiddleware
  TRACEPARENT_RE = /\A[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}\z/
  ZERO_TRACE = "0" * 32

  def initialize(app)
    @app = app
  end

  def call(env)
    m = TRACEPARENT_RE.match(env["HTTP_TRACEPARENT"].to_s.strip.downcase)
    LedgeCurrent.trace_id = (m && m[1] != ZERO_TRACE) ? m[1] : SecureRandom.hex(16)
    LedgeCurrent.span_id = SecureRandom.hex(8)
    @app.call(env)
  ensure
    LedgeCurrent.reset
  end
end

class LedgeErrorSubscriber
  def report(error, handled:, severity:, context:, source: nil)
    Rails.logger.error(
      msg: "#{error.class}: #{error.message}",
      "exception.type" => error.class.name,
      "exception.message" => error.message,
      "exception.stacktrace" => Array(error.backtrace).join("\n")[0, 6000],
      handled: handled,
      source: source,
    )
  end
end

Rails.application.configure do
  config.middleware.insert_before 0, LedgeTraceMiddleware
  logger = ActiveSupport::Logger.new($stdout)
  logger.formatter = LedgeJsonFormatter.new
  # Assign logger directly rather than wrapping in ActiveSupport::TaggedLogging,
  # which coerces Hash/Exception payloads into strings before LedgeJsonFormatter runs.
  config.logger = logger
  Rails.error.subscribe(LedgeErrorSubscriber.new)
end
```

> **Tip (`lograge`):** If you already use `lograge` with
> `config.lograge.formatter = Lograge::Formatters::Json.new`, include
> `time: Time.now.utc.iso8601(6)`, `level: "INFO"`, `msg: "#{event.payload[:method]} #{event.payload[:path]} #{event.payload[:status]}"`,
> and `trace_id: LedgeCurrent.trace_id` inside `config.lograge.custom_options`.

---

## PHP (Monolog, Laravel & Symfony)

Stock **Monolog `JsonFormatter`** (`datetime`, numeric `level` 100..600,
`level_name`, `message`, `channel`) works directly with `ledge ship`. Ledge's
error grouper parses PHP `#0 /path/File.php(42): ...` traces, skips `/vendor/`
frames, and falls back to Monolog's `channel` when no stack trace is attached.

### Monolog Processor for Trace IDs & Exception Grouping

```php
<?php

declare(strict_types=1);

namespace App\Logging;

use Monolog\LogRecord;
use Throwable;

final class LedgeContextProcessor
{
    private static ?string $traceId = null;
    private static ?string $spanId = null;

    public static function setTraceFromHeader(?string $traceparent): void
    {
        $tid = null;
        if ($traceparent !== null && preg_match('/^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$/i', trim($traceparent), $m)) {
            $cand = strtolower($m[1]);
            if ($cand !== str_repeat('0', 32)) {
                $tid = $cand;
            }
        }
        self::$traceId = $tid ?? bin2hex(random_bytes(16));
        self::$spanId = bin2hex(random_bytes(8));
    }

    public function __invoke(LogRecord $record): LogRecord
    {
        $context = $record->context;
        if (isset($context['exception']) && $context['exception'] instanceof Throwable) {
            $e = $context['exception'];
            unset($context['exception']);
            $context['exception.type'] = $e::class;
            $context['exception.message'] = $e->getMessage();
            $context['exception.stacktrace'] = substr($e->getTraceAsString(), 0, 6000);
        }

        $extra = $record->extra;
        if (self::$traceId !== null) {
            $extra['trace_id'] = self::$traceId;
            $extra['span_id'] = self::$spanId;
        }

        return $record->with(context: $context, extra: $extra);
    }
}
```

To promote `trace_id`, `span_id`, and `exception.*` to the top level of each
JSON line (so `ledge ship` promotes `trace_id`/`span_id` to first-class indexed
columns), subclass `Monolog\Formatter\JsonFormatter` (~15 lines) or flatten
`extra.trace_id` / `context.exception.*` in a custom formatter:

```php
<?php

declare(strict_types=1);

namespace App\Logging;

use Monolog\Formatter\JsonFormatter;
use Monolog\LogRecord;

final class LedgeJsonFormatter extends JsonFormatter
{
    public function format(LogRecord $record): string
    {
        $data = [
            'time' => $record->datetime->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.u\Z'),
            'level' => $record->level->getName(),
            'msg' => $record->message,
            'channel' => $record->channel,
        ];
        foreach (['trace_id', 'span_id'] as $k) {
            if (isset($record->extra[$k]) && is_string($record->extra[$k])) {
                $data[$k] = $record->extra[$k];
            }
        }
        foreach ($record->context as $k => $v) {
            $data[$k] = $v;
        }
        return $this->toJson($this->normalize($data), true) . "\n";
    }
}
```

### Laravel (`config/logging.php`)

```php
'stderr_ledge' => [
    'driver' => 'monolog',
    'level' => env('LOG_LEVEL', 'info'),
    'handler' => Monolog\Handler\StreamHandler::class,
    'handler_with' => ['stream' => 'php://stderr'],
    'formatter' => App\Logging\LedgeJsonFormatter::class,
    'processors' => [App\Logging\LedgeContextProcessor::class],
],
```

Call `LedgeContextProcessor::setTraceFromHeader($request->header('traceparent'))`
in a global HTTP middleware.

### Symfony (`config/packages/monolog.yaml` & `config/services.yaml`)

```yaml
# config/packages/monolog.yaml
monolog:
  handlers:
    ledge:
      type: stream
      path: "php://stderr"
      level: info
      formatter: App\Logging\LedgeJsonFormatter
```

```yaml
# config/services.yaml
services:
  App\Logging\LedgeContextProcessor:
    tags:
      - { name: monolog.processor, handler: ledge }
```

### PHP-FPM Production Note

When running under PHP-FPM with `systemd` or Docker, configure your pool
(`www.conf`) with:

```ini
catch_workers_output = yes
decorate_workers_output = no
```

Without `decorate_workers_output = no`, PHP-FPM prepends
`WARNING: [pool www] child ... said into stderr:` to every line, which turns
structured JSON lines into plain-text fallback logs.

---

## Serverless & No-Sidecar Environments (Direct `POST /api/v1/batches`)

If your runtime cannot run `ledge ship` alongside the application (for example,
managed PaaS or serverless functions), ship batches directly over HTTPS to
`POST https://<PUBLIC_HOST>/api/v1/batches` with
`Authorization: Bearer <SOURCE_WRITE_TOKEN>` and `Content-Type: application/json`:

```json
{
  "version": 1,
  "batch_id": "00000000-0000-4000-8000-000000000001",
  "events": [
    {
      "event_id": "00000000-0000-4000-8000-000000000002",
      "event_time": "2026-06-15T12:00:01.123456Z",
      "severity_number": 17,
      "severity_text": "ERROR",
      "message": "order save failed",
      "attributes": {
        "http.method": "POST",
        "http.status": 500,
        "exception.type": "RuntimeError",
        "exception.message": "upstream timeout"
      },
      "trace_id": "0123456789abcdef0123456789abcdef",
      "span_id": "0123456789abcdef"
    }
  ]
}
```

Requirements when posting directly (full specification in
[docs/contracts/NATIVE-V1.md](contracts/NATIVE-V1.md)):

- **TLS 1.2+ & no redirects**: Never follow `3xx` responses so write tokens
  cannot be forwarded.
- **Pre-transmission redaction**: Strip sensitive keys and tokens before
  sending; enforce `<= 200` events and `<= 256 KiB` per batch (`<= 32 KiB` per
  event, `<= 128` attributes, depth `<= 8`).
- **Idempotent retries**: Generate a lowercase UUIDv4 `batch_id` once per batch
  and reuse the exact same payload and `batch_id` when retrying `429`/`500`/`502`/`503`/`504`
  or timeouts (Ledge deduplicates replays for 48 hours). Stop immediately on
  `401`/`403` and do not retry `400`/`409`/`413`.
