# Module `observe.logs`

Import: `import observe.logs`
Source: `logs/logs.v`
Error codes: `40100..40199`
Runtime dependencies: `observe`, `base.errors`, `base.clock`, `sync`, `sync.stdatomic`.

## Responsibility

Bounded, thread-safe, fail-closed structured logging with zero global logger
singleton, explicit level filtering, mandatory `observe.Redactor` sanitization
on messages and attributes (both bound via `with_attrs` and per-call),
optional W3C `TraceContext` correlation, deterministic clock injection, and
zero-boxing `LogSinkRef` delivery.

## Error Codes

| Constant | Code | `base.errors.Code` | Trigger |
|---|---|---|---|
| `err_invalid_config` | `40101` | `.invalid_input` | Invalid target, `.unset` `min_level` or `overflow`, non-positive caps, nil/invalid `redactor`, invalid `clock`, or invalid `sink` |
| `err_uninitialized` | `40102` | `.invalid_input` | Operation on zero-value or destroyed `Logger` or `LogSinkRef` |
| `err_closed` | `40103` | `.closed` | `emit` / `emit_with_trace` / `flush` / `with_attrs` / `clone_handle` after `close()` |
| `err_invalid_level` | `40104` | `.invalid_input` | `Level.unset` passed to `emit` or unknown string passed to `parse_level` |
| `err_invalid_sink` | `40105` | `.invalid_input` | Nil `write_fn` passed to `new_log_sink_ref` |
| `err_limit_exceeded` | `40106` | `.limit_exceeded` | Bound + call attributes exceed `max_attrs` (or message exceeds `max_message_bytes`) under `OverflowAction.reject` |
| `err_invalid_input` | `40107` | `.invalid_input` | Invalid `TraceContext` in `emit_with_trace`, invalid UTF-8, or invalid attribute key/value |

Sink write/flush failures propagate the downstream sink's `IError` directly
while incrementing `LoggerStats.sink_errors`.

## Public API

### `Level`
```v
pub enum Level {
	unset = 0
	trace = 1
	debug = 2
	info  = 3
	warn  = 4
	err   = 5
	fatal = 6
}
```
- `level_name(l Level) string` (`'UNSET'`, `'TRACE'`, `'DEBUG'`, `'INFO'`, `'WARN'`, `'ERROR'`, `'FATAL'`)
- `parse_level(s string) !Level` (ASCII case-insensitive `'trace'`, `'debug'`, `'info'`, `'warn'`, `'err'`, `'error'`, `'fatal'`)

### `LogSinkRef` (zero-boxing borrowed callback handle)
```v
pub type LogWriteFn = fn (voidptr, LogRecordView) !
pub type LogFlushFn = fn (voidptr) !
```
- `new_log_sink_ref(write_fn LogWriteFn, flush_fn LogFlushFn, user_data voidptr) !LogSinkRef` (rejects nil `write_fn`; `flush_fn` may be nil)
- `(s LogSinkRef) is_valid() bool`
- `(s LogSinkRef) write(rec LogRecordView) !`
- `(s LogSinkRef) flush() !`

### `LogRecordView` & `LogRecord`
```v
pub struct LogRecordView {
pub:
	timestamp        bclock.Timestamp
	level            Level
	target           string
	message          string
	message_redacted bool
	has_trace        bool
	trace_ctx        observe.TraceContext
	attrs            []observe.AttrView
}
```
- `record_from_view(v LogRecordView) LogRecord` (clones all strings and attributes; prebuilds `[]observe.AttrView` for zero-alloc `view()`)
- `(r &LogRecord) view() LogRecordView` (O(1), 0 allocations; valid while `r` lives)
- `(r &LogRecord) clone() LogRecord`
- `(mut r LogRecord) destroy()` (idempotent under `-gc none`)

### `LoggerConfig`, `LoggerStats`, & `Logger`
```v
pub struct LoggerConfig {
pub:
	target            string
	min_level         Level
	max_attrs         int
	max_message_bytes int
	overflow          observe.OverflowAction
	redactor          observe.RedactorRef
	clock             observe.ClockRef
	sink              LogSinkRef
}

pub struct LoggerStats {
pub:
	emitted           u64
	filtered          u64
	rejected          u64
	sink_errors       u64
	flush_errors      u64
	redacted_fields   u64
	truncated_records u64
}
```
- `new_logger(cfg LoggerConfig) !Logger` (validates `max_message_bytes >= redactor.replacement().len`, `max_message_bytes <= redactor.max_input_bytes()`, non-empty valid UTF-8 target `<= 128` bytes without control bytes, valid `redactor`/`clock`/`sink`)
- `(l &Logger) clone_handle() !Logger` (ref-counted shared handle for multi-thread emission)
- `(l &Logger) with_attrs(bound []observe.AttrView) !Logger` (allocates an independent child `Logger` owning its merged sanitized bound attributes, its own `closed` flag, and its own `LoggerStats`; rejects if total exceeds `max_attrs` under `.reject`, truncates under `.truncate`; never mutates parent)
- `(l &Logger) emit(level Level, message string, attrs []observe.AttrView) !`
- `(l &Logger) emit_with_trace(level Level, tc observe.TraceContext, message string, attrs []observe.AttrView) !`
- `(l &Logger) trace(message string, attrs []observe.AttrView) !`
- `(l &Logger) debug(message string, attrs []observe.AttrView) !`
- `(l &Logger) info(message string, attrs []observe.AttrView) !`
- `(l &Logger) warn(message string, attrs []observe.AttrView) !`
- `(l &Logger) err(message string, attrs []observe.AttrView) !`
- `(l &Logger) fatal(message string, attrs []observe.AttrView) !`
- `(l &Logger) flush() !`
- `(l &Logger) stats() LoggerStats`
- `(l &Logger) is_closed() bool`
- `(mut l Logger) close()` (idempotent monotonic admission closure)
- `(mut l Logger) destroy()` (idempotent; releases shared state when `ref_count == 0`)

## Key Invariants

1. **Exact validation order & accounting conservation:**
   1. Uninitialized `Logger{}` -> `err_uninitialized` (no state exists).
   2. Closed -> increments `stats.rejected`, returns `err_closed`.
   3. `Level.unset` -> increments `stats.rejected`, returns `err_invalid_level`.
   4. `int(level) < int(min_level)` -> increments `stats.filtered`, returns `ok`
      immediately with 0 allocations, 0 sink calls, and WITHOUT inspecting
      message/attrs or reading the clock.
   5. Invalid `TraceContext`, invalid UTF-8, invalid attr key/value, or `.reject`
      overflow -> increments `stats.rejected`, returns error with 0 sink calls.
   6. Sink write error -> increments `stats.sink_errors`, propagates sink error.
   7. Success -> increments `stats.emitted` (plus `redacted_fields` /
      `truncated_records`).
   On any initialized logger, `emitted + filtered + rejected + sink_errors ==
   total_emit_calls` identically.
2. **Attribute ordering:** Emitted records place bound attributes first in
   registration order, followed by per-call attributes in slice order;
   attributes live inside the dedicated `attrs` array and cannot shadow record
   envelope keys (`ts`, `level`, `target`, `msg`).
3. **Lock-free hot path in `Logger`:** `Logger` invokes `sink.write` and
   `sink.flush` without holding any internal `Logger` mutex; counters and
   closure state use `sync.stdatomic`, preventing lock-order deadlocks with
   downstream sinks. `close()` is an admission boundary, not a quiescence
   barrier.
4. **Caller-owned collaborators:** `Logger.destroy()` never destroys the
   caller's `Redactor`, `ClockRef` backing clock, or sink.
