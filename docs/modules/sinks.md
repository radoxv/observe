# Module `observe.sinks`

Import: `import observe.sinks`
Source: `sinks/sinks.v`
Error codes: `40400..40499`
Runtime dependencies: `observe`, `observe.logs`, `observe.meters`, `observe.traces`, `base.errors`, `base.clock`, `io`, `math`, `sync`, `sync.stdatomic`.

## Responsibility

Zero-network, thread-safe, bounded sinks and neutral deterministic exporters
for `observe.logs`, `observe.traces`, and `observe.meters`:
- `NullSink`: explicit zero-retention counting sink.
- `MemorySink`: bounded in-memory capture sink with explicit `FullPolicy`
  (`.reject`, `.drop_newest`, `.drop_oldest`).
- `RingSink`: O(1) slot-replacement circular overwrite-oldest ring sink with
  exact conservation accounting (`written == retained + overwritten`).
- `WriterSink` + `BufferWriter` + `ByteWriterRef`: bounded reusable-scratch
  JSON Lines (NDJSON) sink over caller byte writers (`BufferWriter` also
  implements native `io.Writer`).
- `LogFanoutSink` & `SpanFanoutSink`: lock-free immutable-target multi-sink
  dispatchers with explicit `FanoutErrorPolicy` (`.fail_fast`, `.best_effort`).
- Neutral deterministic formatters: `format_log_jsonl`, `format_span_jsonl`,
  `format_metrics_jsonl`, and `format_metrics_text` (pinned strictly to
  **Prometheus Text Exposition Format 0.0.4**).

**Producer-to-sink trust boundary:** `observe.sinks` primitives are
non-redacting transport and formatting components; fail-closed redaction is
enforced at producer boundaries (`observe.logs.Logger`,
`observe.meters.MeterRegistry`, `observe.traces.Tracer`). Direct calls to
`sinks.*` validate structure, finite floats, valid UTF-8, and explicit byte
caps without re-running redaction.

## Error Codes

| Constant | Code | `base.errors.Code` | Trigger |
|---|---|---|---|
| `err_invalid_config` | `40401` | `.invalid_input` | Invalid capacity, `.unset` policy, empty/invalid fanout targets, invalid writer, `max_line_bytes < 64`, `log_sink_ref()` when `log_capacity == 0` (or `span_sink_ref()` when `span_capacity == 0`) |
| `err_uninitialized` | `40402` | `.invalid_input` | Operation on zero-value or destroyed sink/writer |
| `err_closed` | `40403` | `.closed` | Write/flush after `close()` |
| `err_sink_full` | `40404` | `.limit_exceeded` | `MemorySink` full under `FullPolicy.reject` or `BufferWriter` capacity exceeded (`incoming > cap - len`) |
| `err_line_too_long` | `40405` | `.limit_exceeded` | Formatted JSONL/text output exceeds `max_line_bytes` / `max_bytes` (rejected atomically before writing) |
| `err_short_write` | `40406` | `.unavailable` | Underlying `ByteWriterRef.write` returned `<= 0` or `> buf.len` (zero-progress / invalid write count) |
| `err_writer_failed` | `40407` | `.unavailable` | Underlying writer failure |
| `err_fanout_partial` | `40409` | `.unavailable` | One or more fanout targets failed under `FanoutErrorPolicy.best_effort` |
| `err_invalid_input` | `40410` | `.invalid_input` | Invalid record/span/snapshot, `NaN`/`Inf`, invalid UTF-8, control bytes in keys/names (or stricter-than-0.0.4 non-`\n`/`\t` control bytes including `\r`/NUL/DEL in Prometheus descriptions/label values), duplicate or histogram-suffix-colliding metric names, reserved `__*` non-overflow or contradictory overflow labels, duplicate label keys or duplicate effective series, or `max_bytes <= 0` |
| `err_buffer_too_small` | `40411` | `.invalid_input` | Caller buffer too small |

## Public API

### Enums & Shared Stats
```v
pub enum FullPolicy {
	unset
	reject
	drop_newest
	drop_oldest
}

pub enum FanoutErrorPolicy {
	unset
	fail_fast
	best_effort
}

pub struct SinkStats {
pub:
	logs_written      u64
	logs_dropped      u64
	logs_overwritten  u64
	spans_written     u64
	spans_dropped     u64
	spans_overwritten u64
	write_errors      u64
}
```

### `ByteWriterRef` & `BufferWriter` (native `io.Writer` compatible; heap-state-backed)
```v
pub type ByteWriteFn = fn (voidptr, []u8) !int
pub type ByteFlushFn = fn (voidptr) !
```
- `new_byte_writer_ref(write_fn ByteWriteFn, flush_fn ByteFlushFn, user_data voidptr) !ByteWriterRef`
- `(w ByteWriterRef) is_valid() bool` / `write(buf []u8) !int` / `flush() !`
- `new_buffer_writer(max_bytes int) !BufferWriter` (`max_bytes >= 1`)
- `(mut b BufferWriter) write(buf []u8) !int` (implements `io.Writer`; checks `buf.len > max_bytes - used` atomically -> `err_sink_full` leaving bytes unchanged)
- `(b &BufferWriter) byte_writer_ref() !ByteWriterRef` (binds to internal heap state)
- `(b &BufferWriter) len() int` / `cap() int` / `bytes_copy() !string` (owned snapshot under mutex) / `clear()` / `(mut b BufferWriter) destroy()`

### `NullSink` (heap-state-backed; thread-safe)
- `new_null_sink() NullSink`
- `(s &NullSink) log_sink_ref() !logs.LogSinkRef` / `span_sink_ref() !traces.SpanSinkRef`
- `(s &NullSink) stats() SinkStats` / `is_closed() bool` / `(mut s NullSink) close()` / `(mut s NullSink) destroy()`

### `MemorySink` (heap-state-backed; thread-safe)
```v
pub struct MemorySinkConfig {
pub:
	log_capacity  int // >= 0 (log_capacity + span_capacity >= 1)
	span_capacity int // >= 0
	full_policy   FullPolicy
}
```
- `new_memory_sink(cfg MemorySinkConfig) !MemorySink`
- `(s &MemorySink) log_sink_ref() !logs.LogSinkRef` (fails with `err_invalid_config` if `log_capacity == 0`)
- `(s &MemorySink) span_sink_ref() !traces.SpanSinkRef` (fails with `err_invalid_config` if `span_capacity == 0`)
- `(s &MemorySink) log_len() int` / `span_len() int`
- `(s &MemorySink) log_clone_at(index int) ?logs.LogRecord` / `span_clone_at(index int) ?traces.SpanData` (independent owned clone created under mutex; survives later evictions/`clear()`/`destroy()`)
- `(s &MemorySink) clear()` / `stats() SinkStats` / `is_closed() bool` / `(mut s MemorySink) close()` / `(mut s MemorySink) destroy()`

### `RingSink` (heap-state-backed; thread-safe)
```v
pub struct RingSinkConfig {
pub:
	log_capacity  int // >= 0 (log_capacity + span_capacity >= 1)
	span_capacity int // >= 0
}
```
- `new_ring_sink(cfg RingSinkConfig) !RingSink`
- `(s &RingSink) log_sink_ref() !logs.LogSinkRef` (fails with `err_invalid_config` if `log_capacity == 0`)
- `(s &RingSink) span_sink_ref() !traces.SpanSinkRef` (fails with `err_invalid_config` if `span_capacity == 0`)
- `(s &RingSink) log_len() int` / `span_len() int`
- `(s &RingSink) log_clone_at(index int) ?logs.LogRecord` (`0` = oldest retained)
- `(s &RingSink) span_clone_at(index int) ?traces.SpanData` (`0` = oldest retained)
- `(s &RingSink) clear()` / `stats() SinkStats` / `is_closed() bool` / `(mut s RingSink) close()` / `(mut s RingSink) destroy()`

### `WriterSink` (heap-state-backed; thread-safe)
```v
pub struct WriterSinkConfig {
pub:
	writer         ByteWriterRef
	max_line_bytes int // >= 64
}
```
- `new_writer_sink(cfg WriterSinkConfig) !WriterSink`
- `(s &WriterSink) log_sink_ref() !logs.LogSinkRef` / `span_sink_ref() !traces.SpanSinkRef`
- `(s &WriterSink) write_metrics_jsonl(snap &meters.MeterSnapshot, max_bytes int) !` (formats complete snapshot bounded by `max_bytes` before writing so oversize fails atomically with 0 bytes written)
- `(s &WriterSink) write_metrics_text(snap &meters.MeterSnapshot, max_bytes int) !` (formats complete Prometheus 0.0.4 snapshot bounded by `max_bytes` before writing)
- `(s &WriterSink) flush() !` / `stats() SinkStats` / `is_closed() bool` / `(mut s WriterSink) close()` / `(mut s WriterSink) destroy()`

### `LogFanoutSink` & `SpanFanoutSink` (immutable target list; lock-free dispatch)
```v
pub struct FanoutConfig {
pub:
	error_policy FanoutErrorPolicy
}
```
- `new_log_fanout_sink(cfg FanoutConfig, targets []logs.LogSinkRef) !LogFanoutSink` (requires `targets.len >= 1` and every `target.is_valid()`; clones target slice once at construction)
  - `(f &LogFanoutSink) log_sink_ref() !logs.LogSinkRef`
  - `(f &LogFanoutSink) target_count() int` / `stats() SinkStats` / `is_closed() bool` / `flush() !` / `(mut f LogFanoutSink) close()` / `(mut f LogFanoutSink) destroy()`
- `new_span_fanout_sink(cfg FanoutConfig, targets []traces.SpanSinkRef) !SpanFanoutSink` (requires `targets.len >= 1` and every `target.is_valid()`)
  - `(f &SpanFanoutSink) span_sink_ref() !traces.SpanSinkRef`
  - `(f &SpanFanoutSink) target_count() int` / `stats() SinkStats` / `is_closed() bool` / `flush() !` / `(mut f SpanFanoutSink) close()` / `(mut f SpanFanoutSink) destroy()`

### Neutral Deterministic Formatters
- `format_log_jsonl(rec logs.LogRecordView, max_bytes int) !string`
- `format_span_jsonl(span traces.SpanView, max_bytes int) !string`
- `format_metrics_jsonl(snap &meters.MeterSnapshot, max_bytes int) !string`
- `format_metrics_text(snap &meters.MeterSnapshot, max_bytes int) !string`

## Pinned Wire Grammars

### 1. JSON Lines (RFC 8259, deterministic key order, trailing `\n`)
All string values escape `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t`, and every
control byte `< 0x20` as `\u00XX`. Floats reject `NaN`/`Inf` and format with
deterministic shortest-decimal/precision representation (`-0.0` normalized to
`0`). Integers (`i64`/`u64`) render as exact decimal JSON numbers.
- **Log line:**
  `{"ts":"<RFC3339-UTC>","level":"<UPPER>","target":"<str>","msg":"<str>","msg_redacted":<bool>,"trace_id":"<32hex>","span_id":"<16hex>","trace_flags":"<2hex>","attrs":[{"k":"<key>","t":"<kind>","v":<val>},...]}\n`
  (`trace_id`, `span_id`, `trace_flags` omitted when `!has_trace`; `t` is
  `"str"`, `"int"`, `"uint"`, `"float"`, `"bool"`, or `"redacted"`, with
  `.redacted` rendering `"v":"<replacement>"`).
- **Span line:**
  `{"scope":"<str>","name":"<str>","kind":"<str>","trace_id":"<32hex>","span_id":"<16hex>","parent_span_id":"<16hex>","trace_flags":"<2hex>","start":"<RFC3339-UTC>","end":"<RFC3339-UTC>","duration_ns":<u64>,"status":"<str>","status_desc":"<str>","dropped_attrs":<u32>,"dropped_events":<u32>,"attrs":[...],"events":[{"name":"<str>","ts":"<RFC3339-UTC>","offset_ns":<u64>,"attrs":[...]}]}\n`
  (`parent_span_id` omitted when `!has_parent`).
- **Metrics JSONL:** one line per series sorted by metric name then canonical
  labels:
  - Counter: `{"name":"...","unit":"...","desc":"...","kind":"counter","labels":[{"k":"...","v":"..."}],"overflow":<bool>,"value":<u64>}\n`
  - Gauge: `{"name":"...","unit":"...","desc":"...","kind":"gauge","labels":[...],"overflow":<bool>,"value":<f64>}\n`
  - Histogram: `{"name":"...","unit":"...","desc":"...","kind":"histogram","labels":[...],"overflow":<bool>,"count":<u64>,"sum":<f64>,"min":<f64>,"max":<f64>,"bounds":[...],"buckets":[...]}\n`

### 2. Prometheus Text Exposition Format 0.0.4 (`format_metrics_text`)
Pinned strictly to Prometheus Text Exposition 0.0.4 (no OpenMetrics `# EOF`
or automatic `_total` suffix mutation):
- `# HELP <name> <escaped_desc>\n` (escapes `\` -> `\\`, `\n` -> `\n`)
- `# TYPE <name> <counter|gauge|histogram>\n`
- Label values escape `\` -> `\\`, `"` -> `\"`, `\n` -> `\n`. Overflow series
  emit `__overflow__="true"`.
- Counter series: `<name>{...} <u64>\n` (braces omitted if 0 labels).
- Gauge series: `<name>{...} <f64>\n`.
- Histogram series: **cumulative** `<name>_bucket{...,le="<bound>"} <cum_u64>\n`
  for each bound followed by `<name>_bucket{...,le="+Inf"} <count>\n`, then
  `<name>_sum{...} <sum>\n` and `<name>_count{...} <count>\n`.

## Key Invariants

1. **Zero blocking network dependencies:** All sinks operate on bounded
   in-memory storage or caller-supplied `ByteWriterRef` streams.
2. **Zero partial write on oversize lines:** `WriterSink` formats the complete
   JSONL line into its pre-allocated scratch buffer (`max_line_bytes`) before
   calling `writer.write`; oversized records fail closed with
   `err_line_too_long` having written **0 bytes**.
3. **Partial write loop safety & non-reentrancy:** `WriterSink` loops until all
   formatted bytes are written, rejecting `n <= 0` or `n > remaining` with
   `err_short_write`. Callbacks passed to `WriterSink` MUST be non-reentrant
   and exclusively owned.
4. **Fanout error semantics & acyclicity:** Under `.fail_fast`, dispatch stops
   at the first target error and returns that error directly; under
   `.best_effort`, all targets run, each target error is destroyed via
   `errors.destroy_error` (custom sink callbacks used in `.best_effort`
   fanouts must return `base.errors.StructuredError` or static-literal
   `MessageError` so `errors.destroy_error` frees them cleanly under `-gc none`),
   and `err_fanout_partial` is returned if any failed. Fanout graphs MUST be
   acyclic.
5. **Exact conservation in `RingSink`:** Without `clear()`,
   `logs_written == log_len() + logs_overwritten` and
   `spans_written == span_len() + spans_overwritten` hold identically under
   single- and multi-threaded workloads.
