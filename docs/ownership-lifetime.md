# Ownership, Lifetime (`-gc none`), Concurrency, and Error Atomicity

This document specifies the memory, ownership, thread-safety, callback
lifetime, and error-atomicity contracts for `radoxv/observe` under both **V
default GC** and **`-gc none`** (verified **0 leaks** under Linux GCC
ASan/LSan/UBSan via `make lsan` and **0 data races** under GCC ThreadSanitizer
via `make tsan`).

V does not provide static move-only borrow checking or automatic RAII
destructors. `radoxv/observe` therefore enforces deterministic lifecycles
through single-owner handles, ref-counted shared concurrent controllers
(`clone_handle()` + per-handle `destroy()`), zero-boxing borrowed callback
refs with documented outliving requirements, static-literal `StructuredError`
returns, and sanitizer verification.

---

## 1. Dual-Mode Ownership & Concurrency Matrix (GC Default & `-gc none`)

| Category | Public types | Thread-safety | Cleanup under `-gc none` | Copy / sharing rule |
|---|---|---|---|---|
| **Value (0 heap)** | All `*Config`, `*Stats`, `TraceId`, `SpanId`, `TraceFlags`, `TraceContext`, `AttrView`, `ClockRef`, `RedactorRef`, `IdGeneratorRef`, `LogSinkRef`, `SpanSinkRef`, `ByteWriterRef`, `Label`, `CounterHandle`, `GaugeHandle`, `HistogramHandle`, `SamplerConfig`, `LogRecordView`, `SpanEventView`, `SpanView` | Value (borrowed refs/views valid only while backing owner lives) | None (do not free borrowed view strings/slices) | Freely copyable while backing owner lives |
| **Immutable after construction (heap-backed, single owner)** | `Redactor` | Thread-safe read-only via `RedactorRef` (bound to internal heap state) | Call `destroy()` idempotently after all referencing loggers/registries/tracers/spans are destroyed | **Single owner only:** publish via `red.ref()!`; survives moving `Redactor` by value; never destroy shallow copies |
| **Single-owner mutable value / record** | `Attr`, `LogRecord`, `SpanEvent`, `SpanData`, `Span`, `WorkerMeterShard`, `MeterSnapshot`, `HeavyHitterSnapshot` | Single owner (not thread-safe; `Span` holds ref-count to `TracerState`; `WorkerMeterShard` holds ref-count to `MeterRegistryState` and synchronizes live `snapshot()`/`close()` via its own uncontended per-shard mutex) | Call `destroy()` idempotently (or `observe.destroy_attrs(mut slice)`) | **Single owner only:** call `clone()` for independent copies (or `reg.new_worker_shard()` per worker thread); never destroy shallow copies |
| **Thread-safe single-owner sink / generator (heap-backed)** | `IdGenerator`, `BufferWriter`, `NullSink`, `MemorySink`, `RingSink`, `WriterSink`, `LogFanoutSink`, `SpanFanoutSink` | Thread-safe (internal mutex or atomics protect all operations; refs bind to internal heap state, never stack handle address) | Call `destroy()` idempotently **after** quiescence and after all loggers/tracers/spans/fanouts referencing their refs are destroyed | **Single owner only:** publish via `gen.ref()!` / `log_sink_ref()!` / `span_sink_ref()!` / `byte_writer_ref()!`; never destroy shallow copies |
| **Ref-counted shared-state handle** | `Logger`, `MeterRegistry`, `Tracer` | Thread-safe across cloned handles (`&T` methods operate on synchronized heap state) | Call `destroy()` on every owned handle; shared heap state frees when `ref_count == 0` | **Single owner per handle:** call `clone_handle()` while source is live before cross-thread handoff; never destroy shallow copies or destroy a handle concurrently with its own use |

---

## 2. Explicit Outliving, Address Stability, & Teardown Order

Because `ClockRef`, `RedactorRef`, `IdGeneratorRef`, `LogSinkRef`,
`SpanSinkRef`, and `ByteWriterRef` are zero-allocation borrowed references:

- **Heap-state binding across all refs (including `manual_clock_ref`):**
  `ClockRef` (`manual_clock_ref(mc)`), `RedactorRef`, `IdGeneratorRef`,
  `LogSinkRef`, `SpanSinkRef`, and `ByteWriterRef` all bind directly to each
  object's **internal heap state** via value receivers/parameters — NEVER to
  the caller's stack handle address. Moving an owning `ManualClock`,
  `Redactor`, `IdGenerator`, sink, or `BufferWriter` struct by value (for
  example, returning a composition struct from `new_app() !App`) keeps all
  derived refs valid until `destroy()` is called on the single owner, and
  avoids V 0.5.3 `-gc none` escape-analysis `memdup` promotions.
- **Reverse teardown order & quiescence:** Callers MUST wait for all concurrent
  operations (`emit`, `end`, `write`, `snapshot`) to return (quiescence) and
  destroy objects in reverse dependency order:
  1. End and `destroy()` all active `Span`s; join worker threads and `destroy()` all `WorkerMeterShard`s.
  2. `destroy()` all `Logger` (including `with_attrs()` children and
     `clone_handle()` clones), `MeterRegistry`, and `Tracer` handles.
  3. `destroy()` `LogFanoutSink` / `SpanFanoutSink` before destroying their
     target sinks.
  4. `destroy()` concrete sinks (`MemorySink`, `RingSink`, `WriterSink`,
     `NullSink`) before destroying the `BufferWriter` backing a `WriterSink`.
  5. `destroy()` `IdGenerator`, `Redactor`, and `base.clock.ManualClock` last.

**Admission vs. quiescence on `close()`:** `close()` on `Logger`, `Tracer`,
`MeterRegistry`, or any sink is a monotonic **admission boundary**, NOT a
quiescence barrier. A concurrent call that passed the admission check on a live
clone before `close()` ran is allowed to finish; callers must still join worker
threads before calling `destroy()` on shared collaborators.

**`Logger.with_attrs()` ownership:** `with_attrs` allocates a new independent
child `Logger` owning its own merged immutable bound attributes, its own
`closed` flag, and its own `LoggerStats` (sharing only the borrowed
`RedactorRef`, `ClockRef`, and `LogSinkRef`). Closing or destroying the parent
does not close or free the child, and vice versa.

**`Span` survival across `Tracer.close()` / `Tracer.destroy()`:** Each started
`Span` increments `TracerState.ref_count` and decrements it on `Span.destroy()`.
Closing or destroying a `Tracer` handle prevents new `start_*` / `flush` /
`clone_handle` calls (`err_closed`), while already-started spans may still call
`end()` / `end_ctx()` cleanly as long as the caller's borrowed `Redactor`,
`ClockRef`, and sink remain alive.

---

## 3. Zero-Alloc View Discipline & `-gc none` Rules

1. **No anonymous slice literals as call arguments under `-gc none`:**
   In V 0.5.3 `-gc none`, passing `[observe.attr_str('k', 'v')]` inline to a
   function leaks the temporary slice header/backing array (enforced by
   `vlint`'s `mem-anon-slice-arg-leak` rule). Bind the slice in a local `mut`
   variable and free it with `defer { unsafe { attrs.free() } }`, or pass an
   empty slice `[]observe.AttrView{}`.
2. **Prebuilt view slices on owned records (`LogRecord`, `SpanData`, `SpanEvent`):**
   Calling `record.view()` or `span.view()` returns a `LogRecordView` /
   `SpanView` borrowing prebuilt internal `[]observe.AttrView` /
   `[]SpanEventView` slices in O(1) with **0 heap allocations**. Views are valid
   only while the owning record lives and is not destroyed or mutated.
3. **Thread-safe sink inspection via owned clones:**
   `MemorySink.log_clone_at(i)`, `MemorySink.span_clone_at(i)`,
   `RingSink.log_clone_at(i)`, and `RingSink.span_clone_at(i)` return owned
   clones (`?logs.LogRecord` / `?traces.SpanData`) created under the sink mutex
   so concurrent overwrites or `clear()` calls can never trigger use-after-free
   on a borrowed view. Callers release returned clones via `destroy()`.
4. **Owned `string` returns:**
   Functions returning freshly formatted strings (`TraceId.format_hex()`,
   `SpanId.format_hex()`, `format_traceparent()`, `Redactor.sanitize_text()`,
   `BufferWriter.bytes_copy()`, `format_log_jsonl()`, `format_span_jsonl()`,
   `format_metrics_jsonl()`, `format_metrics_text()`) transfer ownership of the
   allocated string to the caller (`unsafe { s.free() }` under `-gc none`).
   Use `*_into(mut buf []u8)` variants when caller-owned scratch buffers are
   desired for zero-allocation formatting.
5. **Error teardown (`IError`):**
   All `observe` modules construct errors exclusively via
   `base.errors.new_literal(code, category, 'static literal')` so error strings
   are static literals (zero heap payload). Callers under `-gc none` still
   release caught `IError` boxes via `base.errors.destroy_error(err)`.
6. **V 0.5.3 `-gc none` codegen guards:**
   - Avoid `mem-narrow-result-leak` (`vlang/v#33658`) by isolating narrow
     scalar Result unwraps away from stack-allocated resource structs.
   - Pre-size all owned slices (`[]T{cap: n}`) and avoid uncapped `<<` growth
     that leaks superseded backing arrays (`mem-append-uncapped-alloc`).
   - Free every temporary heap buffer on error rollback paths (`mut ok := false;
     defer { if !ok { ... } }`).

---

## 4. Concurrency & Lock Ordering

1. **Zero hidden threads:** `observe` never spawns background threads, flush
   daemons, or async worker pools. Every operation executes synchronously on the
   calling thread with bounded work.
2. **Never hold a controller or fanout mutex across external callbacks:**
   - `Logger.emit` / `emit_with_trace` / `flush` checks `closed` atomically (via
     `sync.stdatomic`), reads immutable config/bound attrs without locking,
     sanitizes into local buffers, invokes `sink.write` / `sink.flush` with **no
     `Logger` lock held**, and updates `LoggerStats` counters via
     `sync.stdatomic`.
   - `Tracer.start_*` / `Span.end` / `Tracer.flush` similarly reads immutable
     config, updates `TracerStats` atomically, and invokes `sink.write` /
     `sink.flush` with **no `Tracer` lock held**.
   - `LogFanoutSink` and `SpanFanoutSink` receive their immutable target list at
     construction (`new_log_fanout_sink(cfg, targets)` /
     `new_span_fanout_sink(cfg, targets)`), check `closed` atomically, and
     dispatch sequentially across targets with **zero locks held** and zero
     per-write allocations. Dispatch graphs MUST be acyclic (fanout cycles are
     caller bugs).
3. **Strict acyclic lock ordering for `MeterRegistry`, `WorkerMeterShard`, and concrete sinks:**
   - `MeterRegistry` serializes registrations, direct observations,
     `snapshot()`, `heavy_hitters_snapshot()`, `stats()`, and `close()` under
     `MeterRegistryState.mtx` with zero external callbacks invoked while
     locked.
   - Each `WorkerMeterShard` protects its hot-path accumulation slots under its
     own uncontended `WorkerShardState.mtx` (zero global mutex acquisition on
     cached normal series). Whenever multi-shard coordination is needed
     (`snapshot()`, `stats()`, `heavy_hitters_snapshot()`, `close()`, or
     non-mutating aggregate overflow preflight), locks are acquired via strict
     acyclic 2-phase locking in immutable shard-list order
     (**`MeterRegistryState.mtx -> shard_1.mtx -> ... -> shard_k.mtx`**);
     single-shard operations (`cold_path`, `flush()`, `destroy()`) acquire
     `MeterRegistryState.mtx -> s.mtx`, and no worker thread ever acquires
     `MeterRegistryState.mtx` while holding any shard mutex.
   - `MemorySink`, `RingSink`, `WriterSink`, and `BufferWriter` serialize writes,
     reads/clones, `clear()`, `flush()`, and `close()` under their respective
     internal mutexes. `WriterSink` invokes `ByteWriterRef.write` under its own
     mutex so multi-threaded JSONL lines never interleave mid-line; therefore
     `ByteWriterRef` callbacks MUST be non-reentrant and a destination byte
     stream MUST be owned by at most one `WriterSink` (or externally framed).
4. **Uniform receiver mutability rule:**
   - Operations on 8-byte heap-backed synchronized handles (`Redactor`,
     `IdGenerator`, `Logger`, `MeterRegistry`, `Tracer`, `MemorySink`,
     `RingSink`, `WriterSink`, `BufferWriter`, `LogFanoutSink`,
     `SpanFanoutSink`, `NullSink`) and read-only views/getters (`LogRecord`,
     `SpanEvent`, `SpanData`, `Span`) take value receivers `(x T)` (copying
     only the handle pointer or value fields, callable uniformly on `T`,
     `mut T`, and `&T` while avoiding V 0.5.3 `-gc none` escape-analysis
     `memdup` promotions).
   - Lifecycle closure/teardown (`close()`, `destroy()`), `BufferWriter.write()`
     (`io.Writer`), and single-owner `Span` mutations (`set_attr`, `add_event`,
     `set_status`, `end`, `end_ctx`) take `(mut x T)`.
   - `TraceId` and `SpanId` store big-endian `u64` words privately (no fixed
     array fields inside structs containing strings/slices) to prevent V 0.5.3
     `-gc none` `memdup` promotion on `?T`/`!T`-unwrapped records and spans.

---

## 5. Error Atomicity Matrix

| Operation | State on error |
|---|---|
| `new_*` constructors | No state created; all partial allocations freed before returning error |
| `Redactor.sanitize_attr` / `sanitize_text` | Pure; caller state unchanged; 0 leaked temps |
| `parse_traceparent` / `parse_trace_id` / `parse_span_id` | Pure; no mutation |
| `Logger.emit` / `emit_with_trace` (validation/overflow/redaction error) | Sink NOT invoked; `rejected` incremented; no partial record emitted |
| `Logger.emit` (sink error) | `sink_errors` incremented; sink's own error atomicity applies |
| `MeterRegistry.register_*` (duplicate/limit/invalid bounds) | Registry definitions and handles unchanged |
| `MeterRegistry.counter_add` / `gauge_*` / `histogram_observe` & `WorkerMeterShard.counter_add` / `histogram_observe` (invalid handle/label/duplicate/`NaN`/`Inf`/aggregate `u64` or `f64` overflow/cardinality `.reject`) | Series map, shard slots, and metric values **strictly unchanged** (preflighted before mutation; `cardinality_rejections` counter incremented only on `.reject`) |
| `Tracer.start_span*` (closed/invalid/canceled ctx) | No span created; sink NOT invoked |
| `Span.set_attr` / `add_event` / `set_status` (ended/overflow/invalid) | Span attributes/events/status unchanged |
| `Span.end` / `Span.end_ctx` (pre-dispatch clock/invalid-ctx error) | Span remains open; sink NOT invoked |
| `Span.end` / `Span.end_ctx` (sink write error on first end) | Span becomes terminal (`ended = true`), `ended` and `sink_errors` incremented, sink error propagated; any subsequent `end()` returns `err_span_ended` with 0 duplicate writes |
| `Span.end` (second call -> `err_span_ended`) | Sink NOT invoked a second time |
| `MemorySink` (`.reject` full or closed) | Stored records unchanged |
| `WriterSink` (`err_line_too_long` or closed) | **Zero bytes** written to underlying `ByteWriterRef` (atomic preflight) |
| `WriterSink` (partial write error / `err_short_write` mid-line) | Partial bytes may have been written to underlying `ByteWriterRef` (documented non-atomic I/O boundary; destination stream framing may be disrupted until caller resets it); `write_errors` incremented |
| `LogFanoutSink` / `SpanFanoutSink` | Earlier targets in registration order may already have received the record before a later target fails (documented partial fan-out); under `.best_effort`, individual target errors are destroyed via `errors.destroy_error` and `err_fanout_partial` is returned |
