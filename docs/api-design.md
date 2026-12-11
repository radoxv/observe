# API Design Guidelines — `radoxv/observe`

Concise design rules and review checklist for public APIs in `radoxv/observe`
(Design Standard 0.2). Approved behavioural guarantees live in
`.drift/contracts/observe-*.toml`; this document defines conventions for
evolving the library consistently.

## 1. Core Principles

1. **Native first.** Reuse V's native `[]T`, `string`, `?T`, `!T`, `IError`,
   `io.Writer`, and `radoxv/base` (`base.errors` including `RedactionPolicy`
   and `FieldView`, `base.clock.Timestamp` / `ManualClock` / `SystemClock`,
   `base.context.Context` / `MonotonicClockRef`).
2. **Zero mandatory global singletons.** Never provide hidden global loggers,
   metric registries, tracers, clocks, or RNGs. Every controller is constructed
   locally with explicit collaborators (`Redactor`, `ClockRef`, `IdGenerator`,
   sink refs) and torn down deterministically.
3. **Concrete types and zero-boxing callback refs before interfaces.** Under
   V 0.5.3 `-gc none`, V interface boxing leaks via `memdup`. Use concrete
   structs plus zero-allocation borrowed `(fn_ptr, voidptr)` seams
   (`ClockRef`, `LogSinkRef`, `SpanSinkRef`, `ByteWriterRef`).
4. **Mechanism over policy.** Never embed hidden defaults in library code.
   Redaction keys/replacement, key/value byte ceilings, overflow actions,
   log levels, cardinality limits (`max_metrics`, `max_series_per_metric`,
   `max_total_series`, `max_labels_per_series`), histogram bucket boundaries,
   sampling kind/ratio, sink capacities, `FullPolicy`, `FanoutErrorPolicy`,
   PRNG seeds, and clocks are explicit caller inputs.
5. **Fail-closed zero values & error atomicity.** Struct zero values
   (`Struct{}`) and `.unset` enums fail closed on every `!`-returning
   operation (`err_uninitialized` or `err_invalid_config`). Non-fallible query
   methods (`len()`, `is_closed()`, `is_valid()`, `stats()`) safely return
   zero/false without nil dereference; `close()` and `destroy()` are idempotent
   no-ops on zero values. Failed local operations leave observable state
   unchanged (except documented partial byte I/O or multi-target fanout).
6. **Uniform `*_into` slice discipline.** `format_hex_into` and
   `format_traceparent_into` write into caller-supplied slices without implicit
   growth, failing closed with `err_buffer_too_small` when undersized.
7. **Visible costs, lifetimes, and honest claims.** Document fast paths
   (filtered logs, unsampled spans, O(1) `RingSink`, reusable `WriterSink`
   scratch), outliving contracts for borrowed refs, and explicit claim
   boundaries (policy-driven redaction, zero network transport).
8. **Minimal acyclic dependencies.** Depend solely on `radoxv/base` (`v0.2.2`)
   and audited V 0.5.3 `vlib`, verified by `python3 tools/check_imports.py`.

## 2. Public Naming Conventions

Use English identifiers: `snake_case` for functions/fields and `PascalCase` for
types. Avoid filler suffixes (`Manager`, `Helper`, `Service`, `Base`, `Impl`).

| Verb / Name | Meaning | Avoid using for |
|---|---|---|
| `new_*` | Construct bounded local controller/value | Installing globals or spawning threads |
| `clone_handle` | Acquire an additional ref-counted controller handle | Deep-copying registry or sink contents |
| `with_attrs` | Derive child `Logger` with additional bound sanitized attributes | Mutating the parent logger |
| `emit` / `emit_with_trace` | Synchronously filter, redact, and write one log record | Asynchronous background queueing |
| `register_*` | Register a bounded metric definition and return a registry-bound handle | Mutating values or auto-creating unregistered metrics |
| `counter_add` / `gauge_set` / `histogram_observe` | Record one metric observation under cardinality & finite bounds | Bypassing cardinality or label validation |
| `start_span` / `start_child_span` / `start_span_ctx` | Begin a bounded span under explicit sampler and clock | Starting global thread-local active span state |
| `end` / `end_ctx` | Finalize span duration and emit once to sink (if sampled) | Idempotent duplicate emission |
| `snapshot` | Materialize an owned, deterministically sorted point-in-time copy | Returning a live racy view |
| `format_*` / `format_*_into` | Deterministic text/JSONL/hex rendering | Binary wire encoding or implicit network send |
| `parse_*` | Strict fail-closed text parsing (`traceparent`, IDs, levels) | Lossy auto-correction |
| `flush` | Forward flush signal to sink / writer | Closing or destroying the resource |
| `close` | Monotonic idempotent admission closure | Freeing heap allocations |
| `destroy` | Idempotently release owned heap resources (`-gc none`) | Implicitly emitting unended spans |

## 3. Absence, Errors, and Codes

- Use `?T` for ordinary absence (`log_clone_at`, `span_clone_at`,
  `parent_span_id`) and `!T` for failure conditions (`err_invalid_config`,
  `err_uninitialized`, `err_closed`, `err_limit_exceeded`,
  `err_cardinality_exceeded`, `err_invalid_traceparent`,
  `err_unsupported_version`, `err_span_ended`, `err_sink_full`,
  `err_line_too_long`, `err_short_write`, etc.). Never invent `!?T`.
- Use disjoint local integer error codes (`40000..40499`) paired with canonical
  `base.errors.Code` categories via `errors.new_literal(...)`. Control flow,
  tests, and DRIFT contracts assert on stable numeric codes and categories,
  never diagnostic prose.

## 4. API Review Checklist

- [ ] Native V/`vlib` + `radoxv/base` reused first; zero `vlib` module name collisions.
- [ ] Zero mandatory global singletons; all collaborators explicitly passed.
- [ ] Zero values, `.unset` enums, limits, seeds, handles, and malformed inputs fail closed.
- [ ] Sensitive keys (all attribute kinds + metric labels) and value/text patterns redacted before emission.
- [ ] Metric cardinality bounds hold strictly under both `.reject` and `.overflow_bucket`.
- [ ] Ownership, outliving rules, and `-gc none` / TSan safety verified by `make lsan`, `make tsan`, and `make lint`.
- [ ] Import DAG stays strictly acyclic (`make check-imports`) with `radoxv/base` as the sole external runtime dependency.
- [ ] Unit tests, law suites with independent oracles, module docs, and DRIFT contracts stay aligned.
