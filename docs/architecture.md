# Architecture — `radoxv/observe`

`radoxv/observe` is a Phase-05 Core/Infra V observability library depending
**exclusively** on `radoxv/base` (`v0.2.2`) plus audited V 0.5.3 `vlib`, with a
strictly acyclic import DAG and **zero mandatory global singletons**.

## 1. Repository Layout

Root-level V module layout (`v.mod` with `name: 'observe'` at repository root
alongside `observe.v` and four submodule directories) guarantees identical
import paths (`import observe`, `import observe.logs`, `import observe.meters`,
`import observe.traces`, `import observe.sinks`) inside the repository and from
external `VMODULES` consumers (verified by `make ext-probe`).

```text
observe.v                         # Layer 0: root module `observe` (ClockRef, W3C TraceContext, IdGenerator/Ref, Attr/AttrView, Redactor/Ref)
logs/                             # Layer 1: `observe.logs` (Level, LogSinkRef, LogRecord/View, Logger)
meters/                           # Layer 1: `observe.meters` (CardinalityOverflowPolicy, Counter/Gauge/Histogram handles, MeterRegistry, MeterSnapshot)
traces/                           # Layer 1: `observe.traces` (SamplerConfig, SpanSinkRef, Tracer, Span, SpanEvent/SpanData/View)
sinks/                            # Layer 2: `observe.sinks` (NullSink, MemorySink, RingSink, WriterSink, BufferWriter, FanoutSinks, JSONL/Prometheus 0.0.4 formatters)
docs/
  architecture.md                 # This document
  api-design.md                   # API design conventions and checklist (Design Standard 0.2)
  ownership-lifetime.md           # GC default & -gc none ownership, zero-boxing refs, concurrency, error atomicity
  laws.md                         # Mathematical laws and independent oracles per module
  contract.md                     # DRIFT 0.3 assurance boundary
  testing.md                      # Verification strategy (unit, laws, LSan, TSan, vlint, DRIFT)
  governance.md                   # Owner-controlled DRIFT governance activation
  evidence.md                     # Evidence capture and reproducibility
  release.md                      # Release and packaging checklist
  modules/                        # Per-module public API & invariant specs (5 files)
.drift/
  config.toml                     # Area configuration (owner approval required)
  profiles/observe-api@1.toml     # Typed domain profile
  contracts/observe-*.toml        # 5 behavioural contracts (1 per module)
vlint.toml                        # Fail-closed schema v2 policy (68 semantic rules)
examples/basic/                   # Compilable runnable tour across all 5 modules
tools/                            # Dev-only scripts, tools/v-commit, and tools/drift/ (bridge, tests, runners)
```

## 2. Strictly Acyclic DAG (External & Internal)

Production runtime imports flow strictly downward and are audited by an
explicit per-module allow-list and forbidden-prefix list (`memory`, `kernels`,
`collections`, `codec`, `tasks`, `storage`, `flow`, `wire`, `security`, `iot`,
`ai`, `drift_v`, `cpu`, `data`, `geometry`, `state`, `check`) in
`python3 tools/check_imports.py`:

```text
radoxv/observe (Phase 05 — Core / Infra):
  Layer 2:  observe.sinks  ──► observe, observe.logs, observe.meters, observe.traces, base.{errors,clock}, vlib:{io,math,sync,sync.stdatomic}
  Layer 1:  observe.logs   ──► observe, base.{errors,clock}, vlib:{sync,sync.stdatomic}
            observe.meters ──► observe, base.errors, vlib:{math,sync,sync.stdatomic,time}
            observe.traces ──► observe, base.{errors,clock,context}, vlib:{math,sync,sync.stdatomic}
  Layer 0:  observe        ──► base.{errors,clock,context}, vlib:{math,sync,sync.stdatomic}

Sole external runtime dependency:
  radoxv/base (v0.2.2)     ──► vlib only
```

### Why `observe` Depends Only on `radoxv/base`

Observability is cross-cutting: higher-layer repositories (`flow`, `wire`,
`storage`, `energy`, `ai`, `app`, `robotics`) import `observe` without creating
circular dependencies because `observe` never imports codecs, networking,
storage engines, schedulers, or task runtimes. Network transport and OTLP wire
exporters live in higher-layer adapter modules that consume `observe.sinks`,
`observe.logs.LogSinkRef`, `observe.traces.SpanSinkRef`, and
`observe.meters.MeterSnapshot`.

### Runtime vs Dev Import Separation

| Relation kind | Modules / artifacts | Enters runtime DAG? |
|---|---|---|
| `runtime_import` | Edges shown above (`observe.*`, `base.{errors,clock,context}`, `io`, `math`, `sync`, `sync.stdatomic`, `time`) | Yes |
| `test_import` | `*_test.v` files across repo root and all submodules | No (test build only) |
| `tool` | `tools/*.py`, `vlint`, `drift`, `tools/drift/bridges/drift_v` | No |
| `concept` | Design-level links (`energy` -> `observe`, `flow` -> `observe`, OTLP wire adapters) | No |

## 3. Key Architectural Decisions

### A. Avoiding `vlib` Shadowing (`logs`, `meters`, `traces`, `sinks`)
V 0.5.3 ships top-level standard-library modules `vlib/log`, `vlib/metrics`,
and `vlib/trace` (enforced by `vlint`'s `build-submodule-vlib-conflict` rule).
Naming the four submodules `logs/`, `meters/`, `traces/`, and `sinks/`
completely avoids shadowing `vlib/log`, `vlib/metrics`, and `vlib/trace` both
inside this repository and for external consumers.

### B. Zero Mandatory Global Singletons
No global logger, global meter registry, global tracer, global clock, or global
PRNG exists anywhere in `observe`. Callers construct `Redactor`, `IdGenerator`,
`ClockRef`, sinks, `Logger`, `MeterRegistry`, and `Tracer` locally and pass
them explicitly. Applications that want process-wide instances can build them
in their own composition root; libraries and tests remain 100% isolated and
deterministic.

### C. Zero-Boxing Heap-State-Backed Refs (`ClockRef`, `RedactorRef`, `IdGeneratorRef`, `LogSinkRef`, `SpanSinkRef`, `ByteWriterRef`)
Under V 0.5.3 `-gc none`, passing concrete struct values through V `interface`
parameters boxes the value via `memdup` and leaks memory. `observe` therefore
uses zero-allocation borrowed value refs bound directly to internal heap state
pointers via value receivers/parameters (never to a caller's stack handle
address — avoiding both dangling pointers on value moves and V 0.5.3 `-gc none`
escape-analysis `memdup` promotions):
- `observe.ClockRef` binds `base.clock.SystemClock`, `base.clock.ManualClock`,
  or any custom wall/monotonic clock with zero interface boxing.
- `observe.RedactorRef` and `observe.IdGeneratorRef` bind to `Redactor`'s and
  `IdGenerator`'s internal heap states so moving owning handles by value never
  leaves dangling pointers.
- `logs.LogSinkRef` and `traces.SpanSinkRef` decouple Layer 1 (`logs`, `traces`)
  from Layer 2 (`sinks`) without cyclic imports or boxing allocations.
- `sinks.ByteWriterRef` wraps caller byte writers (and concrete `BufferWriter`,
  which also implements native `io.Writer`) cleanly under both GC modes.

### D. Unified Fail-Closed Secret Redaction & Producer Trust Boundary
`observe.Redactor` wraps `base.errors.RedactionPolicy` and adds explicit
`sensitive_value_substrings`, `max_key_bytes`, `max_value_bytes`,
`max_input_bytes`, and `value_overflow`. Every `Logger`, `MeterRegistry`, and
`Tracer` requires a valid `observe.RedactorRef`:
- **Single redacted representation (`AttrKind.redacted`):** whenever an input
  attribute has `kind == .redacted` or matches `is_sensitive_key(key)`,
  `Redactor` discards **all** caller-supplied payloads (strings and every
  scalar slot) and constructs the canonical redacted `Attr` carrying only
  `policy.replacement` and zeroed inactive slots.
- **Unified value/text predicate (`is_sensitive_text`):** the exact same
  predicate scans log messages, string attributes, span names, span event
  names, status descriptions, AND metric label values — matching any configured
  `sensitive_value_substrings` OR any configured `sensitive_keys` followed by
  optional quotes (`"`/`'`), optional ASCII space/tab, and `=` or `:` across
  every occurrence, replacing the entire matched text/value with
  `policy.replacement`.
- **Bounded pre-truncation scanning:** inputs exceeding `max_input_bytes` fail
  closed (`err_limit_exceeded`) before scanning; otherwise sensitivity scanning
  executes **before** UTF-8-safe length truncation so secrets straddling
  boundaries cannot leak partially.
- **Producer-to-sink trust boundary:** redaction is enforced at the producer
  boundary (`Logger`, `MeterRegistry`, `Tracer`). Direct calls to `observe.sinks`
  (`LogSinkRef.write`, `SpanSinkRef.write`, `format_*`) are non-redacting
  transport/formatting primitives that validate structure and byte limits only.

### E. Strict Cardinality Bounds in `observe.meters`
Metric label explosion is bounded mathematically in both overflow modes:
- **`.reject`**: rejects unseen label combinations past
  `max_series_per_metric` or `max_total_series` with `err_cardinality_exceeded`
  atomically, leaving series and metric values unchanged.
- **`.overflow_bucket`**: requires `max_series_per_metric >= 2` and
  `max_total_series >= max_metrics`; reserves one lazy slot per metric for the
  internal `__overflow__="true"` series (normal per-metric cap =
  `max_series_per_metric - 1`, normal global cap =
  `max_total_series - max_metrics`; when `max_total_series == max_metrics`,
  normal global capacity is 0 and every unseen series folds directly to
  overflow). Registration creates 0 visible series; existing normal series are
  checked by exact tuple equality before admission. Callers cannot spoof `__*`
  label keys (`err_invalid_label`), and histogram observations also reject `le`
  to avoid Prometheus bucket label collision. Consequently,
  `metric_series <= max_series_per_metric` and `total_series <= max_total_series`
  hold unconditionally while conserving counter sums and histogram counts.

### F. Controlled Hot-Path Overhead & Deterministic Sampling
- `Logger.emit` checks `level < min_level` **before** text/attribute
  sanitization, wall-clock reads, or sink dispatch (0 allocations on filtered
  calls).
- `traces.should_sample` evaluates `.always_on`, `.always_off`,
  `.trace_id_ratio` (explicit big-endian SplitMix64 hash of the 16-byte `TraceId`
  compared using exact 53-bit integer threshold `(hash >> 11) < floor(ratio * 2^53)`),
  and `.parent_based` purely and deterministically. Unsampled spans allocate
  zero attribute/event storage while keeping valid `TraceContext` propagation.
- `RingSink` performs O(1) slot replacement under mutex without returning full
  errors (cloning record payload in O(record size)); `WriterSink` formats JSON
  Lines into a pre-sized reusable scratch buffer (`<= max_line_bytes`) and
  rejects oversized lines before writing any bytes.
- `LogFanoutSink` and `SpanFanoutSink` take their target list immutably at
  construction, dispatching in order with zero locks held and zero per-write
  allocations.

### G. Stable Disjoint Error Code Ranges + `base.errors.Code` Categories
Every error across all 5 modules uses
`base.errors.new_literal(local_code, category, 'static literal')` (zero heap
string leaks under `-gc none`):

| Module | Local code range |
|---|---|
| `observe` | `40000..40099` |
| `observe.logs` | `40100..40199` |
| `observe.meters` | `40200..40299` |
| `observe.traces` | `40300..40399` |
| `observe.sinks` | `40400..40499` |

## 4. Module Specifications

- [observe (root)](modules/observe.md) · [logs](modules/logs.md) · [meters](modules/meters.md) · [traces](modules/traces.md) · [sinks](modules/sinks.md)
- [Ownership & Lifetime](ownership-lifetime.md) · [Mathematical Laws](laws.md) · [API Design Guidelines](api-design.md)
