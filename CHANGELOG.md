# Changelog

All notable changes to `radoxv/observe` are documented in this file.

## [Unreleased]

## 0.2.0

- `observe.meters`: added an opt-in per-metric Space-Saving heavy-hitter diagnostic view (`HeavyHitterScope`, `HeavyHitterConfig`, `HeavyHitterEntry`, `MetricHeavyHitters`, `HeavyHitterSnapshot`, `RegistryConfig.validate()`, `HeavyHitterConfig.validate()`, and `MeterRegistry.heavy_hitters_snapshot()`):
  - Disabled by default (`enable_heavy_hitters: false`, zero drift for existing consumers); exact `MeterSnapshot` totals, `.reject`, and `.overflow_bucket` (`__overflow__="true"`) remain completely unchanged.
  - Validates, redacts (`RedactorRef`), and canonicalizes labels before admission; deep-clones stored label tuples under explicit per-key (`max_key_bytes`) and aggregate per-metric (`max_total_key_bytes`) byte ceilings with visible drop counters (`dropped_oversized_keys`, `dropped_byte_budget`).
  - Explicitly frees replaced label strings on minimum-bucket eviction and on idempotent `destroy()`, verified leak-free under `-gc none` ASan/LSan/UBSan (`make lsan`) and race-free under ThreadSanitizer (`make tsan`).
  - Added differential frequency-map oracle laws over uniform and Zipf streams (`meters/meters_laws_test.v`) and 5 new DRIFT behavioural contract cases in `.drift/contracts/observe-meters.toml`.
- CI: updated pinned `radoxv/base` dependency ref in `.github/workflows/ci.yml` to `v0.2.4`.

## 0.1.0 — 2026-12-11

Initial open-source release under the MIT License.

- Phase-05 Core/Infra observability library depending solely on `radoxv/base` (`v0.2.2`), with zero mandatory global singletons and zero `vlib` shadowing:
  - `observe` (root): `ClockRef` (wall + monotonic), W3C Trace Context Level 1 (`TraceId`, `SpanId`, `TraceFlags`, `TraceContext`, `parse_traceparent`/`format_traceparent`), deterministic seeded `IdGenerator`/`IdGeneratorRef`, typed `Attr`/`AttrView`, and policy-driven `Redactor`/`RedactorRef` (`base.errors.RedactionPolicy`, unified key/value/multiline-JSON redaction and `max_input_bytes` bound).
  - `observe.logs`: explicit `Level`, zero-boxing `LogSinkRef`, `LogRecord`/`LogRecordView`, and thread-safe `Logger` with level filtering, fail-closed redaction, bound attributes (`with_attrs`), separate `flush_errors`, and trace correlation.
  - `observe.meters`: cardinality-bounded `MeterRegistry` with registry-bound `CounterHandle`/`GaugeHandle`/`HistogramHandle`, Prometheus 0.0.4 metric names, label redaction/canonicalization/collapse, explicit `.reject`/`.overflow_bucket` policies, and deterministic sorted `MeterSnapshot`.
  - `observe.traces`: deterministic `SamplerConfig` (`.always_on`, `.always_off`, `.trace_id_ratio` 53-bit SplitMix64, `.parent_based`), `SpanSinkRef`, `Tracer`, and `Span` lifecycle with `base.context.Context` cancellation and monotonic durations.
  - `observe.sinks`: bounded `NullSink`, `MemorySink`, `RingSink`, `WriterSink` (`BufferWriter`/`ByteWriterRef`), immutable-target `LogFanoutSink`/`SpanFanoutSink`, and deterministic JSON Lines + Prometheus 0.0.4 text formatters.
  - Full verification suite: unit/boundary/concurrency tests, mathematical law suites with independent oracles, Linux `-gc none` ASan/LSan/UBSan (`make lsan`), ThreadSanitizer (`make tsan`), `vlint` v2 policy (68/68 semantic rules, `make lint`), external consumer probe (`make ext-probe`), and 5 owner-approved DRIFT 0.3 behavioural contracts (55 cases, 224 contract mutants killed).
