# Changelog

All notable changes to `radoxv/observe` are documented in this file.

## [Unreleased]

- Add a fail-closed Linux CI gate requiring 80% line coverage per instrumented library source file.

- **Tooling:** upgrade DRIFT CLI to `0.19.0`, include all 96 `gc-none-v053` rules from `vlint 0.5.4`, and pin `radoxv/.github` workflows to `v1.0.11`.

- **Tooling (`vlint.toml`):** enable `vlint 0.3.6` rules `mem-spawn-stack-addr-leak = "error"` (`vlang/v#35004`) and `mem-uninit-voidptr-hazard = "warn"` (76/76 rules).
- Bump `tools/drift/cli-version` to `0.16.2` and enable `vlint 0.3.5` (74 rules: `build-prod-lto-perf`, `mem-unsafe-mut-alias-hazard`).

## 0.3.1
- `observe`: tighten `new_redactor` config validation (fail-closed, potentially rejecting misconfigured 0.3.0 replacements) to reject `policy.replacement` values that match a configured sensitive value substring or sensitive key pattern (`err_invalid_config`), enforcing redaction idempotence (`!red.is_sensitive_text(out)`), and add a pinned-seed randomized W3C `traceparent` malformed-header property oracle (`observe_laws_test.v`).
- `observe.meters`: track active histogram magnitude-lease shard count (`hist_sum_leased_shards`) with conservative upper-bound binary64 accounting (`math.nextafter` upward rounding) that resets residual rounding drift cleanly to `0.0` whenever active leased shards return to `0`, guard hash-table and shard capacity doubling against signed `int` overflow, and add 66-grant/65-return non-consolidating lease tests, strict error-atomicity overflow checks, and `max_buckets == 1` sharded-vs-direct Space-Saving parity tests (`meters/meters_test.v`).
- `observe.sinks`: enforce a stricter-than-0.0.4 fail-closed policy in `format_metrics_text` / `WriterSink.write_metrics_text` rejecting non-`\n`/`\t` control bytes (including `\r`/CRLF, NUL, and DEL) on hand-built snapshot descriptions and label values (`err_invalid_input`), reject duplicate and histogram-suffix-colliding metric names (`_bucket`/`_sum`/`_count`), reserved `__*` non-overflow labels, contradictory `overflow_bucket` labels, duplicate label keys, and duplicate effective series (including label permutations, dual overflow buckets, and Prometheus empty-label-value equivalence while preserving JSONL semantics) while canonicalizing label order across both metrics formatters, and add exhaustive `0x00..0x7f` sweep + randomized Prometheus 0.0.4 / JSONL delimiter escaping oracle tests (`sinks/sinks_test.v`, `sinks/sinks_laws_test.v`).
- Tests: eliminate all 5 immutable-to-mutable pointer aliasing patterns (`mem-unsafe-mut-alias-hazard`) across concurrent worker tests by returning typed thread results directly from `spawn` (`observe_test.v`, `observe_laws_test.v`, `meters/meters_test.v`).

## 0.3.0

- `observe`: added adaptive multi-pattern Aho-Corasick scanning inside `Redactor` (`observe.v`):
  - Uses a zero-allocation ASCII case-insensitive linear fast path with linear-time whitespace lookahead guarding below 8 total patterns, and an immutable flat-array alphabet-compressed Aho-Corasick automaton (dense DFA up to 8M cells with sparse CSR NFA fallback and exact 3-state lookahead parity) at `>= 8` patterns — eliminating `[256]i32` by-value fields (`-gc none` safe), keeping small pattern sets allocation-free, and delivering constant `O(|text|)` scanning up to 10,000+ patterns.
  - Added confined bounds-verified pointer loops in `is_valid_utf8` and `has_control_bytes`, dense/sparse differential oracle tests plus chunk-boundary lookahead verification (`observe_laws_test.v`), TSan concurrent reader tests (`observe_test.v`), and 1 additive DRIFT case in `.drift/contracts/observe-core.toml`.
- `observe.meters`: added O(1) open-addressed series indexing, `O(S log S)` snapshot sorting, zero-allocation label scratch buffers, and explicit caller-owned per-worker sharded counters and histograms (`WorkerMeterShard` in `meters/shard.v`):
  - Zero global singletons or hidden TLS: workers explicitly create (`reg.new_worker_shard()`), update (`counter_add`, `counter_inc`, `histogram_observe`), `flush()`, and idempotently `destroy()` shards.
  - Synchronizes new series admission through `MeterRegistry` (strictly preserving `.reject` and `.overflow_bucket` with `max_metrics` reserve and bounding shard caches to admitted normal series), accumulates hot-path deltas under per-shard uncontended mutexes with escrow credit leases (re-validated on `flush()`) and strictly non-mutating 2PL preflight for exact atomic aggregate `u64` (`40213`) and `f64` (`40212`) overflow detection, linearizes live `snapshot()`/`stats()`/`heavy_hitters_snapshot()`/`close()` via strict acyclic 2PL (`MeterRegistryState.mtx -> shard_1.mtx -> ... -> shard_k.mtx`), and preserves post-close snapshots.
  - Added unit, boundary, TSan concurrent update/scrape/close, and linearization differential oracle tests (`meters/meters_test.v`, `meters/meters_laws_test.v`) plus 6 additive DRIFT behavioural contract cases in `.drift/contracts/observe-meters.toml` (67 total cases across 5 contracts).
- CI / Release: enabled `attach_drift_evidence: true` in `.github/workflows/release.yml` and expanded `make ext-probe` to verify `WorkerMeterShard` under both default GC and `-gc none` ASan/LSan/UBSan.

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
