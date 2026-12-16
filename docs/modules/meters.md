# Module `observe.meters`

Import: `import observe.meters`
Source: `meters/meters.v`, `meters/heavy_hitters.v`, `meters/shard.v`
Error codes: `40200..40299`
Runtime dependencies: `observe`, `base.errors`, `math`, `sync`, `sync.stdatomic`, `time`.

## Responsibility

Bounded-cardinality metric instrumentation with zero global registry singleton:
monotonic `u64` counters, finite `f64` gauges, explicit-bucket histograms with
exact bin conservation, label validation/canonicalization/redaction, O(1)
open-addressed series indexing, explicit caller-owned per-worker sharded
counters and histograms (`WorkerMeterShard`), strict per-metric and global
series limits (`.reject` or `.overflow_bucket`), registry-bound handles,
deterministically sorted `MeterSnapshot`s (`O(S log S)`), and an opt-in
per-metric Space-Saving heavy-hitter diagnostic view (`HeavyHitterSnapshot`).

## Error Codes

| Constant | Code | `base.errors.Code` | Trigger |
|---|---|---|---|
| `err_invalid_config` | `40201` | `.invalid_input` | Invalid bounds, `.unset` overflow policy, `.overflow_bucket` with `max_series_per_metric < 2` or `max_total_series < max_metrics`, invalid `redactor`, `replacement.len > max_label_value_bytes`, invalid `HeavyHitterConfig` (`.unset` scope, out-of-range `max_buckets`, non-positive `max_key_bytes`, `max_total_key_bytes < max_key_bytes`), `.overflow_only` paired with `.reject`, or non-zero `heavy_hitters` fields when `enable_heavy_hitters == false` |
| `err_uninitialized` | `40202` | `.invalid_input` | Operation on zero-value or destroyed `MeterRegistry` or `WorkerMeterShard` |
| `err_closed` | `40203` | `.closed` | Registration, shard creation, observation, or shard flush after `close()` |
| `err_invalid_name` | `40204` | `.invalid_input` | Empty, `>128`-byte, or non-Prometheus-0.0.4 (`[a-zA-Z_:][a-zA-Z0-9_:]*`) metric name, unit `>32` bytes, description `>256` bytes, or invalid UTF-8 / control bytes |
| `err_duplicate_metric` | `40205` | `.conflict` | Metric name collides with an existing metric or generated histogram suffix (`_bucket`, `_sum`, `_count`) |
| `err_invalid_handle` | `40206` | `.invalid_input` | Zero-value, out-of-range, or cross-registry handle |
| `err_invalid_label` | `40207` | `.invalid_input` | Too many labels, invalid label key syntax, reserved `__*` label key, reserved `le` label key on a histogram, invalid UTF-8 / control bytes, or key/value exceeding byte cap (or `redactor.max_input_bytes`) |
| `err_duplicate_label` | `40208` | `.conflict` | Duplicate label key within a single observation call |
| `err_cardinality_exceeded` | `40209` | `.limit_exceeded` | Unseen series rejected at `max_series_per_metric` or `max_total_series` under `CardinalityOverflowPolicy.reject` |
| `err_metric_limit_exceeded` | `40210` | `.limit_exceeded` | Registration exceeds `max_metrics` |
| `err_invalid_buckets` | `40211` | `.invalid_input` | Empty, `> max_histogram_buckets`, non-finite, or non-strictly-ascending histogram bounds (`bounds[i] < bounds[i+1]`) |
| `err_nan_or_inf` | `40212` | `.invalid_input` | `NaN`/`Inf` gauge or histogram observation, or finite sum/gauge addition overflowing to `+/-Inf` |
| `err_overflow` | `40213` | `.limit_exceeded` | Counter `u64` addition overflow or histogram count `max_u64` overflow |

## Public API

### Enums & Configuration
```v
pub enum CardinalityOverflowPolicy {
	unset
	reject
	overflow_bucket
}

pub enum InstrumentKind {
	unset
	counter
	gauge
	histogram
}

pub enum HeavyHitterScope {
	unset
	overflow_only
	all_accepted
}

pub struct HeavyHitterConfig {
pub:
	scope               HeavyHitterScope
	max_buckets         int
	max_key_bytes       int
	max_total_key_bytes int
}

pub struct Label {
pub:
	key   string
	value string
}

pub struct RegistryConfig {
pub:
	max_metrics           int
	max_series_per_metric int
	max_total_series      int
	max_labels_per_series int
	max_label_key_bytes   int
	max_label_value_bytes int
	max_histogram_buckets int
	overflow_policy       CardinalityOverflowPolicy
	redactor              observe.RedactorRef
	enable_heavy_hitters  bool
	heavy_hitters         HeavyHitterConfig
}
```
- `(c HeavyHitterConfig) validate() !` (zero values and `.unset` scope fail closed with `err_invalid_config`)
- `(c RegistryConfig) validate() !` (called by `new_registry`; requires `heavy_hitters` to be zero when `enable_heavy_hitters == false` and rejects `.overflow_only` with `.reject`)

```v
pub struct RegistryStats {
pub:
	metric_count           int
	total_series           int
	cardinality_rejections u64
	overflow_bucket_hits   u64
	total_observations     u64
}
```

### Registry-Bound Handles (value structs, private fields)
Each handle stores `(state_addr u64, birth_ns u64, metric_idx int, valid bool)`
bound to the owning `MeterRegistryState`'s heap address and monotonic birth
tick (zero global counter required). Simultaneously live cross-registry handles
are guaranteed rejected with `err_invalid_handle`; birth tick additionally
defends against sequential heap-address reuse after `destroy()`.
- `CounterHandle`: `(h CounterHandle) is_valid() bool`
- `GaugeHandle`: `(h GaugeHandle) is_valid() bool`
- `HistogramHandle`: `(h HistogramHandle) is_valid() bool`

### Snapshot Types (owned, deterministically sorted)
```v
pub struct LabelEntry {
pub:
	key   string
	value string
}

pub struct SeriesSnapshot {
pub:
	labels          []LabelEntry
	overflow_bucket bool
	counter_val     u64
	gauge_val       f64
	hist_count      u64
	hist_sum        f64
	hist_min        f64
	hist_max        f64
	hist_buckets    []u64 // len == bounds.len + 1 (non-cumulative bins; last bin is +Inf)
}

pub struct MetricSnapshot {
pub:
	name        string
	unit        string
	description string
	kind        InstrumentKind
	bounds      []f64
	series      []SeriesSnapshot
}

pub struct MeterSnapshot {
pub:
	metrics []MetricSnapshot
}

pub struct HeavyHitterEntry {
pub:
	labels    []LabelEntry
	count_est u64
	error     u64
	key_bytes int
}

pub struct MetricHeavyHitters {
pub:
	name                   string
	kind                   InstrumentKind
	max_buckets            int
	max_key_bytes          int
	max_total_key_bytes    int
	tracked_observations   u64
	dropped_oversized_keys u64
	dropped_byte_budget    u64
	min_bucket_count       u64
	total_key_bytes        int
	entries                []HeavyHitterEntry
}

pub struct HeavyHitterSnapshot {
pub:
	enabled bool
	scope   HeavyHitterScope
	metrics []MetricHeavyHitters
}
```
- `(mut s MeterSnapshot) destroy()` (idempotent under `-gc none`)
- `(mut s HeavyHitterSnapshot) destroy()` (idempotent under `-gc none`)

### `MeterRegistry` (ref-counted shared handle; thread-safe `&MeterRegistry` ops)
- `new_registry(cfg RegistryConfig) !MeterRegistry`
- `(r MeterRegistry) clone_handle() !MeterRegistry`
- `(r MeterRegistry) new_worker_shard() !WorkerMeterShard` (creates a single-owner per-worker shard linked to `r`; fails closed with `err_closed` after `close()`)
- `(r MeterRegistry) register_counter(name string, unit string, description string) !CounterHandle`
- `(r MeterRegistry) register_gauge(name string, unit string, description string) !GaugeHandle`
- `(r MeterRegistry) register_histogram(name string, unit string, description string, bounds []f64) !HistogramHandle`
- `(r MeterRegistry) counter_add(h CounterHandle, delta u64, labels []Label) !`
- `(r MeterRegistry) counter_inc(h CounterHandle, labels []Label) !`
- `(r MeterRegistry) gauge_set(h GaugeHandle, value f64, labels []Label) !`
- `(r MeterRegistry) gauge_add(h GaugeHandle, delta f64, labels []Label) !`
- `(r MeterRegistry) histogram_observe(h HistogramHandle, value f64, labels []Label) !`
- `(r MeterRegistry) snapshot() !MeterSnapshot` (merges active shard deltas consistently; readable even after `close()`, fails only if uninitialized/destroyed)
- `(r MeterRegistry) heavy_hitters_snapshot() !HeavyHitterSnapshot` (flushes pending shard `.all_accepted` observations; readable even after `close()`; returns `enabled: false, scope: .unset, metrics: []` when disabled)
- `(r MeterRegistry) stats() RegistryStats` (includes pending shard observations)
- `(r MeterRegistry) is_closed() bool`
- `(mut r MeterRegistry) close()` (flushes and closes all active shards atomically while keeping `snapshot()` readable)
- `(mut r MeterRegistry) destroy()`

### `WorkerMeterShard` (single-owner caller-owned per-worker shard)
- `(s WorkerMeterShard) is_valid() bool`
- `(s WorkerMeterShard) counter_add(h CounterHandle, delta u64, labels []Label) !`
- `(s WorkerMeterShard) counter_inc(h CounterHandle, labels []Label) !`
- `(s WorkerMeterShard) histogram_observe(h HistogramHandle, value f64, labels []Label) !`
- `(s WorkerMeterShard) flush() !` (merges pending deltas into owning `MeterRegistry` while keeping cached slots/leases warm; fails with `err_closed` after `close()`)
- `(mut s WorkerMeterShard) destroy()` (idempotent; flushes any remaining deltas, returns unused credit leases, unlinks from registry, releases all heap state, and decrements registry ref-count; call after worker quiescence)

## Key Invariants

1. **Unbreakable cardinality caps & lazy overflow materialization:** In **both**
   `.reject` and `.overflow_bucket`, `series_count(metric) <=
   max_series_per_metric` AND `total_series <= max_total_series` hold after
   every operation, and `stats.total_series == sum(m.series.len)` identically.
   Registration creates 0 visible series. Under `.overflow_bucket`, normal
   per-metric series are capped at `max_series_per_metric - 1` and global
   normal series at `max_total_series - max_metrics` (note: if
   `max_total_series == max_metrics`, normal global capacity is 0 and every
   unseen series folds directly to overflow). Existing normal series are looked
   up by exact sorted `(key, value)` tuple equality BEFORE admission checks;
   `delta == 0` counts as an observation. Under `.overflow_bucket`, gauges use
   last-writer-wins (`gauge_set`) / shared accumulator (`gauge_add`) on the
   overflow bucket, while counters and histograms conserve total sums/counts.
2. **Reserved `__*` / `le` protection & unified label redaction:** Caller label
   keys starting with `__` are rejected (`err_invalid_label`), and histogram
   observations also reject label key `le` (`err_invalid_label`). Any label
   whose key matches `redactor.is_sensitive_key(key)` OR whose value matches
   `redactor.is_sensitive_text(value)` has its value replaced with
   `redactor.replacement()` BEFORE canonicalization — collapsing secret values
   into a single bucket and preventing leakage.
3. **Label-order invariance & deterministic snapshots:** Labels are sorted
   lexicographically by `key` before lookup; duplicate keys fail closed with
   `err_duplicate_label`. `snapshot()` returns metrics sorted by `name` and
   series sorted lexicographically by canonical label tuple.
4. **Exact numeric transactions & error atomicity:**
   - Unseen `gauge_add(d)` evaluates `0.0 + d`; non-finite operands OR results
     (`+/-Inf`, `NaN`) return `err_nan_or_inf` (`40212`) atomically before
     creating or mutating any series.
   - Histogram `bounds` allow negative finite values with strict ordering
     `bounds[i] < bounds[i+1]` (`[-0.0, +0.0]` rejected); observations land in
     the first bin `i` with `value <= bounds[i]` (else bin `bounds.len`);
     `hist_min` and `hist_max` initialize from the first accepted sample;
     `hist_count == max_u64` (`40213`) and `hist_sum + value` overflow to
     `+/-Inf` (`40212`) are checked before mutating any bin or series.
5. **Opt-in Space-Saving heavy-hitter diagnostic view (default OFF):**
   - Disabled by default (`enable_heavy_hitters: false`, zero drift and zero
     extra heap allocations). Enabling it NEVER alters exact `MeterSnapshot`
     totals, series counts, `.reject`, or `.overflow_bucket` (`__overflow__="true"`).
   - **Definition of `N` & scope/rejected semantics:** Each admitted in-scope
     observation contributes unit weight `1` across counters, gauges, and
     histograms (`counter_add(h, 0, ...)` is an accepted observation with
     weight `1`). Under `.all_accepted`, every accepted observation (normal
     and overflow) is in scope; under `.overflow_only`, only accepted
     observations routed to `.overflow_bucket` are in scope. Rejected calls
     (`err_invalid_handle`, `err_closed`, `err_invalid_label`,
     `err_duplicate_label`, `err_nan_or_inf`, `err_overflow`, and `.reject`
     `err_cardinality_exceeded`) NEVER mutate heavy-hitter state.
   - **Pre-admission validation, redaction, and bounded memory:** Labels
     are validated, redacted (`RedactorRef`), and canonicalized BEFORE entering
     Space-Saving; stored label tuples are deep-cloned and replaced strings are
     explicitly freed on minimum-bucket eviction and `destroy()`. Label-payload
     key byte length (`sum(key.len + value.len)`) is strictly capped per key
     (`max_key_bytes`) and in aggregate per metric (`max_total_key_bytes`);
     observations that cannot fit increment `dropped_oversized_keys` or
     `dropped_byte_budget` without affecting exact metric totals or
     `tracked_observations` (`N`). `max_buckets` is capped at `65536` per
     metric (structural storage for `slots`, `heap`, and the power-of-2 hash
     table is allocated lazily on the first admitted observation at ~104 bytes
     per bucket plus cloned label arrays/strings). To avoid pre-full or
     eviction byte-budget drops (including budget exhaustion freezing the
     tracked set before `max_buckets` fills), configure
     `max_total_key_bytes >= max_buckets * max_key_bytes`; when configured
     tighter, Space-Saving never evicts prematurely before `max_buckets` fills
     (preserving `error <= N / k` over the admitted stream), and all drops are
     surfaced via `dropped_byte_budget`. Prior to `u64` counter saturation,
     `in_scope_accepted == tracked_observations + dropped_oversized_keys +
     dropped_byte_budget`.
   - **Snapshot concurrency & O(k log k) deterministic ordering:**
     `heavy_hitters_snapshot()` deep-copies bucket state in O(k) under the
     registry mutex, releases the mutex, and sorts metrics (`name` ascending)
     and entries (`count_est` descending, `error` ascending, canonical `labels`
     ascending) via in-place O(k log k) heapsort.
   - **Mathematical guarantees over `N = tracked_observations` admitted events
     with `k = max_buckets`:**
     - `sum(entry.count_est) == N`, `entries.len <= k`, `min_bucket_count <= N / k`
       (`0` while `entries.len < k`, over the admitted stream).
     - Every tracked key satisfies `count_est - error <= true_count <= count_est`
       and `error <= min_bucket_count <= N / k`.
     - Every untracked admitted key satisfies `true_count <= min_bucket_count <= N / k`.
     - Every admitted key with `true_count > N / k` is guaranteed present in
       `entries`.
6. **O(1) series hash index & explicit caller-owned `WorkerMeterShard`:**
   - Each metric uses hash-filtered linear scan below 8 normal series (0 extra
     allocations) and an append-only open-addressed hash table at `>= 8` normal
     series for O(1) lookup, paired with `O(S log S)` in-place heapsort in
     `snapshot()`.
   - Each `WorkerMeterShard` is single-owner per worker thread (zero global
     singletons or hidden TLS) and holds a ref-count on `MeterRegistryState`
     (destroying all `MeterRegistry` handles before shards keeps backing state
     alive until the last shard is destroyed, matching `Tracer`/`Span`). Each
     shard pre-allocates `O(max_metrics + max_labels_per_series)` metadata
     arrays and lazily grows local series slots/keys up to `<= max_total_series`.
   - New series admission always synchronizes through `MeterRegistry` so
     per-metric and global caps (`.reject` / `.overflow_bucket` with
     `max_metrics` reserve) are strictly enforced; only admitted normal series
     are cached in a shard's local table (bounding per-shard memory by
     `<= max_total_series`).
   - Hot-path counter additions and histogram observations for cached normal
     series accumulate under the shard's own uncontended mutex using escrow
     credit leases (counter `u64` headroom, histogram `u64` count headroom, and
     conservative `f64` sum magnitude budget `1.0e307`, revoked and re-validated
     against updated headroom on every `flush()`). Exhausting a lease or
     observing extreme values runs a strictly non-mutating 2PL preflight
     (`MeterRegistryState.mtx -> shard_1.mtx -> ... -> shard_k.mtx`), rejecting
     aggregate `u64` overflows (`40213`) and aggregate `f64` `+/-Inf` overflows
     (`40212`) immediately and atomically without mutating series, credits, or
     Space-Saving heavy hitters. Because IEEE-754 `f64` addition is
     non-associative near `max_f64`, sharded histogram sums enforce exact
     finiteness on the deterministic registry+shard merged sum and agree with
     sequential addition within declared tolerance for well-conditioned sums.
   - `reg.snapshot()`, `reg.stats()`, `reg.heavy_hitters_snapshot()`, and
     `reg.close()` acquire all active shard mutexes via 2PL
     (`MeterRegistryState.mtx -> shard_1.mtx -> ... -> shard_k.mtx`) for a
     single atomic linearization point across shards, and `reg.close()` flushes
     and closes all live shards while preserving post-close snapshots.
