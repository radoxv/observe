# Mathematical Laws & Compliance Suites — `radoxv/observe`

Each of the 5 modules in `radoxv/observe` pairs its unit/boundary/concurrency
suite (`<mod>_test.v`) with a deterministic law and independent-oracle suite
(`<mod>_laws_test.v`) using pinned PRNG seeds (printed on failure) and
independent reference models (never reusing internal production predicates as
oracles).

---

## 1. `observe` (`observe_laws_test.v`)

- **W3C `traceparent` canonical round-trip law:** For pinned-seed random valid
  `(TraceId, SpanId, TraceFlags)` tuples, `format_traceparent(tc)` produces an
  exact 55-byte lowercase ASCII string matching `00-<32hex>-<16hex>-<2hex>`,
  and `parse_traceparent(formatted)` recovers a wire-identical `TraceContext`
  (`parsed.wire_equals(tc) == true`, `parsed.remote() == true`) with
  `format_traceparent(parsed) == formatted`. Incoming unknown flag bits
  (`0xfe`, `0xff`) preserve raw bits on parse while `is_sampled()` checks bit 0
  only (`0xfe` unsampled, `0xff` sampled).
- **Malformed `traceparent` fail-closed & randomized property oracle law:**
  Against an independent W3C Trace Context Level 1 v00 grammar oracle over
  exhaustive version sweeps (`0x00`..`0xff`), single-byte mutations at every
  position `0..54` (uppercase hex, delimiters, NUL/CR/LF/DEL/non-ASCII, random
  bytes), truncations (`0..54`), trailing extensions (`56..72`), all-zero
  trace/span IDs, and 256 arbitrary randomized byte strings, `parse_traceparent`
  matches the oracle 100% on acceptance, exact error code (`40005` vs `40006`),
  error category, and canonical round-trip formatting.
- **Redaction non-leakage law (keys across all types + value/text patterns):**
  For pinned-seed random secret payloads attached under sensitive keys across
  **every** `AttrKind` (`str_val`, `int_val`, `uint_val`, `float_val`,
  `bool_val`, mixed ASCII casing) and embedded inside free-form messages via
  configured `sensitive_value_substrings` or `key=secret` / `key: secret`
  patterns (including secrets placed past `max_value_bytes` truncation
  boundaries), the sanitized output equals `policy.replacement`, sets
  `is_redacted() == true`, zeroes all scalar fields, and NEVER contains the raw
  secret substring.
- **Adaptive Aho-Corasick differential & lookahead-state parity law:** Against
  an independent naive byte-by-byte linear reference oracle over overlapping,
  nested, whitespace-only, quote/whitespace/delimiter-ending, duplicate, shared
  key/value, and multi-byte UTF-8 patterns plus pinned-seed randomized inputs,
  all three production scanning modes — small-pattern linear fast path (`< 8`
  patterns), dense alphabet-compressed Aho-Corasick DFA (`>= 8` patterns), and
  forced sparse CSR Aho-Corasick fallback — produce 100% bit-for-bit identical
  `is_sensitive_key` and `is_sensitive_text` verdicts. A test-only chunk-split
  harness in `observe_laws_test.v` additionally verifies the 3-state lookahead
  transition logic across arbitrary 1-byte and random chunk boundaries.
- **UTF-8 truncation validity law:** For arbitrary valid multi-byte UTF-8
  strings (1-, 2-, 3-, and 4-byte runes) and every `max_bytes >= 1`,
  `truncate` produces a prefix of length `<= max_bytes` that is itself valid
  UTF-8 (verified by an independent UTF-8 decoder oracle).
- **Seeded `IdGenerator` determinism & non-zero law:** Two `IdGenerator`s
  initialized with the same non-zero seed emit bit-for-bit identical sequences
  of non-zero `TraceId`s and `SpanId`s; concurrent multi-thread generation
  under TSan produces strictly valid non-zero IDs with zero collisions across
  test samples.

## 2. `observe.logs` (`logs/logs_laws_test.v`)

- **Level filtering monotonicity law:** For every `(min_level, record_level)`
  pair across all 6 valid levels (`trace..fatal`), `emit` delivers to sink if
  and only if `int(record_level) >= int(min_level)` (verified against an
  independent 6x6 truth table); filtered records cause 0 sink calls and
  increment `stats.filtered` exactly by 1.
- **End-to-end log redaction non-leakage law:** Across randomized sequences of
  bound logger attributes (`with_attrs`) plus per-call attributes and messages
  containing secrets, zero raw secret bytes ever reach the downstream sink;
  `stats.redacted_fields` matches the independent oracle count of redacted
  fields/messages.
- **Accounting conservation law:** Over randomized valid, filtered, overflow,
  invalid, closed, and failing-sink operations on an initialized logger,
  `emitted + filtered + rejected + sink_errors == total_emit_calls` identically
  (closed and `Level.unset` calls increment `rejected`), and concurrent
  multi-threaded emissions across `clone_handle()` satisfy exact total count
  conservation under TSan.
- **Deterministic timestamping law (`ManualClock` oracle):** Advancing
  `base.clock.ManualClock` by pinned-seed non-negative deltas yields log
  records whose timestamps match the independent cumulative wall-clock oracle
  exactly.

## 3. `observe.meters` (`meters/meters_laws_test.v`)

- **Counter monotonicity & exact additive conservation law:** Over randomized
  sequences of `counter_add(delta)` (including `delta == 0`, overflow attempts
  near `max_u64`, and multi-threaded `clone_handle()` contention under TSan),
  counter values are strictly non-decreasing (`v_{k+1} >= v_k`), failed
  overflows leave state unchanged, and the final value equals the independent
  widened integer sum of accepted deltas.
- **Histogram bin conservation & min/max/sum oracle law:** Against an
  independent reference array storing every observed finite `f64` value:
  - `sum(hist_buckets) == hist_count` ALWAYS (exact bin conservation across all
    `bounds.len + 1` bins, including values equal to bounds `<= bounds[i]`,
    negative values, `-0.0`, and values `> bounds[last]`).
  - Cumulative counts `cum[i] = sum_{j<=i} hist_buckets[j]` are monotonically
    non-decreasing with `cum[last] == hist_count`.
  - `hist_min == min(observed)`, `hist_max == max(observed)`, and `hist_sum`
    matches the sequential reference sum within exact IEEE-754 addition order;
    `NaN`/`Inf` rejections leave all bins, count, sum, min, and max unchanged.
- **Strict cardinality bound law (`.reject` & `.overflow_bucket`):** Over
  high-cardinality adversarial streams (`N >> max_total_series`) across
  multiple metrics:
  - Under `.reject`: `series_count(m) <= max_series_per_metric` AND
    `total_series <= max_total_series` ALWAYS; every rejected observation leaves
    all series values unchanged.
  - Under `.overflow_bucket`: `series_count(m) <= max_series_per_metric` AND
    `total_series <= max_total_series` ALWAYS; zero observations fail with
    `err_cardinality_exceeded`; and the sum of counter values (or histogram
    counts) across all normal series **plus** the `__overflow__="true"` series
    equals the **exact** total across all input observations!
- **Label-order invariance & secret-cardinality collapse law:** Permuting any
  valid `[]Label` slice always resolves to the exact same canonical series;
  distinct secret values under a sensitive label key collapse to the single
  redacted value `policy.replacement` (cardinality = 1, zero secret leak).
- **Space-Saving heavy-hitter differential oracle law (uniform, Zipf, overflow
  parity, rejected isolation, and tight key-byte budgets):** Against an
  independent exact frequency-map oracle over pinned-seed uniform and Zipf
  streams:
  - `sum(entry.count_est) == tracked_observations == N`, `entries.len <= k`,
    and `min_bucket_count <= N / k` (`0` while non-full).
  - For every tracked key: `count_est - error <= true_count <= count_est` and
    `error <= min_bucket_count <= N / k`.
  - For every absent key: `true_count <= min_bucket_count <= N / k`; every key
    with `true_count > N / k` is present in `entries`.
  - Exact `MeterSnapshot` and `RegistryStats` are identical whether
    `enable_heavy_hitters` is `false` or `true`; rejected observations never
    mutate heavy-hitter state; `total_key_bytes <= max_total_key_bytes` and
    (prior to `u64` counter saturation) `in_scope_accepted ==
    tracked_observations + dropped_oversized_keys + dropped_byte_budget` hold
    under tight byte budgets (verified step-by-step against an independent
    linear-scan reference model); zero raw secret bytes appear in
    `HeavyHitterSnapshot`.
- **`WorkerMeterShard` linearization differential oracle law:** Against both an
  independent unsharded `MeterRegistry` reference oracle and an independent
  arithmetic sum/count accumulator across `.reject` and `.overflow_bucket`
  policies with pinned-seed randomized mixed direct + 4-shard counter adds
  (including `delta == 0`, permuted/redacted labels) and histogram observations
  (including non-dyadic `0.1`, `1/3`, `-0.0`, and signed values), interleaved
  `flush()`, live 2PL mid-stream `snapshot()` / `stats()`, and `close()`
  produce identical error codes, exact series/bucket counts, exact
  `counter_val` / `hist_count` / `hist_min` / `hist_max` / `RegistryStats`,
  `hist_sum` within declared mixed tolerance
  (`<= (N + 1) * 1e-12 * sum(|x_i|) + 1e-12` for well-conditioned sums away
  from `max_f64` boundary rounding), identical Space-Saving tracked observation
  totals, and strictly non-mutating atomic aggregate `u64` (`40213`) / `f64`
  (`40212`) overflow rejections.

## 4. `observe.traces` (`traces/traces_laws_test.v`)

- **Deterministic sampling law:** `should_sample(cfg, trace_id, parent)` is a
  pure deterministic function: repeated calls yield identical decisions;
  `.always_on` always returns `.record_and_sample`; `.always_off` always
  returns `.drop`; `.trace_id_ratio` with `ratio == 0.0` always drops,
  `ratio == 1.0` always samples, and for `0 < p < 1` over large deterministic
  samples the empirical sample rate lies within tight statistical bounds around
  `p` (e.g., `|rate - p| < 0.03` for `N = 4000` with pinned seed);
  `.parent_based` always follows `parent.is_sampled()` whenever a valid parent
  is present.
- **Parent-child trace propagation law:** For arbitrary multi-level span trees,
  every child span preserves its parent's `TraceId`, records
  `parent_span_id == parent.span_id()`, receives a distinct valid `SpanId`, and
  round-trips across process boundaries via `format_traceparent` /
  `parse_traceparent`.
- **Monotonic duration immunity law (`ManualClock` oracle):** Advancing
  `ManualClock` monotonic time by `D` while jumping civil wall time backwards
  via `ManualClock.set_wall` still records exact `duration_ns == u64(D)` (never
  negative, never corrupted by NTP jumps).
- **Single-emission & span redaction law:** Calling `span.end()` emits at most
  once (second `end()` fails with `err_span_ended` with 0 extra sink writes);
  destroying an unended span emits 0 spans and increments `abandoned`; zero
  raw secret bytes ever appear in emitted span names, attributes, events, or
  status descriptions.

## 5. `observe.sinks` (`sinks/sinks_laws_test.v`)

- **RingSink conservation & FIFO eviction law:** Over randomized streams of `N`
  writes into `RingSink` of capacity `C` (`N` ranging from `0` to `10 * C`),
  `written == retained + overwritten` holds identically, `retained == min(N, C)`,
  and retained records `0..retained-1` match the last `min(N, C)` items of an
  independent reference slice in exact FIFO order.
- **MemorySink `FullPolicy` refinement law:** Against an independent plain
  slice reference model across `.reject`, `.drop_newest`, and `.drop_oldest`,
  retained records and `(written, dropped, overwritten)` counters match the
  model after every single operation (including `clear()` and `close()`).
- **Partial-write invariance & JSONL escaping law:** Writing canonical JSONL
  logs and spans through an adversarial chunking `ByteWriterRef` (accepting
  1..7 bytes per `write` call) produces byte-for-byte identical output to an
  unbounded single-write buffer; every emitted line ends with `\n`, contains
  no unescaped control bytes `< 0x20`, and preserves deterministic field order;
  oversized lines (`> max_line_bytes`) fail with `err_line_too_long` writing
  **0 bytes**.
- **Deterministic exposition law (`format_metrics_jsonl` / `format_metrics_text`):**
  For any two registries producing **equivalent metric snapshots** (e.g.,
  registering metrics and observing distinct normal-budget series in reversed
  order where no cardinality eviction or non-commutative float order differs),
  `format_metrics_jsonl` and `format_metrics_text` produce **byte-for-byte
  identical** output, verified by independent JSON and Prometheus 0.0.4 line
  parsers checking parsed sample names, labels, and numeric values!
- **JSONL control-byte & Prometheus 0.0.4 delimiter escaping law:** Every ASCII
  control byte `0x00..0x1f` plus `"`, `\`, and `\r\n` formats to strict
  single-line RFC 8259 JSONL with zero unescaped control bytes; pinned-seed
  randomized strings containing `\`, `"`, `\n`, and `\t` round-trip bit-for-bit
  through `format_metrics_text` and an independent Prometheus 0.0.4 unescaper
  oracle on both `# HELP` docstrings and label values.
- **Concurrent sink integrity law (under TSan):** Multiple producer threads
  writing concurrently into `RingSink`, `MemorySink`, `WriterSink`, and
  `LogFanoutSink` produce exact total record conservation and well-formed,
  non-interleaved JSONL lines with 0 data races and 0 leaks.
