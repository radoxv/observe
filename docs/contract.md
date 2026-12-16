# Behaviour Contracts (DRIFT) — `radoxv/observe`

DRIFT schema 0.3 is the sole authoritative behaviour contract layer for
`radoxv/observe`. Configuration lives in `.drift/config.toml`, the typed domain
profile in `.drift/profiles/observe-api@1.toml`, and 5 per-module contracts in
`.drift/contracts/observe-*.toml`. README and `docs/` explain and specify
design intent; approved DRIFT contracts define verified behaviour.

## Contract Inventory

| Contract ID | Surface | `bind.code` scope | Cases |
|---|---|---|---|
| `observe-core` | `observe` | `observe.v`, `observe_test.v`, `observe_laws_test.v` | 12 |
| `observe-logs` | `observe.logs` | `logs/**` | 11 |
| `observe-meters` | `observe.meters` | `meters/**` | 22 |
| `observe-traces` | `observe.traces` | `traces/**` | 11 |
| `observe-sinks` | `observe.sinks` | `sinks/**` | 11 |

Code ownership globs are strictly disjoint across all 5 contracts: `observe-core`
binds the explicit root source and test files, while each submodule contract
binds its dedicated directory tree.

## Operation Reference (Owner Review Guide)

Every DRIFT driver in `tools/drift/tests/observe_*_drift_test.v` executes the
named `when.operation` against fresh production instances and maps real
observed results into the `observe-api@1` profile fields:

### `observe-core` (`tools/drift/tests/observe_core_drift_test.v`)

| `when.operation` | Inputs | Execution & Output Slot Mapping |
|---|---|---|
| `traceparent_roundtrip` | `text_arg` (55-byte header) | Parse with `observe.parse_traceparent`, format back with `observe.format_traceparent`: `bool_output = parsed.is_sampled()`, `bool_secondary = parsed.remote()`, `text_output = formatted` |
| `traceparent_parse` | `text_arg` (header) | Parse single header: on success `bool_output = parsed.is_sampled()`, `int_output = parsed.flags().raw()`; on error `ok = false`, `error_code`, `category` |
| `redactor_all_kinds` | `text_arg` (sensitive key), `int_input` (secret int) | Sanitize `attr_int(key, int_input)` and forged `AttrView{key: 'k', kind: .redacted, str_val: 'LEAK', int_val: 99}`: `bool_output = attr.kind() == .redacted && attr.view().int_val == 0`, `bool_secondary = forged.view().str_val == '[REDACTED]' && forged.view().int_val == 0`, `int_output = attr.view().int_val`, `text_output = attr.view().str_val` |
| `redactor_value_before_trunc` | `text_arg` (value with secret past cutoff), `int_limit` (`max_value_bytes`) | Sanitize `attr_str('note', text_arg)` with `sensitive_value_substrings: ['Bearer ']`: `bool_output = attr.is_redacted()`, `text_output = attr.view().str_val` |
| `redactor_text_kv` | `text_arg` (secret text), `text_extra` (benign text) | Run `sanitize_text` on both: `bool_output = redacted_1`, `bool_secondary = redacted_2`, `text_output = out_1` |
| `redactor_utf8_trunc` | `int_limit` (`max_value_bytes`) | Sanitize multi-byte UTF-8 `'café-🚀-end'` under `.truncate`: `bool_output = observe.is_valid_utf8(out)`, `int_output = out.len` (largest valid UTF-8 prefix `<= int_limit`) |
| `id_gen_determinism` | `int_input` (seed) | Create two `IdGenerator`s with `u64(int_input)`, compare first `TraceId` & `SpanId`: `bool_output = tid1.equals(tid2) && tid1.is_valid()`, `bool_secondary = sid1.equals(sid2) && sid1.is_valid()` |
| `id_gen_zero_seed` | none | Call `observe.new_id_generator(0)`: expects `ok = false`, `error_code = "40001"`, `category = "invalid_input"` |
| `redactor_ac_multi_pattern` | `text_arg` (quoted/multiline JSON secret), `text_extra` (benign text) | Build a `Redactor` with 9 sensitive keys + 2 value substrings (`>= 8` patterns, activating the dense Aho-Corasick automaton), sanitize both texts, and verify key-vs-value/UTF-8/double-quote parity: `bool_output = redacted_1 && extra_ac_checks`, `bool_secondary = redacted_2`, `text_output = out_1` |

### `observe-logs` (`tools/drift/tests/observe_logs_drift_test.v`)

| `when.operation` | Inputs | Execution & Output Slot Mapping |
|---|---|---|
| `logs_level_filter` | none | Logger with `min_level: .warn`; emit `.debug`, `.info`, `.warn`, `.err`: `int_output = stats.emitted`, `int_secondary = stats.filtered` |
| `logs_redaction` | `text_arg` (secret msg), `text_extra` (secret attr value) | Emit into raw-view capture callback with sensitive attr + secret msg: `bool_output = raw_view.message_redacted && raw_view.attrs[0].kind == .redacted`, `bool_secondary = raw_view_contains_any_secret`, `int_output = stats.redacted_fields`, `text_output = raw_view.attrs[0].str_val` |
| `logs_trace_correlate` | `text_arg` (`traceparent`) | Parse `tc`, call `emit_with_trace`, read captured record: `bool_output = rec.has_trace`, `text_output = format_traceparent(rec.trace_ctx)` |
| `logs_invalid_trace` | none | Call `emit_with_trace` with `observe.TraceContext{}`: `ok = false`, `error_code = "40107"`, `category = "invalid_input"`, `int_output = sink_count` |
| `logs_overflow_reject` | `int_limit` (`max_attrs`) | Emit `int_limit + 1` attrs under `.reject`: `ok = false`, `error_code = "40106"`, `category = "limit_exceeded"`, `int_output = sink_count`, `int_secondary = stats.rejected` |
| `logs_overflow_truncate` | `int_limit` (`max_attrs`) | Emit `int_limit + 2` attrs under `.truncate`: `int_output = captured.attrs.len`, `int_secondary = stats.truncated_records` |
| `logs_with_attrs` | none | Derive child via `with_attrs([env=prod])`, emit 1 attr on child and 1 on parent: `int_output = child_rec.attrs.len`, `int_secondary = parent_rec.attrs.len`, `bool_output = parent_unchanged` |
| `logs_manual_clock` | `int_input` (advance ms) | Emit before & after `mc.advance(int_input * ms)`: `int_output = delta_ms` |
| `logs_invalid_config` | none | Call `logs.new_logger(logs.LoggerConfig{})`: `ok = false`, `error_code = "40101"`, `category = "invalid_input"` |
| `logs_closed` | none | Close logger then emit: `ok = false`, `error_code = "40103"`, `category = "closed"` |
| `logs_zero_uninitialized` | none | Call `logs.Logger{}.info(...)`: `ok = false`, `error_code = "40102"`, `category = "invalid_input"` |

### `observe-meters` (`tools/drift/tests/observe_meters_drift_test.v`)

| `when.operation` | Inputs | Execution & Output Slot Mapping |
|---|---|---|
| `meters_counter_label_order` | `int_input`, `int_arg` | Add `int_input` with `{a=1,b=2}` and `int_arg` with `{b=2,a=1}`: `int_output = series[0].counter_val`, `int_secondary = series.len` |
| `meters_counter_overflow` | none | Add `max_u64` then `1`: `ok = false`, `error_code = "40213"`, `category = "limit_exceeded"`, `bool_output = val_unchanged_at_max_u64` |
| `meters_gauge_nan_inf` | `int_input` (initial finite value) | Set `f64(int_input)`, then attempt `gauge_set(NaN)`: `ok = false`, `error_code = "40212"`, `category = "invalid_input"`, `int_output = int(snapshot_val)` |
| `meters_histogram_bins` | `samples` (`[5, 10, 25, 100]`) | Register bounds `[10.0, 50.0, 100.0]`, observe samples: `int_output = hist_count`, `int_secondary = int(hist_min)`, `int_tertiary = int(hist_max)`, `items = hist_buckets` (exact `[2, 1, 1, 0]` bin vector!) |
| `meters_cardinality_reject` | `int_limit` (`max_series_per_metric`) | Observe `int_limit + 1` distinct labels under `.reject`: `ok = false`, `error_code = "40209"`, `category = "limit_exceeded"`, `int_output = stats.total_series`, `int_secondary = stats.cardinality_rejections` |
| `meters_cardinality_overflow_bucket` | `int_limit` (`max_series_per_metric`), `int_input` (total observations) | Observe `int_input` distinct labels across 1 metric with `max_metrics=1, max_series_per_metric=int_limit, max_total_series=int_limit`: `int_output = stats.total_series`, `int_secondary = sum_all_series`, `int_tertiary = stats.overflow_bucket_hits` |
| `meters_reserved_label` | none | Observe label `__overflow__="true"`: `ok = false`, `error_code = "40207"`, `category = "invalid_input"` |
| `meters_duplicate_label` | none | Observe duplicate label key `a` twice: `ok = false`, `error_code = "40208"`, `category = "conflict"` |
| `meters_sensitive_label_collapse` | `int_input` (distinct secret values) | Observe `int_input` distinct values under sensitive key `api_token`: `int_output = series.len`, `int_secondary = series[0].counter_val`, `bool_output = no_raw_secret_in_snapshot`, `text_output = series[0].labels[0].value` |
| `meters_cross_registry_handle` | none | Use `reg1` handle on `reg2`: `ok = false`, `error_code = "40206"`, `category = "invalid_input"` |
| `meters_invalid_config` | none | Call `meters.new_registry(meters.RegistryConfig{})`: `ok = false`, `error_code = "40201"`, `category = "invalid_input"` |
| `meters_hh_disabled_default` | `int_input` (counter delta) | Construct default registry (`enable_heavy_hitters: false`), add delta, inspect both snapshots: `bool_output = hh.enabled` (`false`), `int_output = hh.metrics.len` (`0`), `int_secondary = exact counter_val` |
| `meters_hh_invalid_config` | none | Validate zero `HeavyHitterConfig{}` and invalid `RegistryConfig` combinations (`.overflow_only` with `.reject`, `max_total_key_bytes < max_key_bytes`, non-zero `heavy_hitters` while disabled): `ok = false`, `error_code = "40201"`, `category = "invalid_input"`, `bool_output = all_rejected_40201` |
| `meters_hh_overflow_only_redacted` | `int_limit` (`k`), `int_input` (overflow observations) | Under `.overflow_bucket` + `.overflow_only`, stream hot key, distinct secret values under `api_token`, and cold tail keys: `int_output = exact series.len` (`2`), `bool_output = exact_overflow_and_space_saving_bounds_ok`, `bool_secondary = no_secret_leak_and_redacted_collapsed`, `text_output = "[REDACTED]"` |
| `meters_hh_all_accepted_bounds` | `int_limit` (`k`), `int_input` (accepted observations) | Under `.reject` + `.all_accepted`, stream `int_input` accepted calls plus rejected calls (cardinality `.reject`, reserved label, `u64` overflow): `int_output = tracked_observations`, `bool_output = exact_oracle_bounds_ok`, `bool_secondary = rejected_calls_isolated` |
| `meters_hh_key_byte_caps` | `int_limit` (`max_key_bytes`), `int_arg` (`max_total_key_bytes`) | Stream 2 admitted keys, 1 oversized key (`> max_key_bytes`), and 1 key exceeding aggregate budget (`> max_total_key_bytes`): `int_output = tracked_observations`, `int_secondary = dropped_oversized_keys`, `int_tertiary = dropped_byte_budget`, `bool_output = byte_cap_held_and_exact_total_conserved` |
| `meters_shard_merge_parity` | `int_input`, `int_arg`, `samples` (`[5, 10, 25, 100]`) | Accumulate permuted-label counter adds and histogram samples across 2 `WorkerMeterShard`s, inspect live `snapshot()` before flush, flush, close, and re-check post-close `snapshot()` (including `hist_sum`, `hist_buckets`, and `total_observations`): `int_output = counter_val`, `int_secondary = hist_count`, `int_tertiary = stats.total_observations`, `items = hist_buckets`, `bool_output = post_close_snapshot_matches` |
| `meters_shard_cardinality_caps` | `int_limit`, `int_input` | Drive 2 shards against `.overflow_bucket` (with `max_metrics` reserve) and `.reject`: `int_output = overflow total_series`, `int_secondary = conserved counter sum`, `int_tertiary = reject cardinality_rejections`, `bool_output = reject_40209_and_cap_held` |
| `meters_shard_u64_overflow` | none | Drive 2 shards where neither shard's local delta wraps `u64`, yet their aggregate exceeds `max_u64`: `ok = false`, `error_code = "40213"`, `category = "limit_exceeded"`, `bool_output = snapshot_value_unchanged` |
| `meters_shard_hist_sum_inf` | none | Observe `1.0e308` on shard 1 then `1.0e308` on shard 2: `ok = false`, `error_code = "40212"`, `category = "invalid_input"`, `int_output = hist_count` (`1`), `bool_output = hist_sum_unchanged` |
| `meters_shard_cross_registry` | none | Use a `reg2` handle on a `reg1` `WorkerMeterShard` (plus zero-value shard `40202` check): `ok = false`, `error_code = "40206"`, `category = "invalid_input"`, `bool_output = zero_40202_and_zero_observations` |
| `meters_shard_closed` | none | Close `reg1`, verify `new_worker_shard`/`flush`/`counter_inc` fail with `40203`, and verify post-close `snapshot()` readability: `ok = false`, `error_code = "40203"`, `category = "closed"`, `bool_output = aux_closed_checks_ok`, `bool_secondary = post_close_snapshot_readable` |

### `observe-traces` (`tools/drift/tests/observe_traces_drift_test.v`)

| `when.operation` | Inputs | Execution & Output Slot Mapping |
|---|---|---|
| `traces_always_on_off` | none | Start+end one span on `.always_on` tracer and one on `.always_off` tracer: `int_output = on_sink_count`, `int_secondary = off_sink_count`, `bool_output = on_span.is_sampled()`, `bool_secondary = off_span.is_sampled()` |
| `traces_ratio_golden` | `text_arg` (32-hex `TraceId`) | Evaluate `should_sample` at `ratio=0.0`, `ratio=1.0`, and twice at `ratio=0.5`: `bool_output = (r0 == .drop && r1 == .record_and_sample)`, `bool_secondary = (r5_a == r5_b)`, `text_output = decision_at_half` (`"sample"` or `"drop"`) |
| `traces_ratio_invalid` | none | Validate `SamplerConfig{ kind: .trace_id_ratio, ratio: 1.5 }`: `ok = false`, `error_code = "40301"`, `category = "invalid_input"` |
| `traces_parent_based` | none | Evaluate `.parent_based` with sampled parent and unsampled parent: `bool_output = sampled_child_decision`, `bool_secondary = unsampled_child_decision` |
| `traces_parent_child` | none | Start root span, start child span, verify propagation: `bool_output = child.trace_id.equals(root.trace_id)`, `bool_secondary = child.parent_span_id == root.span_id && !child.span_id.equals(root.span_id)` |
| `traces_monotonic_duration` | `int_input` (ms) | Start span, advance `ManualClock` by `int_input` ms while jumping `set_wall` backwards 1h, end span: `int_output = emitted.duration_ns` |
| `traces_redaction` | `text_arg` (secret value) | Start span with secret in name, attr, event, and status description; inspect raw callback `SpanView`: `bool_output = all_4_fields_redacted`, `bool_secondary = raw_view_contains_secret`, `text_output = captured_attr_val` |
| `traces_ctx_cancel` | none | Call `start_span_ctx` with canceled `base.context.Context`: `ok = false`, `error_code = "40308"`, `category = "canceled"` |
| `traces_end_ctx_marks_error` | none | Start span, cancel context, call `end_ctx(&ctx)`: `ok = true`, `bool_output = (emitted.status == .err)`, `text_output = emitted.status_description` |
| `traces_double_end` | none | End span once then call `end()` again: `ok = false`, `error_code = "40310"`, `category = "conflict"`, `int_output = sink_count` |
| `traces_abandoned` | none | Start span and call `destroy()` without `end()`: `int_output = sink_count`, `int_secondary = stats.abandoned` |

### `observe-sinks` (`tools/drift/tests/observe_sinks_drift_test.v`)

| `when.operation` | Inputs | Execution & Output Slot Mapping |
|---|---|---|
| `sinks_ring_fifo` | `int_limit` (cap), `int_input` (writes) | Write `msg-0..msg-(N-1)` into `RingSink`: `int_output = log_len`, `int_secondary = stats.logs_overwritten`, `int_tertiary = stats.logs_written`, `text_output = comma_joined_retained_messages` |
| `sinks_memory_reject` | `int_limit` (cap) | Write `int_limit + 1` logs into `MemorySink(.reject)`: `ok = false`, `error_code = "40404"`, `category = "limit_exceeded"`, `int_output = log_len` |
| `sinks_memory_drop_newest` | `int_limit` (cap), `int_input` (writes) | Write `int_input` logs into `MemorySink(.drop_newest)`: `int_output = log_len`, `int_secondary = stats.logs_dropped`, `text_output = comma_joined_retained_messages` |
| `sinks_writer_partial_escape` | `int_limit` (chunk bytes) | Write log with quotes/newline/backslash through chunking `ByteWriterRef` (`max_chunk = int_limit`): `bool_output = matches_unbounded_formatter`, `bool_secondary = no_unescaped_control_bytes`, `text_output = emitted_jsonl_line` |
| `sinks_writer_too_long` | `int_limit` (`max_line_bytes`) | Write oversized log into `WriterSink`: `ok = false`, `error_code = "40405"`, `category = "limit_exceeded"`, `int_output = buffer_writer_len` |
| `sinks_writer_short_write` | none | Write log into 0-byte-returning `ByteWriterRef`: `ok = false`, `error_code = "40406"`, `category = "unavailable"` |
| `sinks_fanout_best_effort` | none | Immutable 2-target `LogFanoutSink(.best_effort)` where target 0 fails (`MemorySink` full) and target 1 succeeds: `ok = false`, `error_code = "40409"`, `category = "unavailable"`, `int_output = target1_len` |
| `sinks_fanout_fail_fast` | none | Immutable 2-target `LogFanoutSink(.fail_fast)` where target 0 fails (`err_sink_full`) and target 1 is empty: `ok = false`, `error_code = "40404"`, `category = "limit_exceeded"`, `int_output = target1_len` |
| `sinks_metrics_golden_text` | none | Register 1 counter, add 3 with label `{method="GET"}`, format Prometheus 0.0.4 text from two reversed-insertion registries: `bool_output = byte_identical`, `text_output = formatted_text` |
| `sinks_null_counts` | `int_input` (writes) | Write `int_input` logs into `NullSink`: `ok = true`, `int_output = stats.logs_written` |
| `sinks_invalid_config` | none | Call `sinks.new_memory_sink(sinks.MemorySinkConfig{})`: `ok = false`, `error_code = "40401"`, `category = "invalid_input"` |

## Assurance Rules

- **No self-approval:** `.drift/config.toml` and
  `.drift/contracts/observe-*.toml` are drafted without `[approval]` blocks;
  only the repository owner runs `drift approve`.
- **Real SUT execution:** Every driver in
  `tools/drift/tests/observe_*_drift_test.v` imports qualified production
  modules (`import observe`, `import observe.logs`, `import observe.meters`,
  `import observe.traces`, `import observe.sinks`), executes real production
  operations against fresh local instances, and records actual observed values,
  numeric error codes, and `base.errors.Code` category names.
- **Scoped claims:** `verified` proves observed expectations against the
  configured profile and driver; `killed` proves contract-mutant sensitivity,
  not full implementation mutation coverage.
- **No DRIFT in production:** `drift_v` is strictly forbidden from production
  modules by `python3 tools/check_imports.py`.
