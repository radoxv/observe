# Module `observe` (Root)

Import: `import observe`
Source: `observe.v`
Error codes: `40000..40099`
Runtime dependencies: `base.errors`, `base.clock`, `base.context`, `math`, `sync`, `sync.stdatomic`.

## Responsibility

Root Layer-0 module providing `observe.version` (`'0.3.0'`) and shared
observability primitives reused across `logs`, `meters`, `traces`, and `sinks`
without circular imports or global singletons:
- `ClockRef`: zero-boxing borrowed wall (`base.clock.Timestamp`) + monotonic
  (`base.context.MonotonicClockRef`) clock handle supporting `SystemClock`,
  `ManualClock`, and custom clocks.
- W3C Trace Context Level 1: `TraceId`, `SpanId`, `TraceFlags`, `TraceContext`,
  strict `parse_traceparent` and `format_traceparent` / `format_traceparent_into`.
- `IdGenerator` & `IdGeneratorRef`: deterministic seeded SplitMix64 generator
  producing non-zero `TraceId` and `SpanId` values with zero global RNG state.
- Structured attributes (`AttrKind`, `AttrView`, `Attr`) and policy-driven
  fail-closed `Redactor` & `RedactorRef` built directly on
  `base.errors.RedactionPolicy`.

## Error Codes

| Constant | Code | `base.errors.Code` | Trigger |
|---|---|---|---|
| `err_invalid_config` | `40001` | `.invalid_input` | Invalid redaction config, empty `sensitive_value_substrings` entry, `.unset` overflow action, zero PRNG seed, `max_input_bytes < max_value_bytes`, replacement exceeding `max_value_bytes`, or replacement matching a configured sensitive pattern |
| `err_uninitialized` | `40002` | `.invalid_input` | Operation on zero-value or destroyed `Redactor`, `RedactorRef`, `IdGenerator`, `IdGeneratorRef`, `ClockRef`, or invalid `TraceContext`/`TraceId`/`SpanId` |
| `err_invalid_input` | `40003` | `.invalid_input` | Empty/control-byte key, invalid UTF-8, `.unset` `AttrKind`, or all-zero ID bytes |
| `err_limit_exceeded` | `40004` | `.limit_exceeded` | Key exceeds `max_key_bytes`, input exceeds `max_input_bytes`, value/text exceeds bound under `.reject`, or `max_bytes < replacement.len` |
| `err_invalid_traceparent` | `40005` | `.invalid_input` | Malformed W3C `traceparent` (length, separators, uppercase/non-hex, version `ff`, all-zero trace/span ID) |
| `err_unsupported_version` | `40006` | `.unsupported` | W3C `traceparent` version byte other than `00` (i.e., `01`..`fe`; deliberate v00-only fail-closed library policy) |
| `err_buffer_too_small` | `40007` | `.invalid_input` | Caller buffer too small in `format_hex_into` / `format_traceparent_into` |
| `err_nan_or_inf` | `40008` | `.invalid_input` | `NaN` or `+/-Inf` float attribute |
| `err_invalid_clock` | `40009` | `.invalid_input` | `.unset`/`.manual` passed to `system_clock_ref`, nil/uninitialized `ManualClock`, nil `wall_fn`, or invalid `MonotonicClockRef` (`!mono.is_valid()`) |

## Public API

### Constants & Enums
- `pub const version = '0.3.0'`
- `pub const trace_id_bytes = 16`
- `pub const span_id_bytes = 8`
- `pub const traceparent_v00_len = 55`
- `pub const trace_flag_sampled = u8(0x01)`
- `pub enum OverflowAction { unset, reject, truncate }`
- `pub enum AttrKind { unset, str_val, int_val, uint_val, float_val, bool_val, redacted }`

### `ClockRef` (borrowed zero-alloc value handle)
```v
pub type WallNowFn = fn (voidptr) !bclock.Timestamp
```
- `system_clock_ref(source bclock.TimeSource) !ClockRef` (`.system_utc` or `.system_local` only)
- `manual_clock_ref(mc bclock.ManualClock) !ClockRef` (binds to `mc`'s internal heap state; survives moving `mc` by value; caller must keep `mc` alive until all consumers are destroyed)
- `custom_clock_ref(wall_fn WallNowFn, wall_data voidptr, mono bctx.MonotonicClockRef) !ClockRef` (rejects nil `wall_fn` or `!mono.is_valid()` with `err_invalid_clock`)
- `(c ClockRef) is_valid() bool`
- `(c ClockRef) now_wall() !bclock.Timestamp`
- `(c ClockRef) now_mono_ns() !u64`
- `(c ClockRef) mono_source() bctx.MonotonicClockRef`

### W3C Trace Context (`TraceId`, `SpanId`, `TraceFlags`, `TraceContext`)
- `trace_id_from_bytes(raw [16]u8) !TraceId` / `parse_trace_id(hex string) !TraceId`
- `(id TraceId) is_valid() bool` / `raw_bytes() [16]u8` / `equals(other TraceId) bool`
- `(id TraceId) format_hex_into(mut buf []u8) !int` / `format_hex() !string`
- `span_id_from_bytes(raw [8]u8) !SpanId` / `parse_span_id(hex string) !SpanId`
- `(id SpanId) is_valid() bool` / `raw_bytes() [8]u8` / `equals(other SpanId) bool`
- `(id SpanId) format_hex_into(mut buf []u8) !int` / `format_hex() !string`
- `trace_flags(bits u8) TraceFlags` / `(f TraceFlags) raw() u8` / `is_sampled() bool` / `with_sampled(sampled bool) TraceFlags`
- `new_trace_context(trace_id TraceId, span_id SpanId, flags TraceFlags, remote bool) !TraceContext`
- `(tc TraceContext) is_valid() bool` / `version() u8` / `trace_id() TraceId` / `span_id() SpanId` / `flags() TraceFlags` / `is_sampled() bool` / `remote() bool`
- `(tc TraceContext) wire_equals(other TraceContext) bool` (compares `valid`, `version`, `trace_id`, `span_id`, `flags`; ignores local-only `remote` provenance)
- `parse_traceparent(header string) !TraceContext`
- `format_traceparent_into(tc TraceContext, mut buf []u8) !int`
- `format_traceparent(tc TraceContext) !string`

### `IdGenerator` & `IdGeneratorRef` (heap-state-backed; thread-safe)
- `new_id_generator(seed u64) !IdGenerator` (rejects `seed == 0`; constant seeds such as `42` are for deterministic tests/examples only — supply unique per-process entropy in production)
- `(g &IdGenerator) ref() !IdGeneratorRef` (binds to internal heap state; survives moving `IdGenerator` by value)
- `(g &IdGenerator) next_trace_id() !TraceId` (thread-safe, guaranteed non-zero)
- `(g &IdGenerator) next_span_id() !SpanId` (thread-safe, guaranteed non-zero)
- `(mut g IdGenerator) destroy()` (idempotent)
- `(r IdGeneratorRef) is_valid() bool` / `next_trace_id() !TraceId` / `next_span_id() !SpanId`

### Attributes, `Redactor`, & `RedactorRef`
```v
pub struct AttrView {
pub:
	key       string
	kind      AttrKind
	str_val   string
	int_val   i64
	uint_val  u64
	float_val f64
	bool_val  bool
}

pub struct RedactionConfig {
pub:
	policy                     errors.RedactionPolicy
	sensitive_value_substrings []string
	max_key_bytes              int // >= 1
	max_value_bytes            int // >= 1 (must be >= policy.replacement.len)
	max_input_bytes            int // >= max_value_bytes (bounds CPU scan time)
	value_overflow             OverflowAction
}
```
- `attr_str(key string, val string) AttrView`
- `attr_int(key string, val i64) AttrView`
- `attr_uint(key string, val u64) AttrView`
- `attr_float(key string, val f64) AttrView`
- `attr_bool(key string, val bool) AttrView`
- `attr_redacted(key string) AttrView` (`kind: .redacted`, all payload slots zeroed)
- `attr_from_error_field(fv errors.FieldView) AttrView` (`fv.redacted == true` -> `attr_redacted(fv.key)`; `false` -> `attr_str(fv.key, fv.value)`)
- `(av AttrView) is_redacted() bool` (`av.kind == .redacted`)
- `(a Attr) view() AttrView` / `key() string` / `kind() AttrKind` / `is_redacted() bool` / `clone() Attr` / `(mut a Attr) destroy()`
- `destroy_attrs(mut attrs []Attr)`
- `new_redactor(cfg RedactionConfig) !Redactor` (heap-backed immutable state)
- `(r &Redactor) ref() !RedactorRef` (binds to internal heap state; survives moving `Redactor` by value)
- `(r &Redactor) is_valid() bool` / `replacement() string` / `max_key_bytes() int` / `max_value_bytes() int` / `max_input_bytes() int`
- `(r &Redactor) is_sensitive_key(key string) bool`
- `(r &Redactor) is_sensitive_text(text string) bool` (unified predicate: matches `sensitive_value_substrings` OR `sensitive_keys` followed by optional `"`/`'`, optional RFC 8259 JSON whitespace ` `/`	`/`\r`/`\n`, and `=`/`:` across all occurrences)
- `(r &Redactor) sanitize_attr(av AttrView) !Attr`
- `(r &Redactor) sanitize_text(text string, max_bytes int, overflow OverflowAction) !(string, bool)`
- `(mut r Redactor) destroy()`
- `(r RedactorRef) is_valid() bool` / `replacement() string` / `max_key_bytes() int` / `max_value_bytes() int` / `max_input_bytes() int` / `is_sensitive_key(key string) bool` / `is_sensitive_text(text string) bool` / `sanitize_attr(av AttrView) !Attr` / `sanitize_text(text string, max_bytes int, overflow OverflowAction) !(string, bool)`

### UTF-8 Helpers
- `is_valid_utf8(s string) bool`
- `truncate_utf8_len(s string, max_bytes int) int`

## Key Invariants

1. **W3C Trace Context Level 1 policy:** Only version `00` with exact length
   55, `-` delimiters, lowercase hex `0-9a-f`, non-zero 16-byte `trace_id`, and
   non-zero 8-byte `span_id` is accepted. Version `ff` returns
   `err_invalid_traceparent`; well-formed versions `01`..`fe` fail closed with
   `err_unsupported_version` (deliberate v00-only policy). Inbound flag byte
   preserves all 8 bits (`00`..`ff`), with `is_sampled()` inspecting bit 0
   (`0x01`) only; `Tracer` sets reserved bits to 0 on newly minted contexts.
2. **Single redacted representation, sensitive-key defense, & zeroed inactive slots:**
   Whenever `av.key` itself matches `is_sensitive_text(av.key)` (e.g., carries a
   configured sensitive value substring or embedded `key=secret`),
   `sanitize_attr` fails closed with `err_invalid_input` (`40003`) so secrets
   cannot leak through dynamic key names. Ordinary schema key names (e.g.,
   `'password'`) do not match `is_sensitive_text` and proceed normally: whenever
   `av.kind == .redacted` or `is_sensitive_key(av.key)`, `sanitize_attr`
   discards ALL caller-supplied payloads (strings and all scalar slots) and
   produces canonical `Attr{ kind: .redacted, s: replacement }` with zeroed
   inactive slots. Ordinary kinds also zero all inactive slots.
3. **Unified bounded pre-truncation scanning & adaptive Aho-Corasick:**
   Inputs longer than `max_input_bytes` fail closed with `err_limit_exceeded`
   before scanning. Otherwise `is_sensitive_text` scans the entire string across
   all occurrences BEFORE UTF-8-safe truncation. Internally, `Redactor` uses a
   zero-allocation ASCII case-insensitive linear scanner with linear-time
   whitespace lookahead guarding when `sensitive_keys.len +
   sensitive_value_substrings.len < 8`, and compiles an immutable flat-array
   alphabet-compressed Aho-Corasick automaton (dense DFA capped at 8M `i32`
   cells ≈ 32 MiB per `Redactor`, sparse CSR NFA fallback above that, with an
   exact 3-state lookahead machine) when total patterns `>= 8`, delivering
   O(`|text|`) scanning independent of pattern count with 100% bit-for-bit
   verdict parity. When `max_bytes < replacement.len` on a matched string,
   `sanitize_text` / `sanitize_attr` fails closed with `err_limit_exceeded`
   (`40004`).
4. **Zero global state:** `IdGenerator` holds explicit mutex-protected
   SplitMix64 state; `Redactor` owns cloned policy patterns and is immutable
   after construction.
