# Module `observe.traces`

Import: `import observe.traces`
Source: `traces/traces.v`
Error codes: `40300..40399`
Runtime dependencies: `observe`, `base.errors`, `base.clock`, `base.context`, `math`, `sync`, `sync.stdatomic`.

## Responsibility

Distributed tracing and span lifecycle with zero global tracer singleton:
explicit deterministic sampling (`.always_on`, `.always_off`,
`.trace_id_ratio`, `.parent_based`), parent-child W3C `TraceContext`
propagation, cooperative `base.context.Context` cancellation integration,
monotonic span durations immune to wall-clock jumps, fail-closed redaction on
span names, attributes, events, and status descriptions, and zero-boxing
`SpanSinkRef` delivery.

## Error Codes

| Constant | Code | `base.errors.Code` | Trigger |
|---|---|---|---|
| `err_invalid_config` | `40301` | `.invalid_input` | Invalid scope name, invalid `SamplerConfig`, non-positive caps, `.unset` overflow, nil `redactor`/`id_gen`, invalid `clock`/`sink` |
| `err_uninitialized` | `40302` | `.invalid_input` | Operation on zero-value or destroyed `Tracer`, `Span`, or `SpanSinkRef` |
| `err_closed` | `40303` | `.closed` | `start_*` / `flush` / `clone_handle` after `Tracer.close()` |
| `err_invalid_kind` | `40304` | `.invalid_input` | `SpanKind.unset` |
| `err_invalid_status` | `40305` | `.invalid_input` | `SpanStatus.unset` passed to `set_status` |
| `err_invalid_parent` | `40306` | `.invalid_input` | Invalid/zero-value `TraceContext` passed as parent |
| `err_invalid_context` | `40307` | `.invalid_input` | Uninitialized `base.context.Context{}` passed to `start_span_ctx` / `end_ctx` |
| `err_canceled` | `40308` | `.canceled` | `start_span_ctx` called with already-canceled context |
| `err_deadline_exceeded` | `40309` | `.timeout` | `start_span_ctx` called with expired deadline context |
| `err_span_ended` | `40310` | `.conflict` | `set_attr`, `add_event`, `set_status`, `end`, or `end_ctx` called on an already-ended `Span` |
| `err_limit_exceeded` | `40311` | `.limit_exceeded` | Span attrs/events/event-attrs/name/description exceed configured ceiling under `OverflowAction.reject` |
| `err_invalid_input` | `40312` | `.invalid_input` | Empty/control-byte/invalid-UTF-8 span or event name, invalid attribute, or invalid `TraceId` in `should_sample` |
| `err_invalid_sink` | `40313` | `.invalid_input` | Nil `write_fn` passed to `new_span_sink_ref` |

## Public API

### Enums & Sampling
```v
pub enum SpanKind {
	unset
	internal
	server
	client
	producer
	consumer
}

pub enum SpanStatus {
	unset
	ok
	err
}

pub enum SamplerKind {
	unset
	always_on
	always_off
	trace_id_ratio
	parent_based
}

pub enum SamplingDecision {
	unset
	drop
	record_and_sample
}

pub struct SamplerConfig {
pub:
	kind      SamplerKind
	root_kind SamplerKind
	ratio     f64
}
```
- `span_kind_name(k SpanKind) string` / `span_status_name(s SpanStatus) string`
- `(s SamplerConfig) validate() !`
  - Rejects `kind == .unset`.
  - When `kind == .parent_based`: `root_kind` MUST be `.always_on`, `.always_off`, or `.trace_id_ratio` (rejects `.unset` and nested `.parent_based`).
  - When `kind != .parent_based`: `root_kind` MUST be `.unset` (fail-closed against ambiguous config).
  - When effective ratio mode (`.trace_id_ratio` directly or as `root_kind`): `ratio` MUST be finite and `0.0 <= ratio <= 1.0`. When unused, `ratio` MUST be `0.0`.
- `should_sample(cfg SamplerConfig, trace_id observe.TraceId, parent ?observe.TraceContext) !SamplingDecision`

### `SpanSinkRef` (zero-boxing borrowed callback handle)
```v
pub type SpanWriteFn = fn (voidptr, SpanView) !
pub type SpanFlushFn = fn (voidptr) !
```
- `new_span_sink_ref(write_fn SpanWriteFn, flush_fn SpanFlushFn, user_data voidptr) !SpanSinkRef`
- `(s SpanSinkRef) is_valid() bool` / `write(span SpanView) !` / `flush() !`

### `SpanEventView`, `SpanEvent`, `SpanView`, & `SpanData`
```v
pub struct SpanEventView {
pub:
	name      string
	timestamp bclock.Timestamp
	offset_ns u64
	attrs     []observe.AttrView
}

pub struct SpanView {
pub:
	scope_name         string
	name               string
	kind               SpanKind
	trace_ctx          observe.TraceContext
	has_parent         bool
	parent_span_id     observe.SpanId
	start_time         bclock.Timestamp
	end_time           bclock.Timestamp
	duration_ns        u64
	status             SpanStatus
	status_description string
	attrs              []observe.AttrView
	events             []SpanEventView
	dropped_attrs      u32
	dropped_events     u32
}
```
- `span_from_view(v SpanView) SpanData`
- `(d &SpanData) view() SpanView` (O(1), 0 allocations; valid while `d` lives)
- `(d &SpanData) clone() SpanData`
- `(mut d SpanData) destroy()` (idempotent under `-gc none`)

### `TracerConfig`, `TracerStats`, `Tracer`, & `Span`
```v
pub struct TracerConfig {
pub:
	scope_name          string
	sampler             SamplerConfig
	max_attrs_per_span  int
	max_events_per_span int
	max_attrs_per_event int
	max_name_bytes      int
	overflow            observe.OverflowAction
	redactor            observe.RedactorRef
	clock               observe.ClockRef
	id_gen              observe.IdGeneratorRef
	sink                SpanSinkRef
}

pub struct TracerStats {
pub:
	started         u64
	sampled         u64
	dropped_sampled u64
	ended           u64
	abandoned       u64
	sink_errors     u64
	redacted_fields u64
}
```
- `new_tracer(cfg TracerConfig) !Tracer` (validates `max_name_bytes >= redactor.replacement().len`, `max_name_bytes <= redactor.max_input_bytes()`, valid `scope_name`/`sampler`/`redactor`/`clock`/`id_gen`/`sink`)
- `(t &Tracer) clone_handle() !Tracer`
- `(t &Tracer) start_span(name string, kind SpanKind) !Span`
- `(t &Tracer) start_child_span(parent observe.TraceContext, name string, kind SpanKind) !Span`
- `(t &Tracer) start_span_ctx(ctx &bctx.Context, parent ?observe.TraceContext, name string, kind SpanKind) !Span` (distinguishes `none` -> root span from `Some(invalid)` -> `err_invalid_parent` `40306`!)
- `(t &Tracer) flush() !`
- `(t &Tracer) stats() TracerStats`
- `(t &Tracer) is_closed() bool`
- `(mut t Tracer) close()`
- `(mut t Tracer) destroy()`
- `(s &Span) context() observe.TraceContext`
- `(s &Span) parent_span_id() ?observe.SpanId`
- `(s &Span) is_sampled() bool`
- `(s &Span) is_ended() bool`
- `(mut s Span) set_attr(attr observe.AttrView) !`
- `(mut s Span) add_event(name string, attrs []observe.AttrView) !`
- `(mut s Span) set_status(status SpanStatus, description string) !`
- `(mut s Span) end() !`
- `(mut s Span) end_ctx(ctx &bctx.Context) !`
- `(mut s Span) destroy()`

## Key Invariants

1. **Exact deterministic `.trace_id_ratio` algorithm:**
   - Reject `NaN`, `+/-Inf`, `< 0.0`, or `> 1.0`. Treat `-0.0` identically to `0.0`.
   - If `ratio == 0.0`: return `.drop`. If `ratio == 1.0`: return `.record_and_sample`.
   - Otherwise, read `trace_id.raw_bytes()[0..8]` as big-endian `u64` (`hi`) and
     `[8..16]` as big-endian `u64` (`lo`). Compute `h = splitmix64(hi ^ splitmix64(lo))`
     using Stafford Variant 13 (`z += 0x9e3779b97f4a7c15; z = (z ^ (z >> 30)) *
     0xbf58476d1ce4e5b9; z = (z ^ (z >> 27)) * 0x94d049bb133111eb; z ^= z >> 31`).
   - Compare `(h >> 11) < u64(math.floor(ratio * f64(u64(1) << 53)))` (exact
     53-bit integer threshold, avoiding `f64(max_u64)` rounding overflow).
   - Under `.parent_based`, valid remote/local parents govern sampling
     (`parent.is_sampled()`); callers accepting untrusted external headers are
     responsible for deciding whether to trust remote sampling flags (sampling
     is not a rate limiter).
   - In `should_sample` and `start_span_ctx`, `parent == none` selects root
     sampling, whereas `Some(invalid_parent)` fails closed with
     `err_invalid_parent` (`40306`).
2. **Low-overhead unsampled spans:** Dropped spans allocate zero attribute or
   event storage, retain valid `TraceContext` (`is_sampled() == false`,
   reserved flag bits 0) for downstream propagation, validate ended-state
   errors, and never call `SpanSinkRef.write`.
3. **Monotonic duration accuracy:** `duration_ns` is computed strictly from
   `ClockRef.now_mono_ns()` (`end_mono >= start_mono`, clamped to `0` on
   custom clock regression), completely immune to civil wall-clock NTP jumps.
4. **Survival across `Tracer.close()`, terminal `end()`, and `end_ctx()`:**
   - Already-started `Span`s survive `Tracer.close()` and `Tracer.destroy()`
     (via `TracerState` refcount) while caller-owned collaborators remain live.
   - Pre-dispatch failures on `end()` / `end_ctx()` (`err_uninitialized`,
     `err_span_ended`, `err_invalid_context`, clock failure) leave an open span
     open and invoke 0 sink writes.
   - On `end_ctx(&ctx)`, if `ctx.is_done()` and `s.status == .unset`, sets
     `status = .err` with `'canceled'` (`bctx.err_canceled`) or
     `'deadline_exceeded'` (`bctx.err_deadline_exceeded`) without overriding a
     caller-set `.ok` / `.err` status, then ends and emits the span normally.
   - Once timestamps are captured, `Span.end()` marks `s.ended = true` BEFORE
     calling `SpanSinkRef.write`. If the sink fails, `ended` and `sink_errors`
     increment, the sink error is returned, and any subsequent `end()` fails
     closed with `err_span_ended` (`40310`) with 0 duplicate emissions.
   - Destroying an unended `Span` emits nothing and increments
     `TracerStats.abandoned`.
5. **Complete redaction:** Span `name`, every attribute, every event name and
   event attribute, and `status_description` pass through `cfg.redactor` using
   the unified `sanitize_attr` / `sanitize_text` predicates before recording.
