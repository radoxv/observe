// Module traces provides distributed tracing and span lifecycle management
// with zero global tracer singleton, deterministic sampling, W3C TraceContext
// propagation, cooperative base.context cancellation, monotonic durations,
// fail-closed redaction, and zero-boxing SpanSinkRef delivery.
module traces

import base.clock as bclock
import base.context as bctx
import base.errors
import math
import observe
import sync.stdatomic

pub const err_invalid_config = 40301
pub const err_uninitialized = 40302
pub const err_closed = 40303
pub const err_invalid_kind = 40304
pub const err_invalid_status = 40305
pub const err_invalid_parent = 40306
pub const err_invalid_context = 40307
pub const err_canceled = 40308
pub const err_deadline_exceeded = 40309
pub const err_span_ended = 40310
pub const err_limit_exceeded = 40311
pub const err_invalid_input = 40312
pub const err_invalid_sink = 40313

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

// span_kind_name returns the canonical lowercase name of k.
pub fn span_kind_name(k SpanKind) string {
	return match k {
		.unset { 'unset' }
		.internal { 'internal' }
		.server { 'server' }
		.client { 'client' }
		.producer { 'producer' }
		.consumer { 'consumer' }
	}
}

// span_status_name returns the canonical lowercase name of s.
pub fn span_status_name(s SpanStatus) string {
	return match s {
		.unset { 'unset' }
		.ok { 'ok' }
		.err { 'error' }
	}
}

// validate verifies that s has a valid kind, root_kind, and ratio.
pub fn (s SamplerConfig) validate() ! {
	if s.kind == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'sampler kind must not be unset')
	}
	if s.kind == .parent_based {
		if s.root_kind != .always_on && s.root_kind != .always_off && s.root_kind != .trace_id_ratio {
			return errors.new_literal(err_invalid_config, .invalid_input, 'parent_based sampler requires non-parent_based root_kind')
		}
	} else if s.root_kind != .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'non-parent_based sampler must leave root_kind unset')
	}
	if math.is_nan(s.ratio) || math.is_inf(s.ratio, 0) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'sampler ratio must be finite')
	}
	uses_ratio := s.kind == .trace_id_ratio
		|| (s.kind == .parent_based && s.root_kind == .trace_id_ratio)
	if uses_ratio {
		if s.ratio < 0.0 || s.ratio > 1.0 {
			return errors.new_literal(err_invalid_config, .invalid_input, 'sampler ratio must be in [0.0, 1.0]')
		}
	} else if s.ratio != 0.0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'sampler ratio must be 0.0 when unused')
	}
}

fn splitmix64(z u64) u64 {
	mut x := z + u64(0x9e3779b97f4a7c15)
	x = (x ^ (x >> 30)) * u64(0xbf58476d1ce4e5b9)
	x = (x ^ (x >> 27)) * u64(0x94d049bb133111eb)
	return x ^ (x >> 31)
}

fn sample_by_ratio(trace_id observe.TraceId, ratio f64) SamplingDecision {
	if math.is_nan(ratio) || math.is_inf(ratio, 0) {
		return .drop
	}
	r := if ratio == 0.0 { 0.0 } else { ratio }
	if r <= 0.0 {
		return .drop
	}
	if r >= 1.0 {
		return .record_and_sample
	}
	raw := trace_id.raw_bytes()
	mut hi := u64(0)
	mut lo := u64(0)
	for i := 0; i < 8; i++ {
		hi = (hi << 8) | u64(raw[i])
		lo = (lo << 8) | u64(raw[8 + i])
	}
	h := splitmix64(hi ^ splitmix64(lo))
	scaled := math.floor(r * f64(u64(1) << 53))
	if math.is_nan(scaled) || math.is_inf(scaled, 0) || scaled < 0.0 {
		return .drop
	}
	thresh := u64(scaled)
	if (h >> 11) < thresh {
		return .record_and_sample
	}
	return .drop
}

// should_sample deterministically evaluates cfg for trace_id and optional parent.
pub fn should_sample(cfg SamplerConfig, trace_id observe.TraceId, parent ?observe.TraceContext) !SamplingDecision {
	cfg.validate()!
	if !trace_id.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid trace_id in should_sample')
	}
	mut has_parent := false
	mut parent_sampled := false
	if p := parent {
		if !p.is_valid() {
			return errors.new_literal(err_invalid_parent, .invalid_input, 'invalid parent trace context')
		}
		has_parent = true
		parent_sampled = p.is_sampled()
	}
	return match cfg.kind {
		.always_on {
			SamplingDecision.record_and_sample
		}
		.always_off {
			SamplingDecision.drop
		}
		.trace_id_ratio {
			sample_by_ratio(trace_id, cfg.ratio)
		}
		.parent_based {
			if has_parent {
				if parent_sampled {
					SamplingDecision.record_and_sample
				} else {
					SamplingDecision.drop
				}
			} else {
				match cfg.root_kind {
					.always_on { SamplingDecision.record_and_sample }
					.always_off { SamplingDecision.drop }
					.trace_id_ratio { sample_by_ratio(trace_id, cfg.ratio) }
					else { SamplingDecision.drop }
				}
			}
		}
		.unset {
			SamplingDecision.drop
		}
	}
}

pub type SpanWriteFn = fn (voidptr, SpanView) !
pub type SpanFlushFn = fn (voidptr) !

// SpanSinkRef is a zero-boxing borrowed handle to a span sink.
pub struct SpanSinkRef {
	write_fn  SpanWriteFn = unsafe { nil }
	flush_fn  SpanFlushFn = unsafe { nil }
	user_data voidptr
}

// new_span_sink_ref constructs a validated SpanSinkRef, rejecting nil write_fn.
pub fn new_span_sink_ref(write_fn SpanWriteFn, flush_fn SpanFlushFn, user_data voidptr) !SpanSinkRef {
	if write_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_sink, .invalid_input, 'nil span sink write_fn')
	}
	return SpanSinkRef{
		write_fn:  write_fn
		flush_fn:  flush_fn
		user_data: user_data
	}
}

// is_valid reports whether s holds a non-nil write_fn.
pub fn (s SpanSinkRef) is_valid() bool {
	return s.write_fn != unsafe { nil }
}

// write delivers span to the underlying sink.
pub fn (s SpanSinkRef) write(span SpanView) ! {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span sink ref')
	}
	return s.write_fn(s.user_data, span)
}

// flush flushes the underlying sink if a flush callback was configured.
pub fn (s SpanSinkRef) flush() ! {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span sink ref')
	}
	if s.flush_fn != unsafe { nil } {
		return s.flush_fn(s.user_data)
	}
}

pub struct SpanEventView {
pub:
	name      string
	timestamp bclock.Timestamp
	offset_ns u64
	attrs     []observe.AttrView
}

pub struct SpanEvent {
mut:
	name       string
	timestamp  bclock.Timestamp
	offset_ns  u64
	attr_views []observe.AttrView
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

pub struct SpanData {
mut:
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
	attr_views         []observe.AttrView
	events             []SpanEvent
	event_views        []SpanEventView
	dropped_attrs      u32
	dropped_events     u32
}

fn clone_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn clone_attr_view(av observe.AttrView) observe.AttrView {
	return observe.AttrView{
		key:       clone_str(av.key)
		kind:      av.kind
		str_val:   clone_str(av.str_val)
		int_val:   av.int_val
		uint_val:  av.uint_val
		float_val: av.float_val
		bool_val:  av.bool_val
	}
}

fn clone_attr_views(src []observe.AttrView) []observe.AttrView {
	if src.len == 0 {
		return []observe.AttrView{}
	}
	mut dst := []observe.AttrView{cap: src.len}
	for i := 0; i < src.len; i++ {
		dst << clone_attr_view(src[i])
	}
	return dst
}

fn free_owned_attr_views(mut views []observe.AttrView) {
	for i := 0; i < views.len; i++ {
		if views[i].key.len > 0 {
			unsafe { views[i].key.free() }
		}
		if views[i].str_val.len > 0 {
			unsafe { views[i].str_val.free() }
		}
	}
	if views.cap > 0 {
		unsafe { views.free() }
	}
	views = []observe.AttrView{}
}

// view returns a zero-allocation non-owning SpanEventView borrowing e's strings and slices.
pub fn (e SpanEvent) view() SpanEventView {
	return SpanEventView{
		name:      e.name
		timestamp: e.timestamp
		offset_ns: e.offset_ns
		attrs:     e.attr_views
	}
}

// clone returns an independent owned copy of e.
pub fn (e SpanEvent) clone() SpanEvent {
	return SpanEvent{
		name:       clone_str(e.name)
		timestamp:  e.timestamp
		offset_ns:  e.offset_ns
		attr_views: clone_attr_views(e.attr_views)
	}
}

// destroy releases e's owned memory idempotently.
pub fn (mut e SpanEvent) destroy() {
	if e.name.len > 0 {
		unsafe { e.name.free() }
	}
	e.name = ''
	free_owned_attr_views(mut e.attr_views)
	e.timestamp = bclock.Timestamp{}
	e.offset_ns = 0
}

// span_from_view copies a borrowed SpanView into an independent owned SpanData.
pub fn span_from_view(v SpanView) SpanData {
	mut evs := []SpanEvent{cap: v.events.len}
	mut ev_views := []SpanEventView{cap: v.events.len}
	for i := 0; i < v.events.len; i++ {
		ev := SpanEvent{
			name:       clone_str(v.events[i].name)
			timestamp:  v.events[i].timestamp
			offset_ns:  v.events[i].offset_ns
			attr_views: clone_attr_views(v.events[i].attrs)
		}
		evs << ev
		ev_views << evs[i].view()
	}
	return SpanData{
		scope_name:         clone_str(v.scope_name)
		name:               clone_str(v.name)
		kind:               v.kind
		trace_ctx:          v.trace_ctx
		has_parent:         v.has_parent
		parent_span_id:     v.parent_span_id
		start_time:         v.start_time
		end_time:           v.end_time
		duration_ns:        v.duration_ns
		status:             v.status
		status_description: clone_str(v.status_description)
		attr_views:         clone_attr_views(v.attrs)
		events:             evs
		event_views:        ev_views
		dropped_attrs:      v.dropped_attrs
		dropped_events:     v.dropped_events
	}
}

// view returns an O(1) zero-allocation SpanView borrowing d's strings and slices.
pub fn (d SpanData) view() SpanView {
	return SpanView{
		scope_name:         d.scope_name
		name:               d.name
		kind:               d.kind
		trace_ctx:          d.trace_ctx
		has_parent:         d.has_parent
		parent_span_id:     d.parent_span_id
		start_time:         d.start_time
		end_time:           d.end_time
		duration_ns:        d.duration_ns
		status:             d.status
		status_description: d.status_description
		attrs:              d.attr_views
		events:             d.event_views
		dropped_attrs:      d.dropped_attrs
		dropped_events:     d.dropped_events
	}
}

fn clone_span_event(e &SpanEvent) SpanEvent {
	return SpanEvent{
		name:       clone_str(e.name)
		timestamp:  e.timestamp
		offset_ns:  e.offset_ns
		attr_views: clone_attr_views(e.attr_views)
	}
}

// clone returns an independent owned copy of d with all view slices rebound to the clone's storage.
pub fn (d SpanData) clone() SpanData {
	mut evs := []SpanEvent{cap: d.events.len}
	mut ev_views := []SpanEventView{cap: d.events.len}
	for i := 0; i < d.events.len; i++ {
		evs << clone_span_event(&d.events[i])
		ev_views << evs[i].view()
	}
	return SpanData{
		scope_name:         clone_str(d.scope_name)
		name:               clone_str(d.name)
		kind:               d.kind
		trace_ctx:          d.trace_ctx
		has_parent:         d.has_parent
		parent_span_id:     d.parent_span_id
		start_time:         d.start_time
		end_time:           d.end_time
		duration_ns:        d.duration_ns
		status:             d.status
		status_description: clone_str(d.status_description)
		attr_views:         clone_attr_views(d.attr_views)
		events:             evs
		event_views:        ev_views
		dropped_attrs:      d.dropped_attrs
		dropped_events:     d.dropped_events
	}
}

// destroy releases d's owned memory idempotently.
pub fn (mut d SpanData) destroy() {
	if d.scope_name.len > 0 {
		unsafe { d.scope_name.free() }
	}
	if d.name.len > 0 {
		unsafe { d.name.free() }
	}
	if d.status_description.len > 0 {
		unsafe { d.status_description.free() }
	}
	d.scope_name = ''
	d.name = ''
	d.status_description = ''
	free_owned_attr_views(mut d.attr_views)
	for i := 0; i < d.events.len; i++ {
		d.events[i].destroy()
	}
	if d.events.cap > 0 {
		unsafe { d.events.free() }
	}
	d.events = []SpanEvent{}
	if d.event_views.cap > 0 {
		unsafe { d.event_views.free() }
	}
	d.event_views = []SpanEventView{}
	d.kind = .unset
	d.trace_ctx = observe.TraceContext{}
	d.has_parent = false
	d.parent_span_id = observe.SpanId{}
	d.start_time = bclock.Timestamp{}
	d.end_time = bclock.Timestamp{}
	d.duration_ns = 0
	d.status = .unset
	d.dropped_attrs = 0
	d.dropped_events = 0
}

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

struct TracerState {
mut:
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
	closed              u64
	ref_count           u64
	started             u64
	sampled             u64
	dropped_sampled     u64
	ended               u64
	abandoned           u64
	sink_errors         u64
	redacted_fields     u64
}

// Tracer is a thread-safe ref-counted handle for creating and exporting spans.
// Single owner per handle; call clone_handle() before sharing across threads and destroy() on each handle.
pub struct Tracer {
mut:
	state &TracerState = unsafe { nil }
}

// Span is a single-owner active span handle. Call end()/end_ctx() and destroy() under -gc none.
pub struct Span {
mut:
	initialized    bool
	state          &TracerState = unsafe { nil }
	name           string
	kind           SpanKind
	trace_ctx      observe.TraceContext
	has_parent     bool
	parent_sid     observe.SpanId
	sampled        bool
	ended          bool
	start_wall     bclock.Timestamp
	start_mono     u64
	status         SpanStatus
	status_desc    string
	attr_views     []observe.AttrView
	events         []SpanEvent
	event_views    []SpanEventView
	dropped_attrs  u32
	dropped_events u32
}

fn has_control_bytes(s string) bool {
	for i := 0; i < s.len; i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

fn map_observe_err(err IError) IError {
	code := errors.code_of(err)
	if code == observe.err_limit_exceeded {
		errors.destroy_error(err)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'trace input exceeds configured limit')
	}
	if code == observe.err_uninitialized || code == observe.err_invalid_clock {
		errors.destroy_error(err)
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized collaborator')
	}
	if code == observe.err_invalid_input || code == observe.err_nan_or_inf {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid trace input')
	}
	return err
}

fn release_tracer_state(st &TracerState) {
	if st == unsafe { nil } {
		return
	}
	mut s := unsafe { &TracerState(st) }
	if stdatomic.sub_u64(&s.ref_count, 1) == 0 {
		if s.scope_name.len > 0 {
			unsafe { s.scope_name.free() }
		}
		s.scope_name = ''
		unsafe { free(s) }
	}
}

// new_tracer constructs a validated Tracer with zero global state.
pub fn new_tracer(cfg TracerConfig) !Tracer {
	if cfg.scope_name.len == 0 || !observe.is_valid_utf8(cfg.scope_name)
		|| has_control_bytes(cfg.scope_name) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid tracer scope_name')
	}
	cfg.sampler.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid tracer sampler config')
	}
	if cfg.max_attrs_per_span <= 0 || cfg.max_events_per_span <= 0
		|| cfg.max_attrs_per_event <= 0 || cfg.max_name_bytes <= 0
		|| cfg.overflow == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid tracer bounds or overflow action')
	}
	if !cfg.redactor.is_valid() || !cfg.clock.is_valid() || !cfg.id_gen.is_valid()
		|| !cfg.sink.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid tracer collaborator ref')
	}
	if cfg.max_name_bytes < cfg.redactor.replacement().len
		|| cfg.max_name_bytes > cfg.redactor.max_input_bytes() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_name_bytes incompatible with redactor bounds')
	}
	st := &TracerState{
		scope_name:          cfg.scope_name.clone()
		sampler:             cfg.sampler
		max_attrs_per_span:  cfg.max_attrs_per_span
		max_events_per_span: cfg.max_events_per_span
		max_attrs_per_event: cfg.max_attrs_per_event
		max_name_bytes:      cfg.max_name_bytes
		overflow:            cfg.overflow
		redactor:            cfg.redactor
		clock:               cfg.clock
		id_gen:              cfg.id_gen
		sink:                cfg.sink
		closed:              0
		ref_count:           1
	}
	return Tracer{
		state: st
	}
}

// clone_handle returns a new owned Tracer handle sharing the same underlying TracerState.
pub fn (t Tracer) clone_handle() !Tracer {
	if t.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized tracer')
	}
	if stdatomic.load_u64(&t.state.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'tracer is closed')
	}
	stdatomic.add_u64(&t.state.ref_count, 1)
	return Tracer{
		state: t.state
	}
}

// is_closed reports whether t is uninitialized or has been closed.
pub fn (t Tracer) is_closed() bool {
	if t.state == unsafe { nil } {
		return true
	}
	return stdatomic.load_u64(&t.state.closed) != 0
}

// close marks t as closed, rejecting subsequent start_*, flush, and clone_handle calls.
pub fn (mut t Tracer) close() {
	if t.state == unsafe { nil } {
		return
	}
	stdatomic.store_u64(&t.state.closed, 1)
}

// destroy releases this handle's reference to TracerState idempotently.
pub fn (mut t Tracer) destroy() {
	if t.state == unsafe { nil } {
		return
	}
	st := t.state
	t.state = unsafe { nil }
	release_tracer_state(st)
}

// flush flushes the underlying SpanSinkRef.
pub fn (t Tracer) flush() ! {
	if t.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized tracer')
	}
	if stdatomic.load_u64(&t.state.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'tracer is closed')
	}
	t.state.sink.flush() or {
		stdatomic.add_u64(&t.state.sink_errors, 1)
		return err
	}
}

// stats returns an atomic snapshot of tracer counters.
pub fn (t Tracer) stats() TracerStats {
	if t.state == unsafe { nil } {
		return TracerStats{}
	}
	return TracerStats{
		started:         stdatomic.load_u64(&t.state.started)
		sampled:         stdatomic.load_u64(&t.state.sampled)
		dropped_sampled: stdatomic.load_u64(&t.state.dropped_sampled)
		ended:           stdatomic.load_u64(&t.state.ended)
		abandoned:       stdatomic.load_u64(&t.state.abandoned)
		sink_errors:     stdatomic.load_u64(&t.state.sink_errors)
		redacted_fields: stdatomic.load_u64(&t.state.redacted_fields)
	}
}

fn start_span_internal(st &TracerState, ctx &bctx.Context, parent ?observe.TraceContext, name string, kind SpanKind) !Span {
	if st == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized tracer')
	}
	if stdatomic.load_u64(&st.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'tracer is closed')
	}
	if ctx != unsafe { nil } {
		if !ctx.is_initialized() {
			return errors.new_literal(err_invalid_context, .invalid_input, 'uninitialized context')
		}
		code := ctx.cause_code()
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'context canceled')
		}
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'context deadline exceeded')
		}
	}
	if kind == .unset {
		return errors.new_literal(err_invalid_kind, .invalid_input, 'span kind must not be unset')
	}
	if name == '' || !observe.is_valid_utf8(name) || has_control_bytes(name) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid span name')
	}
	mut has_parent := false
	mut parent_ctx := observe.TraceContext{}
	if p := parent {
		if !p.is_valid() {
			return errors.new_literal(err_invalid_parent, .invalid_input, 'invalid parent trace context')
		}
		has_parent = true
		parent_ctx = p
	}
	mut s := unsafe { &TracerState(st) }
	san_name, name_redacted := s.redactor.sanitize_text(name, s.max_name_bytes, s.overflow) or {
		return map_observe_err(err)
	}
	if san_name.len == 0 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'truncated name became empty')
	}
	mut ok := false
	defer {
		if !ok && san_name.len > 0 {
			unsafe { san_name.free() }
		}
	}
	trace_id := if has_parent {
		parent_ctx.trace_id()
	} else {
		s.id_gen.next_trace_id() or { return map_observe_err(err) }
	}
	span_id := s.id_gen.next_span_id() or { return map_observe_err(err) }
	decision := should_sample(s.sampler, trace_id, parent)!
	sampled := decision == .record_and_sample
	flags := observe.trace_flags(if sampled { observe.trace_flag_sampled } else { u8(0) })
	trace_ctx := observe.new_trace_context(trace_id, span_id, flags, false) or {
		return map_observe_err(err)
	}
	start_wall := s.clock.now_wall() or { return map_observe_err(err) }
	start_mono := s.clock.now_mono_ns() or { return map_observe_err(err) }

	stdatomic.add_u64(&s.ref_count, 1)
	stdatomic.add_u64(&s.started, 1)
	if sampled {
		stdatomic.add_u64(&s.sampled, 1)
	} else {
		stdatomic.add_u64(&s.dropped_sampled, 1)
	}
	if name_redacted {
		stdatomic.add_u64(&s.redacted_fields, 1)
	}
	mut stored_name := ''
	if sampled {
		stored_name = san_name
		ok = true
	}
	return Span{
		initialized: true
		state:       s
		name:        stored_name
		kind:        kind
		trace_ctx:   trace_ctx
		has_parent:  has_parent
		parent_sid:  if has_parent { parent_ctx.span_id() } else { observe.SpanId{} }
		sampled:     sampled
		start_wall:  start_wall
		start_mono:  start_mono
	}
}

// start_span starts a new root Span.
pub fn (t Tracer) start_span(name string, kind SpanKind) !Span {
	return start_span_internal(t.state, unsafe { nil }, none, name, kind)
}

// start_child_span starts a new child Span linked to parent.
pub fn (t Tracer) start_child_span(parent observe.TraceContext, name string, kind SpanKind) !Span {
	return start_span_internal(t.state, unsafe { nil }, parent, name, kind)
}

// start_span_ctx starts a new Span after checking ctx for initialization and cancellation/deadline.
pub fn (t Tracer) start_span_ctx(ctx &bctx.Context, parent ?observe.TraceContext, name string, kind SpanKind) !Span {
	if ctx == unsafe { nil } {
		return errors.new_literal(err_invalid_context, .invalid_input, 'nil context')
	}
	return start_span_internal(t.state, ctx, parent, name, kind)
}

// context returns the Span's TraceContext.
pub fn (s Span) context() observe.TraceContext {
	if !s.initialized {
		return observe.TraceContext{}
	}
	return s.trace_ctx
}

// parent_span_id returns the parent SpanId if s is a child span, or none for root spans.
pub fn (s Span) parent_span_id() ?observe.SpanId {
	if !s.initialized || !s.has_parent {
		return none
	}
	return s.parent_sid
}

// is_sampled reports whether s is sampled.
pub fn (s Span) is_sampled() bool {
	if !s.initialized {
		return false
	}
	return s.sampled
}

// is_ended reports whether s has ended.
pub fn (s Span) is_ended() bool {
	if !s.initialized {
		return false
	}
	return s.ended
}

// set_attr sanitizes and records attr on s.
pub fn (mut s Span) set_attr(attr observe.AttrView) ! {
	if !s.initialized || s.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span')
	}
	if s.ended {
		return errors.new_literal(err_span_ended, .conflict, 'span already ended')
	}
	if !s.sampled {
		return
	}
	mut san := s.state.redactor.sanitize_attr(attr) or { return map_observe_err(err) }
	defer {
		san.destroy()
	}
	if s.attr_views.len >= s.state.max_attrs_per_span {
		if s.state.overflow == .reject {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'span max_attrs_per_span exceeded')
		}
		s.dropped_attrs++
		if san.is_redacted() {
			stdatomic.add_u64(&s.state.redacted_fields, 1)
		}
		return
	}
	if s.attr_views.cap == 0 {
		s.attr_views = []observe.AttrView{cap: s.state.max_attrs_per_span}
	}
	if san.is_redacted() {
		stdatomic.add_u64(&s.state.redacted_fields, 1)
	}
	s.attr_views << clone_attr_view(san.view())
}

// add_event sanitizes and records an event with optional attributes on s.
pub fn (mut s Span) add_event(name string, attrs []observe.AttrView) ! {
	if !s.initialized || s.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span')
	}
	if s.ended {
		return errors.new_literal(err_span_ended, .conflict, 'span already ended')
	}
	if name == '' || !observe.is_valid_utf8(name) || has_control_bytes(name) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid event name')
	}
	if !s.sampled {
		return
	}
	if attrs.len > s.state.max_attrs_per_event && s.state.overflow == .reject {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'event max_attrs_per_event exceeded')
	}
	san_name, name_redacted := s.state.redactor.sanitize_text(name, s.state.max_name_bytes,
		s.state.overflow) or { return map_observe_err(err) }
	if san_name.len == 0 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'truncated name became empty')
	}
	mut ok := false
	defer {
		if !ok && san_name.len > 0 {
			unsafe { san_name.free() }
		}
	}
	take_n := if attrs.len > s.state.max_attrs_per_event {
		s.state.max_attrs_per_event
	} else {
		attrs.len
	}
	mut ev_attrs := []observe.AttrView{cap: take_n}
	defer {
		if !ok {
			free_owned_attr_views(mut ev_attrs)
		}
	}
	mut local_redacted := if name_redacted { u64(1) } else { u64(0) }
	for i := 0; i < take_n; i++ {
		mut san_a := s.state.redactor.sanitize_attr(attrs[i]) or { return map_observe_err(err) }
		if san_a.is_redacted() {
			local_redacted++
		}
		ev_attrs << clone_attr_view(san_a.view())
		san_a.destroy()
	}
	if s.events.len >= s.state.max_events_per_span {
		if s.state.overflow == .reject {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'span max_events_per_span exceeded')
		}
		s.dropped_events++
		if local_redacted > 0 {
			stdatomic.fetch_add_u64(&s.state.redacted_fields, local_redacted)
		}
		return
	}
	ev_wall := s.state.clock.now_wall() or { return map_observe_err(err) }
	ev_mono := s.state.clock.now_mono_ns() or { return map_observe_err(err) }
	offset_ns := if ev_mono >= s.start_mono { ev_mono - s.start_mono } else { u64(0) }
	if s.events.cap == 0 {
		s.events = []SpanEvent{cap: s.state.max_events_per_span}
	}
	if s.event_views.cap == 0 {
		s.event_views = []SpanEventView{cap: s.state.max_events_per_span}
	}
	ev := SpanEvent{
		name:       san_name
		timestamp:  ev_wall
		offset_ns:  offset_ns
		attr_views: ev_attrs
	}
	s.events << ev
	s.event_views << s.events[s.events.len - 1].view()
	if local_redacted > 0 {
		stdatomic.fetch_add_u64(&s.state.redacted_fields, local_redacted)
	}
	ok = true
}

// set_status sets s's terminal status and sanitized description.
pub fn (mut s Span) set_status(status SpanStatus, description string) ! {
	if !s.initialized || s.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span')
	}
	if s.ended {
		return errors.new_literal(err_span_ended, .conflict, 'span already ended')
	}
	if status == .unset {
		return errors.new_literal(err_invalid_status, .invalid_input, 'span status must not be unset')
	}
	if !observe.is_valid_utf8(description) || has_control_bytes(description) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid status description')
	}
	if !s.sampled {
		s.status = status
		return
	}
	if description == '' {
		if s.status_desc.len > 0 {
			unsafe { s.status_desc.free() }
		}
		s.status_desc = ''
		s.status = status
		return
	}
	san_desc, desc_redacted := s.state.redactor.sanitize_text(description, s.state.max_name_bytes,
		s.state.overflow) or { return map_observe_err(err) }
	if s.status_desc.len > 0 {
		unsafe { s.status_desc.free() }
	}
	s.status_desc = san_desc
	s.status = status
	if desc_redacted {
		stdatomic.add_u64(&s.state.redacted_fields, 1)
	}
}

fn finish_span(mut s Span, ctx_cause int) ! {
	end_wall := s.state.clock.now_wall() or { return map_observe_err(err) }
	end_mono := s.state.clock.now_mono_ns() or { return map_observe_err(err) }
	if ctx_cause != 0 && s.status == .unset {
		s.status = .err
		if s.sampled {
			if s.status_desc.len > 0 {
				unsafe { s.status_desc.free() }
			}
			s.status_desc = if ctx_cause == bctx.err_canceled {
				'canceled'.clone()
			} else {
				'deadline_exceeded'.clone()
			}
		}
	}
	duration_ns := if end_mono >= s.start_mono { end_mono - s.start_mono } else { u64(0) }
	s.ended = true
	stdatomic.add_u64(&s.state.ended, 1)
	if !s.sampled {
		return
	}
	view := SpanView{
		scope_name:         s.state.scope_name
		name:               s.name
		kind:               s.kind
		trace_ctx:          s.trace_ctx
		has_parent:         s.has_parent
		parent_span_id:     s.parent_sid
		start_time:         s.start_wall
		end_time:           end_wall
		duration_ns:        duration_ns
		status:             s.status
		status_description: s.status_desc
		attrs:              s.attr_views
		events:             s.event_views
		dropped_attrs:      s.dropped_attrs
		dropped_events:     s.dropped_events
	}
	s.state.sink.write(view) or {
		stdatomic.add_u64(&s.state.sink_errors, 1)
		return err
	}
}

// end finalizes s and emits it to the configured sink if sampled.
pub fn (mut s Span) end() ! {
	if !s.initialized || s.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span')
	}
	if s.ended {
		return errors.new_literal(err_span_ended, .conflict, 'span already ended')
	}
	return finish_span(mut s, 0)
}

// end_ctx finalizes s, recording cancellation/deadline on an unset status, and emits it if sampled.
pub fn (mut s Span) end_ctx(ctx &bctx.Context) ! {
	if !s.initialized || s.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span')
	}
	if s.ended {
		return errors.new_literal(err_span_ended, .conflict, 'span already ended')
	}
	if ctx == unsafe { nil } || !ctx.is_initialized() {
		return errors.new_literal(err_invalid_context, .invalid_input, 'uninitialized context')
	}
	return finish_span(mut s, ctx.cause_code())
}

// destroy releases s's owned memory and TracerState reference idempotently.
// Destroying an unended Span increments TracerStats.abandoned without emitting.
pub fn (mut s Span) destroy() {
	if !s.initialized {
		return
	}
	if !s.ended && s.state != unsafe { nil } {
		s.ended = true
		stdatomic.add_u64(&s.state.abandoned, 1)
	}
	if s.name.len > 0 {
		unsafe { s.name.free() }
	}
	if s.status_desc.len > 0 {
		unsafe { s.status_desc.free() }
	}
	s.name = ''
	s.status_desc = ''
	free_owned_attr_views(mut s.attr_views)
	for i := 0; i < s.events.len; i++ {
		s.events[i].destroy()
	}
	if s.events.cap > 0 {
		unsafe { s.events.free() }
	}
	s.events = []SpanEvent{}
	if s.event_views.cap > 0 {
		unsafe { s.event_views.free() }
	}
	s.event_views = []SpanEventView{}
	st := s.state
	s.state = unsafe { nil }
	s.initialized = false
	s.kind = .unset
	s.trace_ctx = observe.TraceContext{}
	s.has_parent = false
	s.parent_sid = observe.SpanId{}
	s.sampled = false
	s.ended = false
	s.start_wall = bclock.Timestamp{}
	s.start_mono = 0
	s.status = .unset
	s.dropped_attrs = 0
	s.dropped_events = 0
	release_tracer_state(st)
}
