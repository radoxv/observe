module traces

import base.clock as bclock
import base.errors
import math
import observe
import sync
import time

struct LawSink {
mut:
	mtx         &sync.Mutex = unsafe { nil }
	spans       []SpanData
	write_calls int
	secret_leak bool
}

fn new_law_sink() LawSink {
	return LawSink{
		mtx:   sync.new_mutex()
		spans: []SpanData{cap: 64}
	}
}

fn (mut s LawSink) destroy() {
	for i := 0; i < s.spans.len; i++ {
		s.spans[i].destroy()
	}
	if s.spans.cap > 0 {
		unsafe { s.spans.free() }
	}
	s.spans = []SpanData{}
	if s.mtx != unsafe { nil } {
		s.mtx.destroy()
		unsafe { free(s.mtx) }
		s.mtx = unsafe { nil }
	}
}

fn contains_bytes(haystack string, needle string) bool {
	if needle == '' || needle.len > haystack.len {
		return false
	}
	limit := haystack.len - needle.len
	for i := 0; i <= limit; i++ {
		mut eq := true
		for j := 0; j < needle.len; j++ {
			if haystack[i + j] != needle[j] {
				eq = false
				break
			}
		}
		if eq {
			return true
		}
	}
	return false
}

fn law_write_cb(data voidptr, v SpanView) ! {
	mut s := unsafe { &LawSink(data) }
	s.mtx.lock()
	s.write_calls++
	if contains_bytes(v.name, 'RAW_SECRET') || contains_bytes(v.status_description, 'RAW_SECRET') {
		s.secret_leak = true
	}
	for a in v.attrs {
		if contains_bytes(a.str_val, 'RAW_SECRET') {
			s.secret_leak = true
		}
	}
	for ev in v.events {
		if contains_bytes(ev.name, 'RAW_SECRET') {
			s.secret_leak = true
		}
		for ea in ev.attrs {
			if contains_bytes(ea.str_val, 'RAW_SECRET') {
				s.secret_leak = true
			}
		}
	}
	if s.spans.len < s.spans.cap {
		s.spans << span_from_view(v)
	}
	s.mtx.unlock()
}

struct LawEnv {
mut:
	mc   bclock.ManualClock
	red  observe.Redactor
	gen  observe.IdGenerator
	sink LawSink
}

fn new_law_env(wall bclock.Timestamp, mono u64, seed u64) !&LawEnv {
	mut mc := bclock.new_manual_clock(wall, mono)!
	mut red := make_law_redactor()!
	mut gen := observe.new_id_generator(seed)!
	mut sink := new_law_sink()
	return &LawEnv{
		mc:   mc
		red:  red
		gen:  gen
		sink: sink
	}
}

fn (mut e LawEnv) destroy() {
	e.sink.destroy()
	e.gen.destroy()
	e.red.destroy()
	e.mc.destroy()
	unsafe { free(e) }
}

fn make_law_redactor() !observe.Redactor {
	mut keys := ['secret', 'token']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut subs := ['RAW_SECRET']
	defer {
		unsafe { (&array(&subs)).free() }
	}
	return observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            128
		max_input_bytes:            512
		value_overflow:             .truncate
	})
}

fn test_law_deterministic_sampling_rate() {
	seed := u64(0x517cc1b727220a95)
	mut gen := observe.new_id_generator(seed)!
	defer {
		gen.destroy()
	}

	n := 2000
	cfg_25 := SamplerConfig{
		kind:  .trace_id_ratio
		ratio: 0.25
	}
	cfg_75 := SamplerConfig{
		kind:  .trace_id_ratio
		ratio: 0.75
	}
	cfg_on := SamplerConfig{
		kind: .always_on
	}
	cfg_off := SamplerConfig{
		kind: .always_off
	}

	mut count_25 := 0
	mut count_75 := 0
	for _ in 0 .. n {
		tid := gen.next_trace_id()!
		assert should_sample(cfg_on, tid, none)! == .record_and_sample
		assert should_sample(cfg_off, tid, none)! == .drop

		d25_a := should_sample(cfg_25, tid, none)!
		d25_b := should_sample(cfg_25, tid, none)!
		assert d25_a == d25_b
		if d25_a == .record_and_sample {
			count_25++
		}

		d75_a := should_sample(cfg_75, tid, none)!
		d75_b := should_sample(cfg_75, tid, none)!
		assert d75_a == d75_b
		if d75_a == .record_and_sample {
			count_75++
		}
	}

	rate_25 := f64(count_25) / f64(n)
	rate_75 := f64(count_75) / f64(n)
	assert math.abs(rate_25 - 0.25) < 0.04
	assert math.abs(rate_75 - 0.75) < 0.04
}

fn (mut s LawSink) ref() !SpanSinkRef {
	return new_span_sink_ref(law_write_cb, unsafe { nil }, voidptr(&s))
}

fn test_law_parent_child_tree_and_traceparent_roundtrip() {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut env := new_law_env(wall, 1000, 12345)!
	defer {
		env.destroy()
	}

	mut tr := new_tracer(TracerConfig{
		scope_name:          'tree-svc'
		sampler:             SamplerConfig{
			kind:      .parent_based
			root_kind: .always_on
		}
		max_attrs_per_span:  4
		max_events_per_span: 4
		max_attrs_per_event: 4
		max_name_bytes:      64
		overflow:            .reject
		redactor:            env.red.ref()!
		clock:               observe.manual_clock_ref(env.mc)!
		id_gen:              env.gen.ref()!
		sink:                env.sink.ref()!
	})!
	defer {
		tr.destroy()
	}

	mut root := tr.start_span('root', .server)!
	defer {
		root.destroy()
	}
	assert root.parent_span_id() == none

	mut child := tr.start_child_span(root.context(), 'child', .internal)!
	defer {
		child.destroy()
	}
	assert child.context().trace_id().equals(root.context().trace_id())
	assert !child.context().span_id().equals(root.context().span_id())
	if pid := child.parent_span_id() {
		assert pid.equals(root.context().span_id())
	} else {
		assert false
	}

	// Simulate cross-process W3C traceparent propagation
	tp := observe.format_traceparent(child.context())!
	defer {
		unsafe { tp.free() }
	}
	remote_ctx := observe.parse_traceparent(tp)!
	assert remote_ctx.wire_equals(child.context())
	assert remote_ctx.remote()

	mut grandchild := tr.start_child_span(remote_ctx, 'grandchild', .client)!
	defer {
		grandchild.destroy()
	}
	assert grandchild.context().trace_id().equals(root.context().trace_id())
	assert !grandchild.context().span_id().equals(child.context().span_id())
	if gpid := grandchild.parent_span_id() {
		assert gpid.equals(child.context().span_id())
	} else {
		assert false
	}

	grandchild.end()!
	child.end()!
	root.end()!
	assert env.sink.write_calls == 3
}

fn test_law_monotonic_duration_immune_to_wall_clock_jumps() {
	wall_start := bclock.new_timestamp(1_700_000_500, 0, 0, .utc_z, 0, .manual)!
	mut env := new_law_env(wall_start, 10_000, 54321)!
	defer {
		env.destroy()
	}

	red_ref := env.red.ref()!
	clk := observe.manual_clock_ref(env.mc)!
	gen_ref := env.gen.ref()!
	sink_ref := env.sink.ref()!
	mut tr := new_tracer(TracerConfig{
		scope_name:          'clock-svc'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  4
		max_events_per_span: 4
		max_attrs_per_event: 4
		max_name_bytes:      64
		overflow:            .reject
		redactor:            red_ref
		clock:               clk
		id_gen:              gen_ref
		sink:                sink_ref
	})!
	defer {
		tr.destroy()
	}

	mut sp := tr.start_span('ntp_jump_op', .internal)!
	defer {
		sp.destroy()
	}

	// Jump civil wall time backwards by 300 seconds while advancing monotonic time by 42_000_000 ns
	wall_jumped_back := bclock.new_timestamp(1_700_000_200, 0, 0, .utc_z, 0, .manual)!
	env.mc.set_wall(wall_jumped_back)!
	env.mc.advance(time.Duration(42_000_000))!
	sp.end()!

	assert env.sink.spans.len == 1
	assert env.sink.spans[0].view().duration_ns == 42_000_000
}

fn test_law_single_emission_and_redaction_non_leakage() {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut env := new_law_env(wall, 1000, 98765)!
	defer {
		env.destroy()
	}

	mut tr := new_tracer(TracerConfig{
		scope_name:          'redact-svc'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  8
		max_events_per_span: 4
		max_attrs_per_event: 4
		max_name_bytes:      64
		overflow:            .reject
		redactor:            env.red.ref()!
		clock:               observe.manual_clock_ref(env.mc)!
		id_gen:              env.gen.ref()!
		sink:                env.sink.ref()!
	})!
	defer {
		tr.destroy()
	}

	mut sp := tr.start_span('op RAW_SECRET', .server)!
	defer {
		sp.destroy()
	}
	sp.set_attr(observe.attr_str('api_token', 'RAW_SECRET'))!
	mut ev_attrs := [observe.attr_str('note', 'contains RAW_SECRET')]
	defer {
		unsafe { ev_attrs.free() }
	}
	sp.add_event('ev RAW_SECRET', ev_attrs)!
	sp.set_status(.err, 'err RAW_SECRET')!
	sp.end()!

	if _ := sp.end() {
		assert false
	} else {
		assert errors.code_of(err) == err_span_ended
		errors.destroy_error(err)
	}

	mut abandoned := tr.start_span('never_ended', .internal)!
	abandoned.destroy()

	assert !env.sink.secret_leak
	assert env.sink.write_calls == 1
	assert tr.stats().ended == 1
	assert tr.stats().abandoned == 1
}
