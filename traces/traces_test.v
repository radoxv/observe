module traces

import base.clock as bclock
import base.context as bctx
import base.errors
import math
import observe
import sync
import time

struct CaptureSink {
mut:
	mtx         &sync.Mutex = unsafe { nil }
	spans       []SpanData
	fail_write  bool
	fail_flush  bool
	write_calls int
	flush_calls int
}

fn new_capture_sink() CaptureSink {
	return CaptureSink{
		mtx:   sync.new_mutex()
		spans: []SpanData{cap: 32}
	}
}

fn (mut s CaptureSink) destroy() {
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

fn capture_write_cb(data voidptr, v SpanView) ! {
	mut s := unsafe { &CaptureSink(data) }
	s.mtx.lock()
	s.write_calls++
	if s.fail_write {
		s.mtx.unlock()
		return errors.new_literal(40999, .internal, 'simulated sink write failure')
	}
	if s.spans.len < s.spans.cap {
		s.spans << span_from_view(v)
	}
	s.mtx.unlock()
}

fn capture_flush_cb(data voidptr) ! {
	mut s := unsafe { &CaptureSink(data) }
	s.mtx.lock()
	s.flush_calls++
	if s.fail_flush {
		s.mtx.unlock()
		return errors.new_literal(40998, .internal, 'simulated sink flush failure')
	}
	s.mtx.unlock()
}

fn (mut s CaptureSink) ref() !SpanSinkRef {
	return new_span_sink_ref(capture_write_cb, capture_flush_cb, voidptr(&s))
}

struct TestEnv {
mut:
	mc  bclock.ManualClock
	red observe.Redactor
	gen observe.IdGenerator
	cap CaptureSink
}

fn new_test_env(wall bclock.Timestamp, mono u64, seed u64) !&TestEnv {
	mc := bclock.new_manual_clock(wall, mono)!
	red := make_test_redactor()!
	gen := observe.new_id_generator(seed)!
	cap := new_capture_sink()
	return &TestEnv{
		mc:  mc
		red: red
		gen: gen
		cap: cap
	}
}

fn (mut e TestEnv) destroy() {
	e.cap.destroy()
	e.gen.destroy()
	e.red.destroy()
	e.mc.destroy()
	unsafe { free(e) }
}

struct ToggleClock {
mut:
	wall      bclock.Timestamp
	mono      u64
	fail_wall bool
	fail_mono bool
}

fn toggle_wall_cb(data voidptr) !bclock.Timestamp {
	c := unsafe { &ToggleClock(data) }
	if c.fail_wall {
		return errors.new_literal(40997, .internal, 'simulated wall clock failure')
	}
	return c.wall
}

fn toggle_mono_cb(data voidptr) u64 {
	c := unsafe { &ToggleClock(data) }
	return c.mono
}

fn make_test_redactor() !observe.Redactor {
	mut keys := ['secret', 'token', 'password']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut subs := ['s3cr3t_val']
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

fn test_enum_names() {
	assert span_kind_name(.unset) == 'unset'
	assert span_kind_name(.internal) == 'internal'
	assert span_kind_name(.server) == 'server'
	assert span_kind_name(.client) == 'client'
	assert span_kind_name(.producer) == 'producer'
	assert span_kind_name(.consumer) == 'consumer'
	assert span_status_name(.unset) == 'unset'
	assert span_status_name(.ok) == 'ok'
	assert span_status_name(.err) == 'error'
}

fn test_sampler_config_validation_and_golden_vectors() {
	if _ := (SamplerConfig{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (SamplerConfig{
		kind:      .always_on
		root_kind: .always_off
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (SamplerConfig{
		kind:  .always_on
		ratio: 0.5
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (SamplerConfig{
		kind:      .parent_based
		root_kind: .unset
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (SamplerConfig{
		kind:      .parent_based
		root_kind: .parent_based
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut bad_ratios := [math.nan(), math.inf(1), math.inf(-1), -0.1, 1.5]
	defer {
		unsafe { bad_ratios.free() }
	}
	for bad_ratio in bad_ratios {
		if _ := (SamplerConfig{
			kind:  .trace_id_ratio
			ratio: bad_ratio
		}).validate()
		{
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_config
			errors.destroy_error(err)
		}
	}

	// Negative zero is treated identically to 0.0.
	neg_zero_cfg := SamplerConfig{
		kind:  .trace_id_ratio
		ratio: -0.0
	}
	neg_zero_cfg.validate()!

	golden_tid := observe.parse_trace_id('4bf92f3577b34da6a3ce929d0e0e4736')!
	assert should_sample(neg_zero_cfg, golden_tid, none)! == .drop
	assert should_sample(SamplerConfig{
		kind:  .trace_id_ratio
		ratio: 0.0
	}, golden_tid, none)! == .drop
	assert should_sample(SamplerConfig{
		kind:  .trace_id_ratio
		ratio: 1.0
	}, golden_tid, none)! == .record_and_sample
	assert should_sample(SamplerConfig{
		kind:  .trace_id_ratio
		ratio: 0.5
	}, golden_tid, none)! == .record_and_sample

	// Rev B5: all 6 independently computed trace_id_ratio golden vectors across [0.1, 0.25, 0.5, 0.75, 0.9]
	mut ratio_list := [0.1, 0.25, 0.5, 0.75, 0.9]
	defer {
		unsafe { ratio_list.free() }
	}
	mut vec_ids := [
		'0af7651916cd43dd8448eb211c80319c',
		'00000000000000000000000000000001',
		'80000000000000000000000000000000',
		'00000000000000010000000000000000',
		'deadbeefcafebabe0102030405060708',
		'4bf92f3577b34da6a3ce929d0e0e4736',
	]
	defer {
		unsafe { (&array(&vec_ids)).free() }
	}
	mut vec_expected := [
		[SamplingDecision.drop, .drop, .drop, .record_and_sample, .record_and_sample],
		[SamplingDecision.drop, .drop, .record_and_sample, .record_and_sample, .record_and_sample],
		[SamplingDecision.drop, .drop, .record_and_sample, .record_and_sample, .record_and_sample],
		[SamplingDecision.record_and_sample, .record_and_sample, .record_and_sample,
			.record_and_sample, .record_and_sample],
		[SamplingDecision.drop, .record_and_sample, .record_and_sample, .record_and_sample,
			.record_and_sample],
		[SamplingDecision.record_and_sample, .record_and_sample, .record_and_sample,
			.record_and_sample, .record_and_sample],
	]
	defer {
		for mut row in vec_expected {
			unsafe { row.free() }
		}
		unsafe { (&array(&vec_expected)).free() }
	}
	for vi := 0; vi < vec_ids.len; vi++ {
		v_tid := observe.parse_trace_id(vec_ids[vi])!
		for ri := 0; ri < ratio_list.len; ri++ {
			got_dec := should_sample(SamplerConfig{
				kind:  .trace_id_ratio
				ratio: ratio_list[ri]
			}, v_tid, none)!
			assert got_dec == vec_expected[vi][ri]
		}
	}

	// Invalid TraceId -> err_invalid_input (40312)
	if _ := should_sample(SamplerConfig{ kind: .always_on }, observe.TraceId{}, none) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	// Some(invalid_parent) -> err_invalid_parent (40306), distinct from none
	if _ := should_sample(SamplerConfig{
		kind:      .parent_based
		root_kind: .always_on
	}, golden_tid, observe.TraceContext{})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_parent
		errors.destroy_error(err)
	}

	sid := observe.parse_span_id('00f067aa0ba902b7')!
	unsampled_parent := observe.new_trace_context(golden_tid, sid, observe.trace_flags(0),
		true)!
	sampled_parent := observe.new_trace_context(golden_tid, sid, observe.trace_flags(observe.trace_flag_sampled),
		true)!
	pb_cfg := SamplerConfig{
		kind:      .parent_based
		root_kind: .always_off
	}
	assert should_sample(pb_cfg, golden_tid, none)! == .drop
	assert should_sample(pb_cfg, golden_tid, sampled_parent)! == .record_and_sample
	assert should_sample(pb_cfg, golden_tid, unsampled_parent)! == .drop
}

fn test_span_sink_ref_validation_and_zero_value() {
	if _ := new_span_sink_ref(unsafe { nil }, unsafe { nil }, unsafe { nil }) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_sink
		errors.destroy_error(err)
	}

	zero := SpanSinkRef{}
	assert !zero.is_valid()
	if _ := zero.write(SpanView{}) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero.flush() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut cap := new_capture_sink()
	defer {
		cap.destroy()
	}
	no_flush := new_span_sink_ref(capture_write_cb, unsafe { nil }, voidptr(&cap))!
	assert no_flush.is_valid()
	no_flush.flush()!
}

fn test_tracer_config_and_zero_value_guards() {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut env := new_test_env(wall, 1000, 77)!
	defer {
		env.destroy()
	}
	clk := observe.manual_clock_ref(env.mc)!
	red_ref := env.red.ref()!
	gen_ref := env.gen.ref()!
	sink_ref := env.cap.ref()!

	// Zero-value Tracer guards
	mut zero_tr := Tracer{}
	assert zero_tr.is_closed()
	if _ := zero_tr.clone_handle() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero_tr.start_span('op', .internal) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero_tr.flush() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	zero_tr.close()
	zero_tr.destroy()

	// Invalid scope_name & bounds
	if _ := new_tracer(TracerConfig{
		scope_name:          ''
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
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_tracer(TracerConfig{
		scope_name:          'svc'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  4
		max_events_per_span: 4
		max_attrs_per_event: 4
		max_name_bytes:      4 // smaller than '[REDACTED]'.len (10)
		overflow:            .reject
		redactor:            red_ref
		clock:               clk
		id_gen:              gen_ref
		sink:                sink_ref
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_span_survival_across_tracer_close_and_destroy() {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut env := new_test_env(wall, 1000, 99)!
	defer {
		env.destroy()
	}

	mut tr := new_tracer(TracerConfig{
		scope_name:          'svc'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  8
		max_events_per_span: 4
		max_attrs_per_event: 4
		max_name_bytes:      64
		overflow:            .reject
		redactor:            env.red.ref()!
		clock:               observe.manual_clock_ref(env.mc)!
		id_gen:              env.gen.ref()!
		sink:                env.cap.ref()!
	})!

	mut sp := tr.start_span('survive_op', .server)!
	defer {
		sp.destroy()
	}

	tr.close()
	assert tr.is_closed()
	if _ := tr.start_span('after_close', .internal) {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	if _ := tr.flush() {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	if _ := tr.clone_handle() {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	// Destroy tracer handle while sp is still active!
	tr.destroy()

	env.mc.advance(time.Duration(5_000_000))!
	sp.set_attr(observe.attr_int('code', 200))!
	mut ev_attrs := []observe.AttrView{}
	sp.add_event('handled', ev_attrs)!
	sp.set_status(.ok, 'done')!
	sp.end()!

	assert env.cap.spans.len == 1
	assert env.cap.spans[0].view().duration_ns == 5_000_000
	assert env.cap.spans[0].view().status == .ok
}

fn test_unsampled_span_behavior_and_post_end_errors() {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut env := new_test_env(wall, 1000, 101)!
	defer {
		env.destroy()
	}

	mut tr := new_tracer(TracerConfig{
		scope_name:          'svc'
		sampler:             SamplerConfig{ kind: .always_off }
		max_attrs_per_span:  2
		max_events_per_span: 2
		max_attrs_per_event: 2
		max_name_bytes:      64
		overflow:            .reject
		redactor:            env.red.ref()!
		clock:               observe.manual_clock_ref(env.mc)!
		id_gen:              env.gen.ref()!
		sink:                env.cap.ref()!
	})!
	defer {
		tr.destroy()
	}

	mut sp := tr.start_span('dropped_op', .client)!
	defer {
		sp.destroy()
	}
	assert !sp.is_sampled()
	assert sp.context().is_valid()
	assert !sp.context().is_sampled()
	assert sp.context().flags().raw() == 0
	assert !sp.is_ended()

	sp.set_attr(observe.attr_str('k', 'v'))!
	mut ev_attrs := []observe.AttrView{}
	sp.add_event('ev', ev_attrs)!
	sp.set_status(.ok, 'ok')!
	sp.end()!
	assert sp.is_ended()
	assert env.cap.write_calls == 0

	if _ := sp.end() {
		assert false
	} else {
		assert errors.code_of(err) == err_span_ended
		errors.destroy_error(err)
	}
	if _ := sp.set_attr(observe.attr_str('k2', 'v2')) {
		assert false
	} else {
		assert errors.code_of(err) == err_span_ended
		errors.destroy_error(err)
	}
	if _ := sp.add_event('ev2', ev_attrs) {
		assert false
	} else {
		assert errors.code_of(err) == err_span_ended
		errors.destroy_error(err)
	}
	if _ := sp.set_status(.err, 'fail') {
		assert false
	} else {
		assert errors.code_of(err) == err_span_ended
		errors.destroy_error(err)
	}

	st := tr.stats()
	assert st.started == 1
	assert st.sampled == 0
	assert st.dropped_sampled == 1
	assert st.ended == 1
}

fn test_sink_failure_terminal_end_and_pre_dispatch_clock_failure() {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut env := new_test_env(wall, 1000, 202)!
	defer {
		env.destroy()
	}
	mut tclk := &ToggleClock{
		wall: wall
		mono: 1000
	}
	defer {
		unsafe { free(tclk) }
	}
	mono := bctx.new_monotonic_source(toggle_mono_cb, voidptr(tclk), 1)!
	clk := observe.custom_clock_ref(toggle_wall_cb, voidptr(tclk), mono)!

	mut tr := new_tracer(TracerConfig{
		scope_name:          'svc'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  4
		max_events_per_span: 4
		max_attrs_per_event: 4
		max_name_bytes:      64
		overflow:            .reject
		redactor:            env.red.ref()!
		clock:               clk
		id_gen:              env.gen.ref()!
		sink:                env.cap.ref()!
	})!
	defer {
		tr.destroy()
	}

	// Pre-dispatch clock failure leaves span open and emits 0 writes.
	mut sp1 := tr.start_span('clock_fail_op', .internal)!
	defer {
		sp1.destroy()
	}
	tclk.fail_wall = true
	if _ := sp1.end() {
		assert false
	} else {
		assert errors.code_of(err) == 40997
		errors.destroy_error(err)
	}
	assert !sp1.is_ended()
	assert env.cap.write_calls == 0

	tclk.fail_wall = false
	tclk.mono = 2500
	sp1.end()!
	assert sp1.is_ended()
	assert env.cap.write_calls == 1

	// Sink write failure on end() marks span terminal; second end() returns err_span_ended with 0 duplicates.
	mut sp2 := tr.start_span('sink_fail_op', .internal)!
	defer {
		sp2.destroy()
	}
	env.cap.fail_write = true
	if _ := sp2.end() {
		assert false
	} else {
		assert errors.code_of(err) == 40999
		errors.destroy_error(err)
	}
	assert sp2.is_ended()
	assert env.cap.write_calls == 2
	if _ := sp2.end() {
		assert false
	} else {
		assert errors.code_of(err) == err_span_ended
		errors.destroy_error(err)
	}
	assert env.cap.write_calls == 2

	st := tr.stats()
	assert st.ended == 2
	assert st.sink_errors == 1
}

fn test_context_integration_start_and_end_ctx() {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut env := new_test_env(wall, 1000, 303)!
	defer {
		env.destroy()
	}
	clk := observe.manual_clock_ref(env.mc)!

	mut tr := new_tracer(TracerConfig{
		scope_name:          'svc'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  4
		max_events_per_span: 4
		max_attrs_per_event: 4
		max_name_bytes:      64
		overflow:            .reject
		redactor:            env.red.ref()!
		clock:               clk
		id_gen:              env.gen.ref()!
		sink:                env.cap.ref()!
	})!
	defer {
		tr.destroy()
	}

	// Zero-value Context{} rejected on start_span_ctx
	zero_ctx := &bctx.Context{}
	defer {
		unsafe { free(zero_ctx) }
	}
	if _ := tr.start_span_ctx(zero_ctx, none, 'op', .internal) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_context
		errors.destroy_error(err)
	}

	// Canceled context rejected on start_span_ctx
	mut root_box := &bctx.Context{}
	unsafe {
		*root_box = bctx.background_with_clock(clk.mono_source())!
	}
	defer {
		unsafe { free(root_box) }
	}
	opts := bctx.ContextOptions{
		max_callbacks: 2
		max_children:  2
	}
	c_ctx_val, mut c_cancel := bctx.with_cancel(mut *root_box, opts)!
	mut c_ctx := &bctx.Context{}
	unsafe {
		*c_ctx = c_ctx_val
	}
	defer {
		c_cancel.close()
		c_ctx.destroy()
		unsafe { free(c_ctx) }
	}
	c_cancel.cancel()
	if _ := tr.start_span_ctx(c_ctx, none, 'op', .internal) {
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}

	// Expired deadline context rejected on start_span_ctx
	d_ctx_val, mut d_cancel := bctx.with_timeout(mut *root_box, time.Duration(100), opts)!
	mut d_ctx := &bctx.Context{}
	unsafe {
		*d_ctx = d_ctx_val
	}
	defer {
		d_cancel.close()
		d_ctx.destroy()
		unsafe { free(d_ctx) }
	}
	env.mc.advance(time.Duration(200))!
	if _ := tr.start_span_ctx(d_ctx, none, 'op', .internal) {
		assert false
	} else {
		assert errors.code_of(err) == err_deadline_exceeded
		errors.destroy_error(err)
	}

	// Invalid parent rejected on start_span_ctx
	if _ := tr.start_span_ctx(root_box, observe.TraceContext{}, 'op', .internal) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_parent
		errors.destroy_error(err)
	}

	// end_ctx with invalid context leaves span open; then canceled context sets .err + 'canceled'
	live_ctx_val, mut live_cancel := bctx.with_cancel(mut *root_box, opts)!
	mut live_ctx := &bctx.Context{}
	unsafe {
		*live_ctx = live_ctx_val
	}
	defer {
		live_cancel.close()
		live_ctx.destroy()
		unsafe { free(live_ctx) }
	}
	mut sp1 := tr.start_span_ctx(live_ctx, none, 'op1', .internal)!
	defer {
		sp1.destroy()
	}
	if _ := sp1.end_ctx(zero_ctx) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_context
		errors.destroy_error(err)
	}
	assert !sp1.is_ended()
	live_cancel.cancel()
	sp1.end_ctx(live_ctx)!
	assert env.cap.spans[0].view().status == .err
	assert env.cap.spans[0].view().status_description == 'canceled'

	// end_ctx with deadline exceeded sets .err + 'deadline_exceeded'
	dl_ctx_val, mut dl_cancel := bctx.with_timeout(mut *root_box, time.Duration(500), opts)!
	mut dl_ctx := &bctx.Context{}
	unsafe {
		*dl_ctx = dl_ctx_val
	}
	defer {
		dl_cancel.close()
		dl_ctx.destroy()
		unsafe { free(dl_ctx) }
	}
	mut sp2 := tr.start_span_ctx(dl_ctx, none, 'op2', .internal)!
	defer {
		sp2.destroy()
	}
	env.mc.advance(time.Duration(1000))!
	sp2.end_ctx(dl_ctx)!
	assert env.cap.spans[1].view().status == .err
	assert env.cap.spans[1].view().status_description == 'deadline_exceeded'

	// end_ctx preserves existing .ok status even if context is canceled
	mut sp3 := tr.start_span('op3', .internal)!
	defer {
		sp3.destroy()
	}
	sp3.set_status(.ok, 'explicit ok')!
	sp3.end_ctx(live_ctx)!
	assert env.cap.spans[2].view().status == .ok
	assert env.cap.spans[2].view().status_description == 'explicit ok'
}

fn test_full_redaction_and_span_data_clone_destroy() {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut env := new_test_env(wall, 1000, 404)!
	defer {
		env.destroy()
	}

	mut tr := new_tracer(TracerConfig{
		scope_name:          'svc'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  2
		max_events_per_span: 2
		max_attrs_per_event: 2
		max_name_bytes:      64
		overflow:            .truncate
		redactor:            env.red.ref()!
		clock:               observe.manual_clock_ref(env.mc)!
		id_gen:              env.gen.ref()!
		sink:                env.cap.ref()!
	})!
	defer {
		tr.destroy()
	}

	mut sp := tr.start_span('call s3cr3t_val', .client)!
	defer {
		sp.destroy()
	}
	sp.set_attr(observe.attr_str('api_token', 'raw_tok'))!
	sp.set_attr(observe.attr_str('safe', 'ok'))!
	sp.set_attr(observe.attr_str('dropped_k', 'dropped_v'))!

	mut ev_attrs := [observe.attr_str('password', 'hunter2'), observe.attr_int('n', 1)]
	defer {
		unsafe { ev_attrs.free() }
	}
	sp.add_event('ev s3cr3t_val', ev_attrs)!
	sp.set_status(.err, 'failed token=raw_tok')!
	sp.end()!

	assert env.cap.spans.len == 1
	v := env.cap.spans[0].view()
	assert v.name == '[REDACTED]'
	assert v.attrs.len == 2
	assert v.attrs[0].kind == .redacted
	assert v.attrs[0].str_val == '[REDACTED]'
	assert v.attrs[1].str_val == 'ok'
	assert v.dropped_attrs == 1
	assert v.events.len == 1
	assert v.events[0].name == '[REDACTED]'
	assert v.events[0].attrs[0].kind == .redacted
	assert v.events[0].attrs[0].str_val == '[REDACTED]'
	assert v.status_description == '[REDACTED]'
	assert tr.stats().redacted_fields == 5

	// Clone survives original destroy()
	mut cloned := &SpanData{}
	unsafe {
		*cloned = env.cap.spans[0].clone()
	}
	env.cap.spans[0].destroy()
	env.cap.spans[0].destroy() // idempotent
	cv := cloned.view()
	assert cv.name == '[REDACTED]'
	assert cv.attrs[1].str_val == 'ok'
	assert cv.events[0].attrs[1].int_val == 1
	cloned.destroy()
	cloned.destroy() // idempotent
	unsafe { free(cloned) }
}

fn test_abandoned_span_destroy_increments_abandoned() {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut env := new_test_env(wall, 1000, 505)!
	defer {
		env.destroy()
	}

	mut tr := new_tracer(TracerConfig{
		scope_name:          'svc'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  2
		max_events_per_span: 2
		max_attrs_per_event: 2
		max_name_bytes:      64
		overflow:            .reject
		redactor:            env.red.ref()!
		clock:               observe.manual_clock_ref(env.mc)!
		id_gen:              env.gen.ref()!
		sink:                env.cap.ref()!
	})!
	defer {
		tr.destroy()
	}

	mut sp := tr.start_span('abandoned_op', .internal)!
	sp.destroy()
	sp.destroy() // idempotent
	assert env.cap.write_calls == 0
	assert tr.stats().abandoned == 1
	assert tr.stats().ended == 0
}

fn tracer_worker(tr Tracer, count int) {
	mut h := &Tracer{}
	unsafe {
		*h = tr
	}
	defer {
		h.destroy()
		unsafe { free(h) }
	}
	mut sp := &Span{}
	defer {
		unsafe { free(sp) }
	}
	for i := 0; i < count; i++ {
		sp_val := h.start_span('worker_op', .internal) or {
			msg := err.msg()
			errors.destroy_error(err)
			panic('start_span failed: ${msg}')
		}
		unsafe {
			*sp = sp_val
		}
		sp.set_attr(observe.attr_int('idx', i)) or {
			errors.destroy_error(err)
			panic('set_attr failed')
		}
		sp.end() or {
			errors.destroy_error(err)
			panic('end failed')
		}
		sp.destroy()
	}
}

fn test_concurrent_clone_handle_stress() {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut env := new_test_env(wall, 1000, 606)!
	defer {
		env.destroy()
	}

	mut tr := new_tracer(TracerConfig{
		scope_name:          'svc'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  4
		max_events_per_span: 2
		max_attrs_per_event: 2
		max_name_bytes:      64
		overflow:            .reject
		redactor:            env.red.ref()!
		clock:               observe.manual_clock_ref(env.mc)!
		id_gen:              env.gen.ref()!
		sink:                env.cap.ref()!
	})!
	defer {
		tr.destroy()
	}

	n_threads := 4
	per_thread := 25
	mut threads := []thread{cap: n_threads}
	defer {
		unsafe { threads.free() }
	}
	for i := 0; i < n_threads; i++ {
		h := tr.clone_handle()!
		threads << spawn tracer_worker(h, per_thread)
	}
	for i := 0; i < n_threads; i++ {
		threads[i].wait()
	}
	assert env.cap.write_calls == n_threads * per_thread
	assert tr.stats().started == u64(n_threads * per_thread)
	assert tr.stats().ended == u64(n_threads * per_thread)
}

fn test_limits_empty_truncation_event_offset_and_flags() {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut env := new_test_env(wall, 1000, 707)!
	defer {
		env.destroy()
	}

	// Rev B6 (.reject with caps of 1)
	mut tr_rej := new_tracer(TracerConfig{
		scope_name:          'rej'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  1
		max_events_per_span: 1
		max_attrs_per_event: 1
		max_name_bytes:      12
		overflow:            .reject
		redactor:            env.red.ref()!
		clock:               observe.manual_clock_ref(env.mc)!
		id_gen:              env.gen.ref()!
		sink:                env.cap.ref()!
	})!
	defer {
		tr_rej.destroy()
	}

	if _ := tr_rej.start_span('bad_kind', .unset) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_kind
		errors.destroy_error(err)
	}
	if _ := tr_rej.start_span('name_over_twelve_bytes', .internal) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	mut sp := tr_rej.start_span('ok', .internal)!
	defer {
		sp.destroy()
	}
	if _ := sp.set_status(.unset, '') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_status
		errors.destroy_error(err)
	}
	sp.set_attr(observe.attr_int('a', 1))!
	if _ := sp.set_attr(observe.attr_int('b', 2)) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	empty_ev := []observe.AttrView{}
	sp.add_event('e1', empty_ev)!
	if _ := sp.add_event('e2', empty_ev) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	sp.end()!

	mut sp2 := tr_rej.start_span('ok2', .internal)!
	defer {
		sp2.destroy()
	}
	mut two_ev_attrs := [observe.attr_int('x', 1), observe.attr_int('y', 2)]
	defer {
		unsafe { two_ev_attrs.free() }
	}
	if _ := sp2.add_event('e_over', two_ev_attrs) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	sp2.end()!

	// Rev B6 (.truncate with caps of 1) + Rev B7 (offset_ns and child flags 0xff -> 0x01)
	mut tr_trunc := new_tracer(TracerConfig{
		scope_name:          'trunc'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  1
		max_events_per_span: 1
		max_attrs_per_event: 1
		max_name_bytes:      12
		overflow:            .truncate
		redactor:            env.red.ref()!
		clock:               observe.manual_clock_ref(env.mc)!
		id_gen:              env.gen.ref()!
		sink:                env.cap.ref()!
	})!
	defer {
		tr_trunc.destroy()
	}

	parent_tid := observe.parse_trace_id('4bf92f3577b34da6a3ce929d0e0e4736')!
	parent_sid := observe.parse_span_id('00f067aa0ba902b7')!
	parent_ctx := observe.new_trace_context(parent_tid, parent_sid, observe.trace_flags(0xff), true)!
	mut sp_t := tr_trunc.start_child_span(parent_ctx, 'child', .internal)!
	defer {
		sp_t.destroy()
	}
	assert sp_t.context().flags().raw() == 0x01
	env.mc.advance(5 * time.millisecond)!
	sp_t.add_event('ev1', two_ev_attrs)!
	sp_t.add_event('ev2', empty_ev)!
	sp_t.end()!

	last_v := env.cap.spans[env.cap.spans.len - 1].view()
	assert last_v.dropped_events == 1
	assert last_v.events.len == 1
	assert last_v.events[0].attrs.len == 1
	assert last_v.events[0].offset_ns == 5_000_000

	// Adv #6: multi-byte span name & event name with max_name_bytes == 1 under .truncate -> 40311
	mut keys_1b := ['secret']
	defer {
		unsafe { (&array(&keys_1b)).free() }
	}
	mut red_1b := observe.new_redactor(observe.RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: keys_1b
			replacement:    '*'
		}
		max_key_bytes:   32
		max_value_bytes: 32
		max_input_bytes: 64
		value_overflow:  .truncate
	})!
	defer {
		red_1b.destroy()
	}
	mut tr_1b := new_tracer(TracerConfig{
		scope_name:          'one-byte'
		sampler:             SamplerConfig{ kind: .always_on }
		max_attrs_per_span:  2
		max_events_per_span: 2
		max_attrs_per_event: 2
		max_name_bytes:      1
		overflow:            .truncate
		redactor:            red_1b.ref()!
		clock:               observe.manual_clock_ref(env.mc)!
		id_gen:              env.gen.ref()!
		sink:                env.cap.ref()!
	})!
	defer {
		tr_1b.destroy()
	}
	if _ := tr_1b.start_span('😀', .internal) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert tr_1b.stats().started == 0

	mut sp_1b := tr_1b.start_span('a', .internal)!
	defer {
		sp_1b.destroy()
	}
	if _ := sp_1b.add_event('😀', empty_ev) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	sp_1b.end()!
	assert env.cap.spans[env.cap.spans.len - 1].view().events.len == 0
}
