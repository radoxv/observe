module main

import base.clock as bclock
import base.context as bctx
import base.errors
import drift_v
import observe
import observe.traces
import time
import x.json2

struct LocalSpanCapture {
mut:
	spans []traces.SpanData
}

fn new_local_span_capture() LocalSpanCapture {
	return LocalSpanCapture{
		spans: []traces.SpanData{cap: 16}
	}
}

fn capture_span_write(user_data voidptr, sp traces.SpanView) ! {
	mut cap := unsafe { &LocalSpanCapture(user_data) }
	cap.spans << traces.span_from_view(sp)
}

fn (mut c LocalSpanCapture) destroy() {
	for i := 0; i < c.spans.len; i++ {
		c.spans[i].destroy()
	}
	if c.spans.cap > 0 {
		unsafe { c.spans.free() }
	}
	c.spans = []traces.SpanData{}
}

fn make_traces_redactor(extra_sub string) !observe.Redactor {
	mut keys := ['secret', 'token', 'password']
	mut subs := if extra_sub != '' { [extra_sub.clone()] } else { []string{} }
	defer {
		unsafe {
			keys.free()
			if subs.cap > 0 {
				subs.free()
			}
		}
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

fn make_tracer(sampler traces.SamplerConfig, red_ref observe.RedactorRef, clk observe.ClockRef, id_ref observe.IdGeneratorRef, sink traces.SpanSinkRef) !traces.Tracer {
	return traces.new_tracer(traces.TracerConfig{
		scope_name:          'svc'
		sampler:             sampler
		max_attrs_per_span:  8
		max_events_per_span: 8
		max_attrs_per_event: 4
		max_name_bytes:      64
		overflow:            .reject
		redactor:            red_ref
		clock:               clk
		id_gen:              id_ref
		sink:                sink
	})
}

fn run_traces_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut int_tert := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	defer {
		if text_out.len > 0 {
			unsafe { text_out.free() }
		}
	}

	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := bclock.new_manual_clock(wall, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut gen := observe.new_id_generator(42)!
	defer {
		gen.destroy()
	}
	id_ref := gen.ref()!

	extra_sub := if op == 'traces_redaction' { ctx.when_str(case_id, 'text_arg')! } else { '' }
	mut red := make_traces_redactor(extra_sub)!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut cap := new_local_span_capture()
	defer {
		cap.destroy()
	}
	sink := traces.new_span_sink_ref(capture_span_write, unsafe { nil }, voidptr(&cap))!

	match op {
		'traces_always_on_off' {
			mut off_cap := new_local_span_capture()
			defer {
				off_cap.destroy()
			}
			off_sink := traces.new_span_sink_ref(capture_span_write, unsafe { nil }, voidptr(&off_cap))!
			mut on_tr := make_tracer(traces.SamplerConfig{ kind: .always_on }, red_ref,
				clk, id_ref, sink)!
			defer {
				on_tr.destroy()
			}
			mut off_tr := make_tracer(traces.SamplerConfig{ kind: .always_off }, red_ref,
				clk, id_ref, off_sink)!
			defer {
				off_tr.destroy()
			}
			mut on_sp := on_tr.start_span('on_op', .internal)!
			defer {
				on_sp.destroy()
			}
			mut off_sp := off_tr.start_span('off_op', .internal)!
			defer {
				off_sp.destroy()
			}
			on_sp.end()!
			off_sp.end()!
			int_out = i64(cap.spans.len)
			int_sec = i64(off_cap.spans.len)
			bool_out = on_sp.is_sampled()
			bool_sec = off_sp.is_sampled()
		}
		'traces_ratio_golden' {
			tid_hex := ctx.when_str(case_id, 'text_arg')!
			tid := observe.parse_trace_id(tid_hex)!
			r0 := traces.should_sample(traces.SamplerConfig{
				kind:  .trace_id_ratio
				ratio: 0.0
			}, tid, none)!
			r1 := traces.should_sample(traces.SamplerConfig{
				kind:  .trace_id_ratio
				ratio: 1.0
			}, tid, none)!
			r5_a := traces.should_sample(traces.SamplerConfig{
				kind:  .trace_id_ratio
				ratio: 0.5
			}, tid, none)!
			r5_b := traces.should_sample(traces.SamplerConfig{
				kind:  .trace_id_ratio
				ratio: 0.5
			}, tid, none)!
			bool_out = r0 == .drop && r1 == .record_and_sample
			bool_sec = r5_a == r5_b
			text_out = if r5_a == .record_and_sample { 'sample'.clone() } else { 'drop'.clone() }
		}
		'traces_ratio_invalid' {
			cfg := traces.SamplerConfig{
				kind:  .trace_id_ratio
				ratio: 1.5
			}
			if _ := cfg.validate() {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'traces_parent_based' {
			cfg := traces.SamplerConfig{
				kind:      .parent_based
				root_kind: .always_off
			}
			tid := observe.parse_trace_id('4bf92f3577b34da6a3ce929d0e0e4736')!
			sid := observe.parse_span_id('00f067aa0ba902b7')!
			p_sampled := observe.new_trace_context(tid, sid, observe.trace_flags(observe.trace_flag_sampled),
				true)!
			p_unsampled := observe.new_trace_context(tid, sid, observe.trace_flags(0),
				true)!
			d_s := traces.should_sample(cfg, tid, p_sampled)!
			d_u := traces.should_sample(cfg, tid, p_unsampled)!
			bool_out = d_s == .record_and_sample
			bool_sec = d_u == .record_and_sample
		}
		'traces_parent_child' {
			mut tr := make_tracer(traces.SamplerConfig{ kind: .always_on }, red_ref, clk,
				id_ref, sink)!
			defer {
				tr.destroy()
			}
			mut root_sp := tr.start_span('root', .server)!
			defer {
				root_sp.destroy()
			}
			mut child_sp := tr.start_child_span(root_sp.context(), 'child', .internal)!
			defer {
				child_sp.destroy()
			}
			r_ctx := root_sp.context()
			c_ctx := child_sp.context()
			bool_out = c_ctx.trace_id().equals(r_ctx.trace_id())
			mut parent_ok := false
			if psid := child_sp.parent_span_id() {
				parent_ok = psid.equals(r_ctx.span_id()) && !c_ctx.span_id().equals(r_ctx.span_id())
			}
			bool_sec = parent_ok
			child_sp.end()!
			root_sp.end()!
		}
		'traces_monotonic_duration' {
			adv_ms := ctx.when_int(case_id, 'int_input')!
			mut tr := make_tracer(traces.SamplerConfig{ kind: .always_on }, red_ref, clk,
				id_ref, sink)!
			defer {
				tr.destroy()
			}
			mut sp := tr.start_span('mono', .internal)!
			defer {
				sp.destroy()
			}
			mc.advance(adv_ms * time.millisecond)!
			jumped := bclock.new_timestamp(1_699_996_400, 0, 0, .utc_z, 0, .manual)!
			mc.set_wall(jumped)!
			sp.end()!
			int_out = i64(cap.spans[0].view().duration_ns)
		}
		'traces_redaction' {
			secret := ctx.when_str(case_id, 'text_arg')!
			mut tr := make_tracer(traces.SamplerConfig{ kind: .always_on }, red_ref, clk,
				id_ref, sink)!
			defer {
				tr.destroy()
			}
			mut sp := tr.start_span(secret, .internal)!
			defer {
				sp.destroy()
			}
			sp.set_attr(observe.attr_str('token', secret))!
			mut ev_attrs := [observe.attr_str('k', secret)]
			defer {
				unsafe { ev_attrs.free() }
			}
			sp.add_event(secret, ev_attrs)!
			sp.set_status(.err, secret)!
			sp.end()!
			sv := cap.spans[0].view()
			all_redacted := sv.name == '[REDACTED]' && sv.attrs.len == 1
				&& sv.attrs[0].kind == .redacted && sv.events.len == 1
				&& sv.events[0].name == '[REDACTED]'
				&& sv.events[0].attrs[0].kind == .redacted
				&& sv.status_description == '[REDACTED]'
			has_secret := sv.name.contains(secret) || sv.status_description.contains(secret)
				|| sv.attrs[0].str_val.contains(secret) || sv.events[0].name.contains(secret)
				|| sv.events[0].attrs[0].str_val.contains(secret)
			bool_out = all_redacted
			bool_sec = has_secret
			text_out = sv.attrs[0].str_val.clone()
		}
		'traces_ctx_cancel' {
			mut tr := make_tracer(traces.SamplerConfig{ kind: .always_on }, red_ref, clk,
				id_ref, sink)!
			defer {
				tr.destroy()
			}
			mut root := bctx.background()
			mut cctx, mut cancel := bctx.with_cancel_bounded(mut root, 4, 4)!
			defer {
				cancel.close()
				cctx.destroy()
			}
			cancel.cancel()
			if mut sp := tr.start_span_ctx(&cctx, none, 'op', .internal) {
				sp.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'traces_end_ctx_marks_error' {
			mut tr := make_tracer(traces.SamplerConfig{ kind: .always_on }, red_ref, clk,
				id_ref, sink)!
			defer {
				tr.destroy()
			}
			mut root := bctx.background()
			mut cctx, mut cancel := bctx.with_cancel_bounded(mut root, 4, 4)!
			defer {
				cancel.close()
				cctx.destroy()
			}
			mut sp := tr.start_span_ctx(&cctx, none, 'op', .internal)!
			defer {
				sp.destroy()
			}
			cancel.cancel()
			sp.end_ctx(&cctx)!
			sv := cap.spans[0].view()
			bool_out = sv.status == .err
			text_out = sv.status_description.clone()
		}
		'traces_double_end' {
			mut tr := make_tracer(traces.SamplerConfig{ kind: .always_on }, red_ref, clk,
				id_ref, sink)!
			defer {
				tr.destroy()
			}
			mut sp := tr.start_span('op', .internal)!
			defer {
				sp.destroy()
			}
			sp.end()!
			if _ := sp.end() {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(cap.spans.len)
		}
		'traces_abandoned' {
			mut tr := make_tracer(traces.SamplerConfig{ kind: .always_on }, red_ref, clk,
				id_ref, sink)!
			defer {
				tr.destroy()
			}
			mut sp := tr.start_span('abandoned', .internal)!
			sp.destroy()
			int_out = i64(cap.spans.len)
			int_sec = i64(tr.stats().abandoned)
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['int_tertiary'] = json2.Any(int_tert)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, []string{})
	}
}

fn test_observe_traces_contract() ! {
	cases := [
		'sampler-always-on-and-always-off-decisions',
		'sampler-trace-id-ratio-golden',
		'sampler-trace-id-ratio-invalid-rejected',
		'sampler-parent-based-honors-parent-sampled-flag',
		'parent-child-propagation-preserves-trace-id',
		'span-monotonic-duration-immune-to-wall-clock-jump',
		'span-redacts-name-attrs-events-and-status-description',
		'span-start-ctx-canceled-rejected',
		'span-end-ctx-canceled-marks-error',
		'span-double-end-rejected-and-single-emission',
		'span-abandoned-destroy-never-emits',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'observe-traces'
		test:     'tools.drift.tests.observe_traces_drift_test#test_observe_traces_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_traces_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
