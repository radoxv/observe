module main

import base.clock as bclock
import base.errors
import drift_v
import observe
import observe.logs
import time
import x.json2

struct LocalLogCapture {
mut:
	records []logs.LogRecord
}

fn new_local_log_capture() LocalLogCapture {
	return LocalLogCapture{
		records: []logs.LogRecord{cap: 16}
	}
}

fn capture_log_write(user_data voidptr, rec logs.LogRecordView) ! {
	mut cap := unsafe { &LocalLogCapture(user_data) }
	cap.records << logs.record_from_view(rec)
}

fn (mut c LocalLogCapture) destroy() {
	for i := 0; i < c.records.len; i++ {
		c.records[i].destroy()
	}
	if c.records.cap > 0 {
		unsafe { c.records.free() }
	}
	c.records = []logs.LogRecord{}
}

fn make_logs_redactor() !observe.Redactor {
	mut keys := ['token', 'authorization', 'secret', 'password']
	mut subs := ['Bearer ']
	defer {
		unsafe {
			keys.free()
			subs.free()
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

fn run_logs_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
	mut red := make_logs_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut cap := new_local_log_capture()
	defer {
		cap.destroy()
	}
	sink := logs.new_log_sink_ref(capture_log_write, unsafe { nil }, voidptr(&cap))!

	match op {
		'logs_level_filter' {
			mut logger := logs.new_logger(logs.LoggerConfig{
				target:            'app'
				min_level:         .warn
				max_attrs:         4
				max_message_bytes: 256
				overflow:          .reject
				redactor:          red_ref
				clock:             clk
				sink:              sink
			})!
			defer {
				logger.destroy()
			}
			empty := []observe.AttrView{}
			logger.debug('d', empty)!
			logger.info('i', empty)!
			logger.warn('w', empty)!
			logger.err('e', empty)!
			st := logger.stats()
			int_out = i64(st.emitted)
			int_sec = i64(st.filtered)
		}
		'logs_redaction' {
			secret_msg := ctx.when_str(case_id, 'text_arg')!
			secret_attr := ctx.when_str(case_id, 'text_extra')!
			mut logger := logs.new_logger(logs.LoggerConfig{
				target:            'auth'
				min_level:         .info
				max_attrs:         4
				max_message_bytes: 256
				overflow:          .reject
				redactor:          red_ref
				clock:             clk
				sink:              sink
			})!
			defer {
				logger.destroy()
			}
			mut attrs := [observe.attr_str('api_token', secret_attr)]
			defer {
				unsafe { attrs.free() }
			}
			logger.info(secret_msg, attrs)!
			rv := cap.records[0].view()
			bool_out = rv.message_redacted && rv.attrs.len == 1 && rv.attrs[0].kind == .redacted
			bool_sec = rv.message.contains('topsecret42') || rv.message.contains(secret_msg)
				|| rv.attrs[0].str_val.contains(secret_attr)
			int_out = i64(logger.stats().redacted_fields)
			text_out = rv.attrs[0].str_val.clone()
		}
		'logs_trace_correlate' {
			tp := ctx.when_str(case_id, 'text_arg')!
			tc := observe.parse_traceparent(tp)!
			mut logger := logs.new_logger(logs.LoggerConfig{
				target:            'trace'
				min_level:         .info
				max_attrs:         4
				max_message_bytes: 256
				overflow:          .reject
				redactor:          red_ref
				clock:             clk
				sink:              sink
			})!
			defer {
				logger.destroy()
			}
			logger.emit_with_trace(.info, tc, 'correlated', []observe.AttrView{})!
			rv := cap.records[0].view()
			bool_out = rv.has_trace
			text_out = observe.format_traceparent(rv.trace_ctx)!
		}
		'logs_invalid_trace' {
			mut logger := logs.new_logger(logs.LoggerConfig{
				target:            'trace'
				min_level:         .info
				max_attrs:         4
				max_message_bytes: 256
				overflow:          .reject
				redactor:          red_ref
				clock:             clk
				sink:              sink
			})!
			defer {
				logger.destroy()
			}
			if _ := logger.emit_with_trace(.info, observe.TraceContext{}, 'bad', []observe.AttrView{}) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(cap.records.len)
		}
		'logs_overflow_reject' {
			limit := int(ctx.when_int(case_id, 'int_limit')!)
			mut logger := logs.new_logger(logs.LoggerConfig{
				target:            'ov'
				min_level:         .info
				max_attrs:         limit
				max_message_bytes: 256
				overflow:          .reject
				redactor:          red_ref
				clock:             clk
				sink:              sink
			})!
			defer {
				logger.destroy()
			}
			mut keys := []string{cap: limit + 1}
			mut attrs := []observe.AttrView{cap: limit + 1}
			defer {
				for i := 0; i < keys.len; i++ {
					unsafe { keys[i].free() }
				}
				if keys.cap > 0 {
					unsafe { keys.free() }
				}
				if attrs.cap > 0 {
					unsafe { attrs.free() }
				}
			}
			for i := 0; i < limit + 1; i++ {
				k := 'k_${i}'
				keys << k
				attrs << observe.attr_int(k, i)
			}
			if _ := logger.info('over', attrs) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(cap.records.len)
			int_sec = i64(logger.stats().rejected)
		}
		'logs_overflow_truncate' {
			limit := int(ctx.when_int(case_id, 'int_limit')!)
			mut logger := logs.new_logger(logs.LoggerConfig{
				target:            'ov'
				min_level:         .info
				max_attrs:         limit
				max_message_bytes: 256
				overflow:          .truncate
				redactor:          red_ref
				clock:             clk
				sink:              sink
			})!
			defer {
				logger.destroy()
			}
			mut keys := []string{cap: limit + 2}
			mut attrs := []observe.AttrView{cap: limit + 2}
			defer {
				for i := 0; i < keys.len; i++ {
					unsafe { keys[i].free() }
				}
				if keys.cap > 0 {
					unsafe { keys.free() }
				}
				if attrs.cap > 0 {
					unsafe { attrs.free() }
				}
			}
			for i := 0; i < limit + 2; i++ {
				k := 'k_${i}'
				keys << k
				attrs << observe.attr_int(k, i)
			}
			logger.info('trunc', attrs)!
			int_out = i64(cap.records[0].view().attrs.len)
			int_sec = i64(logger.stats().truncated_records)
		}
		'logs_with_attrs' {
			mut logger := logs.new_logger(logs.LoggerConfig{
				target:            'parent'
				min_level:         .info
				max_attrs:         4
				max_message_bytes: 256
				overflow:          .reject
				redactor:          red_ref
				clock:             clk
				sink:              sink
			})!
			defer {
				logger.destroy()
			}
			mut bound := [observe.attr_str('env', 'prod')]
			defer {
				unsafe { bound.free() }
			}
			mut child := logger.with_attrs(bound)!
			defer {
				child.destroy()
			}
			mut c_attrs := [observe.attr_int('step', 1)]
			defer {
				unsafe { c_attrs.free() }
			}
			mut p_attrs := [observe.attr_int('step', 2)]
			defer {
				unsafe { p_attrs.free() }
			}
			child.info('from child', c_attrs)!
			logger.info('from parent', p_attrs)!
			child_len := cap.records[0].view().attrs.len
			parent_len := cap.records[1].view().attrs.len
			int_out = i64(child_len)
			int_sec = i64(parent_len)
			bool_out = parent_len == 1 && cap.records[1].view().attrs[0].key == 'step'
		}
		'logs_manual_clock' {
			adv_ms := ctx.when_int(case_id, 'int_input')!
			mut logger := logs.new_logger(logs.LoggerConfig{
				target:            'clk'
				min_level:         .info
				max_attrs:         4
				max_message_bytes: 256
				overflow:          .reject
				redactor:          red_ref
				clock:             clk
				sink:              sink
			})!
			defer {
				logger.destroy()
			}
			logger.info('first', []observe.AttrView{})!
			mc.advance(adv_ms * time.millisecond)!
			logger.info('second', []observe.AttrView{})!
			ts1 := cap.records[0].view().timestamp
			ts2 := cap.records[1].view().timestamp
			int_out = (ts2.unix_seconds() - ts1.unix_seconds()) * 1000 +
				(i64(ts2.nanoseconds()) - i64(ts1.nanoseconds())) / 1_000_000
		}
		'logs_invalid_config' {
			if mut l := logs.new_logger(logs.LoggerConfig{}) {
				l.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'logs_closed' {
			mut logger := logs.new_logger(logs.LoggerConfig{
				target:            'close'
				min_level:         .info
				max_attrs:         4
				max_message_bytes: 256
				overflow:          .reject
				redactor:          red_ref
				clock:             clk
				sink:              sink
			})!
			defer {
				logger.destroy()
			}
			logger.close()
			if _ := logger.info('after close', []observe.AttrView{}) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'logs_zero_uninitialized' {
			l := logs.Logger{}
			if _ := l.info('zero', []observe.AttrView{}) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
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

fn test_observe_logs_contract() ! {
	cases := [
		'logger-level-filtering-skips-below-min-level',
		'logger-redacts-secret-message-and-attrs-before-sink',
		'logger-trace-correlation-attaches-valid-trace-context',
		'logger-invalid-trace-context-rejected-atomically',
		'logger-attr-overflow-reject-atomic',
		'logger-attr-overflow-truncate-caps-emitted-attrs',
		'logger-with-attrs-child-inherits-without-mutating-parent',
		'logger-manual-clock-deterministic-timestamps',
		'logger-invalid-config-rejected',
		'logger-closed-fails-closed',
		'logger-zero-value-uninitialized-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'observe-logs'
		test:     'tools.drift.tests.observe_logs_drift_test#test_observe_logs_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_logs_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
