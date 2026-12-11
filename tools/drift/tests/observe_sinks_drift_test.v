module main

import base.clock as bclock
import base.errors
import drift_v
import observe
import observe.logs
import observe.meters
import observe.sinks
import x.json2

struct DriftChunkCtx {
mut:
	max_chunk int
	buf       []u8
}

fn drift_chunk_write_cb(data voidptr, p []u8) !int {
	mut c := unsafe { &DriftChunkCtx(data) }
	n := if p.len < c.max_chunk { p.len } else { c.max_chunk }
	for i := 0; i < n; i++ {
		c.buf << p[i]
	}
	return n
}

fn drift_zero_write_cb(_ voidptr, _ []u8) !int {
	return 0
}

fn make_drift_log(ts bclock.Timestamp, msg string) logs.LogRecordView {
	return logs.LogRecordView{
		timestamp: ts
		level:     .info
		target:    'app'
		message:   msg
		attrs:     []observe.AttrView{}
	}
}

fn join_ring_messages(rs &sinks.RingSink) string {
	n := rs.log_len()
	if n == 0 {
		return ''
	}
	mut buf := []u8{cap: n * 16}
	defer {
		if buf.cap > 0 {
			unsafe { buf.free() }
		}
	}
	for i := 0; i < n; i++ {
		if i > 0 {
			buf << `,`
		}
		if mut rec := rs.log_clone_at(i) {
			msg := rec.view().message
			for j := 0; j < msg.len; j++ {
				buf << msg[j]
			}
			rec.destroy()
		}
	}
	return buf.bytestr()
}

fn join_mem_messages(ms &sinks.MemorySink) string {
	n := ms.log_len()
	if n == 0 {
		return ''
	}
	mut buf := []u8{cap: n * 16}
	defer {
		if buf.cap > 0 {
			unsafe { buf.free() }
		}
	}
	for i := 0; i < n; i++ {
		if i > 0 {
			buf << `,`
		}
		if mut rec := ms.log_clone_at(i) {
			msg := rec.view().message
			for j := 0; j < msg.len; j++ {
				buf << msg[j]
			}
			rec.destroy()
		}
	}
	return buf.bytestr()
}

fn run_sinks_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
	mut free_text_out := false
	defer {
		if free_text_out && text_out.len > 0 {
			unsafe { text_out.free() }
		}
		if err_code.len > 0 {
			unsafe { err_code.free() }
		}
	}

	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!

	match op {
		'sinks_ring_fifo' {
			cap := int(ctx.when_int(case_id, 'int_limit')!)
			n := int(ctx.when_int(case_id, 'int_input')!)
			mut rs := sinks.new_ring_sink(sinks.RingSinkConfig{
				log_capacity: cap
			})!
			defer {
				rs.destroy()
			}
			lref := rs.log_sink_ref()!
			for i := 0; i < n; i++ {
				msg := 'msg-${i}'
				lref.write(make_drift_log(ts, msg))!
				unsafe { msg.free() }
			}
			st := rs.stats()
			int_out = i64(rs.log_len())
			int_sec = i64(st.logs_overwritten)
			int_tert = i64(st.logs_written)
			text_out = join_ring_messages(&rs)
			free_text_out = true
		}
		'sinks_memory_reject' {
			cap := int(ctx.when_int(case_id, 'int_limit')!)
			mut ms := sinks.new_memory_sink(sinks.MemorySinkConfig{
				log_capacity: cap
				full_policy:  .reject
			})!
			defer {
				ms.destroy()
			}
			lref := ms.log_sink_ref()!
			for i := 0; i <= cap; i++ {
				msg := 'msg-${i}'
				lref.write(make_drift_log(ts, msg)) or {
					ok = false
					err_code = '${errors.code_of(err)}'
					category = errors.code_name(errors.category_of(err))
					errors.destroy_error(err)
				}
				unsafe { msg.free() }
			}
			int_out = i64(ms.log_len())
		}
		'sinks_memory_drop_newest' {
			cap := int(ctx.when_int(case_id, 'int_limit')!)
			n := int(ctx.when_int(case_id, 'int_input')!)
			mut ms := sinks.new_memory_sink(sinks.MemorySinkConfig{
				log_capacity: cap
				full_policy:  .drop_newest
			})!
			defer {
				ms.destroy()
			}
			lref := ms.log_sink_ref()!
			for i := 0; i < n; i++ {
				msg := 'msg-${i}'
				lref.write(make_drift_log(ts, msg))!
				unsafe { msg.free() }
			}
			int_out = i64(ms.log_len())
			int_sec = i64(ms.stats().logs_dropped)
			text_out = join_mem_messages(&ms)
			free_text_out = true
		}
		'sinks_writer_partial_escape' {
			max_chunk := int(ctx.when_int(case_id, 'int_limit')!)
			mut cw := DriftChunkCtx{
				max_chunk: max_chunk
				buf:       []u8{cap: 512}
			}
			defer {
				if cw.buf.cap > 0 {
					unsafe { cw.buf.free() }
				}
			}
			wref := sinks.new_byte_writer_ref(drift_chunk_write_cb, unsafe { nil }, voidptr(&cw))!
			mut ws := sinks.new_writer_sink(sinks.WriterSinkConfig{
				writer:         wref
				max_line_bytes: 256
			})!
			defer {
				ws.destroy()
			}
			rec := make_drift_log(ts, 'a"b\\c\nd')
			lref := ws.log_sink_ref()!
			lref.write(rec)!
			direct := sinks.format_log_jsonl(rec, 256)!
			defer {
				unsafe { direct.free() }
			}
			text_out = cw.buf.bytestr()
			free_text_out = true
			bool_out = text_out == direct
			mut no_ctrl := true
			for i := 0; i < text_out.len - 1; i++ {
				if text_out[i] < 0x20 {
					no_ctrl = false
					break
				}
			}
			bool_sec = no_ctrl && text_out.ends_with('\n')
		}
		'sinks_writer_too_long' {
			limit := int(ctx.when_int(case_id, 'int_limit')!)
			mut bw := sinks.new_buffer_writer(512)!
			defer {
				bw.destroy()
			}
			mut ws := sinks.new_writer_sink(sinks.WriterSinkConfig{
				writer:         bw.byte_writer_ref()!
				max_line_bytes: limit
			})!
			defer {
				ws.destroy()
			}
			lref := ws.log_sink_ref()!
			if _ := lref.write(make_drift_log(ts, 'this-message-exceeds-sixty-four-bytes-when-formatted-to-jsonl')) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(bw.len())
		}
		'sinks_writer_short_write' {
			wref := sinks.new_byte_writer_ref(drift_zero_write_cb, unsafe { nil }, unsafe { nil })!
			mut ws := sinks.new_writer_sink(sinks.WriterSinkConfig{
				writer:         wref
				max_line_bytes: 128
			})!
			defer {
				ws.destroy()
			}
			lref := ws.log_sink_ref()!
			if _ := lref.write(make_drift_log(ts, 'hi')) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'sinks_fanout_best_effort' {
			mut m0 := sinks.new_memory_sink(sinks.MemorySinkConfig{
				log_capacity: 1
				full_policy:  .reject
			})!
			defer {
				m0.destroy()
			}
			mut m1 := sinks.new_memory_sink(sinks.MemorySinkConfig{
				log_capacity: 4
				full_policy:  .reject
			})!
			defer {
				m1.destroy()
			}
			r0 := m0.log_sink_ref()!
			r1 := m1.log_sink_ref()!
			r0.write(make_drift_log(ts, 'pre'))!
			mut targets := [r0, r1]
			defer {
				unsafe { targets.free() }
			}
			mut fan := sinks.new_log_fanout_sink(sinks.FanoutConfig{
				error_policy: .best_effort
			}, targets)!
			defer {
				fan.destroy()
			}
			fref := fan.log_sink_ref()!
			if _ := fref.write(make_drift_log(ts, 'x')) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(m1.log_len())
		}
		'sinks_fanout_fail_fast' {
			mut m0 := sinks.new_memory_sink(sinks.MemorySinkConfig{
				log_capacity: 1
				full_policy:  .reject
			})!
			defer {
				m0.destroy()
			}
			mut m1 := sinks.new_memory_sink(sinks.MemorySinkConfig{
				log_capacity: 4
				full_policy:  .reject
			})!
			defer {
				m1.destroy()
			}
			r0 := m0.log_sink_ref()!
			r1 := m1.log_sink_ref()!
			r0.write(make_drift_log(ts, 'pre'))!
			mut targets := [r0, r1]
			defer {
				unsafe { targets.free() }
			}
			mut fan := sinks.new_log_fanout_sink(sinks.FanoutConfig{
				error_policy: .fail_fast
			}, targets)!
			defer {
				fan.destroy()
			}
			fref := fan.log_sink_ref()!
			if _ := fref.write(make_drift_log(ts, 'x')) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(m1.log_len())
		}
		'sinks_metrics_golden_text' {
			mut keys := ['secret']
			defer {
				unsafe { (&array(&keys)).free() }
			}
			mut red := observe.new_redactor(observe.RedactionConfig{
				policy:          errors.RedactionPolicy{
					sensitive_keys: keys
					replacement:    '[REDACTED]'
				}
				max_key_bytes:   64
				max_value_bytes: 64
				max_input_bytes: 256
				value_overflow:  .truncate
			})!
			defer {
				red.destroy()
			}
			rcfg := meters.RegistryConfig{
				max_metrics:           4
				max_series_per_metric: 4
				max_total_series:      8
				max_labels_per_series: 4
				max_label_key_bytes:   32
				max_label_value_bytes: 64
				max_histogram_buckets: 8
				overflow_policy:       .reject
				redactor:              red.ref()!
			}
			mut r1 := meters.new_registry(rcfg)!
			defer {
				r1.destroy()
			}
			c1 := r1.register_counter('req_total', '1', 'Total requests')!
			mut l1 := [meters.Label{
				key:   'method'
				value: 'GET'
			}]
			defer {
				unsafe { l1.free() }
			}
			r1.counter_add(c1, 3, l1)!
			mut s1 := r1.snapshot()!
			defer {
				s1.destroy()
			}

			mut r2 := meters.new_registry(rcfg)!
			defer {
				r2.destroy()
			}
			c2 := r2.register_counter('req_total', '1', 'Total requests')!
			r2.counter_add(c2, 1, l1)!
			r2.counter_add(c2, 2, l1)!
			mut s2 := r2.snapshot()!
			defer {
				s2.destroy()
			}

			t1 := sinks.format_metrics_text(&s1, 4096)!
			t2 := sinks.format_metrics_text(&s2, 4096)!
			defer {
				unsafe { t2.free() }
			}
			bool_out = t1 == t2
			text_out = t1
			free_text_out = true
		}
		'sinks_null_counts' {
			n := int(ctx.when_int(case_id, 'int_input')!)
			mut ns := sinks.new_null_sink()
			defer {
				ns.destroy()
			}
			lref := ns.log_sink_ref()!
			for i := 0; i < n; i++ {
				lref.write(make_drift_log(ts, 'null'))!
			}
			int_out = i64(ns.stats().logs_written)
		}
		'sinks_invalid_config' {
			if _ := sinks.new_memory_sink(sinks.MemorySinkConfig{}) {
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
		unsafe { obs.free() }
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, []string{})
	}
}

fn test_observe_sinks_contract() ! {
	cases := [
		'ring-sink-fifo-overwrite-and-conservation',
		'memory-sink-reject-policy-atomic',
		'memory-sink-drop-newest-preserves-oldest',
		'writer-sink-jsonl-escaping-and-partial-write-invariance',
		'writer-sink-line-too-long-atomic-zero-bytes',
		'writer-sink-short-write-zero-progress-rejected',
		'fanout-sink-best-effort-delivers-healthy-target',
		'fanout-sink-fail-fast-stops-before-second-target',
		'metrics-text-golden-and-order-invariant',
		'null-sink-counts-without-retaining',
		'sink-invalid-config-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'observe-sinks'
		test:     'tools.drift.tests.observe_sinks_drift_test#test_observe_sinks_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_sinks_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
