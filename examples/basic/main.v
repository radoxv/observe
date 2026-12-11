module main

import base.clock as bclock
import base.errors
import observe
import observe.logs
import observe.meters
import observe.sinks
import observe.traces
import time

fn run_tour() ! {
	// 1. Deterministic clock, seeded IdGenerator, and fail-closed Redactor.
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := bclock.new_manual_clock(wall, 1_000) or { return err }
	clk := observe.manual_clock_ref(mc) or {
		mc.destroy()
		return err
	}

	mut gen := observe.new_id_generator(42) or {
		mc.destroy()
		return err
	}
	gen_ref := gen.ref() or {
		gen.destroy()
		mc.destroy()
		return err
	}

	mut sens_keys := ['secret', 'token']
	mut sens_subs := ['Bearer ']
	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: sens_keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: sens_subs
		max_key_bytes:              64
		max_value_bytes:            128
		max_input_bytes:            512
		value_overflow:             .truncate
	}) or {
		unsafe {
			(&array(&sens_keys)).free()
			(&array(&sens_subs)).free()
		}
		gen.destroy()
		mc.destroy()
		return err
	}
	unsafe {
		(&array(&sens_keys)).free()
		(&array(&sens_subs)).free()
	}
	red_ref := red.ref() or {
		red.destroy()
		gen.destroy()
		mc.destroy()
		return err
	}

	// 2. Sinks: RingSink + WriterSink(BufferWriter) behind LogFanoutSink.
	mut ring := sinks.new_ring_sink(sinks.RingSinkConfig{
		log_capacity:  8
		span_capacity: 8
	}) or {
		red.destroy()
		gen.destroy()
		mc.destroy()
		return err
	}

	mut bw := sinks.new_buffer_writer(4096) or {
		ring.destroy()
		return err
	}
	mut ws := sinks.new_writer_sink(sinks.WriterSinkConfig{
		writer:         bw.byte_writer_ref() or {
			bw.destroy()
			ring.destroy()
			return err
		}
		max_line_bytes: 512
	}) or {
		bw.destroy()
		ring.destroy()
		return err
	}

	mut log_targets := [ring.log_sink_ref() or {
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}, ws.log_sink_ref() or {
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}]
	mut fanout := sinks.new_log_fanout_sink(sinks.FanoutConfig{
		error_policy: .fail_fast
	}, log_targets) or {
		unsafe { log_targets.free() }
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}
	unsafe { log_targets.free() }

	// 3. Traces: W3C traceparent round-trip and root/child span emission.
	mut tracer := traces.new_tracer(traces.TracerConfig{
		scope_name:          'example.svc'
		sampler:             traces.SamplerConfig{
			kind: .always_on
		}
		max_attrs_per_span:  8
		max_events_per_span: 4
		max_attrs_per_event: 4
		max_name_bytes:      64
		overflow:            .truncate
		redactor:            red_ref
		clock:               clk
		id_gen:              gen_ref
		sink:                ring.span_sink_ref() or {
			fanout.destroy()
			ws.destroy()
			bw.destroy()
			ring.destroy()
			return err
		}
	}) or {
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}

	mut root_span := tracer.start_span('handle_request', .server) or {
		tracer.destroy()
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}
	tp_header := observe.format_traceparent(root_span.context()) or {
		root_span.destroy()
		tracer.destroy()
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}
	remote_parent := observe.parse_traceparent(tp_header) or {
		unsafe { tp_header.free() }
		root_span.destroy()
		tracer.destroy()
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}
	assert remote_parent.wire_equals(root_span.context())

	mut child_span := tracer.start_child_span(remote_parent, 'db_query', .client) or {
		unsafe { tp_header.free() }
		root_span.destroy()
		tracer.destroy()
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}
	mc.advance(5 * time.millisecond) or {
		child_span.destroy()
		unsafe { tp_header.free() }
		root_span.destroy()
		tracer.destroy()
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}
	child_span.set_status(.ok, 'done') or {
		child_span.destroy()
		unsafe { tp_header.free() }
		root_span.destroy()
		tracer.destroy()
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}
	child_span.end() or {
		child_span.destroy()
		unsafe { tp_header.free() }
		root_span.destroy()
		tracer.destroy()
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}

	// 4. Logs: trace-correlated structured log with redaction.
	mut logger := logs.new_logger(logs.LoggerConfig{
		target:            'example.app'
		min_level:         .info
		max_attrs:         8
		max_message_bytes: 256
		overflow:          .truncate
		redactor:          red_ref
		clock:             clk
		sink:              fanout.log_sink_ref() or {
			child_span.destroy()
			unsafe { tp_header.free() }
			root_span.destroy()
			tracer.destroy()
			fanout.destroy()
			ws.destroy()
			bw.destroy()
			ring.destroy()
			return err
		}
	}) or {
		child_span.destroy()
		unsafe { tp_header.free() }
		root_span.destroy()
		tracer.destroy()
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}
	mut log_attrs := [
		observe.attr_str('api_token', 'super-secret'),
		observe.attr_int('status', 200),
	]
	logger.emit_with_trace(.info, child_span.context(), 'request completed', log_attrs) or {
		unsafe { log_attrs.free() }
		logger.destroy()
		child_span.destroy()
		unsafe { tp_header.free() }
		root_span.destroy()
		tracer.destroy()
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}
	unsafe { log_attrs.free() }
	root_span.end() or {
		logger.destroy()
		child_span.destroy()
		unsafe { tp_header.free() }
		root_span.destroy()
		tracer.destroy()
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}

	// 5. Meters: counter + histogram + Prometheus 0.0.4 text exposition.
	mut reg := meters.new_registry(meters.RegistryConfig{
		max_metrics:           8
		max_series_per_metric: 8
		max_total_series:      16
		max_labels_per_series: 4
		max_label_key_bytes:   32
		max_label_value_bytes: 64
		max_histogram_buckets: 8
		overflow_policy:       .overflow_bucket
		redactor:              red_ref
	}) or {
		logger.destroy()
		child_span.destroy()
		unsafe { tp_header.free() }
		root_span.destroy()
		tracer.destroy()
		fanout.destroy()
		ws.destroy()
		bw.destroy()
		ring.destroy()
		return err
	}
	req_counter := reg.register_counter('req_total', '1', 'Total requests')!
	mut lbls := [meters.Label{
		key:   'method'
		value: 'GET'
	}]
	defer {
		unsafe { lbls.free() }
	}
	reg.counter_add(req_counter, 3, lbls)!

	mut bounds := [10.0, 50.0]
	defer {
		unsafe { bounds.free() }
	}
	lat_hist := reg.register_histogram('req_latency_ms', 'ms', 'Request latency', bounds)!
	reg.histogram_observe(lat_hist, 5.0, lbls)!

	mut snap := reg.snapshot()!
	defer {
		snap.destroy()
	}
	prom_text := sinks.format_metrics_text(&snap, 4096)!
	defer {
		unsafe { prom_text.free() }
	}
	jsonl_logs := bw.bytes_copy()!
	defer {
		unsafe { jsonl_logs.free() }
	}

	assert ring.log_len() == 1
	assert ring.span_len() == 2
	assert jsonl_logs.contains('[REDACTED]')
	assert prom_text.contains('req_total{method="GET"} 3')

	print('traceparent=')
	println(tp_header)
	println(jsonl_logs)
	print(prom_text)

	unsafe {
		tp_header.free()
	}
	reg.destroy()
	logger.destroy()
	child_span.destroy()
	root_span.destroy()
	tracer.destroy()
	fanout.destroy()
	ws.destroy()
	bw.destroy()
	ring.destroy()
	red.destroy()
	gen.destroy()
	mc.destroy()
}

fn main() {
	run_tour() or {
		errors.destroy_error(err)
		exit(1)
	}
}
