module sinks

import base.clock as bclock
import base.errors
import math
import observe
import observe.logs
import observe.meters
import observe.traces

struct ChunkWriterCtx {
mut:
	max_chunk int
	chunks    int
	buf       []u8
}

fn chunk_write_cb(data voidptr, p []u8) !int {
	mut c := unsafe { &ChunkWriterCtx(data) }
	c.chunks++
	n := if p.len < c.max_chunk { p.len } else { c.max_chunk }
	for i := 0; i < n; i++ {
		c.buf << p[i]
	}
	return n
}

fn zero_write_cb(_ voidptr, _ []u8) !int {
	return 0
}

fn oversize_write_cb(_ voidptr, p []u8) !int {
	return p.len + 1
}

fn fail_write_cb(_ voidptr, _ []u8) !int {
	return errors.new_literal(err_writer_failed, .unavailable, 'injected write failure')
}

fn fail_flush_cb(_ voidptr) ! {
	return errors.new_literal(err_writer_failed, .unavailable, 'injected flush failure')
}

fn make_sample_log(ts bclock.Timestamp, msg string, attrs []observe.AttrView) logs.LogRecordView {
	return logs.LogRecordView{
		timestamp: ts
		level:     .info
		target:    'app'
		message:   msg
		attrs:     attrs
	}
}

fn make_sample_span(ts bclock.Timestamp, tc observe.TraceContext, name string) traces.SpanView {
	return traces.SpanView{
		scope_name:  'svc'
		name:        name
		kind:        .server
		trace_ctx:   tc
		start_time:  ts
		end_time:    ts
		duration_ns: 42
		status:      .ok
	}
}

fn expect_err_code(err IError, expected int) {
	code := errors.code_of(err)
	errors.destroy_error(err)
	assert code == expected
}

fn test_buffer_writer_and_io_writer_compat() ! {
	if _ := new_buffer_writer(0) {
		assert false
	} else {
		expect_err_code(err, err_invalid_config)
	}
	mut bw := new_buffer_writer(8)!
	defer {
		bw.destroy()
	}
	assert bw.cap() == 8
	assert bw.len() == 0

	mut p1 := [u8(`a`), `b`, `c`, `d`, `e`]
	defer {
		unsafe { p1.free() }
	}
	n1 := bw.write(p1)!
	assert n1 == 5
	assert bw.len() == 5

	mut p2 := [u8(`1`), `2`, `3`, `4`]
	defer {
		unsafe { p2.free() }
	}
	if _ := bw.write(p2) {
		assert false
	} else {
		expect_err_code(err, err_sink_full)
	}
	assert bw.len() == 5

	snap := bw.bytes_copy()!
	assert snap == 'abcde'
	unsafe { snap.free() }

	bw.clear()
	assert bw.len() == 0

	bw.destroy()
	bw.destroy()
}

fn test_null_sink_lifecycle_and_counts() ! {
	mut ns := new_null_sink()
	defer {
		ns.destroy()
	}
	lref := ns.log_sink_ref()!
	sref := ns.span_sink_ref()!
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	tid := observe.parse_trace_id('0123456789abcdef0123456789abcdef')!
	sid := observe.parse_span_id('0123456789abcdef')!
	tc := observe.new_trace_context(tid, sid, observe.trace_flags(1), false)!

	lref.write(make_sample_log(ts, 'hi', []observe.AttrView{}))!
	lref.write(make_sample_log(ts, 'hi2', []observe.AttrView{}))!
	sref.write(make_sample_span(ts, tc, 'op'))!
	lref.flush()!
	sref.flush()!

	st := ns.stats()
	assert st.logs_written == 2
	assert st.spans_written == 1
	assert !ns.is_closed()

	ns.close()
	ns.close()
	assert ns.is_closed()
	if _ := lref.write(make_sample_log(ts, 'closed', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := sref.write(make_sample_span(ts, tc, 'closed')) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}

	ns.destroy()
	ns.destroy()
}

fn test_memory_sink_policies_and_clones() ! {
	if _ := new_memory_sink(MemorySinkConfig{}) {
		assert false
	} else {
		expect_err_code(err, err_invalid_config)
	}

	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!

	// Zero span capacity rejects span_sink_ref
	mut ms_log_only := new_memory_sink(MemorySinkConfig{
		log_capacity:  2
		span_capacity: 0
		full_policy:   .reject
	})!
	defer {
		ms_log_only.destroy()
	}
	if _ := ms_log_only.span_sink_ref() {
		assert false
	} else {
		expect_err_code(err, err_invalid_config)
	}
	lref_rej := ms_log_only.log_sink_ref()!
	lref_rej.write(make_sample_log(ts, 'a', []observe.AttrView{}))!
	lref_rej.write(make_sample_log(ts, 'b', []observe.AttrView{}))!
	if _ := lref_rej.write(make_sample_log(ts, 'c', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_sink_full)
	}
	assert ms_log_only.log_len() == 2
	assert ms_log_only.stats().logs_dropped == 1

	// drop_newest
	mut ms_dn := new_memory_sink(MemorySinkConfig{
		log_capacity:  2
		span_capacity: 1
		full_policy:   .drop_newest
	})!
	defer {
		ms_dn.destroy()
	}
	lref_dn := ms_dn.log_sink_ref()!
	lref_dn.write(make_sample_log(ts, 'm0', []observe.AttrView{}))!
	lref_dn.write(make_sample_log(ts, 'm1', []observe.AttrView{}))!
	lref_dn.write(make_sample_log(ts, 'm2', []observe.AttrView{}))!
	assert ms_dn.log_len() == 2
	assert ms_dn.stats().logs_dropped == 1
	mut c0 := ms_dn.log_clone_at(0) or { return error('missing 0') }
	defer {
		c0.destroy()
	}
	assert c0.view().message == 'm0'

	// drop_oldest + clone survival after clear()
	mut ms_do := new_memory_sink(MemorySinkConfig{
		log_capacity:  2
		span_capacity: 1
		full_policy:   .drop_oldest
	})!
	defer {
		ms_do.destroy()
	}
	lref_do := ms_do.log_sink_ref()!
	lref_do.write(make_sample_log(ts, 'x0', []observe.AttrView{}))!
	lref_do.write(make_sample_log(ts, 'x1', []observe.AttrView{}))!
	lref_do.write(make_sample_log(ts, 'x2', []observe.AttrView{}))!
	assert ms_do.log_len() == 2
	assert ms_do.stats().logs_overwritten == 1
	mut survived := ms_do.log_clone_at(0) or { return error('missing survived') }
	defer {
		survived.destroy()
	}
	ms_do.clear()
	assert ms_do.log_len() == 0
	assert survived.view().message == 'x1'
}

fn test_ring_sink_fifo_and_spans() ! {
	mut rs := new_ring_sink(RingSinkConfig{
		log_capacity:  3
		span_capacity: 2
	})!
	defer {
		rs.destroy()
	}
	lref := rs.log_sink_ref()!
	sref := rs.span_sink_ref()!
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	tid := observe.parse_trace_id('0123456789abcdef0123456789abcdef')!
	sid := observe.parse_span_id('0123456789abcdef')!
	tc := observe.new_trace_context(tid, sid, observe.trace_flags(1), false)!

	mut msgs := ['m0', 'm1', 'm2', 'm3', 'm4']
	defer {
		unsafe { (&array(&msgs)).free() }
	}
	for i := 0; i < msgs.len; i++ {
		lref.write(make_sample_log(ts, msgs[i], []observe.AttrView{}))!
	}
	assert rs.log_len() == 3
	assert rs.stats().logs_written == 5
	assert rs.stats().logs_overwritten == 2
	for i := 0; i < 3; i++ {
		mut rec := rs.log_clone_at(i) or { return error('missing ring log') }
		assert rec.view().message == msgs[i + 2]
		rec.destroy()
	}

	mut sp_names := ['s0', 's1', 's2']
	defer {
		unsafe { (&array(&sp_names)).free() }
	}
	for i := 0; i < sp_names.len; i++ {
		sref.write(make_sample_span(ts, tc, sp_names[i]))!
	}
	assert rs.span_len() == 2
	assert rs.stats().spans_written == 3
	assert rs.stats().spans_overwritten == 1
	mut sp0 := rs.span_clone_at(0) or { return error('missing ring span') }
	defer {
		sp0.destroy()
	}
	assert sp0.view().name == 's1'
}

fn test_writer_sink_errors_and_partial_writes() ! {
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!

	// Reject < 64 max_line_bytes
	mut bw := new_buffer_writer(512)!
	defer {
		bw.destroy()
	}
	bref := bw.byte_writer_ref()!
	if _ := new_writer_sink(WriterSinkConfig{ writer: bref, max_line_bytes: 63 }) {
		assert false
	} else {
		expect_err_code(err, err_invalid_config)
	}

	// Atomic oversize rejection
	mut ws := new_writer_sink(WriterSinkConfig{
		writer:         bref
		max_line_bytes: 64
	})!
	defer {
		ws.destroy()
	}
	lref := ws.log_sink_ref()!
	if _ := lref.write(make_sample_log(ts, 'this-message-is-definitely-longer-than-sixty-four-bytes-total',
		[]observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_line_too_long)
	}
	assert bw.len() == 0

	// Short write (0 bytes returned)
	zw := new_byte_writer_ref(zero_write_cb, unsafe { nil }, unsafe { nil })!
	mut ws_zero := new_writer_sink(WriterSinkConfig{
		writer:         zw
		max_line_bytes: 256
	})!
	defer {
		ws_zero.destroy()
	}
	lref_z := ws_zero.log_sink_ref()!
	if _ := lref_z.write(make_sample_log(ts, 'ok', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_short_write)
	}
	assert ws_zero.stats().write_errors == 1

	// Oversized return (> remaining)
	ow := new_byte_writer_ref(oversize_write_cb, unsafe { nil }, unsafe { nil })!
	mut ws_over := new_writer_sink(WriterSinkConfig{
		writer:         ow
		max_line_bytes: 256
	})!
	defer {
		ws_over.destroy()
	}
	lref_o := ws_over.log_sink_ref()!
	if _ := lref_o.write(make_sample_log(ts, 'ok', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_short_write)
	}

	// Chunked partial write loop
	mut cw := ChunkWriterCtx{
		max_chunk: 3
		buf:       []u8{cap: 512}
	}
	defer {
		if cw.buf.cap > 0 {
			unsafe { cw.buf.free() }
		}
	}
	cref := new_byte_writer_ref(chunk_write_cb, unsafe { nil }, voidptr(&cw))!
	mut ws_chunk := new_writer_sink(WriterSinkConfig{
		writer:         cref
		max_line_bytes: 256
	})!
	defer {
		ws_chunk.destroy()
	}
	lref_c := ws_chunk.log_sink_ref()!
	lref_c.write(make_sample_log(ts, 'a"b\\c\nd', []observe.AttrView{}))!
	assert cw.chunks > 1
	got := alloc_owned_string(cw.buf)
	defer {
		unsafe { got.free() }
	}
	expected := format_log_jsonl(make_sample_log(ts, 'a"b\\c\nd', []observe.AttrView{}),
		256)!
	defer {
		unsafe { expected.free() }
	}
	assert got == expected
}

fn test_fanout_sinks_policies() ! {
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut m0 := new_memory_sink(MemorySinkConfig{
		log_capacity: 1
		full_policy:  .reject
	})!
	defer {
		m0.destroy()
	}
	mut m1 := new_memory_sink(MemorySinkConfig{
		log_capacity: 4
		full_policy:  .reject
	})!
	defer {
		m1.destroy()
	}
	r0 := m0.log_sink_ref()!
	r1 := m1.log_sink_ref()!
	r0.write(make_sample_log(ts, 'pre-fill', []observe.AttrView{}))!

	mut targets := [r0, r1]
	defer {
		unsafe { targets.free() }
	}
	mut ff := new_log_fanout_sink(FanoutConfig{ error_policy: .fail_fast }, targets)!
	defer {
		ff.destroy()
	}
	ff_ref := ff.log_sink_ref()!
	if _ := ff_ref.write(make_sample_log(ts, 'x', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_sink_full)
	}
	assert m1.log_len() == 0

	mut be := new_log_fanout_sink(FanoutConfig{ error_policy: .best_effort }, targets)!
	defer {
		be.destroy()
	}
	be_ref := be.log_sink_ref()!
	if _ := be_ref.write(make_sample_log(ts, 'x', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_fanout_partial)
	}
	assert m1.log_len() == 1
	assert be.target_count() == 2

	// SpanFanoutSink
	mut s0 := new_null_sink()
	defer {
		s0.destroy()
	}
	mut s1 := new_ring_sink(RingSinkConfig{ span_capacity: 2 })!
	defer {
		s1.destroy()
	}
	mut stargets := [s0.span_sink_ref()!, s1.span_sink_ref()!]
	defer {
		unsafe { stargets.free() }
	}
	mut sf := new_span_fanout_sink(FanoutConfig{ error_policy: .fail_fast }, stargets)!
	defer {
		sf.destroy()
	}
	tid := observe.parse_trace_id('0123456789abcdef0123456789abcdef')!
	sid := observe.parse_span_id('0123456789abcdef')!
	tc := observe.new_trace_context(tid, sid, observe.trace_flags(1), false)!
	sf_ref := sf.span_sink_ref()!
	sf_ref.write(make_sample_span(ts, tc, 'span-1'))!
	sf.flush()!
	assert s0.stats().spans_written == 1
	assert s1.span_len() == 1
}

fn test_formatters_and_negative_zero_nan() ! {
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
		max_value_bytes: 128
		max_input_bytes: 512
		value_overflow:  .truncate
	})!
	defer {
		red.destroy()
	}
	mut reg := meters.new_registry(meters.RegistryConfig{
		max_metrics:           4
		max_series_per_metric: 4
		max_total_series:      8
		max_labels_per_series: 4
		max_label_key_bytes:   32
		max_label_value_bytes: 64
		max_histogram_buckets: 8
		overflow_policy:       .reject
		redactor:              red.ref()!
	})!
	defer {
		reg.destroy()
	}
	g := reg.register_gauge('temp', 'C', 'Temp\\line')!
	neg_zero := math.copysign(0.0, -1.0)
	reg.gauge_set(g, neg_zero, []meters.Label{})!

	mut bounds := [10.0, 50.0]
	defer {
		unsafe { bounds.free() }
	}
	h := reg.register_histogram('lat', 'ms', 'Latency', bounds)!
	reg.histogram_observe(h, 5.0, []meters.Label{})!
	reg.histogram_observe(h, 60.0, []meters.Label{})!

	mut snap := reg.snapshot()!
	defer {
		snap.destroy()
	}
	txt := format_metrics_text(&snap, 4096)!
	defer {
		unsafe { txt.free() }
	}
	assert txt.contains('temp 0\n')
	assert txt.contains('# HELP temp Temp\\\\line\n')
	assert txt.contains('lat_bucket{le="10.0"} 1\n')
	assert txt.contains('lat_bucket{le="50.0"} 1\n')
	assert txt.contains('lat_bucket{le="+Inf"} 2\n')
	assert txt.contains('lat_count 2\n')

	mut nl_series := [
		meters.SeriesSnapshot{
			counter_val: 5
		},
	]
	defer {
		unsafe { nl_series.free() }
	}
	mut nl_metrics := [
		meters.MetricSnapshot{
			name:        'nl_metric'
			description: 'line1\nline2'
			kind:        .counter
			series:      nl_series
		},
	]
	defer {
		unsafe { (&array(&nl_metrics)).free() }
	}
	nl_snap := meters.MeterSnapshot{
		metrics: nl_metrics
	}
	nl_txt := format_metrics_text(&nl_snap, 1024)!
	defer {
		unsafe { nl_txt.free() }
	}
	assert nl_txt.contains('# HELP nl_metric line1\\nline2\n')

	js := format_metrics_jsonl(&snap, 4096)!
	defer {
		unsafe { js.free() }
	}
	assert js.contains('"kind":"histogram"')
	assert js.contains('"buckets":[1,0,1]')

	// NaN rejection in direct formatter
	mut bad_series := [
		meters.SeriesSnapshot{
			gauge_val: math.nan()
		},
	]
	defer {
		unsafe { bad_series.free() }
	}
	mut bad_metrics := [
		meters.MetricSnapshot{
			name:        'bad'
			description: 'bad'
			kind:        .gauge
			series:      bad_series
		},
	]
	defer {
		unsafe { (&array(&bad_metrics)).free() }
	}
	bad_snap := meters.MeterSnapshot{
		metrics: bad_metrics
	}
	if _ := format_metrics_text(&bad_snap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
}

fn conc_worker(lref logs.LogSinkRef, ts bclock.Timestamp, count int) {
	for i := 0; i < count; i++ {
		lref.write(make_sample_log(ts, 'conc', []observe.AttrView{})) or {
			errors.destroy_error(err)
		}
	}
}

fn test_concurrent_ring_sink() ! {
	rs := new_ring_sink(RingSinkConfig{
		log_capacity: 16
	})!
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	lref := rs.log_sink_ref()!
	mut threads := []thread{cap: 4}
	defer {
		if threads.cap > 0 {
			unsafe { threads.free() }
		}
	}
	for _ in 0 .. 4 {
		threads << spawn conc_worker(lref, ts, 25)
	}
	for t in threads {
		t.wait()
	}
	st := rs.stats()
	assert st.logs_written == 100
	assert rs.log_len() == 16
	assert st.logs_written == u64(rs.log_len()) + st.logs_overwritten
	mut rs_own := rs
	rs_own.destroy()
}

fn test_tracer_writer_sink_unset_status_end_to_end() ! {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := bclock.new_manual_clock(wall, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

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
		max_value_bytes: 128
		max_input_bytes: 512
		value_overflow:  .truncate
	})!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!

	mut gen := observe.new_id_generator(42)!
	defer {
		gen.destroy()
	}
	gen_ref := gen.ref()!

	mut bw := new_buffer_writer(4096)!
	defer {
		bw.destroy()
	}
	mut ws := new_writer_sink(WriterSinkConfig{
		writer:         bw.byte_writer_ref()!
		max_line_bytes: 1024
	})!
	defer {
		ws.destroy()
	}

	mut tr := traces.new_tracer(traces.TracerConfig{
		scope_name:          'svc'
		sampler:             traces.SamplerConfig{
			kind: .always_on
		}
		max_attrs_per_span:  8
		max_events_per_span: 8
		max_attrs_per_event: 4
		max_name_bytes:      64
		overflow:            .reject
		redactor:            red_ref
		clock:               clk
		id_gen:              gen_ref
		sink:                ws.span_sink_ref()!
	})!
	defer {
		tr.destroy()
	}

	mut sp := tr.start_span('unset_op', .server)!
	defer {
		sp.destroy()
	}
	sp.end()!

	assert ws.stats().write_errors == 0
	assert ws.stats().spans_written == 1
	out := bw.bytes_copy()!
	defer {
		unsafe { out.free() }
	}
	mut nl_count := 0
	for i := 0; i < out.len; i++ {
		if out[i] == `\n` {
			nl_count++
		}
	}
	assert nl_count == 1
	assert out.contains('"status":"unset"')
}

fn test_golden_format_span_and_log_jsonl() ! {
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	ts_end := bclock.new_timestamp(1_700_000_001, 0, 0, .utc_z, 0, .manual)!
	tid := observe.parse_trace_id('0123456789abcdef0123456789abcdef')!
	sid := observe.parse_span_id('0123456789abcdef')!
	psid := observe.parse_span_id('fedcba9876543210')!
	tc := observe.new_trace_context(tid, sid, observe.trace_flags(1), false)!

	// 1. Root span with .ok status (parent_span_id omitted)
	root_span := traces.SpanView{
		scope_name:         'svc'
		name:               'root-op'
		kind:               .server
		trace_ctx:          tc
		has_parent:         false
		start_time:         ts
		end_time:           ts_end
		duration_ns:        1_500_000_000
		status:             .ok
		status_description: 'done'
		dropped_attrs:      0
		dropped_events:     0
		attrs:              []observe.AttrView{}
		events:             []traces.SpanEventView{}
	}
	root_line := format_span_jsonl(root_span, 2048)!
	defer {
		unsafe { root_line.free() }
	}
	expected_root := '{"scope":"svc","name":"root-op","kind":"server","trace_id":"0123456789abcdef0123456789abcdef","span_id":"0123456789abcdef","trace_flags":"01","start":"2023-11-14T22:13:20Z","end":"2023-11-14T22:13:21Z","duration_ns":1500000000,"status":"ok","status_desc":"done","dropped_attrs":0,"dropped_events":0,"attrs":[],"events":[]}\n'
	assert root_line == expected_root

	// 2. Child span with has_parent, 2 events, dropped counts, and all 6 AttrKinds
	neg_zero := math.copysign(0.0, -1.0)
	mut all_attrs := [
		observe.attr_str('s', 'hello'),
		observe.attr_int('i', -9223372036854775807 - 1),
		observe.attr_uint('u', u64(18446744073709551615)),
		observe.attr_float('f', neg_zero),
		observe.attr_bool('b', true),
		observe.attr_redacted('r'),
	]
	defer {
		unsafe { all_attrs.free() }
	}
	mut ev_attrs := [observe.attr_str('ek', 'ev')]
	defer {
		unsafe { ev_attrs.free() }
	}
	mut events := [
		traces.SpanEventView{
			name:      'ev1'
			timestamp: ts
			offset_ns: 10
			attrs:     ev_attrs
		},
		traces.SpanEventView{
			name:      'ev2'
			timestamp: ts_end
			offset_ns: 20
			attrs:     []observe.AttrView{}
		},
	]
	defer {
		unsafe { events.free() }
	}
	child_span := traces.SpanView{
		scope_name:         'svc'
		name:               'child-op'
		kind:               .client
		trace_ctx:          tc
		has_parent:         true
		parent_span_id:     psid
		start_time:         ts
		end_time:           ts_end
		duration_ns:        42
		status:             .err
		status_description: 'boom'
		dropped_attrs:      2
		dropped_events:     1
		attrs:              all_attrs
		events:             events
	}
	child_line := format_span_jsonl(child_span, 4096)!
	defer {
		unsafe { child_line.free() }
	}
	expected_attrs := '[{"k":"s","t":"str","v":"hello"},{"k":"i","t":"int","v":-9223372036854775808},{"k":"u","t":"uint","v":18446744073709551615},{"k":"f","t":"float","v":0},{"k":"b","t":"bool","v":true},{"k":"r","t":"redacted","v":"[REDACTED]"}]'
	expected_child := '{"scope":"svc","name":"child-op","kind":"client","trace_id":"0123456789abcdef0123456789abcdef","span_id":"0123456789abcdef","parent_span_id":"fedcba9876543210","trace_flags":"01","start":"2023-11-14T22:13:20Z","end":"2023-11-14T22:13:21Z","duration_ns":42,"status":"error","status_desc":"boom","dropped_attrs":2,"dropped_events":1,"attrs":${expected_attrs},"events":[{"name":"ev1","ts":"2023-11-14T22:13:20Z","offset_ns":10,"attrs":[{"k":"ek","t":"str","v":"ev"}]},{"name":"ev2","ts":"2023-11-14T22:13:21Z","offset_ns":20,"attrs":[]}]}\n'
	defer {
		unsafe {
			expected_child.free()
		}
	}
	assert child_line == expected_child

	// 3. Golden format_log_jsonl with has_trace: true and all 6 AttrKinds
	log_rec := logs.LogRecordView{
		timestamp:        ts
		level:            .warn
		target:           'app'
		message:          'traced'
		message_redacted: false
		has_trace:        true
		trace_ctx:        tc
		attrs:            all_attrs
	}
	log_line := format_log_jsonl(log_rec, 4096)!
	defer {
		unsafe { log_line.free() }
	}
	expected_log := '{"ts":"2023-11-14T22:13:20Z","level":"WARN","target":"app","msg":"traced","msg_redacted":false,"trace_id":"0123456789abcdef0123456789abcdef","span_id":"0123456789abcdef","trace_flags":"01","attrs":${expected_attrs}}\n'
	defer {
		unsafe {
			expected_log.free()
		}
	}
	assert log_line == expected_log

	// 4. Non-tautological JSON control-byte escaping (kills nibble swaps & wrong escapes)
	ctrl_rec := make_sample_log(ts, '\x01\x1f\b\f\r\t', []observe.AttrView{})
	ctrl_line := format_log_jsonl(ctrl_rec, 512)!
	defer {
		unsafe { ctrl_line.free() }
	}
	assert ctrl_line.contains('"msg":"\\u0001\\u001f\\b\\f\\r\\t"')
}

fn test_writer_sink_write_metrics_and_bounds() ! {
	mut series := [
		meters.SeriesSnapshot{
			counter_val: 7
		},
	]
	defer {
		unsafe { series.free() }
	}
	mut metrics := [
		meters.MetricSnapshot{
			name:        'req_total'
			unit:        '1'
			description: 'Total'
			kind:        .counter
			series:      series
		},
	]
	defer {
		unsafe { (&array(&metrics)).free() }
	}
	snap := meters.MeterSnapshot{
		metrics: metrics
	}

	exp_jsonl := format_metrics_jsonl(&snap, 4096)!
	exp_text := format_metrics_text(&snap, 4096)!
	defer {
		unsafe {
			exp_jsonl.free()
			exp_text.free()
		}
	}

	mut bw := new_buffer_writer(4096)!
	defer {
		bw.destroy()
	}
	mut ws := new_writer_sink(WriterSinkConfig{
		writer:         bw.byte_writer_ref()!
		max_line_bytes: 512
	})!
	defer {
		ws.destroy()
	}

	// Exact boundary max_bytes = formatted.len - 1 -> err_line_too_long and 0 bytes written
	if _ := ws.write_metrics_jsonl(&snap, exp_jsonl.len - 1) {
		assert false
	} else {
		expect_err_code(err, err_line_too_long)
	}
	assert bw.len() == 0

	if _ := ws.write_metrics_text(&snap, exp_text.len - 1) {
		assert false
	} else {
		expect_err_code(err, err_line_too_long)
	}
	assert bw.len() == 0

	// Happy path JSONL
	ws.write_metrics_jsonl(&snap, 4096)!
	got_jsonl := bw.bytes_copy()!
	assert got_jsonl == exp_jsonl
	unsafe { got_jsonl.free() }
	bw.clear()

	// Happy path Text
	ws.write_metrics_text(&snap, 4096)!
	got_text := bw.bytes_copy()!
	assert got_text == exp_text
	unsafe { got_text.free() }

	// Closed -> err_closed
	ws.close()
	if _ := ws.write_metrics_jsonl(&snap, 4096) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := ws.write_metrics_text(&snap, 4096) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
}

fn test_prometheus_golden_escaping_overflow_and_validation() ! {
	// Labeled histogram with escaped " and \ in label value
	mut h_labels := [
		meters.LabelEntry{
			key:   'path'
			value: 'a"b\\c'
		},
	]
	defer {
		unsafe { (&array(&h_labels)).free() }
	}
	mut h_bounds := [0.5]
	mut h_buckets := [u64(1), 0]
	defer {
		unsafe {
			h_bounds.free()
			h_buckets.free()
		}
	}
	mut h_series := [
		meters.SeriesSnapshot{
			labels:       h_labels
			hist_count:   1
			hist_sum:     0.25
			hist_min:     0.25
			hist_max:     0.25
			hist_buckets: h_buckets
		},
	]
	defer {
		unsafe { h_series.free() }
	}

	// Overflow-bucket counter series
	mut ov_series := [
		meters.SeriesSnapshot{
			overflow_bucket: true
			counter_val:     2
		},
	]
	defer {
		unsafe { ov_series.free() }
	}

	mut metrics := [
		meters.MetricSnapshot{
			name:        'lat'
			description: 'Latency'
			kind:        .histogram
			bounds:      h_bounds
			series:      h_series
		},
		meters.MetricSnapshot{
			name:        'http_requests'
			description: 'Requests'
			kind:        .counter
			series:      ov_series
		},
	]
	defer {
		unsafe { (&array(&metrics)).free() }
	}
	snap := meters.MeterSnapshot{
		metrics: metrics
	}
	txt := format_metrics_text(&snap, 4096)!
	defer {
		unsafe { txt.free() }
	}
	assert txt.contains('# TYPE lat histogram\n')
	assert txt.contains('lat_bucket{path="a\\"b\\\\c",le="0.5"} 1\n')
	assert txt.contains('lat_bucket{path="a\\"b\\\\c",le="+Inf"} 1\n')
	assert txt.contains('lat_sum{path="a\\"b\\\\c"} 0.25\n')
	assert txt.contains('lat_count{path="a\\"b\\\\c"} 1\n')
	assert txt.contains('http_requests{__overflow__="true"} 2\n')

	// Negative hand-built snapshot tests (all returning err_invalid_input 40410 with 0 bytes written)
	mut bw := new_buffer_writer(1024)!
	defer {
		bw.destroy()
	}
	mut ws := new_writer_sink(WriterSinkConfig{
		writer:         bw.byte_writer_ref()!
		max_line_bytes: 512
	})!
	defer {
		ws.destroy()
	}

	mut c_series := [meters.SeriesSnapshot{
		counter_val: 1
	}]
	defer {
		unsafe { c_series.free() }
	}

	// 1. Dotted metric name and space/brace injection
	for bad_name in ['http.requests', 'bad{name', '1starts_with_digit'] {
		mut bm := [
			meters.MetricSnapshot{
				name:   bad_name
				kind:   .counter
				series: c_series
			},
		]
		bs := meters.MeterSnapshot{
			metrics: bm
		}
		if _ := ws.write_metrics_text(&bs, 1024) {
			assert false
		} else {
			expect_err_code(err, err_invalid_input)
		}
		if _ := ws.write_metrics_jsonl(&bs, 1024) {
			assert false
		} else {
			expect_err_code(err, err_invalid_input)
		}
		unsafe { (&array(&bm)).free() }
	}

	// 2. Malformed label keys ('bad=key', '1bad') and histogram 'le' label
	for bad_key in ['bad=key', '1bad'] {
		mut bl := [meters.LabelEntry{
			key:   bad_key
			value: 'v'
		}]
		mut bser := [meters.SeriesSnapshot{
			labels:      bl
			counter_val: 1
		}]
		mut bm := [
			meters.MetricSnapshot{
				name:   'ok_name'
				kind:   .counter
				series: bser
			},
		]
		bs := meters.MeterSnapshot{
			metrics: bm
		}
		if _ := ws.write_metrics_text(&bs, 1024) {
			assert false
		} else {
			expect_err_code(err, err_invalid_input)
		}
		unsafe {
			(&array(&bm)).free()
			bser.free()
			(&array(&bl)).free()
		}
	}
	mut le_lbl := [meters.LabelEntry{
		key:   'le'
		value: '0.5'
	}]
	mut le_ser := [
		meters.SeriesSnapshot{
			labels:       le_lbl
			hist_count:   1
			hist_sum:     0.2
			hist_min:     0.2
			hist_max:     0.2
			hist_buckets: h_buckets
		},
	]
	mut le_m := [
		meters.MetricSnapshot{
			name:   'lat_le'
			kind:   .histogram
			bounds: h_bounds
			series: le_ser
		},
	]
	le_snap := meters.MeterSnapshot{
		metrics: le_m
	}
	if _ := ws.write_metrics_text(&le_snap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
	unsafe {
		(&array(&le_m)).free()
		le_ser.free()
		(&array(&le_lbl)).free()
	}

	// 3. Inconsistent histogram bucket sum (2 != 1)
	mut bad_b1 := [u64(2), 0]
	mut bad_s1 := [
		meters.SeriesSnapshot{
			hist_count:   1
			hist_sum:     0.5
			hist_min:     0.5
			hist_max:     0.5
			hist_buckets: bad_b1
		},
	]
	mut bad_m1 := [
		meters.MetricSnapshot{
			name:   'bad_hist_sum'
			kind:   .histogram
			bounds: h_bounds
			series: bad_s1
		},
	]
	bad_snap1 := meters.MeterSnapshot{
		metrics: bad_m1
	}
	if _ := ws.write_metrics_text(&bad_snap1, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
	unsafe {
		(&array(&bad_m1)).free()
		bad_s1.free()
		bad_b1.free()
	}

	// 4. Missing bucket (hist_buckets.len != bounds.len + 1)
	mut bad_b2 := [u64(1)]
	mut bad_s2 := [
		meters.SeriesSnapshot{
			hist_count:   1
			hist_sum:     0.5
			hist_min:     0.5
			hist_max:     0.5
			hist_buckets: bad_b2
		},
	]
	mut bad_m2 := [
		meters.MetricSnapshot{
			name:   'bad_hist_len'
			kind:   .histogram
			bounds: h_bounds
			series: bad_s2
		},
	]
	bad_snap2 := meters.MeterSnapshot{
		metrics: bad_m2
	}
	if _ := ws.write_metrics_text(&bad_snap2, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
	unsafe {
		(&array(&bad_m2)).free()
		bad_s2.free()
		bad_b2.free()
	}

	// 5. Non-ascending bounds [2.0, 1.0]
	mut bad_bounds := [2.0, 1.0]
	mut bad_b3 := [u64(1), 0, 0]
	mut bad_s3 := [
		meters.SeriesSnapshot{
			hist_count:   1
			hist_sum:     0.5
			hist_min:     0.5
			hist_max:     0.5
			hist_buckets: bad_b3
		},
	]
	mut bad_m3 := [
		meters.MetricSnapshot{
			name:   'bad_hist_bounds'
			kind:   .histogram
			bounds: bad_bounds
			series: bad_s3
		},
	]
	bad_snap3 := meters.MeterSnapshot{
		metrics: bad_m3
	}
	if _ := ws.write_metrics_text(&bad_snap3, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
	unsafe {
		(&array(&bad_m3)).free()
		bad_s3.free()
		bad_b3.free()
		bad_bounds.free()
	}

	assert bw.len() == 0
}

fn test_writer_failures_and_all_sinks_closed_semantics() ! {
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	tid := observe.parse_trace_id('0123456789abcdef0123456789abcdef')!
	sid := observe.parse_span_id('0123456789abcdef')!
	tc := observe.new_trace_context(tid, sid, observe.trace_flags(1), false)!

	// Exercise fail_write_cb and fail_flush_cb through WriterSink
	fw := new_byte_writer_ref(fail_write_cb, fail_flush_cb, unsafe { nil })!
	mut ws_fail := new_writer_sink(WriterSinkConfig{
		writer:         fw
		max_line_bytes: 256
	})!
	defer {
		ws_fail.destroy()
	}
	ws_lref := ws_fail.log_sink_ref()!
	if _ := ws_lref.write(make_sample_log(ts, 'x', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_writer_failed)
	}
	assert ws_fail.stats().write_errors == 1

	if _ := ws_fail.flush() {
		assert false
	} else {
		expect_err_code(err, err_writer_failed)
	}
	assert ws_fail.stats().write_errors == 2

	// err_closed (40403) on write AND flush after close() on EVERY sink:
	// 1. NullSink
	mut ns := new_null_sink()
	defer {
		ns.destroy()
	}
	ns_l := ns.log_sink_ref()!
	ns_s := ns.span_sink_ref()!
	ns.close()
	if _ := ns_l.write(make_sample_log(ts, 'x', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := ns_l.flush() {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := ns_s.write(make_sample_span(ts, tc, 'x')) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := ns_s.flush() {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}

	// 2. MemorySink
	mut ms := new_memory_sink(MemorySinkConfig{
		log_capacity:  2
		span_capacity: 2
		full_policy:   .reject
	})!
	defer {
		ms.destroy()
	}
	ms_l := ms.log_sink_ref()!
	ms_s := ms.span_sink_ref()!
	ms.close()
	if _ := ms_l.write(make_sample_log(ts, 'x', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := ms_l.flush() {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := ms_s.write(make_sample_span(ts, tc, 'x')) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := ms_s.flush() {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}

	// 3. RingSink
	mut rs := new_ring_sink(RingSinkConfig{
		log_capacity:  2
		span_capacity: 2
	})!
	defer {
		rs.destroy()
	}
	rs_l := rs.log_sink_ref()!
	rs_s := rs.span_sink_ref()!
	rs.close()
	if _ := rs_l.write(make_sample_log(ts, 'x', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := rs_l.flush() {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := rs_s.write(make_sample_span(ts, tc, 'x')) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := rs_s.flush() {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}

	// 4. WriterSink
	mut bw := new_buffer_writer(256)!
	defer {
		bw.destroy()
	}
	mut ws := new_writer_sink(WriterSinkConfig{
		writer:         bw.byte_writer_ref()!
		max_line_bytes: 256
	})!
	defer {
		ws.destroy()
	}
	ws_l := ws.log_sink_ref()!
	ws_s := ws.span_sink_ref()!
	ws.close()
	if _ := ws_l.write(make_sample_log(ts, 'x', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := ws_l.flush() {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := ws_s.write(make_sample_span(ts, tc, 'x')) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := ws_s.flush() {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}

	// 5. LogFanoutSink
	mut dummy := new_null_sink()
	defer {
		dummy.destroy()
	}
	mut lf_targets := [dummy.log_sink_ref()!]
	defer {
		unsafe { lf_targets.free() }
	}
	mut lf := new_log_fanout_sink(FanoutConfig{ error_policy: .fail_fast }, lf_targets)!
	defer {
		lf.destroy()
	}
	lf_ref := lf.log_sink_ref()!
	lf.close()
	if _ := lf_ref.write(make_sample_log(ts, 'x', []observe.AttrView{})) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := lf.flush() {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}

	// 6. SpanFanoutSink
	mut sf_targets := [dummy.span_sink_ref()!]
	defer {
		unsafe { sf_targets.free() }
	}
	mut sf := new_span_fanout_sink(FanoutConfig{ error_policy: .fail_fast }, sf_targets)!
	defer {
		sf.destroy()
	}
	sf_ref := sf.span_sink_ref()!
	sf.close()
	if _ := sf_ref.write(make_sample_span(ts, tc, 'x')) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := sf.flush() {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
}

fn check_prom_desc_rejected_jsonl_ok(ws WriterSink, desc string) ! {
	mut ok_series := [meters.SeriesSnapshot{
		counter_val: 1
	}]
	defer {
		unsafe { ok_series.free() }
	}
	mut bm := [
		meters.MetricSnapshot{
			name:        'ctrl_desc'
			description: desc
			kind:        .counter
			series:      ok_series
		},
	]
	defer {
		unsafe { (&array(&bm)).free() }
	}
	bs := meters.MeterSnapshot{
		metrics: bm
	}
	if _ := ws.write_metrics_text(&bs, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
	js := format_metrics_jsonl(&bs, 1024)!
	defer {
		unsafe { js.free() }
	}
	assert js.ends_with('\n')
	for j := 0; j < js.len - 1; j++ {
		assert js[j] >= 0x20 && js[j] != `\r` && js[j] != `\n`
	}
}

fn check_prom_valid_escapes() ! {
	mut esc_lbl := [
		meters.LabelEntry{
			key:   'path'
			value: 'a\\b"c\nd\\n\te\\'
		},
	]
	defer {
		unsafe { (&array(&esc_lbl)).free() }
	}
	mut esc_ser := [meters.SeriesSnapshot{
		labels:      esc_lbl
		counter_val: 9
	}]
	defer {
		unsafe { esc_ser.free() }
	}
	mut esc_m := [
		meters.MetricSnapshot{
			name:        'esc_ok'
			description: 'help\\slash\nline2\ttab\\'
			kind:        .counter
			series:      esc_ser
		},
	]
	defer {
		unsafe { (&array(&esc_m)).free() }
	}
	esc_snap := meters.MeterSnapshot{
		metrics: esc_m
	}
	esc_txt := format_metrics_text(&esc_snap, 1024)!
	defer {
		unsafe { esc_txt.free() }
	}
	assert esc_txt == '# HELP esc_ok help\\\\slash\\nline2\ttab\\\\\n# TYPE esc_ok counter\nesc_ok{path="a\\\\b\\"c\\nd\\\\n\te\\\\"} 9\n'
}

fn test_prometheus_crlf_control_bytes_and_duplicate_validation_rejected() ! {
	mut bw := new_buffer_writer(2048)!
	defer {
		bw.destroy()
	}
	mut ws := new_writer_sink(WriterSinkConfig{
		writer:         bw.byte_writer_ref()!
		max_line_bytes: 512
	})!
	defer {
		ws.destroy()
	}

	mut ok_series := [meters.SeriesSnapshot{
		counter_val: 1
	}]
	defer {
		unsafe { ok_series.free() }
	}

	// 1. Forbidden control bytes (\r\n, bare \r, NUL, DEL) in description must fail closed
	// on Prometheus text exposition (0 bytes written), while JSONL escapes them safely.
	mut bad_descs := [
		'line1\r\n# TYPE evil counter',
		'bare\rcr',
		'nul\x00byte',
		'del\x7fbyte',
	]
	defer {
		unsafe { (&array(&bad_descs)).free() }
	}
	for i := 0; i < bad_descs.len; i++ {
		check_prom_desc_rejected_jsonl_ok(ws, bad_descs[i])!
	}
	assert bw.len() == 0

	// 2. Forbidden control bytes in label values must fail closed on Prometheus text exposition.
	mut bad_vals := [
		'v\r\n# TYPE evil counter',
		'v\rcr',
		'v\x00nul',
		'v\x7fdel',
	]
	defer {
		unsafe { (&array(&bad_vals)).free() }
	}
	for i := 0; i < bad_vals.len; i++ {
		mut bl := [meters.LabelEntry{
			key:   'k'
			value: bad_vals[i]
		}]
		mut bser := [meters.SeriesSnapshot{
			labels:      bl
			counter_val: 1
		}]
		mut bm := [
			meters.MetricSnapshot{
				name:        'ctrl_lbl'
				description: 'ok'
				kind:        .counter
				series:      bser
			},
		]
		bs := meters.MeterSnapshot{
			metrics: bm
		}
		if _ := ws.write_metrics_text(&bs, 1024) {
			assert false
		} else {
			expect_err_code(err, err_invalid_input)
		}
		unsafe {
			(&array(&bm)).free()
			bser.free()
			(&array(&bl)).free()
		}
	}
	assert bw.len() == 0

	// 3. Valid Prometheus escapes (\, ", \n, trailing \, literal \n vs newline, \t) survive cleanly.
	check_prom_valid_escapes()!

	// 4. Duplicate label keys within one series must be rejected on both formatters.
	mut dup_lbl := [
		meters.LabelEntry{
			key:   'env'
			value: 'a'
		},
		meters.LabelEntry{
			key:   'env'
			value: 'b'
		},
	]
	mut dup_ser := [meters.SeriesSnapshot{
		labels:      dup_lbl
		counter_val: 1
	}]
	mut dup_lm := [
		meters.MetricSnapshot{
			name:   'dup_lbl_metric'
			kind:   .counter
			series: dup_ser
		},
	]
	dup_lsnap := meters.MeterSnapshot{
		metrics: dup_lm
	}
	if _ := ws.write_metrics_text(&dup_lsnap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
	if _ := ws.write_metrics_jsonl(&dup_lsnap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
	unsafe {
		(&array(&dup_lm)).free()
		dup_ser.free()
		(&array(&dup_lbl)).free()
	}

	// 5. Duplicate metric names (adjacent and non-adjacent [a, b, a]) must be rejected on both formatters.
	mut dup_mm := [
		meters.MetricSnapshot{
			name:   'same_a'
			kind:   .counter
			series: ok_series
		},
		meters.MetricSnapshot{
			name:   'mid_b'
			kind:   .counter
			series: ok_series
		},
		meters.MetricSnapshot{
			name:   'same_a'
			kind:   .counter
			series: ok_series
		},
	]
	dup_msnap := meters.MeterSnapshot{
		metrics: dup_mm
	}
	if _ := ws.write_metrics_text(&dup_msnap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
	if _ := ws.write_metrics_jsonl(&dup_msnap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
	unsafe { (&array(&dup_mm)).free() }

	// 6. Exhaustive 0x00..0x7f byte sweep in both description and label value against oracle:
	// reject on Prometheus text iff (b < 0x20 && b != '\n' && b != '\t') || b == 0x7f;
	// JSONL always accepts and escapes all ASCII bytes cleanly.
	mut bbuf := []u8{len: 3}
	defer {
		unsafe { bbuf.free() }
	}
	bbuf[0] = `x`
	bbuf[2] = `y`
	for b := 0; b <= 0x7f; b++ {
		bbuf[1] = u8(b)
		s := alloc_owned_string(bbuf)
		want_reject := (b < 0x20 && b != int(`\n`) && b != int(`\t`)) || b == 0x7f
		check_prom_byte_oracle(ws, s, want_reject) or {
			unsafe { s.free() }
			return err
		}
		unsafe { s.free() }
	}

	// 7. Histogram derived-name suffix collisions (x + x_bucket / x_sum / x_count).
	mut h_bounds := [1.0]
	mut h_buckets := [u64(1), 0]
	defer {
		unsafe {
			h_bounds.free()
			h_buckets.free()
		}
	}
	mut h_ser := [
		meters.SeriesSnapshot{
			hist_count:   1
			hist_sum:     0.5
			hist_min:     0.5
			hist_max:     0.5
			hist_buckets: h_buckets
		},
	]
	defer {
		unsafe { h_ser.free() }
	}
	mut colliding_names := ['lat_bucket', 'lat_sum', 'lat_count']
	defer {
		unsafe { (&array(&colliding_names)).free() }
	}
	for i := 0; i < colliding_names.len; i++ {
		mut col_m := [
			meters.MetricSnapshot{
				name:   'lat'
				kind:   .histogram
				bounds: h_bounds
				series: h_ser
			},
			meters.MetricSnapshot{
				name:   colliding_names[i]
				kind:   .counter
				series: ok_series
			},
		]
		col_snap := meters.MeterSnapshot{
			metrics: col_m
		}
		if _ := ws.write_metrics_text(&col_snap, 1024) {
			assert false
		} else {
			expect_err_code(err, err_invalid_input)
		}
		if _ := ws.write_metrics_jsonl(&col_snap, 1024) {
			assert false
		} else {
			expect_err_code(err, err_invalid_input)
		}
		unsafe { (&array(&col_m)).free() }
	}

	// 8. Reserved __* label on non-overflow series and contradictory overflow_bucket labels rejected.
	check_reserved_and_overflow_label_validation(ws)!

	// 9. Duplicate effective series (permuted labels & dual overflow buckets) rejected;
	// unsorted single series canonicalizes label key order deterministically.
	check_duplicate_effective_series_and_canonical_order(ws)!
	assert bw.len() == 0
}

fn check_prom_byte_oracle(ws WriterSink, s string, want_reject bool) ! {
	mut lbl := [meters.LabelEntry{
		key:   'k'
		value: s
	}]
	defer {
		unsafe { (&array(&lbl)).free() }
	}
	mut ser := [meters.SeriesSnapshot{
		labels:      lbl
		counter_val: 1
	}]
	defer {
		unsafe { ser.free() }
	}
	mut dm := [
		meters.MetricSnapshot{
			name:        'sweep_desc'
			description: s
			kind:        .counter
			series:      ser
		},
	]
	defer {
		unsafe { (&array(&dm)).free() }
	}
	dsnap := meters.MeterSnapshot{
		metrics: dm
	}
	if want_reject {
		if _ := ws.write_metrics_text(&dsnap, 1024) {
			assert false
		} else {
			expect_err_code(err, err_invalid_input)
		}
	} else {
		txt := format_metrics_text(&dsnap, 1024)!
		unsafe { txt.free() }
	}
	js := format_metrics_jsonl(&dsnap, 1024)!
	defer {
		unsafe { js.free() }
	}
	assert js.ends_with('\n')
	for j := 0; j < js.len - 1; j++ {
		assert js[j] >= 0x20
	}
}

fn check_reserved_and_overflow_label_validation(ws WriterSink) ! {
	// Reserved __name__ on non-overflow series -> reject
	mut res_lbl := [meters.LabelEntry{
		key:   '__name__'
		value: 'evil'
	}]
	defer {
		unsafe { (&array(&res_lbl)).free() }
	}
	mut res_ser := [meters.SeriesSnapshot{
		labels:          res_lbl
		overflow_bucket: false
		counter_val:     1
	}]
	defer {
		unsafe { res_ser.free() }
	}
	mut res_m := [
		meters.MetricSnapshot{
			name:   'res_lbl_m'
			kind:   .counter
			series: res_ser
		},
	]
	defer {
		unsafe { (&array(&res_m)).free() }
	}
	res_snap := meters.MeterSnapshot{
		metrics: res_m
	}
	if _ := ws.write_metrics_text(&res_snap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}

	// Contradictory overflow_bucket: true with ordinary label -> reject
	mut bad_ov_lbl := [meters.LabelEntry{
		key:   'env'
		value: 'prod'
	}]
	defer {
		unsafe { (&array(&bad_ov_lbl)).free() }
	}
	mut bad_ov_ser := [
		meters.SeriesSnapshot{
			labels:          bad_ov_lbl
			overflow_bucket: true
			counter_val:     1
		},
	]
	defer {
		unsafe { bad_ov_ser.free() }
	}
	mut bad_ov_m := [
		meters.MetricSnapshot{
			name:   'bad_ov_m'
			kind:   .counter
			series: bad_ov_ser
		},
	]
	defer {
		unsafe { (&array(&bad_ov_m)).free() }
	}
	bad_ov_snap := meters.MeterSnapshot{
		metrics: bad_ov_m
	}
	if _ := ws.write_metrics_text(&bad_ov_snap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
}

fn check_duplicate_effective_series_and_canonical_order(ws WriterSink) ! {
	// Permuted duplicate series: {a="1",b="2"} vs {b="2",a="1"} -> reject
	mut l1 := [
		meters.LabelEntry{
			key:   'a'
			value: '1'
		},
		meters.LabelEntry{
			key:   'b'
			value: '2'
		},
	]
	mut l2 := [
		meters.LabelEntry{
			key:   'b'
			value: '2'
		},
		meters.LabelEntry{
			key:   'a'
			value: '1'
		},
	]
	defer {
		unsafe {
			(&array(&l1)).free()
			(&array(&l2)).free()
		}
	}
	mut perm_ser := [
		meters.SeriesSnapshot{
			labels:      l1
			counter_val: 1
		},
		meters.SeriesSnapshot{
			labels:      l2
			counter_val: 2
		},
	]
	defer {
		unsafe { perm_ser.free() }
	}
	mut perm_m := [
		meters.MetricSnapshot{
			name:   'perm_dup'
			kind:   .counter
			series: perm_ser
		},
	]
	defer {
		unsafe { (&array(&perm_m)).free() }
	}
	perm_snap := meters.MeterSnapshot{
		metrics: perm_m
	}
	if _ := ws.write_metrics_text(&perm_snap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
	if _ := ws.write_metrics_jsonl(&perm_snap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}

	// Dual overflow buckets (shorthand empty labels + explicit __overflow__="true") -> reject
	mut ov_lbl := [meters.LabelEntry{
		key:   '__overflow__'
		value: 'true'
	}]
	defer {
		unsafe { (&array(&ov_lbl)).free() }
	}
	mut dual_ov := [
		meters.SeriesSnapshot{
			overflow_bucket: true
			counter_val:     1
		},
		meters.SeriesSnapshot{
			labels:          ov_lbl
			overflow_bucket: true
			counter_val:     2
		},
	]
	defer {
		unsafe { dual_ov.free() }
	}
	mut dov_m := [
		meters.MetricSnapshot{
			name:   'dual_ov'
			kind:   .counter
			series: dual_ov
		},
	]
	defer {
		unsafe { (&array(&dov_m)).free() }
	}
	dov_snap := meters.MeterSnapshot{
		metrics: dov_m
	}
	if _ := ws.write_metrics_text(&dov_snap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}

	// Single hand-built unsorted series emits canonical sorted label order
	mut single_unsorted := [
		meters.SeriesSnapshot{
			labels:      l2
			counter_val: 7
		},
	]
	defer {
		unsafe { single_unsorted.free() }
	}
	mut cu_m := [
		meters.MetricSnapshot{
			name:   'canon_m'
			kind:   .counter
			series: single_unsorted
		},
	]
	defer {
		unsafe { (&array(&cu_m)).free() }
	}
	cu_snap := meters.MeterSnapshot{
		metrics: cu_m
	}
	cu_txt := format_metrics_text(&cu_snap, 1024)!
	defer {
		unsafe { cu_txt.free() }
	}
	assert cu_txt.contains('canon_m{a="1",b="2"} 7\n')

	// Empty-valued Prometheus label equivalence: x 1 vs x{env=""} 2 (and {a="1"} vs {a="1",b=""})
	// identify the same Prometheus time series -> fail closed (0 bytes) on text, allowed on JSONL.
	mut emp_lbl := [meters.LabelEntry{
		key:   'env'
		value: ''
	}]
	mut emp_ser := [
		meters.SeriesSnapshot{
			counter_val: 1
		},
		meters.SeriesSnapshot{
			labels:      emp_lbl
			counter_val: 2
		},
	]
	mut emp_m := [
		meters.MetricSnapshot{
			name:   'emp_prom_dup'
			kind:   .counter
			series: emp_ser
		},
	]
	defer {
		unsafe {
			(&array(&emp_m)).free()
			emp_ser.free()
			(&array(&emp_lbl)).free()
		}
	}
	emp_snap := meters.MeterSnapshot{
		metrics: emp_m
	}
	if _ := ws.write_metrics_text(&emp_snap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
	emp_js := format_metrics_jsonl(&emp_snap, 1024)!
	defer {
		unsafe { emp_js.free() }
	}
	assert emp_js.contains('"labels":[]')
	assert emp_js.contains('"labels":[{"k":"env","v":""}]')

	mut partial_a := [meters.LabelEntry{
		key:   'a'
		value: '1'
	}]
	mut partial_ab := [
		meters.LabelEntry{
			key:   'b'
			value: ''
		},
		meters.LabelEntry{
			key:   'a'
			value: '1'
		},
	]
	mut partial_ser := [
		meters.SeriesSnapshot{
			labels:      partial_a
			counter_val: 1
		},
		meters.SeriesSnapshot{
			labels:      partial_ab
			counter_val: 2
		},
	]
	mut partial_m := [
		meters.MetricSnapshot{
			name:   'emp_prom_partial'
			kind:   .counter
			series: partial_ser
		},
	]
	defer {
		unsafe {
			(&array(&partial_m)).free()
			partial_ser.free()
			(&array(&partial_a)).free()
			(&array(&partial_ab)).free()
		}
	}
	partial_snap := meters.MeterSnapshot{
		metrics: partial_m
	}
	if _ := ws.write_metrics_text(&partial_snap, 1024) {
		assert false
	} else {
		expect_err_code(err, err_invalid_input)
	}
}
