module logs

import base.clock as bclock
import base.context as bctx
import base.errors
import math
import observe
import sync
import sync.stdatomic

const test_err_sink_boom = 49901

struct TestSink {
mut:
	mtx         &sync.Mutex = unsafe { nil }
	records     []LogRecord
	fail_write  bool
	fail_flush  bool
	flush_count int
}

fn new_test_sink(cap int) TestSink {
	return TestSink{
		mtx:     sync.new_mutex()
		records: []LogRecord{cap: cap}
	}
}

fn (mut s TestSink) destroy() {
	if s.mtx != unsafe { nil } {
		s.mtx.destroy()
		unsafe { free(s.mtx) }
		s.mtx = unsafe { nil }
	}
	for i := 0; i < s.records.len; i++ {
		s.records[i].destroy()
	}
	if s.records.cap > 0 {
		unsafe { s.records.free() }
	}
	s.records = []LogRecord{}
}

fn (mut s TestSink) len() int {
	s.mtx.lock()
	n := s.records.len
	s.mtx.unlock()
	return n
}

fn sink_write_cb(data voidptr, rec LogRecordView) ! {
	mut s := unsafe { &TestSink(data) }
	s.mtx.lock()
	if s.fail_write {
		s.mtx.unlock()
		return errors.new_literal(test_err_sink_boom, .internal, 'sink write failed')
	}
	if s.records.len < s.records.cap {
		s.records << record_from_view(rec)
	}
	s.mtx.unlock()
}

fn sink_flush_cb(data voidptr) ! {
	mut s := unsafe { &TestSink(data) }
	s.mtx.lock()
	if s.fail_flush {
		s.mtx.unlock()
		return errors.new_literal(test_err_sink_boom, .internal, 'sink flush failed')
	}
	s.flush_count++
	s.mtx.unlock()
}

fn make_test_sink_ref(s &TestSink) !LogSinkRef {
	return new_log_sink_ref(sink_write_cb, sink_flush_cb, voidptr(s))
}

struct TestEnv {
mut:
	mc   bclock.ManualClock
	clk  observe.ClockRef
	red  observe.Redactor
	rref observe.RedactorRef
	sink TestSink
	sref LogSinkRef
}

fn new_test_env(sink_cap int) !TestEnv {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := bclock.new_manual_clock(wall, 1000)!
	mut keys := ['secret', 'token', 'password']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut subs := ['Bearer ']
	defer {
		unsafe { (&array(&subs)).free() }
	}
	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            128
		max_input_bytes:            512
		value_overflow:             .truncate
	})!
	sink := new_test_sink(sink_cap)
	return TestEnv{
		mc:   mc
		clk:  observe.ClockRef{}
		red:  red
		rref: observe.RedactorRef{}
		sink: sink
		sref: LogSinkRef{}
	}
}

fn (mut e TestEnv) init_clock() ! {
	e.clk = observe.manual_clock_ref(e.mc)!
	e.rref = e.red.ref()!
	e.sref = make_test_sink_ref(&e.sink)!
}

fn (mut e TestEnv) destroy() {
	e.sink.destroy()
	e.red.destroy()
	e.mc.destroy()
}

fn failing_wall_cb(_ voidptr) !bclock.Timestamp {
	return errors.new_literal(test_err_sink_boom, .internal, 'clock failed')
}

fn test_level_names_and_parse() {
	assert level_name(.unset) == 'UNSET'
	assert level_name(.trace) == 'TRACE'
	assert level_name(.debug) == 'DEBUG'
	assert level_name(.info) == 'INFO'
	assert level_name(.warn) == 'WARN'
	assert level_name(.err) == 'ERROR'
	assert level_name(.fatal) == 'FATAL'

	assert parse_level('trace')! == .trace
	assert parse_level('TRACE')! == .trace
	assert parse_level('TrAcE')! == .trace
	assert parse_level('debug')! == .debug
	assert parse_level('info')! == .info
	assert parse_level('warn')! == .warn
	assert parse_level('err')! == .err
	assert parse_level('error')! == .err
	assert parse_level('ERROR')! == .err
	assert parse_level('fatal')! == .fatal

	mut bad := ['', 'unset', 'warning', 'unknown', ' info']
	defer {
		unsafe { (&array(&bad)).free() }
	}
	for s in bad {
		if _ := parse_level(s) {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_level
			errors.destroy_error(err)
		}
	}
}

fn test_log_sink_ref_lifecycle_and_errors() {
	if _ := new_log_sink_ref(unsafe { nil }, unsafe { nil }, unsafe { nil }) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_sink
		errors.destroy_error(err)
	}

	zero := LogSinkRef{}
	assert !zero.is_valid()
	if _ := zero.write(LogRecordView{}) {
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

	mut sink := new_test_sink(4)
	defer {
		sink.destroy()
	}
	no_flush := new_log_sink_ref(sink_write_cb, unsafe { nil }, voidptr(&sink))!
	assert no_flush.is_valid()
	no_flush.flush()!
	no_flush.write(LogRecordView{
		level:   .info
		target:  'app'
		message: 'ok'
	})!
	assert sink.len() == 1
}

fn test_logger_config_validation() {
	mut env := new_test_env(8)!
	defer {
		env.destroy()
	}
	env.init_clock()!

	base_cfg := LoggerConfig{
		target:            'svc'
		min_level:         .info
		max_attrs:         4
		max_message_bytes: 128
		overflow:          .reject
		redactor:          env.rref
		clock:             env.clk
		sink:              env.sref
	}

	mut bad_target := LoggerConfig{
		...base_cfg
		target: ''
	}
	if _ := new_logger(bad_target) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut long_target := []u8{len: 129, init: `a`}
	defer {
		unsafe { long_target.free() }
	}
	long_str := long_target.bytestr()
	defer {
		unsafe { long_str.free() }
	}
	if _ := new_logger(LoggerConfig{
		...base_cfg
		target: long_str
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_logger(LoggerConfig{
		...base_cfg
		target: 'bad\nline'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_logger(LoggerConfig{
		...base_cfg
		target: '\xff\xfe'
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_logger(LoggerConfig{
		...base_cfg
		min_level: .unset
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_logger(LoggerConfig{
		...base_cfg
		overflow: .unset
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_logger(LoggerConfig{
		...base_cfg
		max_attrs: 0
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_logger(LoggerConfig{
		...base_cfg
		max_message_bytes: 5
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_logger(LoggerConfig{
		...base_cfg
		max_message_bytes: 513
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_logger(LoggerConfig{
		...base_cfg
		redactor: observe.RedactorRef{}
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_logger(LoggerConfig{
		...base_cfg
		clock: observe.ClockRef{}
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_logger(LoggerConfig{
		...base_cfg
		sink: LogSinkRef{}
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut ok_target := []u8{len: 128, init: `x`}
	defer {
		unsafe { ok_target.free() }
	}
	ok_str := ok_target.bytestr()
	defer {
		unsafe { ok_str.free() }
	}
	mut l := new_logger(LoggerConfig{
		...base_cfg
		target: ok_str
	})!
	l.destroy()
	l.destroy()
}

fn test_uninitialized_logger() {
	mut zero := Logger{}
	assert zero.is_closed()
	assert zero.stats() == LoggerStats{}
	empty := []observe.AttrView{}

	if _ := zero.emit(.info, 'msg', empty) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero.emit_with_trace(.info, observe.TraceContext{}, 'msg', empty) {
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
	if _ := zero.with_attrs(empty) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero.clone_handle() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	zero.close()
	zero.destroy()
}

fn test_emit_validation_order_and_filtering() {
	mut env := new_test_env(8)!
	defer {
		env.destroy()
	}
	env.init_clock()!
	// Use a failing clock to prove filtered records do NOT read the clock.
	fail_clk := observe.custom_clock_ref(failing_wall_cb, unsafe { nil }, bctx.system_monotonic_source())!
	mut l := new_logger(LoggerConfig{
		target:            'filter-test'
		min_level:         .warn
		max_attrs:         2
		max_message_bytes: 64
		overflow:          .reject
		redactor:          env.rref
		clock:             fail_clk
		sink:              env.sref
	})!
	defer {
		l.destroy()
	}

	empty := []observe.AttrView{}
	// Below min_level with invalid UTF-8 and failing clock: filtered immediately with 0 errors.
	l.debug('\xff\xfe', empty)!
	l.trace('ignored', empty)!
	assert l.stats().filtered == 2
	assert env.sink.len() == 0

	// Level.unset -> err_invalid_level, rejected++
	if _ := l.emit(.unset, 'bad level', empty) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_level
		errors.destroy_error(err)
	}
	assert l.stats().rejected == 1

	// Invalid TraceContext -> err_invalid_input, rejected++
	if _ := l.emit_with_trace(.warn, observe.TraceContext{}, 'bad trace', empty) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	assert l.stats().rejected == 2

	// Rev B11: NaN attr -> 40107, over-long key -> 40106, failing clock -> clock error (each rejected++, 0 sink calls)
	mut nan_attrs := [observe.attr_int('a', 1), observe.attr_float('b', math.nan())]
	defer {
		unsafe { nan_attrs.free() }
	}
	if _ := l.warn('nan attr', nan_attrs) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	assert l.stats().rejected == 3
	assert env.sink.len() == 0

	long_key := 'kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkX'
	mut long_key_attrs := [observe.attr_int(long_key, 1)]
	defer {
		unsafe { long_key_attrs.free() }
	}
	if _ := l.warn('long key', long_key_attrs) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert l.stats().rejected == 4
	assert env.sink.len() == 0

	if _ := l.warn('clock boom', empty) {
		assert false
	} else {
		assert errors.code_of(err) == test_err_sink_boom
		errors.destroy_error(err)
	}
	assert l.stats().rejected == 5
	assert env.sink.len() == 0

	// Close logger: even .unset or below min_level returns err_closed and increments rejected.
	l.close()
	l.close()
	assert l.is_closed()
	if _ := l.emit(.unset, 'closed', empty) {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	if _ := l.debug('closed', empty) {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	if _ := l.flush() {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	if _ := l.clone_handle() {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	if _ := l.with_attrs(empty) {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	st := l.stats()
	assert st.rejected == 7
	assert st.filtered == 2
	assert st.emitted == 0
	assert env.sink.len() == 0
}

struct RawInspectState {
mut:
	saw_record     bool
	message_ok     bool
	attrs_len      int
	attr0_redacted bool
	attr1_redacted bool
	attr2_plain_ok bool
	leaked_secret  bool
}

fn raw_inspect_write(data voidptr, rec LogRecordView) ! {
	mut st := unsafe { &RawInspectState(data) }
	st.saw_record = true
	st.message_ok = rec.message == '[REDACTED]' && rec.message_redacted
	st.attrs_len = rec.attrs.len
	if rec.attrs.len == 3 {
		st.attr0_redacted = rec.attrs[0].kind == .redacted && rec.attrs[0].str_val == '[REDACTED]'
		st.attr1_redacted = rec.attrs[1].kind == .redacted && rec.attrs[1].str_val == '[REDACTED]'
		st.attr2_plain_ok = rec.attrs[2].kind == .str_val && rec.attrs[2].str_val == 'ok'
	}
	if rec.message.contains('hunter2') || rec.message.contains('tok_raw') {
		st.leaked_secret = true
	}
	for a in rec.attrs {
		if a.str_val.contains('hunter2') || a.str_val.contains('tok_raw') {
			st.leaked_secret = true
		}
	}
}

fn test_redaction_and_raw_callback_view_inspection() {
	mut env := new_test_env(8)!
	defer {
		env.destroy()
	}
	env.init_clock()!

	mut raw := RawInspectState{}
	raw_sink := new_log_sink_ref(raw_inspect_write, unsafe { nil }, voidptr(&raw))!
	mut l := new_logger(LoggerConfig{
		target:            'redact-svc'
		min_level:         .trace
		max_attrs:         4
		max_message_bytes: 128
		overflow:          .reject
		redactor:          env.rref
		clock:             env.clk
		sink:              raw_sink
	})!
	defer {
		l.destroy()
	}

	mut attrs := [
		observe.attr_str('token', 'tok_raw'),
		observe.attr_redacted('forged'),
		observe.attr_str('safe', 'ok'),
	]
	defer {
		unsafe { attrs.free() }
	}
	l.info('password=hunter2', attrs)!
	assert raw.saw_record
	assert raw.message_ok
	assert raw.attrs_len == 3
	assert raw.attr0_redacted
	assert raw.attr1_redacted
	assert raw.attr2_plain_ok
	assert !raw.leaked_secret
	assert l.stats().redacted_fields == 3
	assert l.stats().emitted == 1

	// Adv #3: multiline JSON secret message redacted before raw callback
	raw.saw_record = false
	raw.message_ok = false
	l.info('{"password"\r\n:"hunter2"}', attrs)!
	assert raw.saw_record
	assert raw.message_ok
	assert !raw.leaked_secret
	assert l.stats().emitted == 2
}

fn test_overflow_reject_truncate_and_levels() {
	mut env := new_test_env(16)!
	defer {
		env.destroy()
	}
	env.init_clock()!

	mut lr := new_logger(LoggerConfig{
		target:            'reject-svc'
		min_level:         .trace
		max_attrs:         2
		max_message_bytes: 12
		overflow:          .reject
		redactor:          env.rref
		clock:             env.clk
		sink:              env.sref
	})!
	defer {
		lr.destroy()
	}

	mut three_attrs := [
		observe.attr_int('a', 1),
		observe.attr_int('b', 2),
		observe.attr_int('c', 3),
	]
	defer {
		unsafe { three_attrs.free() }
	}
	if _ := lr.info('ok', three_attrs) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	empty := []observe.AttrView{}
	if _ := lr.info('message is longer than 12 bytes', empty) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert lr.stats().rejected == 2
	assert env.sink.len() == 0

	mut lt := new_logger(LoggerConfig{
		target:            'trunc-svc'
		min_level:         .trace
		max_attrs:         2
		max_message_bytes: 12
		overflow:          .truncate
		redactor:          env.rref
		clock:             env.clk
		sink:              env.sref
	})!
	defer {
		lt.destroy()
	}
	lt.trace('hello world!!', three_attrs)!
	lt.debug('d', empty)!
	lt.info('i', empty)!
	lt.warn('w', empty)!
	lt.err('e', empty)!
	lt.fatal('f', empty)!
	lt.flush()!
	assert lt.stats().emitted == 6
	assert lt.stats().truncated_records == 1
	assert env.sink.len() == 6
	assert env.sink.records[0].view().level == .trace
	assert env.sink.records[0].view().message == 'hello world!'
	assert env.sink.records[0].view().attrs.len == 2
	assert env.sink.records[1].view().level == .debug
	assert env.sink.records[2].view().level == .info
	assert env.sink.records[3].view().level == .warn
	assert env.sink.records[4].view().level == .err
	assert env.sink.records[5].view().level == .fatal
}

fn test_with_attrs_independence_and_ordering() {
	mut env := new_test_env(8)!
	defer {
		env.destroy()
	}
	env.init_clock()!

	mut parent := new_logger(LoggerConfig{
		target:            'parent'
		min_level:         .info
		max_attrs:         3
		max_message_bytes: 64
		overflow:          .reject
		redactor:          env.rref
		clock:             env.clk
		sink:              env.sref
	})!
	mut p_destroyed := false
	defer {
		if !p_destroyed {
			parent.destroy()
		}
	}

	mut b1 := [observe.attr_str('service', 'api')]
	defer {
		unsafe { b1.free() }
	}
	mut child1 := parent.with_attrs(b1)!
	defer {
		child1.destroy()
	}

	mut b2 := [observe.attr_str('secret', 's3cr3t')]
	defer {
		unsafe { b2.free() }
	}
	mut child2 := child1.with_attrs(b2)!
	defer {
		child2.destroy()
	}

	// Exceeding max_attrs in with_attrs under .reject fails without mutating child2.
	mut b3 := [observe.attr_int('x', 1), observe.attr_int('y', 2)]
	defer {
		unsafe { b3.free() }
	}
	if _ := child2.with_attrs(b3) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Close and destroy parent; child2 must remain open and functional!
	parent.close()
	parent.destroy()
	p_destroyed = true
	assert !child2.is_closed()

	mut call_attrs := [observe.attr_uint('req_id', 99)]
	defer {
		unsafe { call_attrs.free() }
	}
	tid := observe.parse_trace_id('4bf92f3577b34da6a3ce929d0e0e4736')!
	sid := observe.parse_span_id('00f067aa0ba902b7')!
	tc := observe.new_trace_context(tid, sid, observe.trace_flags(observe.trace_flag_sampled),
		false)!
	child2.emit_with_trace(.info, tc, 'handled', call_attrs)!
	assert child2.stats().emitted == 1
	assert child2.stats().redacted_fields == 1
	assert env.sink.len() == 1
	v := env.sink.records[0].view()
	assert v.has_trace
	assert v.trace_ctx.wire_equals(tc)
	assert v.attrs.len == 3
	assert v.attrs[0].key == 'service' && v.attrs[0].str_val == 'api'
	assert v.attrs[1].key == 'secret' && v.attrs[1].kind == .redacted
	assert v.attrs[2].key == 'req_id' && v.attrs[2].uint_val == 99

	// Rev B12: with_attrs under .truncate with 3 attrs and max_attrs == 2 -> surviving keys a, b;
	// NaN attr in with_attrs -> 40107 (0 leaks); over-long string attr -> truncated_records == 1.
	mut lt := new_logger(LoggerConfig{
		target:            'trunc-with'
		min_level:         .info
		max_attrs:         2
		max_message_bytes: 64
		overflow:          .truncate
		redactor:          env.rref
		clock:             env.clk
		sink:              env.sref
	})!
	defer {
		lt.destroy()
	}
	mut three := [observe.attr_int('a', 1), observe.attr_int('b', 2), observe.attr_int('c', 3)]
	defer {
		unsafe { three.free() }
	}
	mut ct := lt.with_attrs(three)!
	defer {
		ct.destroy()
	}
	mut empty_a := []observe.AttrView{}
	ct.info('ok', empty_a)!
	assert env.sink.len() == 2
	vt := env.sink.records[1].view()
	assert vt.attrs.len == 2
	assert vt.attrs[0].key == 'a'
	assert vt.attrs[1].key == 'b'

	mut bad_nan := [observe.attr_int('ok', 1), observe.attr_float('bad', math.nan())]
	defer {
		unsafe { bad_nan.free() }
	}
	if _ := lt.with_attrs(bad_nan) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	// env.red has max_value_bytes=128 and value_overflow=.truncate; 130-byte value triggers truncation.
	long_val := 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
	mut ov_attrs := [observe.attr_str('k', long_val)]
	defer {
		unsafe { ov_attrs.free() }
	}
	mut lt2 := new_logger(LoggerConfig{
		target:            'trunc-val'
		min_level:         .info
		max_attrs:         2
		max_message_bytes: 64
		overflow:          .truncate
		redactor:          env.rref
		clock:             env.clk
		sink:              env.sref
	})!
	defer {
		lt2.destroy()
	}
	lt2.info('ok', ov_attrs)!
	assert lt2.stats().truncated_records == 1
}

fn test_log_record_clone_after_destroy() {
	wall := bclock.new_timestamp(1_700_000_005, 123, 0, .utc_z, 0, .manual)!
	mut attrs := []observe.AttrView{cap: 3}
	attrs << observe.attr_str('k1', 'v1')
	attrs << observe.attr_int('k2', -42)
	attrs << observe.attr_bool('k3', true)
	mut rec_box := []LogRecord{cap: 1}
	rec_box << record_from_view(LogRecordView{
		timestamp: wall
		level:     .warn
		target:    'rec-target'
		message:   'rec-message'
		attrs:     attrs
	})
	unsafe { attrs.free() }
	mut cloned_box := []LogRecord{cap: 1}
	cloned_box << rec_box[0].clone()
	rec_box[0].destroy()
	rec_box[0].destroy()
	unsafe { rec_box.free() }

	cv := cloned_box[0].view()
	assert cv.target == 'rec-target'
	assert cv.message == 'rec-message'
	assert cv.level == .warn
	assert cv.timestamp.unix_seconds() == 1_700_000_005
	assert cv.attrs.len == 3
	assert cv.attrs[0].key == 'k1' && cv.attrs[0].str_val == 'v1'
	assert cv.attrs[1].key == 'k2' && cv.attrs[1].int_val == -42
	assert cv.attrs[2].key == 'k3' && cv.attrs[2].bool_val

	cloned_box[0].destroy()
	cloned_box[0].destroy()
	unsafe { cloned_box.free() }
}

fn test_manual_clock_and_sink_error_accounting() {
	mut env := new_test_env(8)!
	defer {
		env.destroy()
	}
	env.init_clock()!

	mut l := new_logger(LoggerConfig{
		target:            'clk-svc'
		min_level:         .info
		max_attrs:         4
		max_message_bytes: 64
		overflow:          .reject
		redactor:          env.rref
		clock:             env.clk
		sink:              env.sref
	})!
	defer {
		l.destroy()
	}
	empty := []observe.AttrView{}
	l.info('first', empty)!
	env.mc.advance(3_000_000_000)!
	l.info('second', empty)!
	assert env.sink.records[0].view().timestamp.unix_seconds() == 1_700_000_000
	assert env.sink.records[1].view().timestamp.unix_seconds() == 1_700_000_003

	env.sink.fail_write = true
	if _ := l.info('boom', empty) {
		assert false
	} else {
		assert errors.code_of(err) == test_err_sink_boom
		errors.destroy_error(err)
	}
	env.sink.fail_flush = true
	if _ := l.flush() {
		assert false
	} else {
		assert errors.code_of(err) == test_err_sink_boom
		errors.destroy_error(err)
	}
	st := l.stats()
	assert st.emitted == 2
	assert st.sink_errors == 1
	assert st.flush_errors == 1
	assert st.emitted + st.filtered + st.rejected + st.sink_errors == 3
}

struct BarrierSink {
mut:
	entered u64
	release u64
	count   u64
}

fn barrier_write(data voidptr, _ LogRecordView) ! {
	mut b := unsafe { &BarrierSink(data) }
	stdatomic.store_u64(&b.entered, 1)
	for stdatomic.load_u64(&b.release) == 0 {
	}
	stdatomic.add_u64(&b.count, 1)
}

fn barrier_worker(l Logger) {
	mut lh := l
	defer {
		lh.destroy()
	}
	empty := []observe.AttrView{}
	lh.info('in-flight', empty) or {
		errors.destroy_error(err)
		panic('barrier worker emit failed')
	}
}

fn run_barrier_worker(l Logger) thread {
	return spawn barrier_worker(l)
}

fn test_close_admission_with_paused_callback_barrier() {
	mut env := new_test_env(2)!
	defer {
		env.destroy()
	}
	env.init_clock()!

	mut b := &BarrierSink{}
	defer {
		unsafe { free(b) }
	}
	bsink := new_log_sink_ref(barrier_write, unsafe { nil }, voidptr(b))!
	mut l := new_logger(LoggerConfig{
		target:            'barrier'
		min_level:         .info
		max_attrs:         2
		max_message_bytes: 64
		overflow:          .reject
		redactor:          env.rref
		clock:             env.clk
		sink:              bsink
	})!
	defer {
		l.destroy()
	}

	clone := l.clone_handle()!
	t := run_barrier_worker(clone)
	for stdatomic.load_u64(&b.entered) == 0 {
	}
	// Close while worker is paused inside sink.write; must not deadlock!
	l.close()
	assert l.is_closed()
	empty := []observe.AttrView{}
	if _ := l.info('after-close', empty) {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	stdatomic.store_u64(&b.release, 1)
	t.wait()

	assert stdatomic.load_u64(&b.count) == 1
	st := l.stats()
	assert st.emitted == 1
	assert st.rejected == 1
}

fn stress_worker(l Logger, count int) {
	mut lh := l
	defer {
		lh.destroy()
	}
	mut attrs := [observe.attr_str('worker', 'ok')]
	defer {
		unsafe { attrs.free() }
	}
	for i := 0; i < count; i++ {
		if i % 5 == 0 {
			lh.debug('filtered', attrs) or { errors.destroy_error(err) }
		} else if i % 7 == 0 {
			if _ := lh.emit(.unset, 'bad', attrs) {
			} else {
				errors.destroy_error(err)
			}
		} else {
			lh.info('ok', attrs) or {
				errors.destroy_error(err)
				panic('stress emit failed')
			}
		}
	}
}

fn run_stress_workers(l &Logger, n_threads int, per_thread int) ! {
	mut threads := []thread{cap: n_threads}
	defer {
		unsafe { threads.free() }
	}
	for i := 0; i < n_threads; i++ {
		h := l.clone_handle()!
		threads << spawn stress_worker(h, per_thread)
	}
	for i := 0; i < n_threads; i++ {
		threads[i].wait()
	}
}

fn test_multithread_clone_handle_stress() {
	mut env := new_test_env(256)!
	defer {
		env.destroy()
	}
	env.init_clock()!

	mut l := new_logger(LoggerConfig{
		target:            'stress'
		min_level:         .info
		max_attrs:         4
		max_message_bytes: 64
		overflow:          .reject
		redactor:          env.rref
		clock:             env.clk
		sink:              env.sref
	})!
	defer {
		l.destroy()
	}

	n_threads := 4
	per_thread := 50
	run_stress_workers(&l, n_threads, per_thread)!
	st := l.stats()
	assert st.emitted + st.filtered + st.rejected + st.sink_errors == u64(n_threads * per_thread)
	assert env.sink.len() == int(st.emitted)
}
