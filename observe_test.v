module observe

import base.clock as bclock
import base.context as bctx
import base.errors
import math

fn custom_wall_ok(_ voidptr) !bclock.Timestamp {
	return bclock.new_timestamp(1_700_000_123, 0, 0, .utc_z, 0, .manual)
}

fn id_worker(gen_ref IdGeneratorRef, count int) []TraceId {
	mut out := []TraceId{cap: count}
	for _ in 0 .. count {
		tid := gen_ref.next_trace_id() or {
			errors.destroy_error(err)
			panic('worker failed next_trace_id')
		}
		out << tid
	}
	return out
}

fn run_id_workers_test(gen_ref IdGeneratorRef, n_threads int, per_thread int, mut results []TraceId) {
	mut threads := []thread []TraceId{cap: n_threads}
	defer {
		unsafe { threads.free() }
	}
	for _ in 0 .. n_threads {
		threads << spawn id_worker(gen_ref, per_thread)
	}
	for i := 0; i < n_threads; i++ {
		mut part := threads[i].wait()
		for j := 0; j < part.len; j++ {
			results[i * per_thread + j] = part[j]
		}
		unsafe { part.free() }
	}
}

fn test_version_and_constants() {
	assert version == '0.3.1'
	assert trace_id_bytes == 16
	assert span_id_bytes == 8
	assert traceparent_v00_len == 55
	assert trace_flag_sampled == u8(0x01)
}

fn test_clock_ref_system_manual_custom_and_invalid() {
	zero := ClockRef{}
	assert !zero.is_valid()
	assert !zero.mono_source().is_valid()
	if _ := zero.now_wall() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero.now_mono_ns() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	if _ := system_clock_ref(.unset) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_clock
		errors.destroy_error(err)
	}
	if _ := system_clock_ref(.manual) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_clock
		errors.destroy_error(err)
	}

	sys_utc := system_clock_ref(.system_utc)!
	assert sys_utc.is_valid()
	assert sys_utc.mono_source().is_valid()
	w1 := sys_utc.now_wall()!
	assert w1.is_valid()
	_ := sys_utc.now_mono_ns()!

	sys_local := system_clock_ref(.system_local)!
	assert sys_local.is_valid()
	w2 := sys_local.now_wall()!
	assert w2.is_valid()

	uninit_mc := bclock.ManualClock{}
	if _ := manual_clock_ref(uninit_mc) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_clock
		errors.destroy_error(err)
	}

	init_wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := bclock.new_manual_clock(init_wall, 5000)!
	defer {
		mc.destroy()
	}
	mref := manual_clock_ref(mc)!
	assert mref.is_valid()
	assert mref.now_mono_ns()! == 5000
	mw1 := mref.now_wall()!
	assert mw1.unix_seconds() == 1_700_000_000
	mc.advance(2_000_000_000)!
	assert mref.now_mono_ns()! == 2_000_005_000
	assert mref.now_wall()!.unix_seconds() == 1_700_000_002

	if _ := custom_clock_ref(unsafe { nil }, unsafe { nil }, bctx.system_monotonic_source()) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_clock
		errors.destroy_error(err)
	}
	if _ := custom_clock_ref(custom_wall_ok, unsafe { nil }, bctx.MonotonicClockRef{}) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_clock
		errors.destroy_error(err)
	}
	cref := custom_clock_ref(custom_wall_ok, unsafe { nil }, bctx.system_monotonic_source())!
	assert cref.is_valid()
	cw := cref.now_wall()!
	assert cw.unix_seconds() == 1_700_000_123
}

fn test_trace_and_span_ids() {
	if _ := trace_id_from_bytes([16]u8{}) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	if _ := span_id_from_bytes([8]u8{}) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	tid := parse_trace_id('4bf92f3577b34da6a3ce929d0e0e4736')!
	assert tid.is_valid()
	hex_tid := tid.format_hex()!
	defer {
		unsafe { hex_tid.free() }
	}
	assert hex_tid == '4bf92f3577b34da6a3ce929d0e0e4736'

	mut small_buf := []u8{len: 10}
	defer {
		unsafe { small_buf.free() }
	}
	if _ := tid.format_hex_into(mut small_buf) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}

	sid := parse_span_id('00f067aa0ba902b7')!
	assert sid.is_valid()
	hex_sid := sid.format_hex()!
	defer {
		unsafe { hex_sid.free() }
	}
	assert hex_sid == '00f067aa0ba902b7'

	if _ := (TraceId{}).format_hex() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := (SpanId{}).format_hex() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	fl := trace_flags(0xfe)
	assert fl.raw() == 0xfe
	assert !fl.is_sampled()
	fl_on := fl.with_sampled(true)
	assert fl_on.raw() == 0xff
	assert fl_on.is_sampled()
	fl_off := fl_on.with_sampled(false)
	assert fl_off.raw() == 0xfe
	assert !fl_off.is_sampled()

	// Asymmetric byte array format_hex() against hand-written hex string (Rev B14)
	asym_t := trace_id_from_bytes([u8(0x01), 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc,
		0xba, 0x98, 0x76, 0x54, 0x32, 0x10]!)!
	asym_t_hex := asym_t.format_hex()!
	defer {
		unsafe { asym_t_hex.free() }
	}
	assert asym_t_hex == '0123456789abcdeffedcba9876543210'

	asym_s := span_id_from_bytes([u8(0x01), 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]!)!
	asym_s_hex := asym_s.format_hex()!
	defer {
		unsafe { asym_s_hex.free() }
	}
	assert asym_s_hex == '0123456789abcdef'
}

fn test_traceparent_parse_and_format() {
	canonical := '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'
	tc := parse_traceparent(canonical)!
	assert tc.is_valid()
	assert tc.version() == 0
	assert tc.is_sampled()
	assert tc.remote()
	formatted := format_traceparent(tc)!
	defer {
		unsafe { formatted.free() }
	}
	assert formatted == canonical

	local_tc := new_trace_context(tc.trace_id(), tc.span_id(), tc.flags(), false)!
	assert !local_tc.remote()
	assert local_tc.wire_equals(tc)

	// wire_equals differs when trace_id, span_id, or flags differ individually (Rev B14)
	other_tid := parse_trace_id('4bf92f3577b34da6a3ce929d0e0e4737')!
	other_sid := parse_span_id('00f067aa0ba902b8')!
	diff_tid := new_trace_context(other_tid, tc.span_id(), tc.flags(), false)!
	diff_sid := new_trace_context(tc.trace_id(), other_sid, tc.flags(), false)!
	diff_fl := new_trace_context(tc.trace_id(), tc.span_id(), trace_flags(0x00), false)!
	assert !tc.wire_equals(diff_tid)
	assert !tc.wire_equals(diff_sid)
	assert !tc.wire_equals(diff_fl)

	tc_fe := parse_traceparent('00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-fe')!
	assert tc_fe.flags().raw() == 0xfe
	assert !tc_fe.is_sampled()

	mut bad_40005 := [
		'00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\n',
		'00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01',
		'00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
		'00-00000000000000000000000000000000-00f067aa0ba902b7-01',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01',
		'ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0g',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7_01',
		'zz-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
		'0G-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01',
	]
	defer {
		unsafe { (&array(&bad_40005)).free() }
	}
	for bad in bad_40005 {
		if _ := parse_traceparent(bad) {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_traceparent
			assert errors.category_of(err) == .invalid_input
			errors.destroy_error(err)
		}
	}

	mut unsup_versions := [
		'01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
		'fe-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
	]
	defer {
		unsafe { (&array(&unsup_versions)).free() }
	}
	for uv in unsup_versions {
		if _ := parse_traceparent(uv) {
			assert false
		} else {
			assert errors.code_of(err) == err_unsupported_version
			assert errors.category_of(err) == .unsupported
			errors.destroy_error(err)
		}
	}

	if _ := format_traceparent(TraceContext{}) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	mut small_tp := []u8{len: 54}
	defer {
		unsafe { small_tp.free() }
	}
	if _ := format_traceparent_into(tc, mut small_tp) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
}

fn test_id_generator_move_and_concurrent_tsan() {
	if _ := new_id_generator(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut g1 := new_id_generator(42)!
	ref1 := g1.ref()!
	mut moved_g1 := g1
	defer {
		moved_g1.destroy()
		moved_g1.destroy()
	}
	assert ref1.is_valid()

	mut g2 := new_id_generator(42)!
	defer {
		g2.destroy()
	}
	t1 := ref1.next_trace_id()!
	t2 := g2.next_trace_id()!
	assert t1.equals(t2)
	s1 := moved_g1.next_span_id()!
	s2 := g2.next_span_id()!
	assert s1.equals(s2)

	// Multi-threaded TSan stress
	n_threads := 4
	per_thread := 25
	mut results := []TraceId{len: n_threads * per_thread}
	defer {
		unsafe { results.free() }
	}
	run_id_workers_test(ref1, n_threads, per_thread, mut results)
	for i := 0; i < results.len; i++ {
		assert results[i].is_valid()
	}

	zero_ref := IdGeneratorRef{}
	assert !zero_ref.is_valid()
	if _ := zero_ref.next_trace_id() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_redactor_config_validation_and_move() {
	mut keys := ['secret', 'token', 'password', 'authorization']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut subs := ['Bearer ']
	defer {
		unsafe { (&array(&subs)).free() }
	}

	if _ := new_redactor(RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            5
		max_input_bytes:            128
		value_overflow:             .truncate
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_redactor(RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            64
		max_input_bytes:            32
		value_overflow:             .truncate
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut red := new_redactor(RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            64
		max_input_bytes:            128
		value_overflow:             .truncate
	})!
	rref := red.ref()!
	mut moved_red := red
	defer {
		moved_red.destroy()
		moved_red.destroy()
	}
	assert rref.is_valid()
	assert rref.replacement() == '[REDACTED]'
	assert rref.max_key_bytes() == 64
	assert rref.max_value_bytes() == 64
	assert rref.max_input_bytes() == 128

	mut a := rref.sanitize_attr(attr_int('API_SECRET_PIN', 987654))!
	defer {
		a.destroy()
		a.destroy()
	}
	assert a.is_redacted()
	assert a.view().is_redacted()
	assert a.view().str_val == '[REDACTED]'
	assert a.view().int_val == 0
	assert a.view().uint_val == 0
	assert a.view().float_val == 0.0
	assert !a.view().bool_val

	// Forged .redacted attr with payloads must be scrubbed
	mut forged := rref.sanitize_attr(AttrView{
		key:       'safe_key'
		kind:      .redacted
		str_val:   'leaked'
		int_val:   42
		uint_val:  99
		float_val: 3.14
		bool_val:  true
	})!
	defer {
		forged.destroy()
	}
	assert forged.is_redacted()
	assert forged.view().str_val == '[REDACTED]'
	assert forged.view().int_val == 0
	assert forged.view().uint_val == 0
	assert forged.view().float_val == 0.0
	assert !forged.view().bool_val

	// Error field bridge
	ef_red := errors.FieldView{
		key:      'normal_name'
		value:    'raw'
		redacted: true
	}
	mut bridged := rref.sanitize_attr(attr_from_error_field(ef_red))!
	defer {
		bridged.destroy()
	}
	assert bridged.is_redacted()
	assert bridged.view().str_val == '[REDACTED]'

	// NaN / Inf rejection
	if _ := rref.sanitize_attr(attr_float('score', math.nan())) {
		assert false
	} else {
		assert errors.code_of(err) == err_nan_or_inf
		errors.destroy_error(err)
	}
	if _ := rref.sanitize_attr(attr_float('score', math.inf(1))) {
		assert false
	} else {
		assert errors.code_of(err) == err_nan_or_inf
		errors.destroy_error(err)
	}
}

fn test_redactor_text_scanning_and_utf8_truncation() {
	mut keys := ['secret', 'token', 'password', 'authorization']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut subs := ['Bearer ']
	defer {
		unsafe { (&array(&subs)).free() }
	}
	mut red := new_redactor(RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              32
		max_value_bytes:            32
		max_input_bytes:            64
		value_overflow:             .truncate
	})!
	defer {
		red.destroy()
	}

	assert red.is_sensitive_text('password=foo')
	assert red.is_sensitive_text('password = foo')
	assert red.is_sensitive_text('Authorization: Bearer x')
	assert red.is_sensitive_text('"password":"x"')
	assert red.is_sensitive_text('ok token expired; token=secret')
	assert red.is_sensitive_text('line1\npassword\t: 123')
	assert !red.is_sensitive_text('token expired normally')

	s1, r1 := red.sanitize_text('prefix-padding-Bearer supersecret999', 16, .truncate)!
	defer {
		unsafe { s1.free() }
	}
	assert r1
	assert s1 == '[REDACTED]'

	s2, r2 := red.sanitize_text('token expired normally', 32, .truncate)!
	defer {
		unsafe { s2.free() }
	}
	assert !r2
	assert s2 == 'token expired normally'

	// max_bytes < replacement.len on matched secret -> err_limit_exceeded
	if _, _ := red.sanitize_text('password=123', 4, .truncate) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// input > max_input_bytes -> err_limit_exceeded before scanning
	long_in := 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
	if _, _ := red.sanitize_text(long_in, 32, .truncate) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// UTF-8 safe truncation: 'abc' (3) + '😀' (4) + '😀' (4) = 11 bytes, limit 9 -> 7 bytes
	utf8_in := 'abc😀😀'
	trunc, r3 := red.sanitize_text(utf8_in, 9, .truncate)!
	defer {
		unsafe { trunc.free() }
	}
	assert !r3
	assert trunc.len == 7
	assert is_valid_utf8(trunc)
	assert trunc == 'abc😀'

	// Adv #3: multiline JSON whitespace (\n and \r\n) before ':'
	mj1, mr1 := red.sanitize_text('{"password"\n:"topsecret42"}', 32, .truncate)!
	defer {
		unsafe { mj1.free() }
	}
	assert mr1
	assert mj1 == '[REDACTED]'

	mj2, mr2 := red.sanitize_text('{"password"\r\n:"topsecret42"}', 32, .truncate)!
	defer {
		unsafe { mj2.free() }
	}
	assert mr2
	assert mj2 == '[REDACTED]'

	// Adv #2: dynamic attr key containing sensitive value pattern -> 40003,
	// while ordinary sensitive key 'password' still redacts its value.
	if _ := red.sanitize_attr(attr_str('Bearer secret', 'val')) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	if _ := red.sanitize_attr(attr_str('password=hunter2', 'val')) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	mut ok_pw := red.sanitize_attr(attr_str('password', 'hunter2'))!
	defer {
		ok_pw.destroy()
	}
	assert ok_pw.is_redacted()
	assert ok_pw.view().str_val == '[REDACTED]'

	// Rev B17: sanitize_attr key validation and value_overflow .reject
	if _ := red.sanitize_attr(attr_str('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'v')) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if _ := red.sanitize_attr(attr_str('', 'v')) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	if _ := red.sanitize_attr(attr_str('a\nb', 'v')) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	if _ := red.sanitize_attr(AttrView{ key: 'k', kind: .unset }) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	mut rej_red := new_redactor(RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		max_key_bytes:   32
		max_value_bytes: 10
		max_input_bytes: 64
		value_overflow:  .reject
	})!
	defer {
		rej_red.destroy()
	}
	if _ := rej_red.sanitize_attr(attr_str('ok', '12345678901')) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn ac_read_worker(r RedactorRef, iterations int) int {
	mut hits := 0
	for i := 0; i < iterations; i++ {
		if r.is_sensitive_key('user_api_token_v2') {
			hits++
		}
		if r.is_sensitive_text('payload {"PASSWORD"\r\n: "hunter2"}') {
			hits++
		}
		if !r.is_sensitive_text('benign log route=/orders status=200') {
			hits++
		}
		if r.is_sensitive_text('hdr: Bearer_raw_xyz') {
			hits++
		}
		if (i & 3) == 0 {
			s, was_red := r.sanitize_text('ok secret_pin=42', 32, .truncate) or {
				errors.destroy_error(err)
				panic('worker sanitize_text failed')
			}
			if was_red && s == '[REDACTED]' {
				hits++
			}
			unsafe { s.free() }
		}
	}
	return hits
}

fn test_redactor_aho_corasick_crossover_and_concurrency() {
	// Below crossover (< 8 total patterns): linear fast path (has_ac == false).
	mut small_keys := ['secret', 'token', 'password']
	defer {
		unsafe { (&array(&small_keys)).free() }
	}
	mut small_red := new_redactor(RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: small_keys
			replacement:    '[REDACTED]'
		}
		max_key_bytes:   64
		max_value_bytes: 64
		max_input_bytes: 256
		value_overflow:  .truncate
	})!
	defer {
		small_red.destroy()
	}
	assert !small_red.state.has_ac
	assert small_red.is_sensitive_key('MY_TOKEN')
	assert small_red.is_sensitive_text('password" \t: 1')
	assert !small_red.is_sensitive_text('password"" : 1')
	assert !small_red.is_sensitive_text('password ": 1')

	// At/above crossover (>= 8 total patterns): alphabet-compressed dense AC automaton.
	mut big_keys := [
		'pass',
		'password',
		'token',
		'api_token',
		'secret',
		'secret_pin',
		'authorization',
		'cookie',
		'café',
	]
	mut big_subs := ['Bearer_raw_', 'sk_live_']
	defer {
		unsafe {
			(&array(&big_keys)).free()
			(&array(&big_subs)).free()
		}
	}
	mut big_red := new_redactor(RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: big_keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: big_subs
		max_key_bytes:              64
		max_value_bytes:            128
		max_input_bytes:            65536
		value_overflow:             .truncate
	})!
	assert big_red.state.has_ac
	assert big_red.state.ac.dense

	// Verify key vs value distinction, case-folding, UTF-8, quotes, whitespace, delimiters.
	assert big_red.is_sensitive_key('user_api_token')
	assert big_red.is_sensitive_key('PASS')
	assert big_red.is_sensitive_key('my_café_key')
	assert !big_red.is_sensitive_key('Bearer_raw_123')
	assert !big_red.is_sensitive_key('benign_field')

	assert big_red.is_sensitive_text('Bearer_raw_123')
	assert big_red.is_sensitive_text('SK_LIVE_abc')
	assert big_red.is_sensitive_text('password=1')
	assert big_red.is_sensitive_text("PASS' \r\n\t: x")
	assert big_red.is_sensitive_text('"café": 123')
	assert !big_red.is_sensitive_text('password')
	assert !big_red.is_sensitive_text('password""=1')
	assert !big_red.is_sensitive_text('password "=1')
	assert !big_red.is_sensitive_text('pass word=1')

	// Adversarial long whitespace run without delimiter (linear-time check on both paths).
	mut ws_buf := []u8{cap: 4120}
	for b in 'password' {
		ws_buf << b
	}
	for _ in 0 .. 4096 {
		ws_buf << ` `
	}
	ws_buf << `x`
	ws_text := ws_buf.bytestr()
	unsafe { ws_buf.free() }
	defer {
		unsafe { ws_text.free() }
	}
	assert !big_red.is_sensitive_text(ws_text)
	assert !small_red.is_sensitive_text(ws_text)

	// Concurrent read-only safety via RedactorRef under TSan.
	rref := big_red.ref()!
	n_threads := 4
	iters := 64
	mut ths := []thread int{cap: n_threads}
	defer {
		unsafe {
			ths.free()
		}
	}
	for _ in 0 .. n_threads {
		ths << spawn ac_read_worker(rref, iters)
	}
	for t := 0; t < n_threads; t++ {
		assert ths[t].wait() == iters * 4 + (iters / 4)
	}

	// Idempotent destroy releases automaton cleanly under LSan.
	big_red.destroy()
	big_red.destroy()
	assert !big_red.is_valid()
	assert !big_red.is_sensitive_key('password')
	assert !big_red.is_sensitive_text('password=1')
}

fn test_redactor_rejects_sensitive_replacement_and_preserves_idempotence() {
	mut keys := ['password', 'secret', 'token']
	mut subs := ['Bearer ']
	defer {
		unsafe {
			(&array(&keys)).free()
			(&array(&subs)).free()
		}
	}

	// Reject sensitive replacements across exact, case-folded, and quoted/whitespace kv shapes.
	mut bad_reps := [
		'Bearer [REDACTED]',
		'BEARER [REDACTED]',
		'password=REDACTED',
		'PassWord : masked',
		'token" \t: x',
		"secret'\t=1",
	]
	defer {
		unsafe { (&array(&bad_reps)).free() }
	}
	for i := 0; i < bad_reps.len; i++ {
		if _ := new_redactor(RedactionConfig{
			policy:                     errors.RedactionPolicy{
				sensitive_keys: keys
				replacement:    bad_reps[i]
			}
			sensitive_value_substrings: subs
			max_key_bytes:              64
			max_value_bytes:            64
			max_input_bytes:            256
			value_overflow:             .truncate
		})
		{
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_config
			errors.destroy_error(err)
		}
	}

	// Negative boundary: bare sensitive key word without '=' or ':' is NOT sensitive text and must succeed.
	mut bare_red := new_redactor(RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    'password'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            64
		max_input_bytes:            256
		value_overflow:             .truncate
	})!
	defer {
		bare_red.destroy()
	}
	assert !bare_red.is_sensitive_text(bare_red.replacement())

	// At/above Aho-Corasick crossover (>= 8 total patterns): same rejection + idempotence parity.
	mut ac_keys := [
		'password',
		'secret',
		'token',
		'api_key',
		'cookie',
		'auth',
		'credential',
		'session',
	]
	defer {
		unsafe { (&array(&ac_keys)).free() }
	}
	for i := 0; i < bad_reps.len; i++ {
		if _ := new_redactor(RedactionConfig{
			policy:                     errors.RedactionPolicy{
				sensitive_keys: ac_keys
				replacement:    bad_reps[i]
			}
			sensitive_value_substrings: subs
			max_key_bytes:              64
			max_value_bytes:            64
			max_input_bytes:            256
			value_overflow:             .truncate
		})
		{
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_config
			errors.destroy_error(err)
		}
	}
	mut ac_red := new_redactor(RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: ac_keys
			replacement:    'SECRET_MASKED'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            64
		max_input_bytes:            256
		value_overflow:             .truncate
	})!
	defer {
		ac_red.destroy()
	}
	assert ac_red.state.has_ac
	assert !ac_red.is_sensitive_text(ac_red.replacement())
	s, was_red := ac_red.sanitize_text('hdr: Bearer \x00topsecret', 64, .truncate)!
	defer {
		unsafe { s.free() }
	}
	assert was_red
	assert s == 'SECRET_MASKED'
	assert !ac_red.is_sensitive_text(s)
}
