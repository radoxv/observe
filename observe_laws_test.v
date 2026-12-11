module observe

import base.errors

struct LawRng {
mut:
	s u64
}

fn (mut r LawRng) next() u64 {
	r.s += u64(0x9e3779b97f4a7c15)
	mut z := r.s
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	return z ^ (z >> 31)
}

// Independent UTF-8 decoder oracle (RFC 3629) — never calls observe.is_valid_utf8.
fn oracle_valid_utf8(s string) bool {
	mut idx := 0
	for idx < s.len {
		b0 := int(s[idx])
		if b0 < 0x80 {
			idx++
			continue
		}
		if b0 >= 0xc2 && b0 <= 0xdf {
			if idx + 1 >= s.len {
				return false
			}
			b1 := int(s[idx + 1])
			if (b1 & 0xc0) != 0x80 {
				return false
			}
			idx += 2
			continue
		}
		if b0 >= 0xe0 && b0 <= 0xef {
			if s.len - idx <= 2 {
				return false
			}
			b1 := int(s[idx + 1])
			b2 := int(s[idx + 2])
			if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 {
				return false
			}
			cp := ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f)
			if cp < 0x0800 || (cp >= 0xd800 && cp <= 0xdfff) {
				return false
			}
			idx += 3
			continue
		}
		if b0 >= 0xf0 && b0 <= 0xf4 {
			if s.len - idx <= 3 {
				return false
			}
			b1 := int(s[idx + 1])
			b2 := int(s[idx + 2])
			b3 := int(s[idx + 3])
			if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 || (b3 & 0xc0) != 0x80 {
				return false
			}
			cp := ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f)
			if cp < 0x10000 || cp > 0x10ffff {
				return false
			}
			idx += 4
			continue
		}
		return false
	}
	return true
}

fn oracle_is_lower_hex_str(s string, start int, len int) bool {
	for i := start; i < start + len; i++ {
		c := s[i]
		if !((c >= `0` && c <= `9`) || (c >= `a` && c <= `f`)) {
			return false
		}
	}
	return true
}

fn test_law_w3c_traceparent_roundtrip_and_flags() {
	seed := u64(0x123456789abcdef0)
	mut rng := LawRng{
		s: seed
	}
	for iter := 0; iter < 64; iter++ {
		mut tbytes := [16]u8{}
		mut sbytes := [8]u8{}
		for i := 0; i < 16; i++ {
			tbytes[i] = u8(rng.next() & 0xff)
		}
		tbytes[0] |= 0x01
		for i := 0; i < 8; i++ {
			sbytes[i] = u8(rng.next() & 0xff)
		}
		sbytes[0] |= 0x01
		fl_byte := u8(rng.next() & 0xff)
		tid := trace_id_from_bytes(tbytes)!
		sid := span_id_from_bytes(sbytes)!
		tc := new_trace_context(tid, sid, trace_flags(fl_byte), false)!
		formatted := format_traceparent(tc)!
		assert formatted.len == 55, 'seed=${seed} iter=${iter}'
		assert formatted[0] == `0` && formatted[1] == `0` && formatted[2] == `-`
		assert formatted[35] == `-` && formatted[52] == `-`
		assert oracle_is_lower_hex_str(formatted, 3, 32)
		assert oracle_is_lower_hex_str(formatted, 36, 16)
		assert oracle_is_lower_hex_str(formatted, 53, 2)

		parsed := parse_traceparent(formatted)!
		assert parsed.remote(), 'seed=${seed} iter=${iter}'
		assert parsed.wire_equals(tc), 'seed=${seed} iter=${iter}'
		assert parsed.flags().raw() == fl_byte
		assert parsed.is_sampled() == ((fl_byte & 0x01) != 0)
		reformatted := format_traceparent(parsed)!
		assert reformatted == formatted
		unsafe {
			formatted.free()
			reformatted.free()
		}
	}
}

fn test_law_malformed_traceparent_fail_closed() {
	mut bad_40005 := [
		'',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 ',
		' 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7',
		'00-4bf92f3577b34da6a3ce929d0e0e4736+00f067aa0ba902b7-01',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7_01',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0F',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01',
		'zz-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
		'0G-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
		'ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
		'00-00000000000000000000000000000000-00f067aa0ba902b7-01',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01',
	]
	defer {
		unsafe { (&array(&bad_40005)).free() }
	}
	for bad in bad_40005 {
		if _ := parse_traceparent(bad) {
			assert false, 'expected failure for ${bad}'
		} else {
			assert errors.code_of(err) == err_invalid_traceparent
			errors.destroy_error(err)
		}
	}
	mut bad_40006 := [
		'01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
		'fe-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
	]
	defer {
		unsafe { (&array(&bad_40006)).free() }
	}
	for bad in bad_40006 {
		if _ := parse_traceparent(bad) {
			assert false, 'expected unsupported version for ${bad}'
		} else {
			assert errors.code_of(err) == err_unsupported_version
			errors.destroy_error(err)
		}
	}
}

fn test_law_redaction_non_leakage_across_all_kinds() {
	mut keys := ['secret', 'token', 'password']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut subs := ['SEC_VAL_']
	defer {
		unsafe { (&array(&subs)).free() }
	}
	mut red := new_redactor(RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            24
		max_input_bytes:            256
		value_overflow:             .truncate
	})!
	defer {
		red.destroy()
	}

	mut sensitive_keys := ['my_Secret_key', 'AUTH_TOKEN', 'dbPassword']
	defer {
		unsafe { (&array(&sensitive_keys)).free() }
	}
	for sk in sensitive_keys {
		mut views := [
			attr_str(sk, 'raw_secret_payload_123'),
			attr_int(sk, -987654321),
			attr_uint(sk, u64(123456789)),
			attr_float(sk, 99.5),
			attr_bool(sk, true),
			attr_redacted(sk),
		]
		for v in views {
			mut out := red.sanitize_attr(v)!
			ov := out.view()
			assert ov.is_redacted()
			assert ov.str_val == '[REDACTED]'
			assert ov.int_val == 0
			assert ov.uint_val == 0
			assert ov.float_val == 0.0
			assert !ov.bool_val
			out.destroy()
		}
		unsafe { (&array(&views)).free() }
	}

	// Secret placed past max_value_bytes (24) must still be caught before truncation
	past_boundary_msg := '01234567890123456789012345_SEC_VAL_999'
	s1, r1 := red.sanitize_text(past_boundary_msg, 24, .truncate)!
	assert r1
	assert s1 == '[REDACTED]'
	assert !s1.contains('SEC_VAL_999')
	unsafe { s1.free() }

	kv_past_boundary := '01234567890123456789012345 password=hunter2'
	s2, r2 := red.sanitize_text(kv_past_boundary, 24, .truncate)!
	assert r2
	assert s2 == '[REDACTED]'
	assert !s2.contains('hunter2')
	unsafe { s2.free() }
}

fn test_law_utf8_truncation_validity_oracle() {
	mut keys := ['secret']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut red := new_redactor(RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		max_key_bytes:   32
		max_value_bytes: 64
		max_input_bytes: 128
		value_overflow:  .truncate
	})!
	defer {
		red.destroy()
	}

	// Mix of 1-byte ('a'), 2-byte ('é'), 3-byte ('中'), 4-byte ('😀')
	sample := 'aé中😀aé中😀'
	mut boundaries := [0, 1, 3, 6, 10, 11, 13, 16, 20]
	defer {
		unsafe { boundaries.free() }
	}
	for max_b := 1; max_b <= sample.len + 2; max_b++ {
		mut expected_max := 0
		for b in boundaries {
			if b <= max_b {
				expected_max = b
			}
		}
		tlen := truncate_utf8_len(sample, max_b)
		assert tlen == expected_max, 'non-maximal truncation at max_b=${max_b}: got ${tlen}, want ${expected_max}'
		out, was_red := red.sanitize_text(sample, max_b, .truncate)!
		assert !was_red
		assert out.len == tlen
		assert oracle_valid_utf8(out), 'invalid utf8 at max_b=${max_b}'
		unsafe { out.free() }
	}
}

fn law_id_worker(r IdGeneratorRef, count int, out_ptr &u64, offset int) {
	for i := 0; i < count; i++ {
		sid := r.next_span_id() or {
			errors.destroy_error(err)
			panic('worker failed')
		}
		raw := sid.raw_bytes()
		mut v := u64(0)
		for b in raw {
			v = (v << 8) | u64(b)
		}
		unsafe {
			mut dst := &u64(out_ptr)
			dst[offset + i] = v
		}
	}
}

fn run_law_id_workers(r IdGeneratorRef, n_threads int, per_thread int, out_ptr &u64) {
	mut ths := []thread{cap: n_threads}
	defer {
		unsafe { ths.free() }
	}
	for t := 0; t < n_threads; t++ {
		ths << spawn law_id_worker(r, per_thread, out_ptr, t * per_thread)
	}
	for t := 0; t < n_threads; t++ {
		ths[t].wait()
	}
}

fn test_law_id_generator_determinism_and_uniqueness() {
	// Rev B16: seed 42 != seed 43 and independent SplitMix64 known-answer for seed 42
	mut ga := new_id_generator(42)!
	mut gb := new_id_generator(43)!
	defer {
		ga.destroy()
		gb.destroy()
	}
	ta := ga.next_trace_id()!
	tb := gb.next_trace_id()!
	assert !ta.equals(tb)
	ta_hex := ta.format_hex()!
	defer {
		unsafe { ta_hex.free() }
	}
	assert ta_hex == 'bdd732262feb6e9528efe333b266f103'

	mut g1 := new_id_generator(99991)!
	mut g2 := new_id_generator(99991)!
	defer {
		g1.destroy()
		g2.destroy()
	}
	for _ in 0 .. 32 {
		t1 := g1.next_trace_id()!
		t2 := g2.next_trace_id()!
		assert t1.is_valid()
		assert t1.equals(t2)
		s1 := g1.next_span_id()!
		s2 := g2.next_span_id()!
		assert s1.is_valid()
		assert s1.equals(s2)
	}

	n_threads := 4
	per_thread := 20
	mut ids := []u64{len: n_threads * per_thread}
	defer {
		unsafe { ids.free() }
	}
	r := g1.ref()!
	run_law_id_workers(r, n_threads, per_thread, unsafe { &ids[0] })
	for i := 0; i < ids.len; i++ {
		assert ids[i] != 0
		for j := i + 1; j < ids.len; j++ {
			assert ids[i] != ids[j]
		}
	}
}
