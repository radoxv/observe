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

fn law_id_worker(r IdGeneratorRef, count int) []u64 {
	mut out := []u64{cap: count}
	for _ in 0 .. count {
		sid := r.next_span_id() or {
			errors.destroy_error(err)
			panic('worker failed')
		}
		raw := sid.raw_bytes()
		mut v := u64(0)
		for b in raw {
			v = (v << 8) | u64(b)
		}
		out << v
	}
	return out
}

fn run_law_id_workers(r IdGeneratorRef, n_threads int, per_thread int, mut ids []u64) {
	mut ths := []thread []u64{cap: n_threads}
	defer {
		unsafe { ths.free() }
	}
	for _ in 0 .. n_threads {
		ths << spawn law_id_worker(r, per_thread)
	}
	for t := 0; t < n_threads; t++ {
		mut part := ths[t].wait()
		for i := 0; i < part.len; i++ {
			ids[t * per_thread + i] = part[i]
		}
		unsafe { part.free() }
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
	run_law_id_workers(r, n_threads, per_thread, mut ids)
	for i := 0; i < ids.len; i++ {
		assert ids[i] != 0
		for j := i + 1; j < ids.len; j++ {
			assert ids[i] != ids[j]
		}
	}
}

// Independent reference oracle for AD-01: naive byte-by-byte linear scan,
// sharing zero code with observe's fast linear or Aho-Corasick implementations.
fn oracle_fold_ascii(b u8) u8 {
	if b >= 65 && b <= 90 {
		return b + 32
	}
	return b
}

fn oracle_eq_ci(s string, pos int, pat string) bool {
	if pos < 0 || pos + pat.len > s.len {
		return false
	}
	for j := 0; j < pat.len; j++ {
		if oracle_fold_ascii(s[pos + j]) != oracle_fold_ascii(pat[j]) {
			return false
		}
	}
	return true
}

fn oracle_sensitive_key(keys []string, key string) bool {
	for pat in keys {
		if pat == '' || pat.len > key.len {
			continue
		}
		for i := 0; i <= key.len - pat.len; i++ {
			if oracle_eq_ci(key, i, pat) {
				return true
			}
		}
	}
	return false
}

fn oracle_sensitive_text(keys []string, subs []string, text string) bool {
	for sub in subs {
		if sub == '' || sub.len > text.len {
			continue
		}
		for i := 0; i <= text.len - sub.len; i++ {
			if oracle_eq_ci(text, i, sub) {
				return true
			}
		}
	}
	for pat in keys {
		if pat == '' || pat.len >= text.len {
			continue
		}
		for i := 0; i <= text.len - pat.len - 1; i++ {
			if oracle_eq_ci(text, i, pat) {
				mut p := i + pat.len
				if p < text.len && (text[p] == `"` || text[p] == `'`) {
					p++
				}
				for p < text.len
					&& (text[p] == ` ` || text[p] == `\t` || text[p] == `\r` || text[p] == `\n`) {
					p++
				}
				if p < text.len && (text[p] == `=` || text[p] == `:`) {
					return true
				}
			}
		}
	}
	return false
}

struct AcTextCursor {
mut:
	state        i32
	pending_kv   u8
	matched_key  bool
	matched_text bool
}

fn ac_feed_chunk(ac &AcAutomaton, mut cur AcTextCursor, chunk string) {
	if chunk == '' || ac.num_states <= 0 || ac.byte_to_class.len < 256
		|| ac.out_flags.len < ac.num_states {
		return
	}
	if cur.matched_key && cur.matched_text {
		return
	}
	mut state := cur.state
	mut pending := cur.pending_kv
	mut mkey := cur.matched_key
	mut mtext := cur.matched_text
	if ac.dense {
		stride := ac.num_classes
		if stride <= 0 || ac.trans.len < ac.num_states * stride {
			return
		}
		unsafe {
			tptr := chunk.str
			b2c := &u8(ac.byte_to_class.data)
			trans := &i32(ac.trans.data)
			flags := &u8(ac.out_flags.data)
			clen := chunk.len
			for i := 0; i < clen; i++ {
				b := tptr[i]
				if !mtext && pending != 0 {
					if b == `=` || b == `:` {
						mtext = true
					} else if b == `"` || b == `'` {
						pending = if pending == 1 { u8(2) } else { u8(0) }
					} else if is_kv_ws(b) {
						pending = 2
					} else {
						pending = 0
					}
				}
				cls := b2c[b]
				state = trans[int(state) * stride + int(cls)]
				fl := flags[state]
				if (fl & ac_flag_sub) != 0 {
					mtext = true
				}
				if (fl & ac_flag_key) != 0 {
					mkey = true
					pending = 1
				}
				if mkey && mtext {
					break
				}
			}
		}
	} else {
		for i := 0; i < chunk.len; i++ {
			b := chunk[i]
			if !mtext && pending != 0 {
				if b == `=` || b == `:` {
					mtext = true
				} else if b == `"` || b == `'` {
					pending = if pending == 1 { u8(2) } else { u8(0) }
				} else if is_kv_ws(b) {
					pending = 2
				} else {
					pending = 0
				}
			}
			cls := ac.byte_to_class[b]
			state = ac_step_sparse(ac, state, cls)
			fl := ac.out_flags[state]
			if (fl & ac_flag_sub) != 0 {
				mtext = true
			}
			if (fl & ac_flag_key) != 0 {
				mkey = true
				pending = 1
			}
			if mkey && mtext {
				break
			}
		}
	}
	cur.state = state
	cur.pending_kv = pending
	cur.matched_key = mkey
	cur.matched_text = mtext
}

fn copy_sub_owned(s string, start int, end int) string {
	n := end - start
	if n <= 0 {
		return ''
	}
	mut buf := []u8{cap: n}
	for i := start; i < end; i++ {
		buf << s[i]
	}
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn verify_chunked_ac(ac &AcAutomaton, text string, want_key bool, want_text bool, mut rng LawRng, tag int) {
	// 1-byte chunks (maximal boundary stress)
	mut cur1 := AcTextCursor{}
	for i := 0; i < text.len; i++ {
		chunk := copy_sub_owned(text, i, i + 1)
		ac_feed_chunk(ac, mut cur1, chunk)
		unsafe { chunk.free() }
	}
	assert cur1.matched_key == want_key, '1-byte chunk key mismatch tag=${tag}'
	assert cur1.matched_text == want_text, '1-byte chunk text mismatch tag=${tag}'

	// Random variable-size chunks (including 0-byte chunks)
	mut cur_r := AcTextCursor{}
	mut pos := 0
	for pos < text.len {
		step := int(rng.next() % 5)
		end := if pos + step > text.len { text.len } else { pos + step }
		if end == pos {
			ac_feed_chunk(ac, mut cur_r, '')
			chunk := copy_sub_owned(text, pos, pos + 1)
			ac_feed_chunk(ac, mut cur_r, chunk)
			unsafe { chunk.free() }
			pos++
		} else {
			chunk := copy_sub_owned(text, pos, end)
			ac_feed_chunk(ac, mut cur_r, chunk)
			unsafe { chunk.free() }
			pos = end
		}
	}
	assert cur_r.matched_key == want_key, 'rand chunk key mismatch tag=${tag}'
	assert cur_r.matched_text == want_text, 'rand chunk text mismatch tag=${tag}'
}

fn test_law_aho_corasick_differential_oracle() {
	seed := u64(0x51a0c0de12345678)
	mut rng := LawRng{
		s: seed
	}

	// Overlapping, nested, quote/ws/delim-ending, duplicate, shared key+sub, and UTF-8 patterns.
	mut keys := [
		'a',
		'aa',
		'ab',
		'ba',
		'a"',
		'a ',
		'a=',
		'pass',
		'password',
		'token',
		'api_token',
		'café',
		'shared_pat',
		'pass',
	]
	mut subs := [
		'bearer ',
		'bypass',
		'shared_pat',
		'🚀secret',
	]
	defer {
		unsafe {
			(&array(&keys)).free()
			(&array(&subs)).free()
		}
	}

	mut red := new_redactor(RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              128
		max_value_bytes:            256
		max_input_bytes:            1024
		value_overflow:             .truncate
	})!
	defer {
		red.destroy()
	}
	assert red.state.has_ac
	assert red.state.ac.dense

	// Also build a forced sparse CSR automaton from the exact same pattern set.
	mut sparse_ac, sparse_ok := ac_build_with_limit(keys, subs, 0)
	defer {
		sparse_ac.destroy()
	}
	assert sparse_ok
	assert !sparse_ac.dense

	// Targeted adversarial edge-case corpus.
	mut corpus := [
		'',
		'a',
		'a=',
		'a:',
		'a"=1',
		"a'=1",
		'a""=1',
		'a " = 1',
		'a   \t\r\n  :x',
		'a==',
		'aa""=1',
		'password',
		'PASSWORD=x',
		'pass word=x',
		'bypass',
		'BYPASS',
		'bearer token',
		'café":1',
		'café""=1',
		'prefix 🚀secret suffix',
		'shared_pat',
		'zzzzzzzzzz',
		'a   "   = 1',
		'a   x   = 1',
	]
	defer {
		unsafe { (&array(&corpus)).free() }
	}
	for idx := 0; idx < corpus.len; idx++ {
		txt := corpus[idx]
		want_k := oracle_sensitive_key(keys, txt)
		want_t := oracle_sensitive_text(keys, subs, txt)
		assert red.is_sensitive_key(txt) == want_k, 'seed=${seed} corpus key idx=${idx}'
		assert red.is_sensitive_text(txt) == want_t, 'seed=${seed} corpus text idx=${idx}'
		assert ac_is_sensitive_key(&sparse_ac, txt) == want_k, 'seed=${seed} sparse key idx=${idx}'
		assert ac_is_sensitive_text(&sparse_ac, txt) == want_t, 'seed=${seed} sparse text idx=${idx}'
		verify_chunked_ac(&red.state.ac, txt, want_k, want_t, mut rng, idx)
		verify_chunked_ac(&sparse_ac, txt, want_k, want_t, mut rng, 1000 + idx)
	}

	// Small-pattern (< crossover) Redactor differential check including whitespace-only
	// overlapping patterns that directly stress fail_ws_end in has_kv_pattern_linear.
	mut small_keys := [' ', '  ', ' \t', 'a"', 'pass']
	mut small_subs := ['bearer ', '🚀secret']
	defer {
		unsafe {
			(&array(&small_keys)).free()
			(&array(&small_subs)).free()
		}
	}
	mut small_red := new_redactor(RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: small_keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: small_subs
		max_key_bytes:              128
		max_value_bytes:            256
		max_input_bytes:            1024
		value_overflow:             .truncate
	})!
	defer {
		small_red.destroy()
	}
	assert !small_red.state.has_ac

	// Pinned-seed randomized fuzz across an adversarial alphabet (including quotes, ws, delims, UTF-8).
	alphabet := 'aAbBpPsSwWoOrRdDtTkKnN"\' \t\r\n=:xyz_'
	for iter := 0; iter < 300; iter++ {
		tlen := int(rng.next() % 48)
		mut buf := []u8{cap: tlen + 8}
		for _ in 0 .. tlen {
			if (rng.next() % 23) == 0 {
				// Inject multi-byte UTF-8 'é' (0xc3 0xa9)
				buf << u8(0xc3)
				buf << u8(0xa9)
			} else {
				buf << alphabet[int(rng.next() % u64(alphabet.len))]
			}
		}
		txt := buf.bytestr()
		unsafe { buf.free() }
		want_k := oracle_sensitive_key(keys, txt)
		want_t := oracle_sensitive_text(keys, subs, txt)
		assert red.is_sensitive_key(txt) == want_k, 'seed=${seed} fuzz dense key iter=${iter}'
		assert red.is_sensitive_text(txt) == want_t, 'seed=${seed} fuzz dense text iter=${iter}'
		assert ac_is_sensitive_key(&sparse_ac, txt) == want_k, 'seed=${seed} fuzz sparse key iter=${iter}'
		assert ac_is_sensitive_text(&sparse_ac, txt) == want_t, 'seed=${seed} fuzz sparse text iter=${iter}'
		if iter < 60 {
			verify_chunked_ac(&red.state.ac, txt, want_k, want_t, mut rng, 2000 + iter)
			verify_chunked_ac(&sparse_ac, txt, want_k, want_t, mut rng, 3000 + iter)
		}

		want_sk := oracle_sensitive_key(small_keys, txt)
		want_st := oracle_sensitive_text(small_keys, small_subs, txt)
		assert small_red.is_sensitive_key(txt) == want_sk, 'seed=${seed} fuzz linear key iter=${iter}'
		assert small_red.is_sensitive_text(txt) == want_st, 'seed=${seed} fuzz linear text iter=${iter}'
		unsafe { txt.free() }
	}
}

// Independent W3C Trace Context Level 1 v00 grammar oracle:
// returns 0 (valid), err_invalid_traceparent (40005), or err_unsupported_version (40006).
fn oracle_traceparent_classify(s string) int {
	if s.len != 55 {
		return err_invalid_traceparent
	}
	if s[2] != `-` || s[35] != `-` || s[52] != `-` {
		return err_invalid_traceparent
	}
	if !oracle_is_lower_hex_str(s, 0, 2) || !oracle_is_lower_hex_str(s, 3, 32)
		|| !oracle_is_lower_hex_str(s, 36, 16) || !oracle_is_lower_hex_str(s, 53, 2) {
		return err_invalid_traceparent
	}
	if s[0] == `f` && s[1] == `f` {
		return err_invalid_traceparent
	}
	if s[0] != `0` || s[1] != `0` {
		return err_unsupported_version
	}
	mut tid_nonzero := false
	for i := 3; i < 35; i++ {
		if s[i] != `0` {
			tid_nonzero = true
			break
		}
	}
	if !tid_nonzero {
		return err_invalid_traceparent
	}
	mut sid_nonzero := false
	for i := 36; i < 52; i++ {
		if s[i] != `0` {
			sid_nonzero = true
			break
		}
	}
	if !sid_nonzero {
		return err_invalid_traceparent
	}
	return 0
}

fn check_traceparent_against_oracle(candidate string, tag int) {
	want := oracle_traceparent_classify(candidate)
	if tc := parse_traceparent(candidate) {
		assert want == 0, 'unexpected accept at tag=${tag} want=${want}'
		assert tc.is_valid()
		assert tc.remote()
		re := format_traceparent(tc) or {
			errors.destroy_error(err)
			panic('format_traceparent failed on valid parsed context')
		}
		assert re == candidate, 'roundtrip mismatch at tag=${tag}'
		unsafe { re.free() }
	} else {
		got := errors.code_of(err)
		cat := errors.category_of(err)
		errors.destroy_error(err)
		assert want != 0, 'unexpected reject at tag=${tag} got=${got}'
		assert got == want, 'code mismatch at tag=${tag} got=${got} want=${want}'
		if want == err_unsupported_version {
			assert cat == .unsupported
		} else {
			assert cat == .invalid_input
		}
	}
}

fn test_law_w3c_traceparent_randomized_malformed_oracle() {
	seed := u64(0x7a3ce001feedbabe)
	mut rng := LawRng{
		s: seed
	}
	base := '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'
	hex_lower := '0123456789abcdef'

	// 1. Exhaustive version byte sweep 0x00..0xff on canonical body.
	mut ver_buf := []u8{len: 55}
	defer {
		unsafe { ver_buf.free() }
	}
	for i := 0; i < 55; i++ {
		ver_buf[i] = base[i]
	}
	for v := 0; v < 256; v++ {
		ver_buf[0] = hex_lower[(v >> 4) & 0x0f]
		ver_buf[1] = hex_lower[v & 0x0f]
		cand := ver_buf.bytestr()
		check_traceparent_against_oracle(cand, v)
		unsafe { cand.free() }
	}

	// 2. Single-byte adversarial mutations at every position 0..54 (uppercase, control, NUL, DEL, high UTF-8, random).
	mut mut_bytes := [u8(0x00), `\r`, `\n`, ` `, `A`, `F`, `g`, `_`, `/`, `:`, 0x7f, 0x80, 0xff]
	defer {
		unsafe { mut_bytes.free() }
	}
	for pos := 0; pos < 55; pos++ {
		for k := 0; k < mut_bytes.len; k++ {
			for i := 0; i < 55; i++ {
				ver_buf[i] = base[i]
			}
			ver_buf[pos] = mut_bytes[k]
			cand := ver_buf.bytestr()
			check_traceparent_against_oracle(cand, 1000 + pos * 32 + k)
			unsafe { cand.free() }
		}
		for r := 0; r < 4; r++ {
			for i := 0; i < 55; i++ {
				ver_buf[i] = base[i]
			}
			ver_buf[pos] = u8(rng.next() & 0xff)
			cand := ver_buf.bytestr()
			check_traceparent_against_oracle(cand, 5000 + pos * 8 + r)
			unsafe { cand.free() }
		}
	}

	// 3. Truncations (0..54) and trailing extensions (56..72, including v00/v01 -extra).
	for tlen := 0; tlen < 55; tlen++ {
		cand := copy_sub_owned(base, 0, tlen)
		check_traceparent_against_oracle(cand, 8000 + tlen)
		unsafe { cand.free() }
	}
	mut ext_buf := []u8{cap: 72}
	defer {
		unsafe { ext_buf.free() }
	}
	for extra := 1; extra <= 17; extra++ {
		ext_buf.clear()
		for i := 0; i < 55; i++ {
			ext_buf << base[i]
		}
		if (extra & 1) == 1 {
			ext_buf[1] = `1` // v01 with trailing bytes must fail length check (40005)
		}
		for j := 0; j < extra; j++ {
			ext_buf << if j == 0 { u8(`-`) } else { hex_lower[int(rng.next() & 0x0f)] }
		}
		cand := ext_buf.bytestr()
		check_traceparent_against_oracle(cand, 9000 + extra)
		unsafe { cand.free() }
	}

	// 4. All-zero trace_id / span_id combinations across versions 00, 01, ff.
	mut zero_cases := [
		'00-00000000000000000000000000000000-00f067aa0ba902b7-01',
		'00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01',
		'00-00000000000000000000000000000000-0000000000000000-00',
		'01-00000000000000000000000000000000-00f067aa0ba902b7-01',
		'ff-00000000000000000000000000000000-0000000000000000-ff',
	]
	defer {
		unsafe { (&array(&zero_cases)).free() }
	}
	for i := 0; i < zero_cases.len; i++ {
		check_traceparent_against_oracle(zero_cases[i], 9500 + i)
	}

	// 5. 256 arbitrary randomized byte strings (lengths 0..80).
	mut rand_buf := []u8{cap: 80}
	defer {
		unsafe { rand_buf.free() }
	}
	for iter := 0; iter < 256; iter++ {
		rand_buf.clear()
		n := int(rng.next() % 81)
		for _ in 0 .. n {
			rand_buf << u8(rng.next() & 0xff)
		}
		cand := rand_buf.bytestr()
		check_traceparent_against_oracle(cand, 10000 + iter)
		unsafe { cand.free() }
	}
}
