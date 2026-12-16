module sinks

import base.clock as bclock
import base.errors
import observe
import observe.logs
import observe.meters

struct LawRng {
mut:
	state u64
}

fn (mut r LawRng) next_u32(bound u32) u32 {
	r.state += u64(0x9e3779b97f4a7c15)
	mut z := r.state
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	z = z ^ (z >> 31)
	if bound == 0 {
		return 0
	}
	return u32(z % u64(bound))
}

fn make_law_log(ts bclock.Timestamp, msg string) logs.LogRecordView {
	return logs.LogRecordView{
		timestamp: ts
		level:     .info
		target:    'law'
		message:   msg
		attrs:     []observe.AttrView{}
	}
}

fn indexed_msg(idx int) string {
	return 'msg-${idx}'
}

fn write_indexed_msg(lref logs.LogSinkRef, ts bclock.Timestamp, idx int) ! {
	msg := indexed_msg(idx)
	lref.write(make_law_log(ts, msg)) or {
		unsafe { msg.free() }
		return err
	}
	unsafe { msg.free() }
}

// Law 1: RingSink conservation & FIFO eviction law
fn test_law_ring_sink_conservation_and_fifo() ! {
	seed := u64(20260417)
	mut rng := LawRng{
		state: seed
	}
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!

	for cap in [1, 3, 7] {
		mut rs := new_ring_sink(RingSinkConfig{ log_capacity: cap })!
		defer {
			rs.destroy()
		}
		lref := rs.log_sink_ref()!
		n_writes := int(rng.next_u32(u32(cap * 10)))
		mut oracle := []int{cap: n_writes}
		defer {
			if oracle.cap > 0 {
				unsafe { oracle.free() }
			}
		}
		for i := 0; i < n_writes; i++ {
			oracle << i
			write_indexed_msg(lref, ts, i)!
			st := rs.stats()
			expected_len := if i + 1 < cap { i + 1 } else { cap }
			assert rs.log_len() == expected_len
			assert st.logs_written == u64(expected_len) + st.logs_overwritten
		}
		retained := rs.log_len()
		start := oracle.len - retained
		for j := 0; j < retained; j++ {
			mut rec := rs.log_clone_at(j) or { panic('missing ring clone') }
			exp := indexed_msg(oracle[start + j])
			assert rec.view().message == exp
			unsafe { exp.free() }
			rec.destroy()
		}
	}
}

fn run_memory_sink_policy_law(pol FullPolicy, ts bclock.Timestamp, seed u64) ! {
	mut rng := LawRng{
		state: seed
	}
	cap := 4
	mut ms := new_memory_sink(MemorySinkConfig{
		log_capacity: cap
		full_policy:  pol
	})!
	defer {
		ms.destroy()
	}
	lref := ms.log_sink_ref()!
	mut model := []int{cap: cap + 1}
	defer {
		if model.cap > 0 {
			unsafe { model.free() }
		}
	}
	mut m_written := u64(0)
	mut m_dropped := u64(0)
	mut m_overwritten := u64(0)

	for step := 0; step < 30; step++ {
		op := rng.next_u32(10)
		if op == 0 {
			ms.clear()
			model.clear()
			continue
		}
		if model.len < cap {
			write_indexed_msg(lref, ts, step)!
			model << step
			m_written++
		} else {
			match pol {
				.reject {
					if _ := write_indexed_msg(lref, ts, step) {
						assert false
					} else {
						errors.destroy_error(err)
					}
					m_dropped++
				}
				.drop_newest {
					write_indexed_msg(lref, ts, step)!
					m_dropped++
				}
				.drop_oldest {
					write_indexed_msg(lref, ts, step)!
					for i := 0; i + 1 < model.len; i++ {
						model[i] = model[i + 1]
					}
					model[model.len - 1] = step
					m_overwritten++
					m_written++
				}
				.unset {}
			}
		}
		st := ms.stats()
		assert ms.log_len() == model.len
		assert st.logs_written == m_written
		assert st.logs_dropped == m_dropped
		assert st.logs_overwritten == m_overwritten
		for i := 0; i < model.len; i++ {
			mut rec := ms.log_clone_at(i) or { panic('missing mem clone') }
			exp := indexed_msg(model[i])
			assert rec.view().message == exp
			unsafe { exp.free() }
			rec.destroy()
		}
	}
}

// Law 2: MemorySink FullPolicy refinement law
fn test_law_memory_sink_full_policy_refinement() ! {
	seed := u64(778899)
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	policies := [FullPolicy.reject, FullPolicy.drop_newest, FullPolicy.drop_oldest]
	defer {
		unsafe { policies.free() }
	}
	for pol in policies {
		run_memory_sink_policy_law(pol, ts, seed)!
	}
}

struct AdvChunkCtx {
mut:
	rng LawRng
	buf []u8
}

fn adv_chunk_write_cb(data voidptr, p []u8) !int {
	mut c := unsafe { &AdvChunkCtx(data) }
	k := int(c.rng.next_u32(7)) + 1
	n := if p.len < k { p.len } else { k }
	for i := 0; i < n; i++ {
		c.buf << p[i]
	}
	return n
}

// Law 3: Partial-write invariance & JSONL escaping law
fn test_law_partial_write_invariance_and_escaping() ! {
	seed := u64(314159)
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!

	mut ctx := AdvChunkCtx{
		rng: LawRng{
			state: seed
		}
		buf: []u8{cap: 1024}
	}
	defer {
		if ctx.buf.cap > 0 {
			unsafe { ctx.buf.free() }
		}
	}
	wref := new_byte_writer_ref(adv_chunk_write_cb, unsafe { nil }, voidptr(&ctx))!
	mut ws := new_writer_sink(WriterSinkConfig{
		writer:         wref
		max_line_bytes: 512
	})!
	defer {
		ws.destroy()
	}
	lref := ws.log_sink_ref()!

	mut msgs := [
		'hello\nworld',
		'quote"here\\and\tctrl\x01end',
		'normal-ascii-123',
	]
	mut exp_substrings := [
		'"msg":"hello\\nworld"',
		'"msg":"quote\\"here\\\\and\\tctrl\\u0001end"',
		'"msg":"normal-ascii-123"',
	]
	defer {
		unsafe {
			(&array(&msgs)).free()
			(&array(&exp_substrings)).free()
		}
	}
	for i := 0; i < msgs.len; i++ {
		unsafe {
			ctx.buf.len = 0
		}
		rec := make_law_log(ts, msgs[i])
		lref.write(rec)!
		direct := format_log_jsonl(rec, 512)!
		chunked := alloc_owned_string(ctx.buf)
		assert chunked == direct
		assert chunked.contains(exp_substrings[i])
		assert chunked.ends_with('\n')
		for j := 0; j < chunked.len - 1; j++ {
			assert chunked[j] >= 0x20
		}
		unsafe {
			direct.free()
			chunked.free()
		}
	}
}

// Law 4: Deterministic exposition order-invariance law
fn test_law_deterministic_exposition_order_invariance() ! {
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
	cfg := meters.RegistryConfig{
		max_metrics:           8
		max_series_per_metric: 8
		max_total_series:      16
		max_labels_per_series: 4
		max_label_key_bytes:   32
		max_label_value_bytes: 64
		max_histogram_buckets: 8
		overflow_policy:       .reject
		redactor:              red.ref()!
	}

	mut r1 := meters.new_registry(cfg)!
	defer {
		r1.destroy()
	}
	c1 := r1.register_counter('req_total', '1', 'Total requests')!
	g1 := r1.register_gauge('active_conns', '1', 'Active')!
	mut l_get := [meters.Label{ key: 'method', value: 'GET' },
		meters.Label{ key: 'code', value: '200' }]
	mut l_post := [meters.Label{ key: 'code', value: '201' },
		meters.Label{ key: 'method', value: 'POST' }]
	defer {
		unsafe {
			l_get.free()
			l_post.free()
		}
	}
	r1.counter_add(c1, 3, l_get)!
	r1.counter_add(c1, 7, l_post)!
	r1.gauge_set(g1, 4.0, []meters.Label{})!

	mut r2 := meters.new_registry(cfg)!
	defer {
		r2.destroy()
	}
	g2 := r2.register_gauge('active_conns', '1', 'Active')!
	c2 := r2.register_counter('req_total', '1', 'Total requests')!
	mut l_post_rev := [meters.Label{ key: 'method', value: 'POST' },
		meters.Label{ key: 'code', value: '201' }]
	mut l_get_rev := [meters.Label{ key: 'code', value: '200' },
		meters.Label{ key: 'method', value: 'GET' }]
	defer {
		unsafe {
			l_post_rev.free()
			l_get_rev.free()
		}
	}
	r2.gauge_set(g2, 4.0, []meters.Label{})!
	r2.counter_add(c2, 7, l_post_rev)!
	r2.counter_add(c2, 3, l_get_rev)!

	mut s1 := r1.snapshot()!
	defer {
		s1.destroy()
	}
	mut s2 := r2.snapshot()!
	defer {
		s2.destroy()
	}

	t1 := format_metrics_text(&s1, 4096)!
	t2 := format_metrics_text(&s2, 4096)!
	j1 := format_metrics_jsonl(&s1, 4096)!
	j2 := format_metrics_jsonl(&s2, 4096)!
	defer {
		unsafe {
			t1.free()
			t2.free()
			j1.free()
			j2.free()
		}
	}
	assert t1 == t2
	assert j1 == j2
}

fn fanout_conc_worker(fref logs.LogSinkRef, ts bclock.Timestamp, count int) {
	for i := 0; i < count; i++ {
		msg := indexed_msg(i)
		fref.write(make_law_log(ts, msg)) or { errors.destroy_error(err) }
		unsafe { msg.free() }
	}
}

// Law 5: Concurrent sink integrity law (under TSan)
fn test_law_concurrent_sink_integrity() ! {
	mut bw := new_buffer_writer(65536)!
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
	mut rs := new_ring_sink(RingSinkConfig{
		log_capacity: 128
	})!
	defer {
		rs.destroy()
	}
	mut targets := [ws.log_sink_ref()!, rs.log_sink_ref()!]
	defer {
		unsafe { targets.free() }
	}
	mut fan := new_log_fanout_sink(FanoutConfig{ error_policy: .fail_fast }, targets)!
	defer {
		fan.destroy()
	}
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	fref := fan.log_sink_ref()!
	mut threads := []thread{cap: 4}
	defer {
		if threads.cap > 0 {
			unsafe { threads.free() }
		}
	}
	for _ in 0 .. 4 {
		threads << spawn fanout_conc_worker(fref, ts, 20)
	}
	for t in threads {
		t.wait()
	}
	assert fan.stats().logs_written == 80
	assert ws.stats().logs_written == 80
	assert rs.stats().logs_written == 80
	assert rs.log_len() == 80

	out := bw.bytes_copy()!
	defer {
		unsafe { out.free() }
	}
	mut lines := 0
	for i := 0; i < out.len; i++ {
		if out[i] == `\n` {
			lines++
		}
	}
	assert lines == 80
}

// Independent Prometheus 0.0.4 unescaper oracle for label values and HELP docstrings.
fn oracle_prom_unescape(s string, allow_quote bool) !string {
	mut out := []u8{cap: s.len}
	mut i := 0
	for i < s.len {
		b := s[i]
		if b == `\n` || b == `\r` {
			unsafe { out.free() }
			return error('unescaped line break in prometheus token')
		}
		if b == `\\` {
			if i + 1 >= s.len {
				unsafe { out.free() }
				return error('dangling backslash')
			}
			nxt := s[i + 1]
			if nxt == `\\` {
				out << u8(`\\`)
			} else if nxt == `n` {
				out << u8(`\n`)
			} else if allow_quote && nxt == `"` {
				out << u8(`"`)
			} else {
				unsafe { out.free() }
				return error('invalid prometheus escape')
			}
			i += 2
			continue
		}
		if allow_quote && b == `"` {
			unsafe { out.free() }
			return error('unescaped quote in prometheus label value')
		}
		out << b
		i++
	}
	res := alloc_owned_string(out)
	unsafe { out.free() }
	return res
}

fn check_prom_roundtrip_case(raw_val string, iter int) ! {
	mut lbls := [meters.LabelEntry{
		key:   'v'
		value: raw_val
	}]
	defer {
		unsafe { (&array(&lbls)).free() }
	}
	mut sers := [meters.SeriesSnapshot{
		labels:      lbls
		counter_val: u64(iter)
	}]
	defer {
		unsafe { sers.free() }
	}
	mut mets := [
		meters.MetricSnapshot{
			name:        'esc_law'
			description: raw_val
			kind:        .counter
			series:      sers
		},
	]
	defer {
		unsafe { (&array(&mets)).free() }
	}
	snap := meters.MeterSnapshot{
		metrics: mets
	}
	txt := format_metrics_text(&snap, 2048)!
	defer {
		unsafe { txt.free() }
	}

	// Split exact 3 Prometheus lines (# HELP, # TYPE, sample).
	mut nl1 := -1
	mut nl2 := -1
	mut nl3 := -1
	for i := 0; i < txt.len; i++ {
		if txt[i] == `\n` {
			if nl1 < 0 {
				nl1 = i
			} else if nl2 < 0 {
				nl2 = i
			} else if nl3 < 0 {
				nl3 = i
			} else {
				assert false, 'unexpected extra newline at iter=${iter}'
			}
		}
	}
	assert nl1 > 0 && nl2 > nl1 && nl3 == txt.len - 1
	// HELP line starts with "# HELP esc_law " (len 15)
	mut help_slice := []u8{cap: nl1 - 15}
	for i := 15; i < nl1; i++ {
		help_slice << txt[i]
	}
	help_enc := alloc_owned_string(help_slice)
	unsafe { help_slice.free() }
	defer {
		unsafe { help_enc.free() }
	}
	help_dec := oracle_prom_unescape(help_enc, false)!
	defer {
		unsafe { help_dec.free() }
	}
	assert help_dec == raw_val, 'HELP roundtrip mismatch iter=${iter}'

	// Sample line starts with 'esc_law{v="' (len 11) and ends with '"} <iter>'
	mut close_q := nl3 - 1
	for close_q > nl2 && txt[close_q] != `"` {
		close_q--
	}
	val_start := nl2 + 1 + 11
	mut lbl_slice := []u8{cap: close_q - val_start}
	for i := val_start; i < close_q; i++ {
		lbl_slice << txt[i]
	}
	lbl_enc := alloc_owned_string(lbl_slice)
	unsafe { lbl_slice.free() }
	defer {
		unsafe { lbl_enc.free() }
	}
	lbl_dec := oracle_prom_unescape(lbl_enc, true)!
	defer {
		unsafe { lbl_dec.free() }
	}
	assert lbl_dec == raw_val, 'label roundtrip mismatch iter=${iter}'
}

// Law 6: JSONL control-byte/CRLF escaping & Prometheus 0.0.4 delimiter round-trip law
fn test_law_jsonl_and_prometheus_delimiter_escaping_invariants() ! {
	seed := u64(0x51a0e5ca9e000001)
	mut rng := LawRng{
		state: seed
	}
	ts := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!

	// 1. Every ASCII control byte 0x00..0x1f plus " and \ in log JSONL yields strict single-line RFC 8259 JSONL.
	mut all_ctrl := []u8{cap: 40}
	defer {
		unsafe { all_ctrl.free() }
	}
	for c := 0; c < 0x20; c++ {
		all_ctrl << u8(c)
	}
	all_ctrl << u8(`"`)
	all_ctrl << u8(`\\`)
	all_ctrl << u8(`\r`)
	all_ctrl << u8(`\n`)
	ctrl_str := alloc_owned_string(all_ctrl)
	defer {
		unsafe { ctrl_str.free() }
	}
	line := format_log_jsonl(make_law_log(ts, ctrl_str), 1024)!
	defer {
		unsafe { line.free() }
	}
	assert line.ends_with('\n')
	for i := 0; i < line.len - 1; i++ {
		assert line[i] >= 0x20, 'unescaped control byte at offset ${i}'
	}
	assert line.contains('\\u0000')
	assert line.contains('\\b\\t\\n\\u000b\\f\\r')
	assert line.contains('\\"\\\\\\r\\n"')

	// 2. Randomized Prometheus 0.0.4 HELP and label-value round-trip oracle.
	alphabet := 'abcXYZ019\\"\\n\n\t /={}#_'
	mut raw_buf := []u8{cap: 48}
	defer {
		unsafe { raw_buf.free() }
	}
	for iter := 0; iter < 64; iter++ {
		raw_buf.clear()
		n := int(rng.next_u32(32)) + 1
		for _ in 0 .. n {
			raw_buf << alphabet[int(rng.next_u32(u32(alphabet.len)))]
		}
		raw_val := alloc_owned_string(raw_buf)
		check_prom_roundtrip_case(raw_val, iter) or {
			unsafe { raw_val.free() }
			return err
		}
		unsafe { raw_val.free() }
	}
}
