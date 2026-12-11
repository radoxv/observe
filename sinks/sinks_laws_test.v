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
