module logs

import base.clock as bclock
import base.errors
import observe
import sync

const laws_err_sink = 49902

struct LawRng {
mut:
	state u64
}

fn (mut r LawRng) next() u64 {
	r.state += u64(0x9e3779b97f4a7c15)
	mut z := r.state
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	return z ^ (z >> 31)
}

struct LawSink {
mut:
	mtx        &sync.Mutex = unsafe { nil }
	records    []LogRecord
	fail_write bool
}

fn new_law_sink(cap int) LawSink {
	return LawSink{
		mtx:     sync.new_mutex()
		records: []LogRecord{cap: cap}
	}
}

fn (mut s LawSink) destroy() {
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

fn (mut s LawSink) len() int {
	s.mtx.lock()
	n := s.records.len
	s.mtx.unlock()
	return n
}

fn law_sink_write(data voidptr, rec LogRecordView) ! {
	mut s := unsafe { &LawSink(data) }
	s.mtx.lock()
	if s.fail_write {
		s.mtx.unlock()
		return errors.new_literal(laws_err_sink, .internal, 'law sink failure')
	}
	if s.records.len < s.records.cap {
		s.records << record_from_view(rec)
	}
	s.mtx.unlock()
}

fn test_law_level_filtering_truth_table() {
	mut levels := [Level.trace, .debug, .info, .warn, .err, .fatal]
	defer {
		unsafe { levels.free() }
	}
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
		max_key_bytes:   32
		max_value_bytes: 64
		max_input_bytes: 128
		value_overflow:  .reject
	})!
	defer {
		red.destroy()
	}
	rref := red.ref()!
	empty := []observe.AttrView{}

	for min_lvl in levels {
		mut sink := new_law_sink(16)
		sref := new_log_sink_ref(law_sink_write, unsafe { nil }, voidptr(&sink))!
		mut l := new_logger(LoggerConfig{
			target:            'law-lvl'
			min_level:         min_lvl
			max_attrs:         4
			max_message_bytes: 64
			overflow:          .reject
			redactor:          rref
			clock:             clk
			sink:              sref
		})!
		mut exp_emit := u64(0)
		mut exp_filt := u64(0)
		for rec_lvl in levels {
			expected_deliver := int(rec_lvl) >= int(min_lvl)
			l.emit(rec_lvl, 'probe', empty)!
			if expected_deliver {
				exp_emit++
			} else {
				exp_filt++
			}
		}
		st := l.stats()
		assert st.emitted == exp_emit
		assert st.filtered == exp_filt
		assert sink.len() == int(exp_emit)
		l.destroy()
		sink.destroy()
	}
}

fn test_law_redaction_non_leakage() {
	seed := u64(0x9e3779b97f4a7c15)
	mut rng := LawRng{
		state: seed
	}

	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := bclock.new_manual_clock(wall, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut keys := ['secret', 'token', 'password']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut subs := ['TOK_LEAK_']
	defer {
		unsafe { (&array(&subs)).free() }
	}
	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              32
		max_value_bytes:            64
		max_input_bytes:            256
		value_overflow:             .truncate
	})!
	defer {
		red.destroy()
	}
	rref := red.ref()!

	mut sink := new_law_sink(64)
	defer {
		sink.destroy()
	}
	sref := new_log_sink_ref(law_sink_write, unsafe { nil }, voidptr(&sink))!

	mut parent := new_logger(LoggerConfig{
		target:            'law-redact'
		min_level:         .info
		max_attrs:         4
		max_message_bytes: 128
		overflow:          .truncate
		redactor:          rref
		clock:             clk
		sink:              sref
	})!
	defer {
		parent.destroy()
	}

	mut bound := [
		observe.attr_str('api_token', 'TOK_LEAK_BOUND'),
		observe.attr_str('env', 'prod'),
	]
	defer {
		unsafe { bound.free() }
	}
	mut child := parent.with_attrs(bound)!
	defer {
		child.destroy()
	}

	mut exp_redacted := u64(0)
	n_iters := 40
	for i := 0; i < n_iters; i++ {
		r := rng.next()
		has_secret_msg := (r & 1) == 0
		has_secret_attr := ((r >> 1) & 1) == 0
		msg := if has_secret_msg { 'password=RAW_SECRET_VAL' } else { 'normal_msg' }
		mut attrs := []observe.AttrView{cap: 2}
		if has_secret_attr {
			attrs << observe.attr_str('user_secret', 'RAW_SECRET_VAL')
		} else {
			attrs << observe.attr_int('count', i64(i))
		}
		attrs << observe.attr_bool('ok', true)
		child.info(msg, attrs)!
		unsafe { attrs.free() }

		// Bound attr 0 is always redacted (+1), plus msg (+1 if secret), plus call attr 0 (+1 if secret).
		exp_redacted++
		if has_secret_msg {
			exp_redacted++
		}
		if has_secret_attr {
			exp_redacted++
		}
	}

	st := child.stats()
	if st.redacted_fields != exp_redacted {
		assert false, 'seed=${seed} redacted_fields=${st.redacted_fields} exp=${exp_redacted}'
	}
	assert sink.len() == n_iters
	for i := 0; i < sink.records.len; i++ {
		v := sink.records[i].view()
		assert !v.message.contains('RAW_SECRET_VAL')
		assert !v.message.contains('TOK_LEAK_')
		for a in v.attrs {
			assert !a.str_val.contains('RAW_SECRET_VAL')
			assert !a.str_val.contains('TOK_LEAK_')
		}
	}
}

fn acct_worker(l Logger, count int, seed_offset u64) {
	mut lh := l
	defer {
		lh.destroy()
	}
	mut rng := LawRng{
		state: u64(0x517cc1b727220a95) ^ seed_offset
	}
	empty := []observe.AttrView{}
	for i := 0; i < count; i++ {
		r := rng.next() % 4
		if r == 0 {
			lh.info('ok', empty) or { errors.destroy_error(err) }
		} else if r == 1 {
			lh.debug('filt', empty) or { errors.destroy_error(err) }
		} else if r == 2 {
			if _ := lh.emit(.unset, 'bad', empty) {
			} else {
				errors.destroy_error(err)
			}
		} else {
			if _ := lh.info('\xff\xfe', empty) {
			} else {
				errors.destroy_error(err)
			}
		}
	}
}

fn run_acct_workers(l &Logger, n_threads int, per_thread int) ! {
	mut threads := []thread{cap: n_threads}
	defer {
		unsafe { threads.free() }
	}
	for i := 0; i < n_threads; i++ {
		h := l.clone_handle()!
		threads << spawn acct_worker(h, per_thread, u64(i + 1))
	}
	for i := 0; i < n_threads; i++ {
		threads[i].wait()
	}
}

fn test_law_accounting_conservation() {
	seed := u64(0x517cc1b727220a95)
	mut rng := LawRng{
		state: seed
	}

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
		max_key_bytes:   32
		max_value_bytes: 64
		max_input_bytes: 128
		value_overflow:  .reject
	})!
	defer {
		red.destroy()
	}
	rref := red.ref()!

	mut sink := &LawSink{
		mtx:     sync.new_mutex()
		records: []LogRecord{cap: 256}
	}
	defer {
		sink.destroy()
		unsafe { free(sink) }
	}
	sref := new_log_sink_ref(law_sink_write, unsafe { nil }, voidptr(sink))!

	mut l := new_logger(LoggerConfig{
		target:            'law-acct'
		min_level:         .info
		max_attrs:         2
		max_message_bytes: 32
		overflow:          .reject
		redactor:          rref
		clock:             clk
		sink:              sref
	})!
	defer {
		l.destroy()
	}

	empty := []observe.AttrView{}
	mut total := u64(0)
	for i := 0; i < 120; i++ {
		if i == 100 {
			l.close()
		}
		op := rng.next() % 8
		sink.mtx.lock()
		sink.fail_write = op == 4
		sink.mtx.unlock()
		if op == 0 {
			l.info('valid', empty) or { errors.destroy_error(err) }
		} else if op == 1 {
			l.debug('filtered', empty) or { errors.destroy_error(err) }
		} else if op == 2 {
			if _ := l.emit(.unset, 'unset', empty) {
			} else {
				errors.destroy_error(err)
			}
		} else if op == 3 {
			if _ := l.info('this message exceeds thirty-two bytes limit', empty) {
			} else {
				errors.destroy_error(err)
			}
		} else if op == 4 {
			if _ := l.warn('sink-err', empty) {
			} else {
				errors.destroy_error(err)
			}
		} else if op == 5 {
			if _ := l.info('\xff\xfe', empty) {
			} else {
				errors.destroy_error(err)
			}
		} else if op == 6 {
			// Invalid attribute key (Rev B11)
			mut bad_attr := [observe.attr_int('', 1)]
			if _ := l.info('bad-attr', bad_attr) {
			} else {
				errors.destroy_error(err)
			}
			unsafe { bad_attr.free() }
		} else {
			// Invalid TraceContext (Rev B11)
			if _ := l.emit_with_trace(.info, observe.TraceContext{}, 'bad-tc', empty) {
			} else {
				errors.destroy_error(err)
			}
		}
		total++
		st := l.stats()
		sum := st.emitted + st.filtered + st.rejected + st.sink_errors
		if sum != total {
			assert false, 'seed=${seed} iter=${i} sum=${sum} total=${total}'
		}
	}

	// Concurrent clone_handle conservation under TSan.
	mut sink2 := new_law_sink(256)
	defer {
		sink2.destroy()
	}
	sref2 := new_log_sink_ref(law_sink_write, unsafe { nil }, voidptr(&sink2))!
	mut l2 := new_logger(LoggerConfig{
		target:            'law-acct-mt'
		min_level:         .info
		max_attrs:         2
		max_message_bytes: 32
		overflow:          .reject
		redactor:          rref
		clock:             clk
		sink:              sref2
	})!
	defer {
		l2.destroy()
	}
	n_threads := 4
	per_thread := 40
	run_acct_workers(&l2, n_threads, per_thread)!
	st2 := l2.stats()
	assert st2.emitted + st2.filtered + st2.rejected + st2.sink_errors == u64(n_threads * per_thread)
}

fn test_law_manual_clock_timestamps() {
	seed := u64(0x243f6a8885a308d3)
	mut rng := LawRng{
		state: seed
	}

	base_sec := i64(1_700_000_000)
	wall := bclock.new_timestamp(base_sec, 0, 0, .utc_z, 0, .manual)!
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
		max_key_bytes:   32
		max_value_bytes: 64
		max_input_bytes: 128
		value_overflow:  .reject
	})!
	defer {
		red.destroy()
	}
	rref := red.ref()!

	mut sink := new_law_sink(64)
	defer {
		sink.destroy()
	}
	sref := new_log_sink_ref(law_sink_write, unsafe { nil }, voidptr(&sink))!

	mut l := new_logger(LoggerConfig{
		target:            'law-clock'
		min_level:         .info
		max_attrs:         2
		max_message_bytes: 64
		overflow:          .reject
		redactor:          rref
		clock:             clk
		sink:              sref
	})!
	defer {
		l.destroy()
	}

	empty := []observe.AttrView{}
	mut oracle_sec := base_sec
	mut oracle_ns := i64(0)
	n_steps := 40
	for i := 0; i < n_steps; i++ {
		delta_ns := i64(rng.next() % u64(5_000_000_000))
		mc.advance(delta_ns)!
		oracle_ns += delta_ns
		oracle_sec += oracle_ns / 1_000_000_000
		oracle_ns = oracle_ns % 1_000_000_000

		l.info('tick', empty)!
		rec_ts := sink.records[i].view().timestamp
		if rec_ts.unix_seconds() != oracle_sec || i64(rec_ts.nanoseconds()) != oracle_ns {
			assert false, 'seed=${seed} step=${i} got=${rec_ts.unix_seconds()}.${rec_ts.nanoseconds()} exp=${oracle_sec}.${oracle_ns}'
		}
	}
}
