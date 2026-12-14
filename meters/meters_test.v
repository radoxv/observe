module meters

import base.errors
import math
import observe

fn make_test_redactor() !observe.Redactor {
	mut keys := ['secret', 'token', 'password']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut subs := ['bearer ']
	defer {
		unsafe { (&array(&subs)).free() }
	}
	return observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            32
		max_input_bytes:            128
		value_overflow:             .reject
	})
}

fn default_cfg(red observe.RedactorRef, policy CardinalityOverflowPolicy) RegistryConfig {
	return RegistryConfig{
		max_metrics:           8
		max_series_per_metric: 4
		max_total_series:      16
		max_labels_per_series: 4
		max_label_key_bytes:   32
		max_label_value_bytes: 32
		max_histogram_buckets: 16
		overflow_policy:       policy
		redactor:              red
	}
}

fn expect_err_code(err IError, expected int) {
	assert errors.code_of(err) == expected
	errors.destroy_error(err)
}

fn test_config_validation() {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!

	bad_configs := [
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			max_metrics: 0
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			max_series_per_metric: 0
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			max_total_series: 0
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			max_labels_per_series: -1
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			max_label_key_bytes: 0
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			max_label_value_bytes: 0
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			max_histogram_buckets: 0
		},
		RegistryConfig{
			...default_cfg(red_ref, .unset)
		},
		RegistryConfig{
			...default_cfg(observe.RedactorRef{}, .reject)
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			max_label_value_bytes: 5
		},
		RegistryConfig{
			...default_cfg(red_ref, .overflow_bucket)
			max_series_per_metric: 1
		},
		RegistryConfig{
			...default_cfg(red_ref, .overflow_bucket)
			max_metrics:      4
			max_total_series: 3
		},
	]
	defer {
		unsafe { bad_configs.free() }
	}
	for i := 0; i < bad_configs.len; i++ {
		if mut reg := new_registry(bad_configs[i]) {
			reg.destroy()
			assert false
		} else {
			expect_err_code(err, err_invalid_config)
		}
	}
}

fn test_uninitialized_and_closed_behavior() {
	mut uninit := MeterRegistry{}
	assert uninit.is_closed()
	assert uninit.stats().metric_count == 0
	uninit.close()
	uninit.destroy()

	if _ := uninit.clone_handle() {
		assert false
	} else {
		expect_err_code(err, err_uninitialized)
	}
	if _ := uninit.register_counter('req_total', '1', 'requests') {
		assert false
	} else {
		expect_err_code(err, err_uninitialized)
	}
	if mut snap := uninit.snapshot() {
		snap.destroy()
		assert false
	} else {
		expect_err_code(err, err_uninitialized)
	}

	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	mut reg := new_registry(default_cfg(red.ref()!, .reject))!
	c := reg.register_counter('req_total', '1', 'requests')!
	assert c.is_valid()
	reg.counter_inc(c, []Label{})!
	assert !reg.is_closed()

	reg.close()
	assert reg.is_closed()

	if _ := reg.register_gauge('mem_bytes', 'By', 'memory') {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := reg.counter_inc(c, []Label{}) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}

	mut snap := reg.snapshot()!
	assert snap.metrics.len == 1
	assert snap.metrics[0].series[0].counter_val == 1
	snap.destroy()
	snap.destroy()

	reg.destroy()
	reg.destroy()
}

fn test_names_duplicates_and_handles() {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	mut cfg := default_cfg(red.ref()!, .reject)
	cfg = RegistryConfig{
		...cfg
		max_metrics: 3
	}
	mut reg := new_registry(cfg)!
	defer {
		reg.destroy()
	}

	if _ := reg.register_counter('', '1', 'empty') {
		assert false
	} else {
		expect_err_code(err, err_invalid_name)
	}
	if _ := reg.register_counter('9bad', '1', 'digit start') {
		assert false
	} else {
		expect_err_code(err, err_invalid_name)
	}
	if _ := reg.register_counter('bad-name', '1', 'dash') {
		assert false
	} else {
		expect_err_code(err, err_invalid_name)
	}
	if _ := reg.register_counter('http.requests', '1', 'dot') {
		assert false
	} else {
		expect_err_code(err, err_invalid_name)
	}
	if _ := reg.register_counter('ok_name', 'unit\x01', 'ctrl') {
		assert false
	} else {
		expect_err_code(err, err_invalid_name)
	}
	if _ := reg.register_counter('ok_name', '1', '\xff') {
		assert false
	} else {
		expect_err_code(err, err_invalid_name)
	}

	mut b_ok := [1.0, 5.0]
	defer {
		unsafe { b_ok.free() }
	}
	h := reg.register_histogram('lat_ms', 'ms', 'latency', b_ok)!
	assert h.is_valid()

	if _ := reg.register_counter('lat_ms', '1', 'dup') {
		assert false
	} else {
		expect_err_code(err, err_duplicate_metric)
	}
	if _ := reg.register_counter('lat_ms_bucket', '1', 'suffix') {
		assert false
	} else {
		expect_err_code(err, err_duplicate_metric)
	}
	if _ := reg.register_counter('lat_ms_sum', '1', 'suffix') {
		assert false
	} else {
		expect_err_code(err, err_duplicate_metric)
	}
	if _ := reg.register_counter('lat_ms_count', '1', 'suffix') {
		assert false
	} else {
		expect_err_code(err, err_duplicate_metric)
	}

	_ := reg.register_counter('rpc_count', '1', 'existing suffix')!
	if _ := reg.register_histogram('rpc', 'ms', 'collides', b_ok) {
		assert false
	} else {
		expect_err_code(err, err_duplicate_metric)
	}

	c := reg.register_counter('valid:metric_1', '1', 'third')!
	if _ := reg.register_gauge('fourth_metric', '1', 'over limit') {
		assert false
	} else {
		expect_err_code(err, err_metric_limit_exceeded)
	}

	// Rev B10: metadata byte limits (129-byte name, 33-byte unit, 257-byte desc -> 40204)
	// and max_histogram_buckets + 1 -> 40211.
	name_129 := 'a'.repeat(129)
	defer {
		unsafe { name_129.free() }
	}
	if _ := reg.register_counter(name_129, '1', '') {
		assert false
	} else {
		expect_err_code(err, err_invalid_name)
	}
	unit_33 := 'u'.repeat(33)
	defer {
		unsafe { unit_33.free() }
	}
	if _ := reg.register_counter('u_chk', unit_33, '') {
		assert false
	} else {
		expect_err_code(err, err_invalid_name)
	}
	desc_257 := 'd'.repeat(257)
	defer {
		unsafe { desc_257.free() }
	}
	if _ := reg.register_counter('d_chk', '1', desc_257) {
		assert false
	} else {
		expect_err_code(err, err_invalid_name)
	}
	mut too_many_b := []f64{len: cfg.max_histogram_buckets + 1}
	defer {
		unsafe { too_many_b.free() }
	}
	for i := 0; i < too_many_b.len; i++ {
		too_many_b[i] = f64(i + 1)
	}
	if _ := reg.register_histogram('b_chk', 'ms', '', too_many_b) {
		assert false
	} else {
		expect_err_code(err, err_invalid_buckets)
	}

	// Cross-registry handle rejection
	mut reg2 := new_registry(cfg)!
	defer {
		reg2.destroy()
	}
	c2 := reg2.register_counter('other', '1', 'other')!
	if _ := reg.counter_inc(c2, []Label{}) {
		assert false
	} else {
		expect_err_code(err, err_invalid_handle)
	}
	if _ := reg.counter_inc(CounterHandle{}, []Label{}) {
		assert false
	} else {
		expect_err_code(err, err_invalid_handle)
	}
	if _ := reg.gauge_set(GaugeHandle{}, 1.0, []Label{}) {
		assert false
	} else {
		expect_err_code(err, err_invalid_handle)
	}
	if _ := reg.histogram_observe(HistogramHandle{}, 1.0, []Label{}) {
		assert false
	} else {
		expect_err_code(err, err_invalid_handle)
	}
	assert reg.stats().metric_count == 3
	assert reg.stats().total_series == 0
	_ = c
}

fn test_histogram_bounds_and_numeric_transactions() {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	mut reg := new_registry(default_cfg(red.ref()!, .reject))!
	defer {
		reg.destroy()
	}

	if _ := reg.register_histogram('bad_empty', 'ms', '', []f64{}) {
		assert false
	} else {
		expect_err_code(err, err_invalid_buckets)
	}
	mut b_nan := [1.0, math.nan()]
	defer {
		unsafe { b_nan.free() }
	}
	if _ := reg.register_histogram('bad_nan', 'ms', '', b_nan) {
		assert false
	} else {
		expect_err_code(err, err_invalid_buckets)
	}
	mut b_eq := [1.0, 1.0]
	defer {
		unsafe { b_eq.free() }
	}
	if _ := reg.register_histogram('bad_eq', 'ms', '', b_eq) {
		assert false
	} else {
		expect_err_code(err, err_invalid_buckets)
	}
	mut b_neg_zero := [-0.0, 0.0]
	defer {
		unsafe { b_neg_zero.free() }
	}
	if _ := reg.register_histogram('bad_nz', 'ms', '', b_neg_zero) {
		assert false
	} else {
		expect_err_code(err, err_invalid_buckets)
	}

	mut b_neg := [-10.0, -5.0, 0.0, 5.0]
	defer {
		unsafe { b_neg.free() }
	}
	h := reg.register_histogram('temp_c', 'C', 'temperature', b_neg)!
	reg.histogram_observe(h, -20.0, []Label{})!
	reg.histogram_observe(h, -5.0, []Label{})!
	reg.histogram_observe(h, -0.0, []Label{})!
	reg.histogram_observe(h, 100.0, []Label{})!

	if _ := reg.histogram_observe(h, math.nan(), []Label{}) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}
	if _ := reg.histogram_observe(h, math.inf(1), []Label{}) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}

	// Sum overflow to +Inf
	mut b_large := [1.0]
	defer {
		unsafe { b_large.free() }
	}
	h2 := reg.register_histogram('huge_hist', '1', '', b_large)!
	reg.histogram_observe(h2, 1.0e308, []Label{})!
	if _ := reg.histogram_observe(h2, 1.0e308, []Label{}) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}

	// Counter u64 overflow
	c := reg.register_counter('big_cnt', '1', '')!
	reg.counter_add(c, ~u64(0) - 5, []Label{})!
	if _ := reg.counter_add(c, 6, []Label{}) {
		assert false
	} else {
		expect_err_code(err, err_overflow)
	}

	// Gauge finite & overflow
	g := reg.register_gauge('big_gauge', '1', '')!
	if _ := reg.gauge_set(g, math.inf(-1), []Label{}) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}
	reg.gauge_add(g, 1.0e308, []Label{})!
	if _ := reg.gauge_add(g, 1.0e308, []Label{}) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}

	mut snap := reg.snapshot()!
	defer {
		snap.destroy()
	}
	assert snap.metrics.len == 4
	// Sorted: big_cnt, big_gauge, huge_hist, temp_c
	assert snap.metrics[0].name == 'big_cnt'
	assert snap.metrics[0].series[0].counter_val == ~u64(0) - 5
	assert snap.metrics[1].name == 'big_gauge'
	assert snap.metrics[1].series[0].gauge_val == 1.0e308
	assert snap.metrics[2].name == 'huge_hist'
	assert snap.metrics[2].series[0].hist_count == 1
	assert snap.metrics[2].series[0].hist_sum == 1.0e308
	assert snap.metrics[3].name == 'temp_c'
	assert snap.metrics[3].series[0].hist_count == 4
	assert snap.metrics[3].series[0].hist_min == -20.0
	assert snap.metrics[3].series[0].hist_max == 100.0
	mut exp_buckets := [u64(1), 1, 1, 0, 1]
	defer {
		unsafe { exp_buckets.free() }
	}
	assert snap.metrics[3].series[0].hist_buckets == exp_buckets
}

fn test_labels_redaction_and_overflow_bucket() {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	mut cfg := RegistryConfig{
		max_metrics:           2
		max_series_per_metric: 2
		max_total_series:      2
		max_labels_per_series: 3
		max_label_key_bytes:   16
		max_label_value_bytes: 16
		max_histogram_buckets: 4
		overflow_policy:       .overflow_bucket
		redactor:              red.ref()!
	}
	mut reg := new_registry(cfg)!
	defer {
		reg.destroy()
	}
	c := reg.register_counter('hits', '1', '')!
	mut b := [10.0]
	defer {
		unsafe { b.free() }
	}
	h := reg.register_histogram('lat', 'ms', '', b)!

	// Reserved __* and histogram 'le' rejection
	mut lbl_res := [Label{
		key:   '__internal'
		value: '1'
	}]
	defer {
		unsafe { lbl_res.free() }
	}
	if _ := reg.counter_inc(c, lbl_res) {
		assert false
	} else {
		expect_err_code(err, err_invalid_label)
	}
	mut lbl_le := [Label{
		key:   'le'
		value: '10'
	}]
	defer {
		unsafe { lbl_le.free() }
	}
	if _ := reg.histogram_observe(h, 1.0, lbl_le) {
		assert false
	} else {
		expect_err_code(err, err_invalid_label)
	}
	// 'le' allowed on counter
	reg.counter_inc(c, lbl_le)!

	// Duplicate label
	mut lbl_dup := [Label{
		key:   'a'
		value: '1'
	}, Label{
		key:   'a'
		value: '2'
	}]
	defer {
		unsafe { lbl_dup.free() }
	}
	if _ := reg.counter_inc(c, lbl_dup) {
		assert false
	} else {
		expect_err_code(err, err_duplicate_label)
	}

	// T == M => 0 normal slots; delta == 0 still hits overflow bucket
	reg.counter_add(c, 0, []Label{})!
	// Sensitive key/value > max_label_value_bytes (16) but <= max_input_bytes (128) collapses to [REDACTED]
	mut lbl_sec := [
		Label{
			key:   'api_token'
			value: 'very_long_secret_that_exceeds_16_bytes'
		},
		Label{
			key:   'note'
			value: 'token=another_very_long_secret_value'
		},
	]
	defer {
		unsafe { lbl_sec.free() }
	}
	reg.counter_add(c, 5, lbl_sec)!
	reg.histogram_observe(h, 4.0, []Label{})!

	st := reg.stats()
	assert st.total_series == 2
	assert st.overflow_bucket_hits == 4
	assert st.total_observations == 4

	mut snap := reg.snapshot()!
	defer {
		snap.destroy()
	}
	assert snap.metrics[0].name == 'hits'
	assert snap.metrics[0].series.len == 1
	assert snap.metrics[0].series[0].overflow_bucket
	assert snap.metrics[0].series[0].labels[0].key == '__overflow__'
	assert snap.metrics[0].series[0].labels[0].value == 'true'
	assert snap.metrics[0].series[0].counter_val == 6
	assert snap.metrics[1].name == 'lat'
	assert snap.metrics[1].series.len == 1
	assert snap.metrics[1].series[0].overflow_bucket
	assert snap.metrics[1].series[0].hist_count == 1

	// Rev B10: label validation (empty, digit-start, dash, over-long key, over-long non-sensitive value,
	// control byte in value, too many labels -> 40207 with total_series unchanged).
	series_before := reg.stats().total_series
	mut bad_lbls := [
		[Label{ key: '', value: '1' }],
		[Label{ key: '1k', value: '1' }],
		[Label{ key: 'k-k', value: '1' }],
		[Label{ key: 'k_123456789012345', value: '1' }],
		[Label{ key: 'k', value: 'v_123456789012345' }],
		[Label{ key: 'k', value: 'a\n' }],
		[
			Label{ key: 'a', value: '1' },
			Label{ key: 'b', value: '2' },
			Label{ key: 'c', value: '3' },
			Label{ key: 'd', value: '4' },
		],
	]
	defer {
		for mut bl in bad_lbls {
			unsafe { bl.free() }
		}
		unsafe { (&array(&bad_lbls)).free() }
	}
	for bl in bad_lbls {
		if _ := reg.counter_inc(c, bl) {
			assert false
		} else {
			expect_err_code(err, err_invalid_label)
		}
	}
	assert reg.stats().total_series == series_before

	// Adv #2: label key containing configured sensitive_value_substrings -> 40207
	mut skeys := ['secret']
	defer {
		unsafe { (&array(&skeys)).free() }
	}
	mut ssubs := ['ghp_']
	defer {
		unsafe { (&array(&ssubs)).free() }
	}
	mut sred := observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: skeys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: ssubs
		max_key_bytes:              64
		max_value_bytes:            32
		max_input_bytes:            128
		value_overflow:             .reject
	})!
	defer {
		sred.destroy()
	}
	mut sreg := new_registry(RegistryConfig{
		...cfg
		redactor: sred.ref()!
	})!
	defer {
		sreg.destroy()
	}
	sc := sreg.register_counter('sc', '1', '')!
	mut ghp_lbl := [Label{ key: 'ghp_12345', value: 'x' }]
	defer {
		unsafe { ghp_lbl.free() }
	}
	if _ := sreg.counter_inc(sc, ghp_lbl) {
		assert false
	} else {
		expect_err_code(err, err_invalid_label)
	}

	// Rev B8 (reject): lookup-before-admission with max_series_per_metric == 1
	mut reg_rej := new_registry(RegistryConfig{
		max_metrics:           2
		max_series_per_metric: 1
		max_total_series:      4
		max_labels_per_series: 2
		max_label_key_bytes:   16
		max_label_value_bytes: 16
		max_histogram_buckets: 4
		overflow_policy:       .reject
		redactor:              red.ref()!
	})!
	defer {
		reg_rej.destroy()
	}
	cr := reg_rej.register_counter('cr', '1', '')!
	mut la := [Label{ key: 'k', value: 'a' }]
	mut lb := [Label{ key: 'k', value: 'b' }]
	defer {
		unsafe {
			la.free()
			lb.free()
		}
	}
	reg_rej.counter_inc(cr, la)!
	if _ := reg_rej.counter_inc(cr, lb) {
		assert false
	} else {
		expect_err_code(err, err_cardinality_exceeded)
	}
	reg_rej.counter_inc(cr, la)!
	mut snap_rej := reg_rej.snapshot()!
	defer {
		snap_rej.destroy()
	}
	assert snap_rej.metrics[0].series[0].counter_val == 2

	// Rev B8 (overflow_bucket), Rev B9 (gauge_set overwrite), Adv #10 (gauge_add(-0.0) -> +0.0)
	mut reg_ov := new_registry(RegistryConfig{
		max_metrics:           2
		max_series_per_metric: 2
		max_total_series:      4
		max_labels_per_series: 2
		max_label_key_bytes:   16
		max_label_value_bytes: 16
		max_histogram_buckets: 4
		overflow_policy:       .overflow_bucket
		redactor:              red.ref()!
	})!
	defer {
		reg_ov.destroy()
	}
	co := reg_ov.register_counter('co', '1', '')!
	reg_ov.counter_inc(co, la)!
	reg_ov.counter_inc(co, lb)!
	ov_hits_before := reg_ov.stats().overflow_bucket_hits
	assert ov_hits_before == 1
	reg_ov.counter_inc(co, la)!
	assert reg_ov.stats().overflow_bucket_hits == ov_hits_before

	// Gauge overwrite (normal + overflow) and -0.0 unseen init (normal + overflow)
	gn := reg_ov.register_gauge('gn', '1', '')!
	reg_ov.gauge_add(gn, -0.0, la)!
	reg_ov.gauge_add(gn, -0.0, lb)!
	mut snap_neg0 := reg_ov.snapshot()!
	defer {
		snap_neg0.destroy()
	}
	assert snap_neg0.metrics[1].series.len == 2
	assert !math.signbit(snap_neg0.metrics[1].series[0].gauge_val)
	assert !math.signbit(snap_neg0.metrics[1].series[1].gauge_val)

	reg_ov.gauge_set(gn, 5.0, la)!
	reg_ov.gauge_set(gn, 2.5, la)!
	reg_ov.gauge_set(gn, 5.0, lb)!
	reg_ov.gauge_set(gn, 2.5, lb)!
	mut snap_g := reg_ov.snapshot()!
	defer {
		snap_g.destroy()
	}
	assert snap_g.metrics[1].series[0].gauge_val == 2.5
	assert snap_g.metrics[1].series[1].gauge_val == 2.5
}

fn worker_observe(reg MeterRegistry, c CounterHandle, g GaugeHandle, h HistogramHandle, tid int, iters int) {
	mut l0 := [Label{
		key:   'worker'
		value: 'w0'
	}]
	defer {
		unsafe { l0.free() }
	}
	mut l1 := [Label{
		key:   'worker'
		value: 'w1'
	}]
	defer {
		unsafe { l1.free() }
	}
	for i := 0; i < iters; i++ {
		lbl := if (i + tid) % 2 == 0 { l0 } else { l1 }
		reg.counter_add(c, 1, lbl) or { errors.destroy_error(err) }
		reg.gauge_add(g, 1.0, lbl) or { errors.destroy_error(err) }
		reg.histogram_observe(h, f64(i % 10), lbl) or { errors.destroy_error(err) }
		if i % 25 == 0 {
			if mut snap := reg.snapshot() {
				snap.destroy()
			} else {
				errors.destroy_error(err)
			}
		}
	}
}

fn run_meter_workers(clones []MeterRegistry, c CounterHandle, g GaugeHandle, h HistogramHandle, iters int) {
	mut threads := []thread{cap: clones.len}
	for i := 0; i < clones.len; i++ {
		threads << spawn worker_observe(clones[i], c, g, h, i, iters)
	}
	for i := 0; i < clones.len; i++ {
		threads[i].wait()
	}
	unsafe { threads.free() }
}

fn run_concurrent_stress(reg &MeterRegistry) ! {
	c := reg.register_counter('c', '1', '')!
	g := reg.register_gauge('g', '1', '')!
	mut b := [2.0, 5.0]
	defer {
		unsafe { b.free() }
	}
	h := reg.register_histogram('h', 'ms', '', b)!

	n_threads := 4
	iters := 100
	mut clones := []MeterRegistry{cap: n_threads}
	defer {
		for i := 0; i < clones.len; i++ {
			clones[i].destroy()
		}
		unsafe { clones.free() }
	}
	for i := 0; i < n_threads; i++ {
		clones << reg.clone_handle()!
	}
	run_meter_workers(clones, c, g, h, iters)

	mut snap := reg.snapshot()!
	defer {
		snap.destroy()
	}
	mut sum_c := u64(0)
	mut sum_g := 0.0
	mut sum_h := u64(0)
	for sr in snap.metrics[0].series {
		sum_c += sr.counter_val
	}
	for sr in snap.metrics[1].series {
		sum_g += sr.gauge_val
	}
	for sr in snap.metrics[2].series {
		sum_h += sr.hist_count
	}
	expected := u64(n_threads * iters)
	assert sum_c == expected
	assert sum_g == f64(expected)
	assert sum_h == expected
}

fn test_concurrent_clone_handle_stress() {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	mut reg := new_registry(default_cfg(red.ref()!, .reject))!
	defer {
		reg.destroy()
	}
	run_concurrent_stress(&reg)!
}

fn test_heavy_hitters_config_validation() {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!

	bad_hh := [
		HeavyHitterConfig{},
		HeavyHitterConfig{
			scope:               .unset
			max_buckets:         16
			max_key_bytes:       64
			max_total_key_bytes: 512
		},
		HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         0
			max_key_bytes:       64
			max_total_key_bytes: 512
		},
		HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         max_heavy_hitter_buckets + 1
			max_key_bytes:       64
			max_total_key_bytes: 512
		},
		HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         16
			max_key_bytes:       0
			max_total_key_bytes: 512
		},
		HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         16
			max_key_bytes:       64
			max_total_key_bytes: 63
		},
	]
	defer {
		unsafe { bad_hh.free() }
	}
	for i := 0; i < bad_hh.len; i++ {
		if _ := bad_hh[i].validate() {
			assert false
		} else {
			expect_err_code(err, err_invalid_config)
		}
	}

	good_hh := HeavyHitterConfig{
		scope:               .all_accepted
		max_buckets:         16
		max_key_bytes:       64
		max_total_key_bytes: 512
	}
	good_hh.validate()!

	bad_regs := [
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			enable_heavy_hitters: true
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			enable_heavy_hitters: true
			heavy_hitters:        HeavyHitterConfig{
				scope:               .overflow_only
				max_buckets:         8
				max_key_bytes:       32
				max_total_key_bytes: 256
			}
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			enable_heavy_hitters: false
			heavy_hitters:        HeavyHitterConfig{
				scope: .all_accepted
			}
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			enable_heavy_hitters: false
			heavy_hitters:        HeavyHitterConfig{
				max_buckets: 8
			}
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			enable_heavy_hitters: false
			heavy_hitters:        HeavyHitterConfig{
				max_key_bytes: 32
			}
		},
		RegistryConfig{
			...default_cfg(red_ref, .reject)
			enable_heavy_hitters: false
			heavy_hitters:        HeavyHitterConfig{
				max_total_key_bytes: 256
			}
		},
	]
	defer {
		unsafe { bad_regs.free() }
	}
	for i := 0; i < bad_regs.len; i++ {
		if _ := bad_regs[i].validate() {
			assert false
		} else {
			expect_err_code(err, err_invalid_config)
		}
		if mut reg := new_registry(bad_regs[i]) {
			reg.destroy()
			assert false
		} else {
			expect_err_code(err, err_invalid_config)
		}
	}
}

fn test_heavy_hitters_disabled_uninitialized_and_closed() {
	mut zero_snap := HeavyHitterSnapshot{}
	zero_snap.destroy()
	zero_snap.destroy()

	uninit := MeterRegistry{}
	if mut s := uninit.heavy_hitters_snapshot() {
		s.destroy()
		assert false
	} else {
		expect_err_code(err, err_uninitialized)
	}

	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	// Default OFF: zero drift.
	mut reg_off := new_registry(default_cfg(red.ref()!, .reject))!
	defer {
		reg_off.destroy()
	}
	c0 := reg_off.register_counter('c0', '1', '')!
	reg_off.counter_add(c0, 3, []Label{})!
	mut hh_off := reg_off.heavy_hitters_snapshot()!
	assert !hh_off.enabled
	assert hh_off.scope == .unset
	assert hh_off.metrics.len == 0
	hh_off.destroy()
	hh_off.destroy()

	// Enabled: snapshot remains readable after close(), fails after destroy().
	mut reg_on := new_registry(RegistryConfig{
		...default_cfg(red.ref()!, .overflow_bucket)
		enable_heavy_hitters: true
		heavy_hitters:        HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         4
			max_key_bytes:       64
			max_total_key_bytes: 256
		}
	})!
	c1 := reg_on.register_counter('c1', '1', '')!
	reg_on.counter_add(c1, 0, []Label{})!
	reg_on.close()
	mut hh_closed := reg_on.heavy_hitters_snapshot()!
	assert hh_closed.enabled
	assert hh_closed.scope == .all_accepted
	assert hh_closed.metrics.len == 1
	assert hh_closed.metrics[0].tracked_observations == 1
	assert hh_closed.metrics[0].entries.len == 1
	assert hh_closed.metrics[0].entries[0].labels.len == 0
	assert hh_closed.metrics[0].entries[0].key_bytes == 0
	assert hh_closed.metrics[0].entries[0].count_est == 1
	assert hh_closed.metrics[0].entries[0].error == 0
	hh_closed.destroy()
	hh_closed.destroy()

	reg_on.destroy()
	if mut s := reg_on.heavy_hitters_snapshot() {
		s.destroy()
		assert false
	} else {
		expect_err_code(err, err_uninitialized)
	}
}

fn test_heavy_hitters_overflow_only_redaction_and_error_atomicity() {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	cfg := RegistryConfig{
		max_metrics:           4
		max_series_per_metric: 2
		max_total_series:      8
		max_labels_per_series: 4
		max_label_key_bytes:   32
		max_label_value_bytes: 32
		max_histogram_buckets: 4
		overflow_policy:       .overflow_bucket
		redactor:              red.ref()!
		enable_heavy_hitters:  true
		heavy_hitters:         HeavyHitterConfig{
			scope:               .overflow_only
			max_buckets:         4
			max_key_bytes:       64
			max_total_key_bytes: 256
		}
	}
	mut reg := new_registry(cfg)!
	defer {
		reg.destroy()
	}
	c := reg.register_counter('req_total', '1', '')!
	g := reg.register_gauge('active_conns', '1', '')!
	mut bounds := [10.0, 50.0]
	defer {
		unsafe { bounds.free() }
	}
	h := reg.register_histogram('lat_ms', 'ms', '', bounds)!

	mut l_norm := [Label{
		key:   'route'
		value: '/ok'
	}]
	mut l_hot_a := [
		Label{
			key:   'route'
			value: '/hot'
		},
		Label{
			key:   'method'
			value: 'GET'
		},
	]
	mut l_hot_b := [
		Label{
			key:   'method'
			value: 'GET'
		},
		Label{
			key:   'route'
			value: '/hot'
		},
	]
	mut l_sec1 := [Label{
		key:   'api_token'
		value: 'raw-secret-alpha'
	}]
	mut l_sec2 := [Label{
		key:   'api_token'
		value: 'raw-secret-beta'
	}]
	mut l_text_sec := [Label{
		key:   'note'
		value: 'bearer top_secret_xyz'
	}]
	mut l_bad := [Label{
		key:   '__reserved'
		value: '1'
	}]
	mut l_dup := [Label{
		key:   'a'
		value: '1'
	}, Label{
		key:   'a'
		value: '2'
	}]
	mut l_le := [Label{
		key:   'le'
		value: '10'
	}]
	defer {
		unsafe {
			l_norm.free()
			l_hot_a.free()
			l_hot_b.free()
			l_sec1.free()
			l_sec2.free()
			l_text_sec.free()
			l_bad.free()
			l_dup.free()
			l_le.free()
		}
	}

	// Normal series occupies the 1 normal slot per metric -> NOT recorded in .overflow_only.
	reg.counter_add(c, 10, l_norm)!
	reg.gauge_set(g, 1.0, l_norm)!
	reg.histogram_observe(h, 5.0, l_norm)!

	// Overflow observations on counter (permuted hot labels + redacted secrets).
	for i := 0; i < 6; i++ {
		lbl := if i % 2 == 0 { l_hot_a } else { l_hot_b }
		reg.counter_inc(c, lbl)!
	}
	reg.counter_inc(c, l_sec1)!
	reg.counter_inc(c, l_sec2)!
	reg.counter_inc(c, l_text_sec)!

	// Gauge and histogram overflow observations.
	reg.gauge_set(g, 2.0, l_hot_a)!
	reg.gauge_add(g, 3.0, l_hot_b)!
	reg.histogram_observe(h, 25.0, l_hot_a)!
	reg.histogram_observe(h, 30.0, l_sec1)!

	// Rejected observations must leave heavy-hitter state strictly unchanged.
	if _ := reg.counter_inc(c, l_bad) {
		assert false
	} else {
		expect_err_code(err, err_invalid_label)
	}
	if _ := reg.counter_inc(c, l_dup) {
		assert false
	} else {
		expect_err_code(err, err_duplicate_label)
	}
	if _ := reg.counter_add(c, ~u64(0), l_hot_a) {
		assert false
	} else {
		expect_err_code(err, err_overflow)
	}
	if _ := reg.gauge_set(g, math.nan(), l_hot_a) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}
	if _ := reg.gauge_add(g, math.inf(1), l_hot_a) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}
	if _ := reg.histogram_observe(h, math.nan(), l_hot_a) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}
	if _ := reg.histogram_observe(h, 1.0, l_le) {
		assert false
	} else {
		expect_err_code(err, err_invalid_label)
	}

	// Exact MeterSnapshot totals and overflow bucket are completely intact.
	mut snap := reg.snapshot()!
	defer {
		snap.destroy()
	}
	assert snap.metrics.len == 3
	// Sorted alphabetically: active_conns, lat_ms, req_total
	assert snap.metrics[0].name == 'active_conns'
	assert snap.metrics[0].series.len == 2
	assert snap.metrics[1].name == 'lat_ms'
	assert snap.metrics[1].series.len == 2
	assert snap.metrics[2].name == 'req_total'
	assert snap.metrics[2].series.len == 2
	mut req_sum := u64(0)
	mut has_ov := false
	for sr in snap.metrics[2].series {
		req_sum += sr.counter_val
		if sr.overflow_bucket {
			has_ov = true
			assert sr.labels[0].key == '__overflow__'
			assert sr.labels[0].value == 'true'
			assert sr.counter_val == 9
		}
	}
	assert has_ov
	assert req_sum == 19

	mut hh := reg.heavy_hitters_snapshot()!
	defer {
		hh.destroy()
	}
	assert hh.enabled
	assert hh.scope == .overflow_only
	assert hh.metrics.len == 3

	// active_conns: 2 overflow hits on {method=GET, route=/hot}
	assert hh.metrics[0].name == 'active_conns'
	assert hh.metrics[0].tracked_observations == 2
	assert hh.metrics[0].entries.len == 1
	assert hh.metrics[0].entries[0].count_est == 2

	// lat_ms: 2 overflow hits ({method=GET, route=/hot} and {api_token=[REDACTED]})
	assert hh.metrics[1].name == 'lat_ms'
	assert hh.metrics[1].tracked_observations == 2
	assert hh.metrics[1].entries.len == 2

	// req_total: 9 overflow hits: /hot=6, api_token=[REDACTED]=2, note=[REDACTED]=1
	m_req := hh.metrics[2]
	assert m_req.name == 'req_total'
	assert m_req.tracked_observations == 9
	assert m_req.dropped_oversized_keys == 0
	assert m_req.dropped_byte_budget == 0
	assert m_req.min_bucket_count == 0
	assert m_req.entries.len == 3
	assert m_req.entries[0].count_est == 6
	assert m_req.entries[0].error == 0
	assert m_req.entries[0].labels[0].key == 'method'
	assert m_req.entries[0].labels[0].value == 'GET'
	assert m_req.entries[0].labels[1].key == 'route'
	assert m_req.entries[0].labels[1].value == '/hot'
	assert m_req.entries[1].count_est == 2
	assert m_req.entries[1].labels[0].key == 'api_token'
	assert m_req.entries[1].labels[0].value == '[REDACTED]'
	assert m_req.entries[2].count_est == 1
	assert m_req.entries[2].labels[0].key == 'note'
	assert m_req.entries[2].labels[0].value == '[REDACTED]'
	for e in m_req.entries {
		for le in e.labels {
			assert !le.value.contains('raw-secret')
			assert !le.value.contains('top_secret')
		}
	}
}

fn test_heavy_hitters_key_byte_caps_and_eviction_churn() {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	// Part 1: Tight max_key_bytes and max_total_key_bytes (both pre-full and full eviction).
	mut reg := new_registry(RegistryConfig{
		max_metrics:           2
		max_series_per_metric: 2
		max_total_series:      4
		max_labels_per_series: 2
		max_label_key_bytes:   32
		max_label_value_bytes: 32
		max_histogram_buckets: 4
		overflow_policy:       .overflow_bucket
		redactor:              red.ref()!
		enable_heavy_hitters:  true
		heavy_hitters:         HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         3
			max_key_bytes:       10
			max_total_key_bytes: 16
		}
	})!
	defer {
		reg.destroy()
	}
	c := reg.register_counter('cap_test', '1', '')!

	// key_bytes = 1 + 8 = 9 (<= 10, total=9 <= 16) -> admitted (slot 0)
	mut l_big1 := [Label{
		key:   'k'
		value: '12345678'
	}]
	// key_bytes = 1 + 10 = 11 (> 10) -> dropped_oversized_keys++
	mut l_over := [Label{
		key:   'k'
		value: '1234567890'
	}]
	// key_bytes = 1 + 8 = 9 (<= 10, but 9 + 9 = 18 > 16 while slots.len=1 < 3) -> dropped_byte_budget++
	mut l_big2 := [Label{
		key:   'k'
		value: 'abcdefgh'
	}]
	// key_bytes = 1 + 2 = 3 (total = 12 <= 16) -> admitted (slot 1)
	mut l_s1 := [Label{
		key:   'k'
		value: 's1'
	}]
	// key_bytes = 1 + 2 = 3 (total = 15 <= 16) -> admitted (slot 2; now full k=3!)
	mut l_s2 := [Label{
		key:   'k'
		value: 's2'
	}]
	// Boost l_big1 so min bucket is l_s1 (3 bytes), then try l_big2 (9 bytes):
	// total - 3 + 9 = 21 > 16 -> dropped_byte_budget++!
	// Then insert l_s3 (3 bytes): total - 3 + 3 = 15 <= 16 -> evicts l_s1 cleanly!
	mut l_s3 := [Label{
		key:   'k'
		value: 's3'
	}]
	defer {
		unsafe {
			l_big1.free()
			l_over.free()
			l_big2.free()
			l_s1.free()
			l_s2.free()
			l_s3.free()
		}
	}

	reg.counter_inc(c, l_big1)!
	reg.counter_inc(c, l_over)!
	reg.counter_inc(c, l_big2)!
	reg.counter_inc(c, l_s1)!
	reg.counter_inc(c, l_s2)!
	reg.counter_inc(c, l_big1)!
	reg.counter_inc(c, l_big2)!
	reg.counter_inc(c, l_s3)!

	// Primary exact totals must include ALL 8 accepted observations.
	mut snap := reg.snapshot()!
	defer {
		snap.destroy()
	}
	mut exact_sum := u64(0)
	for sr in snap.metrics[0].series {
		exact_sum += sr.counter_val
	}
	assert exact_sum == 8

	mut hh := reg.heavy_hitters_snapshot()!
	defer {
		hh.destroy()
	}
	mh := hh.metrics[0]
	assert mh.tracked_observations == 5
	assert mh.dropped_oversized_keys == 1
	assert mh.dropped_byte_budget == 2
	assert mh.total_key_bytes == 15
	assert mh.total_key_bytes <= mh.max_total_key_bytes
	assert mh.entries.len == 3
	assert mh.min_bucket_count == 1
	mut sum_est := u64(0)
	for e in mh.entries {
		sum_est += e.count_est
		assert e.key_bytes <= mh.max_key_bytes
	}
	assert sum_est == mh.tracked_observations

	// Part 2: k = 1 heavy eviction churn under LSan (verifies ht delete + string free).
	mut reg_k1 := new_registry(RegistryConfig{
		max_metrics:           2
		max_series_per_metric: 2
		max_total_series:      4
		max_labels_per_series: 2
		max_label_key_bytes:   16
		max_label_value_bytes: 16
		max_histogram_buckets: 4
		overflow_policy:       .overflow_bucket
		redactor:              red.ref()!
		enable_heavy_hitters:  true
		heavy_hitters:         HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         1
			max_key_bytes:       32
			max_total_key_bytes: 32
		}
	})!
	defer {
		reg_k1.destroy()
	}
	c1 := reg_k1.register_counter('k1', '1', '')!
	mut pool := ['a0', 'a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7', 'a8', 'a9']
	defer {
		unsafe { (&array(&pool)).free() }
	}
	for i := 0; i < 60; i++ {
		mut l := [Label{
			key:   'k'
			value: pool[i % pool.len]
		}]
		reg_k1.counter_inc(c1, l)!
		unsafe { l.free() }
	}
	mut hh1 := reg_k1.heavy_hitters_snapshot()!
	defer {
		hh1.destroy()
	}
	assert hh1.metrics[0].tracked_observations == 60
	assert hh1.metrics[0].entries.len == 1
	assert hh1.metrics[0].entries[0].count_est == 60
	assert hh1.metrics[0].min_bucket_count == 60
}

fn worker_observe_hh(reg MeterRegistry, c CounterHandle, tid int, iters int) {
	mut vals := ['k00', 'k01', 'k02', 'k03', 'k04', 'k05', 'k06', 'k07', 'k08', 'k09', 'k10', 'k11',
		'k12', 'k13', 'k14', 'k15']
	defer {
		unsafe { (&array(&vals)).free() }
	}
	for i := 0; i < iters; i++ {
		idx := if i % 3 == 0 { 0 } else { (i + tid * 5) % vals.len }
		mut lbl := [Label{
			key:   'tenant'
			value: vals[idx]
		}]
		reg.counter_inc(c, lbl) or { errors.destroy_error(err) }
		unsafe { lbl.free() }
		if i % 20 == 0 {
			if mut hh := reg.heavy_hitters_snapshot() {
				hh.destroy()
			} else {
				errors.destroy_error(err)
			}
		}
	}
}

fn run_hh_workers(clones []MeterRegistry, c CounterHandle, iters int) {
	mut threads := []thread{cap: clones.len}
	for i := 0; i < clones.len; i++ {
		threads << spawn worker_observe_hh(clones[i], c, i, iters)
	}
	for i := 0; i < clones.len; i++ {
		threads[i].wait()
	}
	unsafe { threads.free() }
}

fn test_heavy_hitters_concurrent_tsan_stress() {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	mut reg := new_registry(RegistryConfig{
		max_metrics:           2
		max_series_per_metric: 4
		max_total_series:      8
		max_labels_per_series: 2
		max_label_key_bytes:   32
		max_label_value_bytes: 32
		max_histogram_buckets: 4
		overflow_policy:       .overflow_bucket
		redactor:              red.ref()!
		enable_heavy_hitters:  true
		heavy_hitters:         HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         6
			max_key_bytes:       64
			max_total_key_bytes: 384
		}
	})!
	defer {
		reg.destroy()
	}
	c := reg.register_counter('hh_conc', '1', '')!
	n_threads := 4
	iters := 120
	mut clones := []MeterRegistry{cap: n_threads}
	defer {
		for i := 0; i < clones.len; i++ {
			clones[i].destroy()
		}
		unsafe { clones.free() }
	}
	for i := 0; i < n_threads; i++ {
		clones << reg.clone_handle()!
	}
	run_hh_workers(clones, c, iters)

	mut hh := reg.heavy_hitters_snapshot()!
	defer {
		hh.destroy()
	}
	mh := hh.metrics[0]
	expected := u64(n_threads * iters)
	assert mh.tracked_observations == expected
	assert mh.total_key_bytes <= mh.max_total_key_bytes
	mut sum_est := u64(0)
	for e in mh.entries {
		sum_est += e.count_est
		assert e.error <= mh.min_bucket_count
	}
	assert sum_est == expected
	// k00 receives >= 1/3 of all observations (> N/6) so it MUST be top tracked key!
	assert mh.entries[0].labels[0].value == 'k00'
}

fn hh_metric_equal(a MetricHeavyHitters, b MetricHeavyHitters) bool {
	if a.name != b.name || a.kind != b.kind || a.max_buckets != b.max_buckets
		|| a.max_key_bytes != b.max_key_bytes || a.max_total_key_bytes != b.max_total_key_bytes
		|| a.tracked_observations != b.tracked_observations
		|| a.dropped_oversized_keys != b.dropped_oversized_keys
		|| a.dropped_byte_budget != b.dropped_byte_budget
		|| a.min_bucket_count != b.min_bucket_count || a.total_key_bytes != b.total_key_bytes
		|| a.entries.len != b.entries.len {
		return false
	}
	for i := 0; i < a.entries.len; i++ {
		ea := a.entries[i]
		eb := b.entries[i]
		if ea.count_est != eb.count_est || ea.error != eb.error || ea.key_bytes != eb.key_bytes
			|| compare_label_tuples(ea.labels, eb.labels) != 0 {
			return false
		}
	}
	return true
}

fn hh_snapshots_equal(a HeavyHitterSnapshot, b HeavyHitterSnapshot) bool {
	if a.enabled != b.enabled || a.scope != b.scope || a.metrics.len != b.metrics.len {
		return false
	}
	for i := 0; i < a.metrics.len; i++ {
		if !hh_metric_equal(a.metrics[i], b.metrics[i]) {
			return false
		}
	}
	return true
}

fn test_heavy_hitters_numeric_and_lifecycle_error_atomicity() {
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	cfg := RegistryConfig{
		max_metrics:           4
		max_series_per_metric: 2
		max_total_series:      8
		max_labels_per_series: 2
		max_label_key_bytes:   32
		max_label_value_bytes: 32
		max_histogram_buckets: 4
		overflow_policy:       .overflow_bucket
		redactor:              red.ref()!
		enable_heavy_hitters:  true
		heavy_hitters:         HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         8
			max_key_bytes:       64
			max_total_key_bytes: 512
		}
	}
	mut reg := new_registry(cfg)!
	defer {
		reg.destroy()
	}
	mut reg_other := new_registry(cfg)!
	defer {
		reg_other.destroy()
	}
	c := reg.register_counter('c_atom', '1', '')!
	g := reg.register_gauge('g_atom', '1', '')!
	mut bounds := [10.0, 100.0]
	defer {
		unsafe { bounds.free() }
	}
	h := reg.register_histogram('h_atom', 'ms', '', bounds)!
	c_other := reg_other.register_counter('c_other', '1', '')!

	mut l_norm := [Label{
		key:   'k'
		value: 'norm'
	}]
	mut l_ov := [Label{
		key:   'k'
		value: 'ov'
	}]
	defer {
		unsafe {
			l_norm.free()
			l_ov.free()
		}
	}

	// Prime normal and overflow series near numeric ceilings.
	reg.counter_add(c, ~u64(0) - 2, l_norm)!
	reg.counter_add(c, ~u64(0) - 2, l_ov)!
	reg.gauge_add(g, 1.0e308, l_norm)!
	reg.gauge_add(g, 1.0e308, l_ov)!
	reg.histogram_observe(h, 1.0e308, l_norm)!
	reg.histogram_observe(h, 1.0e308, l_ov)!

	mut before := reg.heavy_hitters_snapshot()!
	defer {
		before.destroy()
	}

	// Finite-to-overflow rejections on both normal and overflow series.
	if _ := reg.counter_add(c, 3, l_norm) {
		assert false
	} else {
		expect_err_code(err, err_overflow)
	}
	if _ := reg.counter_add(c, 3, l_ov) {
		assert false
	} else {
		expect_err_code(err, err_overflow)
	}
	if _ := reg.gauge_add(g, 1.0e308, l_norm) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}
	if _ := reg.gauge_add(g, 1.0e308, l_ov) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}
	if _ := reg.histogram_observe(h, 1.0e308, l_norm) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}
	if _ := reg.histogram_observe(h, 1.0e308, l_ov) {
		assert false
	} else {
		expect_err_code(err, err_nan_or_inf)
	}
	// Invalid and cross-registry handles.
	if _ := reg.counter_inc(CounterHandle{}, l_norm) {
		assert false
	} else {
		expect_err_code(err, err_invalid_handle)
	}
	if _ := reg.counter_inc(c_other, l_norm) {
		assert false
	} else {
		expect_err_code(err, err_invalid_handle)
	}

	mut after_num := reg.heavy_hitters_snapshot()!
	defer {
		after_num.destroy()
	}
	assert hh_snapshots_equal(before, after_num)

	// Valid observation after close() must fail with err_closed without mutating HH.
	reg.close()
	if _ := reg.counter_add(c, 1, l_norm) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := reg.gauge_set(g, 1.0, l_norm) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}
	if _ := reg.histogram_observe(h, 1.0, l_norm) {
		assert false
	} else {
		expect_err_code(err, err_closed)
	}

	mut after_close := reg.heavy_hitters_snapshot()!
	defer {
		after_close.destroy()
	}
	assert hh_snapshots_equal(before, after_close)
}

fn assert_hh_internal_invariants(hh &HeavyHitterState) {
	assert hh.heap.len == hh.slots.len
	for i := 0; i < hh.heap.len; i++ {
		sid := hh.heap[i]
		assert sid >= 0 && sid < hh.slots.len
		assert hh.slots[sid].heap_pos == i
		left := 2 * i + 1
		right := left + 1
		if left < hh.heap.len {
			assert !hh_bucket_less(hh.slots[hh.heap[left]], hh.slots[sid])
		}
		if right < hh.heap.len {
			assert !hh_bucket_less(hh.slots[hh.heap[right]], hh.slots[sid])
		}
	}
	if hh.ht.len > 0 {
		mut ht_count := 0
		for i := 0; i < hh.ht.len; i++ {
			if hh.ht[i] != -1 {
				ht_count++
			}
		}
		assert ht_count == hh.slots.len
	}
}

fn test_heavy_hitters_internal_ht_heap_and_saturation() {
	// 1) Synthetic hash collisions + wrap-around probe cluster (cap = 8, home = 7).
	cfg4 := HeavyHitterConfig{
		scope:               .all_accepted
		max_buckets:         4
		max_key_bytes:       32
		max_total_key_bytes: 128
	}
	mut hh := HeavyHitterState{}
	defer {
		free_heavy_hitter_state(mut hh)
	}
	// All 6 distinct tuples share the exact same 64-bit hash with (h & 7) == 7 -> wraps 7->0->1->2.
	colliding_hash := u64(0xdeadbeef00000007)
	mut k_vals := ['c0', 'c1', 'c2', 'c3', 'c4', 'c5']
	defer {
		unsafe { (&array(&k_vals)).free() }
	}
	mut lbl := [Label{
		key:   'k'
		value: ''
	}]
	defer {
		unsafe { lbl.free() }
	}
	for i := 0; i < 4; i++ {
		lbl[0] = Label{
			key:   'k'
			value: k_vals[i]
		}
		hh_observe_with_hash(mut hh, cfg4, lbl, colliding_hash)
		assert_hh_internal_invariants(&hh)
	}
	// Boost c1, c2, c3 so c0 (at slot 7) is evicted, forcing backward-shift across wrap 7->0->1->2.
	for i := 1; i < 4; i++ {
		lbl[0] = Label{
			key:   'k'
			value: k_vals[i]
		}
		hh_observe_with_hash(mut hh, cfg4, lbl, colliding_hash)
		assert_hh_internal_invariants(&hh)
	}
	// Evict c0 with c4, then evict c1 with c5, then hit c4 & c5 & c2 & c3 to confirm lookup reachability.
	lbl[0] = Label{
		key:   'k'
		value: k_vals[4]
	}
	hh_observe_with_hash(mut hh, cfg4, lbl, colliding_hash)
	assert_hh_internal_invariants(&hh)
	assert hh_ht_lookup(&hh, colliding_hash, lbl) >= 0

	lbl[0] = Label{
		key:   'k'
		value: k_vals[0]
	}
	assert hh_ht_lookup(&hh, colliding_hash, lbl) == -1

	// c4 has (count=2, error=1) while c1,c2,c3 have (count=2, error=0):
	// inserting c5 evicts c4 by the error-DESC tie-breaker, leaving {c1, c2, c3, c5}.
	lbl[0] = Label{
		key:   'k'
		value: k_vals[5]
	}
	hh_observe_with_hash(mut hh, cfg4, lbl, colliding_hash)
	assert_hh_internal_invariants(&hh)
	for idx in [1, 2, 3, 5] {
		lbl[0] = Label{
			key:   'k'
			value: k_vals[idx]
		}
		assert hh_ht_lookup(&hh, colliding_hash, lbl) >= 0
	}
	lbl[0] = Label{
		key:   'k'
		value: k_vals[4]
	}
	assert hh_ht_lookup(&hh, colliding_hash, lbl) == -1
	// Now c5 has (count=3, error=2); reinserting c4 evicts c1 (oldest seq among count=2, error=0),
	// leaving {c2, c3, c4, c5} with repeated wrap-around deletions.
	hh_observe_with_hash(mut hh, cfg4, lbl, colliding_hash)
	assert_hh_internal_invariants(&hh)
	for idx in [2, 3, 4, 5] {
		lbl[0] = Label{
			key:   'k'
			value: k_vals[idx]
		}
		assert hh_ht_lookup(&hh, colliding_hash, lbl) >= 0
	}
	lbl[0] = Label{
		key:   'k'
		value: k_vals[1]
	}
	assert hh_ht_lookup(&hh, colliding_hash, lbl) == -1

	// 2) k = 1 empty-tuple eviction sequence: [] -> A -> [] -> []
	cfg1 := HeavyHitterConfig{
		scope:               .all_accepted
		max_buckets:         1
		max_key_bytes:       16
		max_total_key_bytes: 16
	}
	mut hh1 := HeavyHitterState{}
	defer {
		free_heavy_hitter_state(mut hh1)
	}
	mut l_a := [Label{
		key:   'k'
		value: 'A'
	}]
	defer {
		unsafe { l_a.free() }
	}
	hh_observe(mut hh1, cfg1, []Label{}, 1)
	assert_hh_internal_invariants(&hh1)
	hh_observe(mut hh1, cfg1, l_a, 1)
	assert_hh_internal_invariants(&hh1)
	hh_observe(mut hh1, cfg1, []Label{}, 1)
	assert_hh_internal_invariants(&hh1)
	hh_observe(mut hh1, cfg1, []Label{}, 1)
	assert_hh_internal_invariants(&hh1)
	assert hh1.tracked_observations == 4
	assert hh1.slots.len == 1
	assert hh1.slots[0].labels.len == 0
	assert hh1.slots[0].count_est == 4
	assert hh1.slots[0].error == 2
	assert hh1.slots[0].key_bytes == 0
	assert hh1.total_key_bytes == 0

	// 3) Saturation at max_u64_val for tracked_observations and drop counters.
	hh1.tracked_observations = max_u64_val
	hh1.dropped_oversized_keys = max_u64_val
	hh1.dropped_byte_budget = max_u64_val
	hh_observe(mut hh1, cfg1, l_a, 1)
	assert hh1.tracked_observations == max_u64_val
	assert hh1.slots[0].count_est == 4
	assert hh1.dropped_oversized_keys == max_u64_val
	assert hh1.dropped_byte_budget == max_u64_val

	// Independent drop-counter saturation while tracked_observations < max_u64_val.
	hh1.tracked_observations = 4
	mut l_huge := [Label{
		key:   'k'
		value: '0123456789abcdef0123'
	}]
	defer {
		unsafe { l_huge.free() }
	}
	hh_observe(mut hh1, cfg1, l_huge, 1)
	assert hh1.dropped_oversized_keys == max_u64_val
	assert hh1.tracked_observations == 4
}
