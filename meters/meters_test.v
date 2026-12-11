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
