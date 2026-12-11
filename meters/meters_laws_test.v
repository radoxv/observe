module meters

import base.errors
import math
import observe

struct Lcg {
mut:
	state u64
}

fn (mut rng Lcg) next_u64() u64 {
	rng.state = rng.state * u64(6364136223846793005) + u64(1442695040888963407)
	return rng.state
}

fn (mut rng Lcg) next_int(bound int) int {
	return int(rng.next_u64() % u64(bound))
}

fn make_laws_redactor() !observe.Redactor {
	mut keys := ['secret', 'token']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut subs := ['sk_live_']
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
		max_value_bytes:            64
		max_input_bytes:            256
		value_overflow:             .reject
	})
}

fn test_law_counter_monotonicity_and_sum_conservation() {
	seed := u64(0x9e3779b97f4a7c15)
	mut rng := Lcg{
		state: seed
	}
	mut red := make_laws_redactor()!
	defer {
		red.destroy()
	}
	mut reg := new_registry(RegistryConfig{
		max_metrics:           4
		max_series_per_metric: 4
		max_total_series:      8
		max_labels_per_series: 4
		max_label_key_bytes:   32
		max_label_value_bytes: 32
		max_histogram_buckets: 8
		overflow_policy:       .reject
		redactor:              red.ref()!
	})!
	defer {
		reg.destroy()
	}
	c := reg.register_counter('law_cnt', '1', 'counter law')!

	mut prev_val := u64(0)
	mut expected_sum := u64(0)
	for step := 0; step < 200; step++ {
		delta := if step % 15 == 0 {
			u64(0)
		} else if step == 100 {
			~u64(0) - expected_sum + u64(7)
		} else {
			(rng.next_u64() % u64(1000)) + u64(1)
		}
		would_overflow := delta > (~u64(0) - expected_sum)
		if _ := reg.counter_add(c, delta, []Label{}) {
			assert !would_overflow, 'seed=${seed} step=${step} expected overflow'
			expected_sum += delta
		} else {
			assert would_overflow, 'seed=${seed} step=${step} unexpected failure'
			if errors.code_of(err) != err_overflow {
				errors.destroy_error(err)
				assert false, 'seed=${seed} unexpected error'
			}
			errors.destroy_error(err)
		}
		mut snap := reg.snapshot()!
		cur_val := if snap.metrics[0].series.len == 0 {
			u64(0)
		} else {
			snap.metrics[0].series[0].counter_val
		}
		snap.destroy()
		assert cur_val >= prev_val, 'seed=${seed} monotonicity violated'
		assert cur_val == expected_sum, 'seed=${seed} sum conservation violated'
		prev_val = cur_val
	}
}

fn test_law_histogram_bin_conservation_and_oracle() {
	seed := u64(0x243f6a8885a308d3)
	mut rng := Lcg{
		state: seed
	}
	mut red := make_laws_redactor()!
	defer {
		red.destroy()
	}
	mut reg := new_registry(RegistryConfig{
		max_metrics:           4
		max_series_per_metric: 4
		max_total_series:      8
		max_labels_per_series: 4
		max_label_key_bytes:   32
		max_label_value_bytes: 32
		max_histogram_buckets: 8
		overflow_policy:       .reject
		redactor:              red.ref()!
	})!
	defer {
		reg.destroy()
	}
	mut bounds := [-10.0, -0.5, 0.0, 2.5, 10.0]
	defer {
		unsafe { bounds.free() }
	}
	h := reg.register_histogram('law_hist', 'ms', 'hist law', bounds)!

	mut oracle_samples := []f64{cap: 150}
	defer {
		unsafe { oracle_samples.free() }
	}
	mut oracle_bins := []u64{len: bounds.len + 1, init: 0}
	defer {
		unsafe { oracle_bins.free() }
	}
	mut oracle_sum := 0.0
	mut oracle_min := 0.0
	mut oracle_max := 0.0

	for i := 0; i < 150; i++ {
		if i % 29 == 0 {
			bad := if i % 2 == 0 { math.nan() } else { math.inf(1) }
			if _ := reg.histogram_observe(h, bad, []Label{}) {
				assert false, 'seed=${seed} non-finite accepted'
			} else {
				assert errors.code_of(err) == err_nan_or_inf
				errors.destroy_error(err)
			}
			continue
		}
		val := match i % 7 {
			0 { -10.0 }
			1 { -0.0 }
			2 { 0.0 }
			3 { 10.0 }
			else { f64(int(rng.next_u64() % u64(400)) - 200) / 10.0 }
		}
		reg.histogram_observe(h, val, []Label{})!
		if oracle_samples.len == 0 {
			oracle_min = val
			oracle_max = val
		} else {
			if val < oracle_min {
				oracle_min = val
			}
			if val > oracle_max {
				oracle_max = val
			}
		}
		oracle_sum += val
		oracle_samples << val
		mut placed := false
		for bi := 0; bi < bounds.len; bi++ {
			if val <= bounds[bi] {
				oracle_bins[bi]++
				placed = true
				break
			}
		}
		if !placed {
			oracle_bins[bounds.len]++
		}
	}

	mut snap := reg.snapshot()!
	defer {
		snap.destroy()
	}
	sr := snap.metrics[0].series[0]
	assert sr.hist_count == u64(oracle_samples.len), 'seed=${seed} count mismatch'
	assert sr.hist_min == oracle_min, 'seed=${seed} min mismatch'
	assert sr.hist_max == oracle_max, 'seed=${seed} max mismatch'
	assert sr.hist_sum == oracle_sum, 'seed=${seed} sum mismatch'

	mut total_bins := u64(0)
	mut prev_cum := u64(0)
	for bi := 0; bi < sr.hist_buckets.len; bi++ {
		assert sr.hist_buckets[bi] == oracle_bins[bi], 'seed=${seed} bin ${bi} mismatch'
		total_bins += sr.hist_buckets[bi]
		cum := prev_cum + sr.hist_buckets[bi]
		assert cum >= prev_cum
		prev_cum = cum
	}
	assert total_bins == sr.hist_count, 'seed=${seed} bin conservation failed'
}

fn test_law_strict_cardinality_bounds() {
	seed := u64(0x13198a2e03707344)
	mut rng := Lcg{
		state: seed
	}
	mut red := make_laws_redactor()!
	defer {
		red.destroy()
	}
	max_m := 2
	max_s := 4
	max_tot := 6

	// 1) .reject policy
	mut reg_rej := new_registry(RegistryConfig{
		max_metrics:           max_m
		max_series_per_metric: max_s
		max_total_series:      max_tot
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
	c0 := reg_rej.register_counter('c0', '1', '')!
	c1 := reg_rej.register_counter('c1', '1', '')!

	mut vals := ['v0', 'v1', 'v2', 'v3', 'v4', 'v5', 'v6', 'v7', 'v8', 'v9', 'v10', 'v11', 'v12',
		'v13', 'v14', 'v15', 'v16', 'v17', 'v18', 'v19']
	defer {
		unsafe { (&array(&vals)).free() }
	}

	mut accepted_sum := u64(0)
	for i := 0; i < 100; i++ {
		v := vals[rng.next_int(vals.len)]
		mut lbl := [Label{
			key:   'k'
			value: v
		}]
		target := if i % 2 == 0 { c0 } else { c1 }
		if _ := reg_rej.counter_add(target, 1, lbl) {
			accepted_sum++
		} else {
			assert errors.code_of(err) == err_cardinality_exceeded
			errors.destroy_error(err)
		}
		unsafe { lbl.free() }
		st := reg_rej.stats()
		assert st.total_series <= max_tot
	}
	mut snap_rej := reg_rej.snapshot()!
	defer {
		snap_rej.destroy()
	}
	mut total_series_rej := 0
	mut total_val_rej := u64(0)
	for m in snap_rej.metrics {
		assert m.series.len <= max_s
		total_series_rej += m.series.len
		for sr in m.series {
			total_val_rej += sr.counter_val
		}
	}
	assert total_series_rej == reg_rej.stats().total_series
	assert total_series_rej <= max_tot
	assert total_val_rej == accepted_sum

	// 2) .overflow_bucket policy: zero rejections, exact conservation
	mut reg_ov := new_registry(RegistryConfig{
		max_metrics:           max_m
		max_series_per_metric: max_s
		max_total_series:      max_tot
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
	oc0 := reg_ov.register_counter('c0', '1', '')!
	oc1 := reg_ov.register_counter('c1', '1', '')!

	for i := 0; i < 100; i++ {
		v := vals[rng.next_int(vals.len)]
		mut lbl := [Label{
			key:   'k'
			value: v
		}]
		target := if i % 2 == 0 { oc0 } else { oc1 }
		reg_ov.counter_add(target, 3, lbl)!
		unsafe { lbl.free() }
		st := reg_ov.stats()
		assert st.total_series <= max_tot
		assert st.cardinality_rejections == 0
	}
	mut snap_ov := reg_ov.snapshot()!
	defer {
		snap_ov.destroy()
	}
	mut total_series_ov := 0
	mut total_val_ov := u64(0)
	for m in snap_ov.metrics {
		assert m.series.len <= max_s
		total_series_ov += m.series.len
		for sr in m.series {
			total_val_ov += sr.counter_val
		}
	}
	assert total_series_ov == reg_ov.stats().total_series
	assert total_series_ov <= max_tot
	assert total_val_ov == u64(300)
}

fn test_law_label_order_invariance_and_secret_collapse() {
	mut red := make_laws_redactor()!
	defer {
		red.destroy()
	}
	mut reg := new_registry(RegistryConfig{
		max_metrics:           4
		max_series_per_metric: 8
		max_total_series:      16
		max_labels_per_series: 4
		max_label_key_bytes:   32
		max_label_value_bytes: 32
		max_histogram_buckets: 4
		overflow_policy:       .reject
		redactor:              red.ref()!
	})!
	defer {
		reg.destroy()
	}
	c_perm := reg.register_counter('perm_cnt', '1', '')!
	c_sec := reg.register_counter('sec_cnt', '1', '')!

	mut p1 := [
		Label{
			key:   'region'
			value: 'eu'
		},
		Label{
			key:   'method'
			value: 'GET'
		},
		Label{
			key:   'status'
			value: '200'
		},
	]
	defer {
		unsafe { p1.free() }
	}
	mut p2 := [
		Label{
			key:   'status'
			value: '200'
		},
		Label{
			key:   'region'
			value: 'eu'
		},
		Label{
			key:   'method'
			value: 'GET'
		},
	]
	defer {
		unsafe { p2.free() }
	}
	reg.counter_add(c_perm, 4, p1)!
	reg.counter_add(c_perm, 6, p2)!

	mut s_vals := ['sec_alpha', 'sec_beta', 'sec_gamma', 'sec_delta']
	defer {
		unsafe { (&array(&s_vals)).free() }
	}
	for i := 0; i < s_vals.len; i++ {
		mut l := [Label{
			key:   'api_token'
			value: s_vals[i]
		}]
		reg.counter_add(c_sec, 1, l)!
		unsafe { l.free() }
	}
	mut l_sub := [Label{
		key:   'note'
		value: 'sk_live_99999'
	}]
	defer {
		unsafe { l_sub.free() }
	}
	reg.counter_add(c_sec, 2, l_sub)!

	mut snap := reg.snapshot()!
	defer {
		snap.destroy()
	}
	// perm_cnt: 1 canonical series with value 10
	assert snap.metrics[0].name == 'perm_cnt'
	assert snap.metrics[0].series.len == 1
	assert snap.metrics[0].series[0].counter_val == 10
	// sec_cnt: 2 series (api_token=[REDACTED] with 4, note=[REDACTED] with 2), zero raw secrets
	assert snap.metrics[1].name == 'sec_cnt'
	assert snap.metrics[1].series.len == 2
	assert snap.metrics[1].series[0].labels[0].value == '[REDACTED]'
	assert snap.metrics[1].series[0].counter_val == 4
	assert snap.metrics[1].series[1].labels[0].value == '[REDACTED]'
	assert snap.metrics[1].series[1].counter_val == 2
}
