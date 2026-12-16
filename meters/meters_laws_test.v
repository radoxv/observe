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

fn make_item_key(i int) string {
	mut p := unsafe { malloc_noscan(10) }
	if p == unsafe { nil } {
		panic('out of memory')
	}
	unsafe {
		p[0] = `i`
		p[1] = `t`
		p[2] = `e`
		p[3] = `m`
		p[4] = `_`
		p[5] = u8(`0` + ((i / 1000) % 10))
		p[6] = u8(`0` + ((i / 100) % 10))
		p[7] = u8(`0` + ((i / 10) % 10))
		p[8] = u8(`0` + (i % 10))
		p[9] = 0
		return tos(p, 9)
	}
}

fn build_key_universe(n int) []string {
	mut out := []string{cap: n}
	for i := 0; i < n; i++ {
		out << make_item_key(i)
	}
	return out
}

fn free_string_pool(mut pool []string) {
	for i := 0; i < pool.len; i++ {
		if pool[i].len > 0 {
			unsafe { pool[i].free() }
		}
	}
	if pool.cap > 0 {
		unsafe { (&array(&pool)).free() }
	}
}

fn build_zipf_cdf(n int, alpha f64) []f64 {
	mut cdf := []f64{len: n, init: 0.0}
	mut sum := 0.0
	for i := 0; i < n; i++ {
		sum += 1.0 / math.pow(f64(i + 1), alpha)
		cdf[i] = sum
	}
	for i := 0; i < n; i++ {
		cdf[i] /= sum
	}
	cdf[n - 1] = 1.0
	return cdf
}

fn sample_zipf(mut rng Lcg, cdf []f64) int {
	u := f64(rng.next_u64() >> 11) / f64(u64(1) << 53)
	mut lo := 0
	mut hi := cdf.len - 1
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if cdf[mid] < u {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

fn find_key_index(pool []string, val string) int {
	for i := 0; i < pool.len; i++ {
		if pool[i] == val {
			return i
		}
	}
	return -1
}

fn verify_space_saving_oracle(mh MetricHeavyHitters, pool []string, oracle_counts []u64, expected_n u64, seed u64, label string) {
	k := u64(mh.max_buckets)
	assert mh.tracked_observations == expected_n, '${label} seed=${seed} N mismatch'
	assert mh.entries.len <= mh.max_buckets, '${label} seed=${seed} entries > k'
	threshold := expected_n / k

	mut tracked := []bool{len: pool.len, init: false}
	defer {
		unsafe { tracked.free() }
	}

	mut sum_est := u64(0)
	mut sum_key_bytes := 0
	mut min_seen := ~u64(0)
	for i := 0; i < mh.entries.len; i++ {
		e := mh.entries[i]
		sum_est += e.count_est
		sum_key_bytes += e.key_bytes
		assert e.key_bytes <= mh.max_key_bytes, '${label} seed=${seed} entry key_bytes exceeded'
		if e.count_est < min_seen {
			min_seen = e.count_est
		}
		if i > 0 {
			prev := mh.entries[i - 1]
			assert prev.count_est > e.count_est
				|| (prev.count_est == e.count_est && prev.error < e.error)
				|| (prev.count_est == e.count_est && prev.error == e.error
					&& compare_label_tuples(prev.labels, e.labels) < 0), '${label} seed=${seed} snapshot sort order violated'
		}
		assert e.labels.len == 1, '${label} seed=${seed} expected single label'
		idx := find_key_index(pool, e.labels[0].value)
		assert idx >= 0, '${label} seed=${seed} unknown tracked key'
		assert !tracked[idx], '${label} seed=${seed} duplicate key in snapshot'
		tracked[idx] = true
		true_c := oracle_counts[idx]
		assert e.count_est >= e.error, '${label} seed=${seed} error > count_est'
		lower := e.count_est - e.error
		assert lower <= true_c && true_c <= e.count_est, '${label} seed=${seed} interval violated for idx=${idx}: [${lower}, ${e.count_est}] vs true=${true_c}'
		assert e.error <= mh.min_bucket_count, '${label} seed=${seed} error > min_bucket_count'
		assert e.error <= threshold, '${label} seed=${seed} error > N/k'
	}

	assert sum_est == expected_n, '${label} seed=${seed} sum(count_est) != N'
	assert sum_key_bytes == mh.total_key_bytes, '${label} seed=${seed} total_key_bytes accounting mismatch'
	assert mh.total_key_bytes <= mh.max_total_key_bytes, '${label} seed=${seed} total_key_bytes > max_total_key_bytes'
	if mh.entries.len < mh.max_buckets {
		assert mh.min_bucket_count == 0, '${label} seed=${seed} non-full min_bucket_count != 0'
	} else {
		assert mh.min_bucket_count == min_seen, '${label} seed=${seed} min_bucket_count mismatch'
		assert mh.min_bucket_count <= threshold, '${label} seed=${seed} min_bucket_count > N/k'
	}

	for idx := 0; idx < pool.len; idx++ {
		true_c := oracle_counts[idx]
		if !tracked[idx] {
			assert true_c <= mh.min_bucket_count, '${label} seed=${seed} absent key idx=${idx} has true_count=${true_c} > min=${mh.min_bucket_count}'
			assert true_c <= threshold, '${label} seed=${seed} absent key idx=${idx} has true_count=${true_c} > N/k=${threshold}'
		}
		if true_c > threshold {
			assert tracked[idx], '${label} seed=${seed} heavy hitter idx=${idx} with true_count=${true_c} > N/k=${threshold} missing'
		}
	}
}

fn run_space_saving_stream_law(seed u64, is_zipf bool, k int, universe_n int, stream_n int, label string) ! {
	mut rng := Lcg{
		state: seed
	}
	mut red := make_laws_redactor()!
	defer {
		red.destroy()
	}
	mut pool := build_key_universe(universe_n)
	defer {
		free_string_pool(mut pool)
	}
	mut cdf := if is_zipf { build_zipf_cdf(universe_n, 1.2) } else { []f64{} }
	defer {
		if cdf.cap > 0 {
			unsafe { cdf.free() }
		}
	}
	mut oracle := []u64{len: universe_n, init: 0}
	defer {
		unsafe { oracle.free() }
	}

	mut reg := new_registry(RegistryConfig{
		max_metrics:           2
		max_series_per_metric: 4
		max_total_series:      8
		max_labels_per_series: 2
		max_label_key_bytes:   16
		max_label_value_bytes: 32
		max_histogram_buckets: 4
		overflow_policy:       .overflow_bucket
		redactor:              red.ref()!
		enable_heavy_hitters:  true
		heavy_hitters:         HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         k
			max_key_bytes:       64
			max_total_key_bytes: k * 64
		}
	})!
	defer {
		reg.destroy()
	}
	c := reg.register_counter('ss_stream', '1', '')!

	mut lbl := [Label{
		key:   'k'
		value: ''
	}]
	defer {
		unsafe { lbl.free() }
	}
	for step := 0; step < stream_n; step++ {
		idx := if is_zipf { sample_zipf(mut rng, cdf) } else { rng.next_int(universe_n) }
		lbl[0] = Label{
			key:   'k'
			value: pool[idx]
		}
		reg.counter_inc(c, lbl)!
		oracle[idx]++
	}

	mut hh := reg.heavy_hitters_snapshot()!
	defer {
		hh.destroy()
	}
	assert hh.metrics.len == 1
	assert hh.metrics[0].dropped_oversized_keys == 0
	assert hh.metrics[0].dropped_byte_budget == 0
	verify_space_saving_oracle(hh.metrics[0], pool, oracle, u64(stream_n), seed, label)
}

fn test_law_space_saving_uniform_and_zipf_oracle() {
	run_space_saving_stream_law(u64(0x517cc1b727220a95), false, 16, 128, 2000, 'uniform_k16')!
	run_space_saving_stream_law(u64(0x517cc1b727220a96), false, 64, 128, 2000, 'uniform_k64')!
	run_space_saving_stream_law(u64(0x6a09e667bb67ae85), true, 16, 256, 4000, 'zipf_k16')!
	run_space_saving_stream_law(u64(0x6a09e667bb67ae86), true, 64, 256, 4000, 'zipf_k64')!
}

fn test_law_space_saving_overflow_parity_rejected_isolation_and_byte_caps() {
	seed := u64(0x3c6ef372fe94f82b)
	mut rng := Lcg{
		state: seed
	}
	mut red := make_laws_redactor()!
	defer {
		red.destroy()
	}
	universe_n := 64
	mut pool := build_key_universe(universe_n)
	defer {
		free_string_pool(mut pool)
	}
	mut cdf := build_zipf_cdf(universe_n, 1.3)
	defer {
		unsafe { cdf.free() }
	}

	base_cfg := RegistryConfig{
		max_metrics:           2
		max_series_per_metric: 5
		max_total_series:      10
		max_labels_per_series: 2
		max_label_key_bytes:   16
		max_label_value_bytes: 32
		max_histogram_buckets: 4
		overflow_policy:       .overflow_bucket
		redactor:              red.ref()!
	}
	mut reg_off := new_registry(base_cfg)!
	defer {
		reg_off.destroy()
	}
	mut reg_on := new_registry(RegistryConfig{
		...base_cfg
		enable_heavy_hitters: true
		heavy_hitters:        HeavyHitterConfig{
			scope:               .overflow_only
			max_buckets:         8
			max_key_bytes:       64
			max_total_key_bytes: 512
		}
	})!
	defer {
		reg_on.destroy()
	}
	c_off := reg_off.register_counter('parity_cnt', '1', '')!
	c_on := reg_on.register_counter('parity_cnt', '1', '')!

	// First 4 distinct keys fill the 4 normal slots (max_series_per_metric - 1).
	mut normal_admitted := []bool{len: universe_n, init: false}
	defer {
		unsafe { normal_admitted.free() }
	}
	mut normal_count := 0
	mut ov_oracle := []u64{len: universe_n, init: 0}
	defer {
		unsafe { ov_oracle.free() }
	}
	mut ov_total := u64(0)

	mut bad := [Label{
		key:   '__bad'
		value: 'x'
	}]
	defer {
		unsafe { bad.free() }
	}
	mut lbl := [Label{
		key:   'k'
		value: ''
	}]
	defer {
		unsafe { lbl.free() }
	}
	for step := 0; step < 1200; step++ {
		if step % 41 == 0 {
			if _ := reg_off.counter_inc(c_off, bad) {
				assert false
			} else {
				errors.destroy_error(err)
			}
			if _ := reg_on.counter_inc(c_on, bad) {
				assert false
			} else {
				errors.destroy_error(err)
			}
			continue
		}
		idx := sample_zipf(mut rng, cdf)
		lbl[0] = Label{
			key:   'k'
			value: pool[idx]
		}
		reg_off.counter_add(c_off, 2, lbl)!
		reg_on.counter_add(c_on, 2, lbl)!
		if !normal_admitted[idx] {
			if normal_count < 4 {
				normal_admitted[idx] = true
				normal_count++
			} else {
				ov_oracle[idx]++
				ov_total++
			}
		}
	}

	// Exact MeterSnapshot parity between heavy hitters OFF and ON.
	mut snap_off := reg_off.snapshot()!
	defer {
		snap_off.destroy()
	}
	mut snap_on := reg_on.snapshot()!
	defer {
		snap_on.destroy()
	}
	assert reg_off.stats() == reg_on.stats()
	assert snap_off.metrics.len == snap_on.metrics.len
	assert snap_off.metrics[0].series.len == snap_on.metrics[0].series.len
	for i := 0; i < snap_off.metrics[0].series.len; i++ {
		a := snap_off.metrics[0].series[i]
		b := snap_on.metrics[0].series[i]
		assert a.overflow_bucket == b.overflow_bucket
		assert a.counter_val == b.counter_val
		assert compare_label_tuples(a.labels, b.labels) == 0
	}

	// Space-Saving oracle on the overflow subsequence.
	mut hh := reg_on.heavy_hitters_snapshot()!
	defer {
		hh.destroy()
	}
	verify_space_saving_oracle(hh.metrics[0], pool, ov_oracle, ov_total, seed, 'overflow_only_zipf')

	// Also verify .reject policy isolates cardinality-rejected observations from N.
	mut reg_rej := new_registry(RegistryConfig{
		...base_cfg
		overflow_policy:      .reject
		enable_heavy_hitters: true
		heavy_hitters:        HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         8
			max_key_bytes:       64
			max_total_key_bytes: 512
		}
	})!
	defer {
		reg_rej.destroy()
	}
	c_rej := reg_rej.register_counter('rej_cnt', '1', '')!
	mut rej_oracle := []u64{len: universe_n, init: 0}
	defer {
		unsafe { rej_oracle.free() }
	}
	mut accepted_n := u64(0)
	for i := 0; i < 100; i++ {
		idx := i % 12
		lbl[0] = Label{
			key:   'k'
			value: pool[idx]
		}
		if _ := reg_rej.counter_inc(c_rej, lbl) {
			rej_oracle[idx]++
			accepted_n++
		} else {
			assert errors.code_of(err) == err_cardinality_exceeded
			errors.destroy_error(err)
		}
	}
	mut hh_rej := reg_rej.heavy_hitters_snapshot()!
	defer {
		hh_rej.destroy()
	}
	verify_space_saving_oracle(hh_rej.metrics[0], pool, rej_oracle, accepted_n, seed, 'reject_isolation')
}

fn make_sized_key(idx int, total_len int) string {
	mut p := unsafe { malloc_noscan(total_len + 1) }
	if p == unsafe { nil } {
		panic('out of memory')
	}
	unsafe {
		p[0] = `k`
		p[1] = u8(`0` + ((idx / 10) % 10))
		p[2] = u8(`0` + (idx % 10))
		for j := 3; j < total_len; j++ {
			p[j] = `x`
		}
		p[total_len] = 0
		return tos(p, total_len)
	}
}

struct RefHhBucket {
mut:
	key_idx   int
	count_est u64
	error     u64
	seq       u64
	key_bytes int
}

struct RefHhModel {
mut:
	max_buckets            int
	max_key_bytes          int
	max_total_key_bytes    int
	buckets                []RefHhBucket
	total_key_bytes        int
	tracked_observations   u64
	dropped_oversized_keys u64
	dropped_byte_budget    u64
	next_seq               u64
}

fn (mut m RefHhModel) observe(key_idx int, key_bytes int) bool {
	for i := 0; i < m.buckets.len; i++ {
		if m.buckets[i].key_idx == key_idx {
			m.buckets[i].count_est++
			m.tracked_observations++
			return true
		}
	}
	if key_bytes > m.max_key_bytes {
		m.dropped_oversized_keys++
		return false
	}
	if m.buckets.len < m.max_buckets {
		if key_bytes > m.max_total_key_bytes - m.total_key_bytes {
			m.dropped_byte_budget++
			return false
		}
		m.next_seq++
		m.buckets << RefHhBucket{
			key_idx:   key_idx
			count_est: 1
			error:     0
			seq:       m.next_seq
			key_bytes: key_bytes
		}
		m.total_key_bytes += key_bytes
		m.tracked_observations++
		return true
	}
	mut min_i := 0
	for i := 1; i < m.buckets.len; i++ {
		a := m.buckets[i]
		b := m.buckets[min_i]
		if a.count_est < b.count_est || (a.count_est == b.count_est && a.error > b.error)
			|| (a.count_est == b.count_est && a.error == b.error && a.seq < b.seq) {
			min_i = i
		}
	}
	base_bytes := m.total_key_bytes - m.buckets[min_i].key_bytes
	if key_bytes > m.max_total_key_bytes - base_bytes {
		m.dropped_byte_budget++
		return false
	}
	min_c := m.buckets[min_i].count_est
	m.next_seq++
	m.buckets[min_i].key_idx = key_idx
	m.buckets[min_i].error = min_c
	m.buckets[min_i].count_est = min_c + 1
	m.buckets[min_i].seq = m.next_seq
	m.buckets[min_i].key_bytes = key_bytes
	m.total_key_bytes = base_bytes + key_bytes
	m.tracked_observations++
	return true
}

fn test_law_space_saving_tight_byte_budget_and_redaction_oracle() {
	seed := u64(0xbb67ae8584caa73b)
	mut rng := Lcg{
		state: seed
	}
	mut red := make_laws_redactor()!
	defer {
		red.destroy()
	}

	// Build 24 variable-length keys: short (4B val -> 5B tuple), medium (7B val -> 8B tuple),
	// large-fit (11B val -> 12B tuple), oversized (19B val -> 20B tuple).
	// Budget max_buckets=5, max_key_bytes=15, max_total_key_bytes=36 guarantees reaching 5/5 full
	// buckets AND exercising smaller/equal/larger full-table evictions plus rejected evictions!
	n_keys := 24
	mut pool := []string{cap: n_keys}
	defer {
		free_string_pool(mut pool)
	}
	for i := 0; i < n_keys; i++ {
		sz := if i % 6 == 5 {
			19
		} else if i % 3 == 0 {
			4
		} else if i % 3 == 1 {
			7
		} else {
			11
		}
		pool << make_sized_key(i, sz)
	}

	max_key := 15
	max_tot := 36
	k := 5
	mut reg := new_registry(RegistryConfig{
		max_metrics:           3
		max_series_per_metric: 4
		max_total_series:      12
		max_labels_per_series: 2
		max_label_key_bytes:   32
		max_label_value_bytes: 32
		max_histogram_buckets: 4
		overflow_policy:       .overflow_bucket
		redactor:              red.ref()!
		enable_heavy_hitters:  true
		heavy_hitters:         HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         k
			max_key_bytes:       max_key
			max_total_key_bytes: max_tot
		}
	})!
	defer {
		reg.destroy()
	}
	c := reg.register_counter('budget_law', '1', '')!
	c_freeze := reg.register_counter('freeze_law', '1', '')!
	c_sec := reg.register_counter('sec_hh_law', '1', '')!

	mut ref_model := RefHhModel{
		max_buckets:         k
		max_key_bytes:       max_key
		max_total_key_bytes: max_tot
		buckets:             []RefHhBucket{cap: k}
	}
	defer {
		unsafe { ref_model.buckets.free() }
	}
	mut admitted_oracle := []u64{len: n_keys, init: 0}
	defer {
		unsafe { admitted_oracle.free() }
	}
	mut full_evictions := 0
	mut accepted_calls := u64(0)
	mut lbl := [Label{
		key:   'k'
		value: ''
	}]
	defer {
		unsafe { lbl.free() }
	}

	// Deterministic warmup with 5 short keys guarantees full table (5/5 = 25B <= 36B) before churn.
	for step := 0; step < 300; step++ {
		idx := if step < 5 { step * 3 } else { rng.next_int(n_keys) }
		val := pool[idx]
		tuple_bytes := 1 + val.len
		was_full := ref_model.buckets.len == k
		mut was_present := false
		for b in ref_model.buckets {
			if b.key_idx == idx {
				was_present = true
				break
			}
		}
		admitted := ref_model.observe(idx, tuple_bytes)
		if admitted {
			admitted_oracle[idx]++
			if was_full && !was_present {
				full_evictions++
			}
		}
		lbl[0] = Label{
			key:   'k'
			value: val
		}
		reg.counter_inc(c, lbl)!
		accepted_calls++

		mut snap_step := reg.heavy_hitters_snapshot()!
		mh_step := snap_step.metrics[0]
		assert mh_step.tracked_observations == ref_model.tracked_observations, 'seed=${seed} step=${step} N divergence'
		assert mh_step.dropped_oversized_keys == ref_model.dropped_oversized_keys, 'seed=${seed} step=${step} oversized divergence'
		assert mh_step.dropped_byte_budget == ref_model.dropped_byte_budget, 'seed=${seed} step=${step} budget divergence'
		assert mh_step.total_key_bytes == ref_model.total_key_bytes, 'seed=${seed} step=${step} total_key_bytes divergence'
		assert mh_step.entries.len == ref_model.buckets.len, 'seed=${seed} step=${step} entries.len divergence'
		snap_step.destroy()
	}
	assert full_evictions > 10, 'tight-budget oracle must exercise full-table evictions'

	// Documented pre-full budget exhaustion behavior (non-evicting before k buckets fill):
	// three 12B keys consume 36B == max_tot across 3/5 buckets; subsequent 5B unseen key drops visibly.
	for idx in [2, 8, 14] {
		lbl[0] = Label{
			key:   'k'
			value: pool[idx]
		}
		reg.counter_inc(c_freeze, lbl)!
	}
	lbl[0] = Label{
		key:   'k'
		value: pool[0]
	}
	reg.counter_inc(c_freeze, lbl)!

	// Stream sensitive secrets into c_sec to prove collapse + zero leakage.
	mut raw_secrets := ['secret_val_01', 'secret_val_02', 'secret_val_03', 'sk_live_abc123']
	defer {
		unsafe { (&array(&raw_secrets)).free() }
	}
	for i := 0; i < 40; i++ {
		sval := raw_secrets[i % raw_secrets.len]
		lbl[0] = Label{
			key:   if i % 4 == 3 { 'note' } else { 'token' }
			value: sval
		}
		reg.counter_inc(c_sec, lbl)!
	}

	mut hh := reg.heavy_hitters_snapshot()!
	defer {
		hh.destroy()
	}
	// Sorted alphabetically: budget_law, freeze_law, sec_hh_law
	mh0 := hh.metrics[0]
	assert mh0.name == 'budget_law'
	assert mh0.dropped_oversized_keys > 0
	assert mh0.dropped_byte_budget > 0
	assert mh0.tracked_observations + mh0.dropped_oversized_keys + mh0.dropped_byte_budget == accepted_calls
	verify_space_saving_oracle(mh0, pool, admitted_oracle, ref_model.tracked_observations,
		seed, 'tight_byte_budget')

	mh1 := hh.metrics[1]
	assert mh1.name == 'freeze_law'
	assert mh1.entries.len == 3
	assert mh1.total_key_bytes == 36
	assert mh1.tracked_observations == 3
	assert mh1.dropped_byte_budget == 1
	assert mh1.min_bucket_count == 0

	mh2 := hh.metrics[2]
	assert mh2.name == 'sec_hh_law'
	assert mh2.tracked_observations == 40
	assert mh2.entries.len == 2
	for e in mh2.entries {
		assert e.labels.len == 1
		assert e.labels[0].value == '[REDACTED]'
		assert !e.labels[0].value.contains('secret_val_')
		assert !e.labels[0].value.contains('sk_live_')
	}
}

fn test_law_space_saving_large_k_heapsort_determinism() {
	mut red := make_laws_redactor()!
	defer {
		red.destroy()
	}
	// Worst-case reverse-ordered tied counts at k = 4096 verifies O(k log k) snapshot sorting.
	k := 4096
	mut pool := build_key_universe(k)
	defer {
		free_string_pool(mut pool)
	}
	mut reg := new_registry(RegistryConfig{
		max_metrics:           2
		max_series_per_metric: 4
		max_total_series:      8
		max_labels_per_series: 2
		max_label_key_bytes:   16
		max_label_value_bytes: 32
		max_histogram_buckets: 4
		overflow_policy:       .overflow_bucket
		redactor:              red.ref()!
		enable_heavy_hitters:  true
		heavy_hitters:         HeavyHitterConfig{
			scope:               .all_accepted
			max_buckets:         k
			max_key_bytes:       32
			max_total_key_bytes: k * 32
		}
	})!
	defer {
		reg.destroy()
	}
	c := reg.register_counter('large_k', '1', '')!
	mut lbl := [Label{
		key:   'k'
		value: ''
	}]
	defer {
		unsafe { lbl.free() }
	}
	for i := k - 1; i >= 0; i-- {
		lbl[0] = Label{
			key:   'k'
			value: pool[i]
		}
		reg.counter_inc(c, lbl)!
	}
	mut hh := reg.heavy_hitters_snapshot()!
	defer {
		hh.destroy()
	}
	mh := hh.metrics[0]
	assert mh.entries.len == k
	assert mh.tracked_observations == u64(k)
	assert mh.min_bucket_count == 1
	for i := 0; i < k; i++ {
		assert mh.entries[i].labels[0].value == pool[i]
		assert mh.entries[i].count_est == 1
		assert mh.entries[i].error == 0
	}
}

fn verify_snapshots_equivalent(ref_snap &MeterSnapshot, sh_snap &MeterSnapshot, sum_abs_hist f64, n_hist u64, seed u64, phase string) {
	assert ref_snap.metrics.len == sh_snap.metrics.len, 'seed=${seed} ${phase} metric count mismatch'
	for mi := 0; mi < ref_snap.metrics.len; mi++ {
		rm := ref_snap.metrics[mi]
		sm := sh_snap.metrics[mi]
		assert rm.name == sm.name && rm.kind == sm.kind, 'seed=${seed} ${phase} metric meta mismatch'
		assert rm.series.len == sm.series.len, 'seed=${seed} ${phase} series count mismatch on ${rm.name}'
		for si := 0; si < rm.series.len; si++ {
			rs := rm.series[si]
			ss := sm.series[si]
			assert rs.overflow_bucket == ss.overflow_bucket, 'seed=${seed} ${phase} overflow flag mismatch'
			assert label_entries_match(rs.labels, ss.labels), 'seed=${seed} ${phase} labels mismatch'
			assert rs.counter_val == ss.counter_val, 'seed=${seed} ${phase} counter mismatch'
			assert rs.hist_count == ss.hist_count, 'seed=${seed} ${phase} hist_count mismatch'
			assert rs.hist_buckets.len == ss.hist_buckets.len
			mut bsum := u64(0)
			for bi := 0; bi < rs.hist_buckets.len; bi++ {
				assert rs.hist_buckets[bi] == ss.hist_buckets[bi], 'seed=${seed} ${phase} hist bucket mismatch'
				bsum += ss.hist_buckets[bi]
			}
			assert bsum == ss.hist_count
			if rs.hist_count > 0 {
				assert rs.hist_min == ss.hist_min, 'seed=${seed} ${phase} hist_min mismatch'
				assert rs.hist_max == ss.hist_max, 'seed=${seed} ${phase} hist_max mismatch'
				tol := f64(n_hist + 1) * 1.0e-12 * sum_abs_hist + 1.0e-12
				diff := math.abs(rs.hist_sum - ss.hist_sum)
				assert diff <= tol, 'seed=${seed} ${phase} hist_sum diff=${diff} > tol=${tol}'
			}
		}
	}
}

fn test_law_worker_shard_linearization_differential_oracle() {
	seed := u64(0xbadc0ffee0009102)
	mut rng := Lcg{
		state: seed
	}
	mut red := make_laws_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut pool := build_key_universe(36)
	defer {
		free_string_pool(mut pool)
	}
	mut bounds := [-10.0, 0.0, 5.0, 20.0, 100.0]
	defer {
		unsafe { bounds.free() }
	}

	// Verify both .reject and .overflow_bucket policies against an unsharded reference registry.
	mut policies := [CardinalityOverflowPolicy.reject, CardinalityOverflowPolicy.overflow_bucket]
	defer {
		unsafe { policies.free() }
	}
	for pi := 0; pi < policies.len; pi++ {
		pol := policies[pi]
		cfg := RegistryConfig{
			max_metrics:           4
			max_series_per_metric: 12
			max_total_series:      24
			max_labels_per_series: 4
			max_label_key_bytes:   32
			max_label_value_bytes: 64
			max_histogram_buckets: 8
			overflow_policy:       pol
			redactor:              red_ref
			enable_heavy_hitters:  true
			heavy_hitters:         HeavyHitterConfig{
				scope:               .all_accepted
				max_buckets:         8
				max_key_bytes:       64
				max_total_key_bytes: 512
			}
		}
		mut ref_reg := new_registry(cfg)!
		mut sh_reg := new_registry(cfg)!

		rc := ref_reg.register_counter('req_total', '1', 'requests')!
		rh := ref_reg.register_histogram('lat_ms', 'ms', 'latency', bounds)!
		sc := sh_reg.register_counter('req_total', '1', 'requests')!
		sh := sh_reg.register_histogram('lat_ms', 'ms', 'latency', bounds)!

		mut shards := []WorkerMeterShard{cap: 4}
		for _ in 0 .. 4 {
			shards << sh_reg.new_worker_shard()!
		}

		mut lbl_a := [
			Label{
				key:   'route'
				value: ''
			},
			Label{
				key:   'token'
				value: ''
			},
		]
		mut lbl_b := [
			Label{
				key:   'token'
				value: ''
			},
			Label{
				key:   'route'
				value: ''
			},
		]
		mut sum_abs_hist := 0.0
		mut n_hist := u64(0)
		mut ind_counter_total := u64(0)
		mut ind_hist_sum := 0.0
		mut ind_accepted_obs := u64(0)

		for step := 0; step < 320; step++ {
			op := int(rng.next_u64() % 10)
			wid := int(rng.next_u64() % 4)
			kidx := int(rng.next_u64() % u64(pool.len))
			tidx := int(rng.next_u64() % u64(pool.len))
			lbl_a[0] = Label{
				key:   'route'
				value: pool[kidx]
			}
			lbl_a[1] = Label{
				key:   'token'
				value: pool[tidx]
			}
			lbl_b[0] = lbl_a[1]
			lbl_b[1] = lbl_a[0]
			use_empty := (rng.next_u64() % 7) == 0
			use_perm := (rng.next_u64() & 1) == 1
			lbls := if use_empty {
				[]Label{}
			} else if use_perm {
				lbl_b
			} else {
				lbl_a
			}

			if op < 5 {
				delta := if (rng.next_u64() % 11) == 0 {
					u64(0)
				} else {
					(rng.next_u64() % 17) + 1
				}
				mut ref_err := 0
				ref_reg.counter_add(rc, delta, lbls) or {
					ref_err = errors.code_of(err)
					errors.destroy_error(err)
				}
				mut sh_err := 0
				if (step % 9) == 0 {
					sh_reg.counter_add(sc, delta, lbls) or {
						sh_err = errors.code_of(err)
						errors.destroy_error(err)
					}
				} else {
					shards[wid].counter_add(sc, delta, lbls) or {
						sh_err = errors.code_of(err)
						errors.destroy_error(err)
					}
				}
				assert ref_err == sh_err, 'seed=${seed} step=${step} counter err mismatch ${ref_err} != ${sh_err}'
				if ref_err == 0 {
					ind_counter_total += delta
					ind_accepted_obs++
				}
			} else if op < 9 {
				// Mix non-dyadic decimals (0.1, 1/3), negative zero (-0.0), and signed values.
				val := if (step % 17) == 0 {
					-0.0
				} else if (step % 13) == 0 {
					0.1 * f64(i64(rng.next_u64() % 100) - 50)
				} else if (step % 7) == 0 {
					f64(i64(rng.next_u64() % 90) - 30) / 3.0
				} else {
					f64(i64(rng.next_u64() % 240) - 40) * 0.5
				}
				mut ref_err := 0
				ref_reg.histogram_observe(rh, val, lbls) or {
					ref_err = errors.code_of(err)
					errors.destroy_error(err)
				}
				mut sh_err := 0
				if (step % 11) == 0 {
					sh_reg.histogram_observe(sh, val, lbls) or {
						sh_err = errors.code_of(err)
						errors.destroy_error(err)
					}
				} else {
					shards[wid].histogram_observe(sh, val, lbls) or {
						sh_err = errors.code_of(err)
						errors.destroy_error(err)
					}
				}
				assert ref_err == sh_err, 'seed=${seed} step=${step} hist err mismatch ${ref_err} != ${sh_err}'
				if ref_err == 0 {
					sum_abs_hist += math.abs(val)
					ind_hist_sum += val
					n_hist++
					ind_accepted_obs++
				}
			} else {
				shards[wid].flush()!
			}

			// Verify live snapshot & stats linearization mid-stream without flushing shards!
			if (step % 40) == 39 {
				rst := ref_reg.stats()
				sst := sh_reg.stats()
				assert rst.metric_count == sst.metric_count
				assert rst.total_series == sst.total_series
				assert rst.cardinality_rejections == sst.cardinality_rejections
				assert rst.overflow_bucket_hits == sst.overflow_bucket_hits
				assert rst.total_observations == sst.total_observations
				assert sst.total_observations == ind_accepted_obs
				mut rsnap := ref_reg.snapshot()!
				mut ssnap := sh_reg.snapshot()!
				verify_snapshots_equivalent(&rsnap, &ssnap, sum_abs_hist, n_hist, seed,
					'midstream')
				// Independent conservation check (not relying on ref_reg internals).
				mut agg_cnt := u64(0)
				mut agg_hcnt := u64(0)
				mut agg_hsum := 0.0
				for m in ssnap.metrics {
					for sr in m.series {
						if m.kind == .counter {
							agg_cnt += sr.counter_val
						} else if m.kind == .histogram {
							agg_hcnt += sr.hist_count
							agg_hsum += sr.hist_sum
						}
					}
				}
				assert agg_cnt == ind_counter_total
				assert agg_hcnt == n_hist
				tol_ind := f64(n_hist + 1) * 1.0e-12 * sum_abs_hist + 1.0e-12
				assert math.abs(agg_hsum - ind_hist_sum) <= tol_ind
				rsnap.destroy()
				ssnap.destroy()
			}
		}

		// Close both registries, verify post-close rejections and snapshot equivalence.
		ref_reg.close()
		sh_reg.close()
		if _ := shards[0].counter_inc(sc, []Label{}) {
			assert false
		} else {
			assert errors.code_of(err) == err_closed
			errors.destroy_error(err)
		}
		for i := 0; i < shards.len; i++ {
			shards[i].destroy()
		}
		unsafe {
			shards.free()
			lbl_a.free()
			lbl_b.free()
		}

		mut rsnap_end := ref_reg.snapshot()!
		mut ssnap_end := sh_reg.snapshot()!
		verify_snapshots_equivalent(&rsnap_end, &ssnap_end, sum_abs_hist, n_hist, seed,
			'post_close')
		rsnap_end.destroy()
		ssnap_end.destroy()

		mut rhh := ref_reg.heavy_hitters_snapshot()!
		mut shh := sh_reg.heavy_hitters_snapshot()!
		assert rhh.metrics.len == shh.metrics.len
		for mi := 0; mi < rhh.metrics.len; mi++ {
			assert rhh.metrics[mi].tracked_observations == shh.metrics[mi].tracked_observations
		}
		rhh.destroy()
		shh.destroy()

		ref_reg.destroy()
		sh_reg.destroy()
	}
}
