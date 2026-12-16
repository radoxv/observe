module main

import base.errors
import drift_v
import math
import observe
import observe.meters
import x.json2

fn make_meters_redactor() !observe.Redactor {
	mut keys := ['api_token', 'token', 'secret', 'password']
	defer {
		unsafe { keys.free() }
	}
	return observe.new_redactor(observe.RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		max_key_bytes:   64
		max_value_bytes: 64
		max_input_bytes: 256
		value_overflow:  .truncate
	})
}

fn make_meters_registry(red_ref observe.RedactorRef, max_metrics int, max_series int, max_total int, policy meters.CardinalityOverflowPolicy) !meters.MeterRegistry {
	return meters.new_registry(meters.RegistryConfig{
		max_metrics:           max_metrics
		max_series_per_metric: max_series
		max_total_series:      max_total
		max_labels_per_series: 4
		max_label_key_bytes:   32
		max_label_value_bytes: 64
		max_histogram_buckets: 16
		overflow_policy:       policy
		redactor:              red_ref
	})
}

fn run_meters_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut int_tert := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut items := []json2.Any{}
	defer {
		if text_out.len > 0 {
			unsafe { text_out.free() }
		}
		if items.cap > 0 {
			unsafe { items.free() }
		}
	}

	mut red := make_meters_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!

	match op {
		'meters_counter_label_order' {
			v1 := u64(ctx.when_int(case_id, 'int_input')!)
			v2 := u64(ctx.when_int(case_id, 'int_arg')!)
			mut reg := make_meters_registry(red_ref, 4, 8, 16, .reject)!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('req_total', '1', 'requests')!
			mut l1 := [
				meters.Label{
					key:   'a'
					value: '1'
				},
				meters.Label{
					key:   'b'
					value: '2'
				},
			]
			mut l2 := [
				meters.Label{
					key:   'b'
					value: '2'
				},
				meters.Label{
					key:   'a'
					value: '1'
				},
			]
			defer {
				unsafe {
					l1.free()
					l2.free()
				}
			}
			reg.counter_add(c, v1, l1)!
			reg.counter_add(c, v2, l2)!
			mut snap := reg.snapshot()!
			defer {
				snap.destroy()
			}
			int_out = i64(snap.metrics[0].series[0].counter_val)
			int_sec = i64(snap.metrics[0].series.len)
		}
		'meters_counter_overflow' {
			mut reg := make_meters_registry(red_ref, 4, 8, 16, .reject)!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('ov_total', '1', 'overflow')!
			max_u := ~u64(0)
			reg.counter_add(c, max_u, []meters.Label{})!
			if _ := reg.counter_add(c, 1, []meters.Label{}) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut snap := reg.snapshot()!
			defer {
				snap.destroy()
			}
			bool_out = snap.metrics[0].series[0].counter_val == max_u
		}
		'meters_gauge_nan_inf' {
			init_val := ctx.when_int(case_id, 'int_input')!
			mut reg := make_meters_registry(red_ref, 4, 8, 16, .reject)!
			defer {
				reg.destroy()
			}
			g := reg.register_gauge('temp', 'C', 'temperature')!
			reg.gauge_set(g, f64(init_val), []meters.Label{})!
			if _ := reg.gauge_set(g, math.nan(), []meters.Label{}) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut snap := reg.snapshot()!
			defer {
				snap.destroy()
			}
			int_out = i64(snap.metrics[0].series[0].gauge_val)
		}
		'meters_histogram_bins' {
			samples_any := ctx.when_any(case_id, 'samples')!
			samples_arr := samples_any.as_array()
			mut reg := make_meters_registry(red_ref, 4, 8, 16, .reject)!
			defer {
				reg.destroy()
			}
			mut bounds := [10.0, 50.0, 100.0]
			defer {
				unsafe { bounds.free() }
			}
			h := reg.register_histogram('lat_ms', 'ms', 'latency', bounds)!
			for elem in samples_arr {
				reg.histogram_observe(h, elem.f64(), []meters.Label{})!
			}
			mut snap := reg.snapshot()!
			defer {
				snap.destroy()
			}
			sr := snap.metrics[0].series[0]
			int_out = i64(sr.hist_count)
			int_sec = i64(sr.hist_min)
			int_tert = i64(sr.hist_max)
			items = []json2.Any{cap: sr.hist_buckets.len}
			for b in sr.hist_buckets {
				items << json2.Any(i64(b))
			}
		}
		'meters_cardinality_reject' {
			limit := int(ctx.when_int(case_id, 'int_limit')!)
			mut reg := make_meters_registry(red_ref, 4, limit, limit + 10, .reject)!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('card', '1', 'cardinality')!
			for i := 0; i < limit + 1; i++ {
				v := 'v_${i}'
				mut lbls := [meters.Label{
					key:   'k'
					value: v
				}]
				if _ := reg.counter_inc(c, lbls) {
				} else {
					ok = false
					err_code = '${errors.code_of(err)}'
					category = errors.code_name(errors.category_of(err))
					errors.destroy_error(err)
				}
				unsafe {
					lbls.free()
					v.free()
				}
			}
			st := reg.stats()
			int_out = i64(st.total_series)
			int_sec = i64(st.cardinality_rejections)
		}
		'meters_cardinality_overflow_bucket' {
			limit := int(ctx.when_int(case_id, 'int_limit')!)
			total_obs := int(ctx.when_int(case_id, 'int_input')!)
			mut reg := make_meters_registry(red_ref, 1, limit, limit, .overflow_bucket)!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('ovb', '1', 'overflow bucket')!
			for i := 0; i < total_obs; i++ {
				v := 'v_${i}'
				mut lbls := [meters.Label{
					key:   'k'
					value: v
				}]
				reg.counter_inc(c, lbls)!
				unsafe {
					lbls.free()
					v.free()
				}
			}
			st := reg.stats()
			int_out = i64(st.total_series)
			int_tert = i64(st.overflow_bucket_hits)
			mut snap := reg.snapshot()!
			defer {
				snap.destroy()
			}
			mut sum := u64(0)
			for sr in snap.metrics[0].series {
				sum += sr.counter_val
			}
			int_sec = i64(sum)
		}
		'meters_reserved_label' {
			mut reg := make_meters_registry(red_ref, 4, 8, 16, .reject)!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('res', '1', 'reserved')!
			mut lbls := [meters.Label{
				key:   '__overflow__'
				value: 'true'
			}]
			defer {
				unsafe { lbls.free() }
			}
			if _ := reg.counter_inc(c, lbls) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'meters_duplicate_label' {
			mut reg := make_meters_registry(red_ref, 4, 8, 16, .reject)!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('dup', '1', 'duplicate')!
			mut lbls := [
				meters.Label{
					key:   'a'
					value: '1'
				},
				meters.Label{
					key:   'a'
					value: '2'
				},
			]
			defer {
				unsafe { lbls.free() }
			}
			if _ := reg.counter_inc(c, lbls) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'meters_sensitive_label_collapse' {
			n := int(ctx.when_int(case_id, 'int_input')!)
			mut reg := make_meters_registry(red_ref, 4, 8, 16, .reject)!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('sens', '1', 'sensitive')!
			for i := 0; i < n; i++ {
				v := 'secret-${i}'
				mut lbls := [meters.Label{
					key:   'api_token'
					value: v
				}]
				reg.counter_inc(c, lbls)!
				unsafe {
					lbls.free()
					v.free()
				}
			}
			mut snap := reg.snapshot()!
			defer {
				snap.destroy()
			}
			int_out = i64(snap.metrics[0].series.len)
			int_sec = i64(snap.metrics[0].series[0].counter_val)
			val := snap.metrics[0].series[0].labels[0].value
			bool_out = !val.contains('secret-')
			text_out = val.clone()
		}
		'meters_cross_registry_handle' {
			mut reg1 := make_meters_registry(red_ref, 4, 8, 16, .reject)!
			defer {
				reg1.destroy()
			}
			mut reg2 := make_meters_registry(red_ref, 4, 8, 16, .reject)!
			defer {
				reg2.destroy()
			}
			c1 := reg1.register_counter('c1', '1', 'one')!
			if _ := reg2.counter_inc(c1, []meters.Label{}) {
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'meters_invalid_config' {
			if mut r := meters.new_registry(meters.RegistryConfig{}) {
				r.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'meters_hh_disabled_default' {
			delta := u64(ctx.when_int(case_id, 'int_input')!)
			mut reg := make_meters_registry(red_ref, 4, 8, 16, .reject)!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('hh_off', '1', 'default off')!
			reg.counter_add(c, delta, []meters.Label{})!
			mut hh := reg.heavy_hitters_snapshot()!
			defer {
				hh.destroy()
			}
			mut snap := reg.snapshot()!
			defer {
				snap.destroy()
			}
			bool_out = hh.enabled
			int_out = i64(hh.metrics.len)
			int_sec = i64(snap.metrics[0].series[0].counter_val)
		}
		'meters_hh_invalid_config' {
			mut all_40201 := true
			if _ := (meters.HeavyHitterConfig{}).validate() {
				all_40201 = false
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				if errors.code_of(err) != meters.err_invalid_config {
					all_40201 = false
				}
				errors.destroy_error(err)
			}
			bad_cfgs := [
				meters.RegistryConfig{
					max_metrics:           4
					max_series_per_metric: 4
					max_total_series:      16
					max_labels_per_series: 4
					max_label_key_bytes:   32
					max_label_value_bytes: 64
					max_histogram_buckets: 8
					overflow_policy:       .reject
					redactor:              red_ref
					enable_heavy_hitters:  true
					heavy_hitters:         meters.HeavyHitterConfig{
						scope:               .overflow_only
						max_buckets:         4
						max_key_bytes:       32
						max_total_key_bytes: 128
					}
				},
				meters.RegistryConfig{
					max_metrics:           4
					max_series_per_metric: 4
					max_total_series:      16
					max_labels_per_series: 4
					max_label_key_bytes:   32
					max_label_value_bytes: 64
					max_histogram_buckets: 8
					overflow_policy:       .overflow_bucket
					redactor:              red_ref
					enable_heavy_hitters:  true
					heavy_hitters:         meters.HeavyHitterConfig{
						scope:               .all_accepted
						max_buckets:         4
						max_key_bytes:       64
						max_total_key_bytes: 32
					}
				},
				meters.RegistryConfig{
					max_metrics:           4
					max_series_per_metric: 4
					max_total_series:      16
					max_labels_per_series: 4
					max_label_key_bytes:   32
					max_label_value_bytes: 64
					max_histogram_buckets: 8
					overflow_policy:       .reject
					redactor:              red_ref
					enable_heavy_hitters:  false
					heavy_hitters:         meters.HeavyHitterConfig{
						max_buckets: 4
					}
				},
			]
			defer {
				unsafe { bad_cfgs.free() }
			}
			for bc in bad_cfgs {
				if mut r := meters.new_registry(bc) {
					r.destroy()
					all_40201 = false
				} else {
					if errors.code_of(err) != meters.err_invalid_config {
						all_40201 = false
					}
					errors.destroy_error(err)
				}
			}
			bool_out = all_40201
		}
		'meters_hh_overflow_only_redacted' {
			k := int(ctx.when_int(case_id, 'int_limit')!)
			total_ov := int(ctx.when_int(case_id, 'int_input')!)
			mut reg := meters.new_registry(meters.RegistryConfig{
				max_metrics:           1
				max_series_per_metric: 2
				max_total_series:      2
				max_labels_per_series: 4
				max_label_key_bytes:   32
				max_label_value_bytes: 64
				max_histogram_buckets: 8
				overflow_policy:       .overflow_bucket
				redactor:              red_ref
				enable_heavy_hitters:  true
				heavy_hitters:         meters.HeavyHitterConfig{
					scope:               .overflow_only
					max_buckets:         k
					max_key_bytes:       64
					max_total_key_bytes: k * 64
				}
			})!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('hh_ov', '1', 'overflow heavy hitters')!
			mut l_norm := [meters.Label{
				key:   'k'
				value: 'normal'
			}]
			mut l_hot := [meters.Label{
				key:   'k'
				value: 'hot'
			}]
			defer {
				unsafe {
					l_norm.free()
					l_hot.free()
				}
			}
			reg.counter_inc(c, l_norm)!
			mut true_hot := u64(0)
			mut true_sec := u64(0)
			for i := 0; i < total_ov; i++ {
				if i % 2 == 0 {
					reg.counter_inc(c, l_hot)!
					true_hot++
				} else if i % 3 == 0 {
					s := 'raw-secret-${i}'
					mut l_sec := [meters.Label{
						key:   'api_token'
						value: s
					}]
					reg.counter_inc(c, l_sec)!
					unsafe {
						l_sec.free()
						s.free()
					}
					true_sec++
				} else {
					v := 'tail_${i}'
					mut l_tail := [meters.Label{
						key:   'k'
						value: v
					}]
					reg.counter_inc(c, l_tail)!
					unsafe {
						l_tail.free()
						v.free()
					}
				}
			}
			mut snap := reg.snapshot()!
			defer {
				snap.destroy()
			}
			int_out = i64(snap.metrics[0].series.len)
			mut exact_sum := u64(0)
			mut normal_val := u64(0)
			mut ov_val := u64(0)
			mut has_ov_bucket := false
			for sr in snap.metrics[0].series {
				exact_sum += sr.counter_val
				if sr.overflow_bucket && sr.labels.len == 1 && sr.labels[0].key == '__overflow__'
					&& sr.labels[0].value == 'true' {
					has_ov_bucket = true
					ov_val = sr.counter_val
				} else if !sr.overflow_bucket && sr.labels.len == 1 && sr.labels[0].key == 'k'
					&& sr.labels[0].value == 'normal' {
					normal_val = sr.counter_val
				}
			}
			mut hh := reg.heavy_hitters_snapshot()!
			defer {
				hh.destroy()
			}
			mh := hh.metrics[0]
			n_u64 := u64(total_ov)
			thresh := n_u64 / u64(k)
			mut sum_est := u64(0)
			mut found_hot := false
			mut found_sec := false
			mut no_leak := true
			mut bounds_ok := hh.enabled && hh.scope == .overflow_only && has_ov_bucket
				&& normal_val == 1 && ov_val == n_u64 && exact_sum == u64(total_ov + 1)
				&& mh.tracked_observations == n_u64 && mh.entries.len <= k
				&& mh.min_bucket_count <= thresh
			for e in mh.entries {
				sum_est += e.count_est
				if e.error > thresh || e.error > mh.min_bucket_count || e.error > e.count_est {
					bounds_ok = false
				}
				for le in e.labels {
					if le.value.contains('raw-secret-') {
						no_leak = false
					}
				}
				if e.labels.len == 1 && e.labels[0].key == 'k' && e.labels[0].value == 'hot' {
					found_hot = true
					if e.count_est - e.error > true_hot || true_hot > e.count_est {
						bounds_ok = false
					}
				}
				if e.labels.len == 1 && e.labels[0].key == 'api_token' {
					found_sec = true
					if e.labels[0].value != '[REDACTED]' || e.count_est - e.error > true_sec
						|| true_sec > e.count_est {
						bounds_ok = false
					}
					if text_out == '' {
						text_out = e.labels[0].value.clone()
					}
				}
			}
			bool_out = bounds_ok && sum_est == n_u64 && found_hot && found_sec
			bool_sec = no_leak && found_sec
		}
		'meters_hh_all_accepted_bounds' {
			k := int(ctx.when_int(case_id, 'int_limit')!)
			n_acc := int(ctx.when_int(case_id, 'int_input')!)
			mut reg := meters.new_registry(meters.RegistryConfig{
				max_metrics:           1
				max_series_per_metric: 3
				max_total_series:      3
				max_labels_per_series: 4
				max_label_key_bytes:   32
				max_label_value_bytes: 64
				max_histogram_buckets: 8
				overflow_policy:       .reject
				redactor:              red_ref
				enable_heavy_hitters:  true
				heavy_hitters:         meters.HeavyHitterConfig{
					scope:               .all_accepted
					max_buckets:         k
					max_key_bytes:       64
					max_total_key_bytes: k * 64
				}
			})!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('hh_acc', '1', 'all accepted')!
			mut vals := ['a', 'b', 'c']
			defer {
				unsafe { (&array(&vals)).free() }
			}
			mut true_c := [u64(0), 0, 0]
			defer {
				unsafe { true_c.free() }
			}
			for i := 0; i < n_acc; i++ {
				idx := if i % 5 < 3 {
					0
				} else if i % 5 == 3 {
					1
				} else {
					2
				}
				mut l := [meters.Label{
					key:   'k'
					value: vals[idx]
				}]
				reg.counter_inc(c, l)!
				unsafe { l.free() }
				true_c[idx]++
			}
			// Snapshot before rejected calls to verify exact before/after state equality.
			mut hh_before := reg.heavy_hitters_snapshot()!
			defer {
				hh_before.destroy()
			}
			// Inject rejected calls (cardinality .reject, reserved label, u64 overflow) -> must not mutate HH.
			mut rejected_isolated := true
			mut l_fourth := [meters.Label{
				key:   'k'
				value: 'd'
			}]
			mut l_bad := [meters.Label{
				key:   '__bad'
				value: '1'
			}]
			mut l_a := [meters.Label{
				key:   'k'
				value: 'a'
			}]
			defer {
				unsafe {
					l_fourth.free()
					l_bad.free()
					l_a.free()
				}
			}
			if _ := reg.counter_inc(c, l_fourth) {
				rejected_isolated = false
			} else {
				if errors.code_of(err) != meters.err_cardinality_exceeded {
					rejected_isolated = false
				}
				errors.destroy_error(err)
			}
			if _ := reg.counter_inc(c, l_bad) {
				rejected_isolated = false
			} else {
				if errors.code_of(err) != meters.err_invalid_label {
					rejected_isolated = false
				}
				errors.destroy_error(err)
			}
			if _ := reg.counter_add(c, ~u64(0), l_a) {
				rejected_isolated = false
			} else {
				if errors.code_of(err) != meters.err_overflow {
					rejected_isolated = false
				}
				errors.destroy_error(err)
			}

			mut hh := reg.heavy_hitters_snapshot()!
			defer {
				hh.destroy()
			}
			mh_pre := hh_before.metrics[0]
			mh := hh.metrics[0]
			if mh.tracked_observations != mh_pre.tracked_observations
				|| mh.dropped_oversized_keys != mh_pre.dropped_oversized_keys
				|| mh.dropped_byte_budget != mh_pre.dropped_byte_budget
				|| mh.min_bucket_count != mh_pre.min_bucket_count
				|| mh.total_key_bytes != mh_pre.total_key_bytes
				|| mh.entries.len != mh_pre.entries.len {
				rejected_isolated = false
			} else {
				for ei := 0; ei < mh.entries.len; ei++ {
					if mh.entries[ei].count_est != mh_pre.entries[ei].count_est
						|| mh.entries[ei].error != mh_pre.entries[ei].error
						|| mh.entries[ei].key_bytes != mh_pre.entries[ei].key_bytes
						|| mh.entries[ei].labels.len != mh_pre.entries[ei].labels.len
						|| mh.entries[ei].labels[0].value != mh_pre.entries[ei].labels[0].value {
						rejected_isolated = false
					}
				}
			}
			int_out = i64(mh.tracked_observations)
			mut sum_est := u64(0)
			mut seen := [false, false, false]
			defer {
				unsafe { seen.free() }
			}
			mut bounds_ok := mh.entries.len == 3 && mh.min_bucket_count == 0
			for e in mh.entries {
				sum_est += e.count_est
				if e.labels.len != 1 || e.labels[0].key != 'k' {
					bounds_ok = false
					continue
				}
				idx := if e.labels[0].value == 'a' {
					0
				} else if e.labels[0].value == 'b' {
					1
				} else if e.labels[0].value == 'c' {
					2
				} else {
					-1
				}
				if idx < 0 || seen[idx] {
					bounds_ok = false
					continue
				}
				seen[idx] = true
				if e.count_est != true_c[idx] || e.error != 0 {
					bounds_ok = false
				}
			}
			bool_out = bounds_ok && seen[0] && seen[1] && seen[2] && sum_est == u64(n_acc)
			bool_sec = rejected_isolated && mh.tracked_observations == u64(n_acc)
		}
		'meters_hh_key_byte_caps' {
			max_kb := int(ctx.when_int(case_id, 'int_limit')!)
			max_tot := int(ctx.when_int(case_id, 'int_arg')!)
			mut reg := meters.new_registry(meters.RegistryConfig{
				max_metrics:           1
				max_series_per_metric: 2
				max_total_series:      2
				max_labels_per_series: 4
				max_label_key_bytes:   32
				max_label_value_bytes: 64
				max_histogram_buckets: 8
				overflow_policy:       .overflow_bucket
				redactor:              red_ref
				enable_heavy_hitters:  true
				heavy_hitters:         meters.HeavyHitterConfig{
					scope:               .all_accepted
					max_buckets:         4
					max_key_bytes:       max_kb
					max_total_key_bytes: max_tot
				}
			})!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('hh_cap', '1', 'byte caps')!
			// 1 + 10 = 11 bytes (<= 16, total 11 <= 24) -> admitted
			mut l1 := [meters.Label{
				key:   'k'
				value: '0123456789'
			}]
			// 1 + 10 = 11 bytes (<= 16, total 22 <= 24) -> admitted
			mut l2 := [meters.Label{
				key:   'k'
				value: 'abcdefghij'
			}]
			// 1 + 16 = 17 bytes (> 16) -> dropped_oversized_keys = 1
			mut l_over := [meters.Label{
				key:   'k'
				value: '0123456789abcdef'
			}]
			// 1 + 9 = 10 bytes (<= 16, but 22 + 10 = 32 > 24) -> dropped_byte_budget = 1
			mut l_bud := [meters.Label{
				key:   'k'
				value: 'zzzzzzzzz'
			}]
			defer {
				unsafe {
					l1.free()
					l2.free()
					l_over.free()
					l_bud.free()
				}
			}
			reg.counter_inc(c, l1)!
			reg.counter_inc(c, l2)!
			reg.counter_inc(c, l_over)!
			reg.counter_inc(c, l_bud)!

			mut snap := reg.snapshot()!
			defer {
				snap.destroy()
			}
			mut exact_sum := u64(0)
			for sr in snap.metrics[0].series {
				exact_sum += sr.counter_val
			}
			mut hh := reg.heavy_hitters_snapshot()!
			defer {
				hh.destroy()
			}
			mh := hh.metrics[0]
			int_out = i64(mh.tracked_observations)
			int_sec = i64(mh.dropped_oversized_keys)
			int_tert = i64(mh.dropped_byte_budget)
			bool_out = mh.total_key_bytes <= max_tot && mh.total_key_bytes == 22 && exact_sum == 4
		}
		'meters_shard_merge_parity' {
			v1 := u64(ctx.when_int(case_id, 'int_input')!)
			v2 := u64(ctx.when_int(case_id, 'int_arg')!)
			samples_any := ctx.when_any(case_id, 'samples')!
			samples_arr := samples_any.as_array()
			mut reg := make_meters_registry(red_ref, 4, 8, 16, .reject)!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('sh_req', '1', 'requests')!
			mut bounds := [10.0, 50.0, 100.0]
			defer {
				unsafe { bounds.free() }
			}
			h := reg.register_histogram('sh_lat', 'ms', 'latency', bounds)!
			mut s1 := reg.new_worker_shard()!
			mut s2 := reg.new_worker_shard()!
			defer {
				s1.destroy()
				s2.destroy()
			}
			mut l1 := [meters.Label{
				key:   'a'
				value: '1'
			}, meters.Label{
				key:   'b'
				value: '2'
			}]
			mut l2 := [meters.Label{
				key:   'b'
				value: '2'
			}, meters.Label{
				key:   'a'
				value: '1'
			}]
			defer {
				unsafe {
					l1.free()
					l2.free()
				}
			}
			s1.counter_add(c, v1, l1)!
			s2.counter_add(c, v2, l2)!
			for idx := 0; idx < samples_arr.len; idx++ {
				if (idx & 1) == 0 {
					s1.histogram_observe(h, samples_arr[idx].f64(), l1)!
				} else {
					s2.histogram_observe(h, samples_arr[idx].f64(), l2)!
				}
			}
			// Live snapshot before flush/close must reflect merged shard state.
			mut snap_live := reg.snapshot()!
			defer {
				snap_live.destroy()
			}
			// Sorted alphabetically: sh_lat (0), sh_req (1).
			hs := snap_live.metrics[0].series[0]
			cs := snap_live.metrics[1].series[0]
			int_out = i64(cs.counter_val)
			int_sec = i64(hs.hist_count)
			int_tert = i64(reg.stats().total_observations)
			items = []json2.Any{cap: hs.hist_buckets.len}
			for b in hs.hist_buckets {
				items << json2.Any(i64(b))
			}
			s1.flush()!
			reg.close()
			mut snap_closed := reg.snapshot()!
			defer {
				snap_closed.destroy()
			}
			ch_hs := snap_closed.metrics[0].series[0]
			mut buckets_match := ch_hs.hist_buckets.len == hs.hist_buckets.len
			for bi := 0; bi < hs.hist_buckets.len && buckets_match; bi++ {
				if ch_hs.hist_buckets[bi] != hs.hist_buckets[bi] {
					buckets_match = false
				}
			}
			bool_out = snap_closed.metrics[1].series[0].counter_val == cs.counter_val
				&& ch_hs.hist_count == hs.hist_count && ch_hs.hist_sum == hs.hist_sum
				&& ch_hs.hist_min == hs.hist_min && ch_hs.hist_max == hs.hist_max && buckets_match
				&& i64(reg.stats().total_observations) == int_tert
		}
		'meters_shard_cardinality_caps' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			total_obs := int(ctx.when_int(case_id, 'int_input')!)
			// 1) .overflow_bucket with max_metrics = 1, max_series_per_metric = lim, max_total_series = lim.
			mut ov_reg := make_meters_registry(red_ref, 1, lim, lim, .overflow_bucket)!
			defer {
				ov_reg.destroy()
			}
			oc := ov_reg.register_counter('ov_sh', '1', '')!
			mut os1 := ov_reg.new_worker_shard()!
			mut os2 := ov_reg.new_worker_shard()!
			defer {
				os1.destroy()
				os2.destroy()
			}
			mut vals := ['v0', 'v1', 'v2', 'v3', 'v4', 'v5', 'v6', 'v7']
			defer {
				unsafe { (&array(&vals)).free() }
			}
			for i := 0; i < total_obs; i++ {
				mut l := [meters.Label{
					key:   'k'
					value: vals[i % vals.len]
				}]
				if (i & 1) == 0 {
					os1.counter_inc(oc, l)!
				} else {
					os2.counter_inc(oc, l)!
				}
				unsafe { l.free() }
			}
			mut ov_snap := ov_reg.snapshot()!
			defer {
				ov_snap.destroy()
			}
			mut ov_sum := u64(0)
			for sr in ov_snap.metrics[0].series {
				ov_sum += sr.counter_val
			}

			// 2) .reject policy strictly enforces cap via shards.
			mut rej_reg := make_meters_registry(red_ref, 1, lim, lim, .reject)!
			defer {
				rej_reg.destroy()
			}
			rc := rej_reg.register_counter('rej_sh', '1', '')!
			mut rs1 := rej_reg.new_worker_shard()!
			defer {
				rs1.destroy()
			}
			for i := 0; i < lim; i++ {
				mut l := [meters.Label{
					key:   'k'
					value: vals[i]
				}]
				rs1.counter_inc(rc, l)!
				unsafe { l.free() }
			}
			mut l_extra := [meters.Label{
				key:   'k'
				value: vals[lim]
			}]
			defer {
				unsafe { l_extra.free() }
			}
			mut rej_40209 := false
			if _ := rs1.counter_inc(rc, l_extra) {
				rej_40209 = false
			} else {
				rej_40209 = errors.code_of(err) == meters.err_cardinality_exceeded
				errors.destroy_error(err)
			}
			int_out = i64(ov_reg.stats().total_series)
			int_sec = i64(ov_sum)
			int_tert = i64(rej_reg.stats().cardinality_rejections)
			bool_out = rej_40209 && rej_reg.stats().total_series == lim
		}
		'meters_shard_u64_overflow' {
			mut reg := make_meters_registry(red_ref, 2, 4, 8, .reject)!
			defer {
				reg.destroy()
			}
			c := reg.register_counter('sh_ov', '1', '')!
			mut s1 := reg.new_worker_shard()!
			mut s2 := reg.new_worker_shard()!
			defer {
				s1.destroy()
				s2.destroy()
			}
			max_u := ~u64(0)
			// Establish shards with leases, drive aggregate to max_u - 4 via non-wrapping shard deltas.
			s1.counter_add(c, 1, []meters.Label{})!
			s2.counter_add(c, 1, []meters.Label{})!
			s1.counter_add(c, max_u - 12, []meters.Label{})!
			s1.counter_add(c, 6, []meters.Label{})!
			if _ := s2.counter_add(c, 5, []meters.Label{}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut snap := reg.snapshot()!
			defer {
				snap.destroy()
			}
			bool_out = snap.metrics[0].series[0].counter_val == max_u - 4
		}
		'meters_shard_hist_sum_inf' {
			mut reg := make_meters_registry(red_ref, 2, 4, 8, .reject)!
			defer {
				reg.destroy()
			}
			mut bounds := [10.0, 100.0]
			defer {
				unsafe { bounds.free() }
			}
			h := reg.register_histogram('sh_hinf', '1', '', bounds)!
			mut s1 := reg.new_worker_shard()!
			mut s2 := reg.new_worker_shard()!
			defer {
				s1.destroy()
				s2.destroy()
			}
			s1.histogram_observe(h, 1.0e308, []meters.Label{})!
			if _ := s2.histogram_observe(h, 1.0e308, []meters.Label{}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut snap := reg.snapshot()!
			defer {
				snap.destroy()
			}
			int_out = i64(snap.metrics[0].series[0].hist_count)
			bool_out = snap.metrics[0].series[0].hist_sum == 1.0e308
		}
		'meters_shard_cross_registry' {
			mut reg1 := make_meters_registry(red_ref, 2, 4, 8, .reject)!
			mut reg2 := make_meters_registry(red_ref, 2, 4, 8, .reject)!
			defer {
				reg1.destroy()
				reg2.destroy()
			}
			c1 := reg1.register_counter('fc1', '1', '')!
			c2 := reg2.register_counter('fc2', '1', '')!
			mut s1 := reg1.new_worker_shard()!
			defer {
				s1.destroy()
			}
			// Also verify zero-value shard fails with 40202.
			mut zero_40202 := false
			z := meters.WorkerMeterShard{}
			if _ := z.counter_inc(c1, []meters.Label{}) {
				zero_40202 = false
			} else {
				zero_40202 = errors.code_of(err) == meters.err_uninitialized
				errors.destroy_error(err)
			}
			if _ := s1.counter_inc(c2, []meters.Label{}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = zero_40202 && reg1.stats().total_observations == 0
				&& reg2.stats().total_observations == 0
		}
		'meters_shard_closed' {
			mut reg1 := make_meters_registry(red_ref, 2, 4, 8, .reject)!
			defer {
				reg1.destroy()
			}
			c1 := reg1.register_counter('fc1', '1', '')!
			mut s1 := reg1.new_worker_shard()!
			defer {
				s1.destroy()
			}
			s1.counter_add(c1, 9, []meters.Label{})!
			reg1.close()

			mut closed_aux_ok := true
			if _ := reg1.new_worker_shard() {
				closed_aux_ok = false
			} else {
				if errors.code_of(err) != meters.err_closed {
					closed_aux_ok = false
				}
				errors.destroy_error(err)
			}
			if _ := s1.flush() {
				closed_aux_ok = false
			} else {
				if errors.code_of(err) != meters.err_closed {
					closed_aux_ok = false
				}
				errors.destroy_error(err)
			}
			if _ := s1.counter_inc(c1, []meters.Label{}) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut snap := reg1.snapshot()!
			defer {
				snap.destroy()
			}
			bool_out = closed_aux_ok
			bool_sec = snap.metrics.len == 1 && snap.metrics[0].series[0].counter_val == 9
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['int_tertiary'] = json2.Any(int_tert)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
	obs_map['items'] = json2.Any(items)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, []string{})
	}
}

fn test_observe_meters_contract() ! {
	cases := [
		'counter-monotonic-add-and-label-order-invariance',
		'counter-u64-overflow-rejected-atomically',
		'gauge-set-add-and-nan-inf-rejected-atomically',
		'histogram-bin-conservation-and-min-max',
		'cardinality-reject-policy-enforces-strict-cap-atomically',
		'cardinality-overflow-bucket-caps-series-and-conserves-sum',
		'reserved-double-underscore-label-rejected',
		'duplicate-label-key-rejected',
		'sensitive-label-key-redacted-and-cardinality-collapsed',
		'cross-registry-handle-rejected',
		'registry-invalid-config-rejected',
		'heavy-hitters-disabled-by-default-and-exact-totals-unchanged',
		'heavy-hitters-invalid-config-rejected',
		'heavy-hitters-overflow-only-tracks-redacted-top-keys-without-altering-overflow-bucket',
		'heavy-hitters-all-accepted-bounds-and-rejected-isolation',
		'heavy-hitters-key-byte-caps-enforced-with-visible-drops',
		'worker-shard-counter-and-histogram-merge-parity',
		'worker-shard-cardinality-caps-and-overflow-conserved',
		'worker-shard-aggregate-u64-overflow-rejected-atomically',
		'worker-shard-aggregate-hist-sum-inf-rejected-atomically',
		'worker-shard-cross-registry-handle-rejected',
		'worker-shard-closed-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'observe-meters'
		test:     'tools.drift.tests.observe_meters_drift_test#test_observe_meters_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_meters_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
