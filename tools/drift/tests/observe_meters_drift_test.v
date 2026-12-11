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
