module main

import base.errors
import drift_v
import observe
import x.json2

fn make_core_redactor(subs []string, max_val int) !observe.Redactor {
	mut keys := ['secret', 'password', 'token', 'authorization', 'api_key']
	defer {
		unsafe { keys.free() }
	}
	return observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            max_val
		max_input_bytes:            256
		value_overflow:             .truncate
	})
}

fn run_core_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
	defer {
		if text_out.len > 0 {
			unsafe { text_out.free() }
		}
	}

	match op {
		'traceparent_roundtrip' {
			header := ctx.when_str(case_id, 'text_arg')!
			tc := observe.parse_traceparent(header)!
			formatted := observe.format_traceparent(tc)!
			bool_out = tc.is_sampled()
			bool_sec = tc.remote()
			text_out = formatted
		}
		'traceparent_parse' {
			header := ctx.when_str(case_id, 'text_arg')!
			if tc := observe.parse_traceparent(header) {
				bool_out = tc.is_sampled()
				int_out = i64(tc.flags().raw())
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'redactor_all_kinds' {
			key := ctx.when_str(case_id, 'text_arg')!
			secret_int := ctx.when_int(case_id, 'int_input')!
			mut red := make_core_redactor([]string{}, 128)!
			defer {
				red.destroy()
			}
			mut a := red.sanitize_attr(observe.attr_int(key, secret_int))!
			defer {
				a.destroy()
			}
			mut forged := red.sanitize_attr(observe.AttrView{
				key:     'k'
				kind:    .redacted
				str_val: 'LEAK'
				int_val: 99
			})!
			defer {
				forged.destroy()
			}
			av := a.view()
			fv := forged.view()
			bool_out = a.kind() == .redacted && av.int_val == 0
			bool_sec = fv.kind == .redacted && fv.str_val == '[REDACTED]' && fv.int_val == 0
			int_out = av.int_val
			text_out = av.str_val.clone()
		}
		'redactor_value_before_trunc' {
			val := ctx.when_str(case_id, 'text_arg')!
			limit := int(ctx.when_int(case_id, 'int_limit')!)
			mut subs := ['Bearer ']
			defer {
				unsafe { subs.free() }
			}
			mut red := make_core_redactor(subs, limit)!
			defer {
				red.destroy()
			}
			mut a := red.sanitize_attr(observe.attr_str('note', val))!
			defer {
				a.destroy()
			}
			bool_out = a.is_redacted()
			text_out = a.view().str_val.clone()
		}
		'redactor_text_kv' {
			s1 := ctx.when_str(case_id, 'text_arg')!
			s2 := ctx.when_str(case_id, 'text_extra')!
			mut red := make_core_redactor([]string{}, 64)!
			defer {
				red.destroy()
			}
			out1, red1 := red.sanitize_text(s1, 64, .truncate)!
			defer {
				if out1.len > 0 {
					unsafe { out1.free() }
				}
			}
			out2, red2 := red.sanitize_text(s2, 64, .truncate)!
			defer {
				if out2.len > 0 {
					unsafe { out2.free() }
				}
			}
			bool_out = red1
			bool_sec = red2
			text_out = out1.clone()
		}
		'redactor_utf8_trunc' {
			limit := int(ctx.when_int(case_id, 'int_limit')!)
			mut red := make_core_redactor([]string{}, 64)!
			defer {
				red.destroy()
			}
			out, _ := red.sanitize_text('café-🚀-end', limit, .truncate)!
			defer {
				if out.len > 0 {
					unsafe { out.free() }
				}
			}
			bool_out = observe.is_valid_utf8(out)
			int_out = i64(out.len)
		}
		'id_gen_determinism' {
			seed := u64(ctx.when_int(case_id, 'int_input')!)
			mut g1 := observe.new_id_generator(seed)!
			defer {
				g1.destroy()
			}
			mut g2 := observe.new_id_generator(seed)!
			defer {
				g2.destroy()
			}
			tid1 := g1.next_trace_id()!
			tid2 := g2.next_trace_id()!
			sid1 := g1.next_span_id()!
			sid2 := g2.next_span_id()!
			bool_out = tid1.equals(tid2) && tid1.is_valid()
			bool_sec = sid1.equals(sid2) && sid1.is_valid()
		}
		'id_gen_zero_seed' {
			if mut g := observe.new_id_generator(0) {
				g.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'redactor_ac_multi_pattern' {
			s1 := ctx.when_str(case_id, 'text_arg')!
			s2 := ctx.when_str(case_id, 'text_extra')!
			mut ac_keys := [
				'pass',
				'password',
				'token',
				'api_token',
				'secret',
				'secret_pin',
				'authorization',
				'cookie',
				'café',
			]
			mut ac_subs := ['Bearer_raw_', 'sk_live_']
			defer {
				unsafe {
					(&array(&ac_keys)).free()
					(&array(&ac_subs)).free()
				}
			}
			mut red := observe.new_redactor(observe.RedactionConfig{
				policy:                     errors.RedactionPolicy{
					sensitive_keys: ac_keys
					replacement:    '[REDACTED]'
				}
				sensitive_value_substrings: ac_subs
				max_key_bytes:              64
				max_value_bytes:            128
				max_input_bytes:            512
				value_overflow:             .truncate
			})!
			defer {
				red.destroy()
			}
			out1, red1 := red.sanitize_text(s1, 64, .truncate)!
			defer {
				if out1.len > 0 {
					unsafe { out1.free() }
				}
			}
			out2, red2 := red.sanitize_text(s2, 64, .truncate)!
			defer {
				if out2.len > 0 {
					unsafe { out2.free() }
				}
			}
			// Also verify key-vs-value distinction and UTF-8 matching under AC (>= 8 patterns).
			extra_ok := red.is_sensitive_key('user_api_token')
				&& red.is_sensitive_key('my_café_key') && !red.is_sensitive_key('Bearer_raw_1')
				&& red.is_sensitive_text('hdr Bearer_raw_1') && !red.is_sensitive_text('password""=1')
			bool_out = red1 && extra_ok
			bool_sec = red2
			text_out = out1.clone()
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

fn test_observe_core_contract() ! {
	cases := [
		'traceparent-v00-canonical-roundtrip',
		'traceparent-uppercase-rejected',
		'traceparent-allzero-span-rejected',
		'traceparent-unsupported-version-rejected',
		'traceparent-ff-version-rejected',
		'redactor-sensitive-key-and-forged-redacted-scrubbed',
		'redactor-value-substring-checked-before-truncation',
		'redactor-free-text-key-equals-secret-redacted',
		'redactor-utf8-safe-truncation',
		'id-generator-seeded-deterministic',
		'id-generator-zero-seed-rejected',
		'redactor-aho-corasick-multi-pattern-parity',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'observe-core'
		test:     'tools.drift.tests.observe_core_drift_test#test_observe_core_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_core_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
