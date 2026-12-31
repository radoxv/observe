SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
export V_C_ERROR_BUG_REPORT_DISABLED := 1

# Verified compiler baseline is pinned in .v-version and tools/v-commit.
# If bootstrapping a local compiler archive under .toolchain/v, verify its
# SHA-256 before extraction and remove .toolchain/v/AGENTS.md after unzipping.
V ?= $(or $(wildcard .toolchain/v/v),$(shell command -v v))
VLINT ?= $(shell command -v vlint)
DRIFT ?= $(shell command -v drift)
VERSION := $(shell sed -n "s/^[[:space:]]*version: '\(.*\)'[[:space:]]*$$/\1/p" v.mod)
EPOCH := $(shell git log -1 --format=%ct 2>/dev/null || date +%s)
OUT ?= .build/dist
BIN ?=
MODULE_DIRS := logs meters traces sinks
FMT_TARGETS := $(wildcard *.v) $(MODULE_DIRS) examples
VMODULES_PATH := $(shell dirname '$(CURDIR)'):$(HOME)/.vmodules
VMOD_ROOT := $(CURDIR)/.build/vmodules
VMODULES_PATH := $(VMOD_ROOT):$(VMODULES_PATH)

COVERAGE_FILES := logs/logs.v meters/heavy_hitters.v meters/meters.v meters/shard.v \
	observe.v sinks/sinks.v traces/traces.v

.PHONY: vmod-shim test coverage fmt vet lsan tsan lint check-imports check-docs ext-probe drift-check drift-gate bridge-provenance check package clean

vmod-shim:
	@mkdir -p '$(VMOD_ROOT)'
	@ln -sfn '$(CURDIR)' '$(VMOD_ROOT)/observe'

test: vmod-shim
	V='$(V)' VMODULES='$(VMODULES_PATH)' python3 tools/test.py

coverage: vmod-shim
	rm -rf -- .build/cover
	mkdir -p .build/cover
	V_C_ERROR_BUG_REPORT_DISABLED=1 VMODULES='$(VMODULES_PATH)' '$(V)' -coverage .build/cover test $(wildcard *_test.v) $(MODULE_DIRS)
	'$(V)' cover --json .build/cover/report.json .build/cover
	@expected=(); for file in $(COVERAGE_FILES); do \
		path=$$(realpath -e -- "$$file"); expected+=(--expect "$$path"); \
	done; python3 tools/check_v_coverage.py .build/cover/report.json --fail-under 80 "$${expected[@]}"

fmt:
	'$(V)' fmt -verify $(FMT_TARGETS)

vet: vmod-shim
	@mapfile -t vet_files < <(find . \( -path './tools' -o -path './.build' -o -path './.vendor' -o -path './.drift*' -o -path './.toolchain' \) -prune -o -type f -name '*.v' -print | sed 's|^\./||' | sort); \
	if [ "$${#vet_files[@]}" -eq 0 ]; then echo "no .v files found" >&2; exit 1; fi; \
	out=$$(VMODULES='$(VMODULES_PATH)' '$(V)' vet "$${vet_files[@]}" 2>&1); \
	if [ -n "$$out" ]; then echo "$$out" >&2; exit 1; fi

# Compile and run every module test binary AND public example directly under
# -gc none + ASan/LSan/UBSan to verify 0 leaks without instrumenting vtest.
lsan: vmod-shim
	@mkdir -p .build/lsan
	@test_list=$$(find . \( -path './tools' -o -path './.build' -o -path './.vendor' -o -path './.drift*' -o -path './.toolchain' \) -prune -o -type f -name '*_test.v' -print | sed 's|^\./||' | sort); \
	test -n "$$test_list" || { echo "no *_test.v files found" >&2; exit 1; }; \
	while IFS= read -r f; do \
		slug="$${f%.v}"; \
		slug="$${slug//\//_}"; \
		out=".build/lsan/$$slug"; \
		echo "[lsan] $$f"; \
		VMODULES='$(VMODULES_PATH)' '$(V)' -nocache -skip-running -gc none -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined' -o "$$out" "$$f"; \
		ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23 \
		UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$$out"; \
	done <<< "$$test_list"
	@ex_list=$$(find examples -type f -name 'main.v' | sort); \
	test -n "$$ex_list" || { echo "no examples/**/main.v files found" >&2; exit 1; }; \
	while IFS= read -r f; do \
		dir="$${f%/main.v}"; \
		out=".build/lsan/$${dir//\//_}"; \
		echo "[lsan] $$f"; \
		VMODULES='$(VMODULES_PATH)' '$(V)' -nocache -gc none -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined' -o "$$out" "$$dir"; \
		ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23 \
		UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$$out" >/dev/null; \
	done <<< "$$ex_list"

# Dynamically discover and run every *_test.v suite under GCC ThreadSanitizer
# (-gc none) so newly added suites cannot be silently omitted.
# Disable ASLR for GCC TSan's shadow memory.
tsan: vmod-shim
	@mkdir -p .build/tsan
	@test_list=$$(find . \( -path './tools' -o -path './.build' -o -path './.vendor' -o -path './.drift*' -o -path './.toolchain' \) -prune -o -type f -name '*_test.v' -print | sed 's|^\./||' | sort); \
	test -n "$$test_list" || { echo "no *_test.v files found" >&2; exit 1; }; \
	while IFS= read -r f; do \
		slug="$${f%.v}"; \
		out=".build/tsan/$${slug//\//_}"; \
		echo "[tsan] $$f"; \
		VMODULES='$(VMODULES_PATH)' '$(V)' -nocache -skip-running -gc none -cc gcc -cflags '-O0 -fsanitize=thread' -o "$$out" "$$f"; \
		TSAN_OPTIONS=halt_on_error=1 setarch "$$(uname -m)" -R "$$out"; \
	done <<< "$$test_list"

# Verify external VMODULES consumer can import observe + all 4 submodules,
# compile AND execute cleanly with observable assertions under both default GC
# and -gc none + ASan/LSan/UBSan.
ext-probe: vmod-shim
	@tmp='$(CURDIR)/.build/ext-probe.'$$$$; mkdir "$$tmp"; \
	trap 'rm -rf "$$tmp"' EXIT; \
	printf 'module main\nimport base.clock as bclock\nimport base.errors\nimport observe\nimport observe.logs\nimport observe.meters\nimport observe.traces\nimport observe.sinks\nfn probe() ! {\n\tassert observe.version == "0.3.1"\n\twall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!\n\tmut mc := bclock.new_manual_clock(wall, 1000)!\n\tdefer { mc.destroy() }\n\tclk := observe.manual_clock_ref(mc)!\n\tmut keys := ["secret", "token"]\n\tdefer { unsafe { keys.free() } }\n\tmut red := observe.new_redactor(observe.RedactionConfig{\n\t\tpolicy: errors.RedactionPolicy{ sensitive_keys: keys, replacement: "[REDACTED]" }\n\t\tmax_key_bytes: 64\n\t\tmax_value_bytes: 256\n\t\tmax_input_bytes: 1024\n\t\tvalue_overflow: .truncate\n\t})!\n\tdefer { red.destroy() }\n\tred_ref := red.ref()!\n\tmut gen := observe.new_id_generator(42)!\n\tdefer { gen.destroy() }\n\tgen_ref := gen.ref()!\n\tmut ring := sinks.new_ring_sink(sinks.RingSinkConfig{ log_capacity: 8, span_capacity: 8 })!\n\tdefer { ring.destroy() }\n\tmut logger := logs.new_logger(logs.LoggerConfig{\n\t\ttarget: "probe"\n\t\tmin_level: .info\n\t\tmax_attrs: 8\n\t\tmax_message_bytes: 256\n\t\toverflow: .reject\n\t\tredactor: red_ref\n\t\tclock: clk\n\t\tsink: ring.log_sink_ref()!\n\t})!\n\tdefer { logger.destroy() }\n\tmut lattrs := [observe.attr_str("api_token", "raw-secret")]\n\tdefer { unsafe { lattrs.free() } }\n\tlogger.info("hello", lattrs)!\n\tassert ring.log_len() == 1\n\tmut rec := ring.log_clone_at(0) or { return error("missing log") }\n\tdefer { rec.destroy() }\n\tassert rec.view().attrs[0].kind == .redacted\n\tassert rec.view().attrs[0].str_val == "[REDACTED]"\n\tmut reg := meters.new_registry(meters.RegistryConfig{\n\t\tmax_metrics: 8\n\t\tmax_series_per_metric: 8\n\t\tmax_total_series: 16\n\t\tmax_labels_per_series: 4\n\t\tmax_label_key_bytes: 32\n\t\tmax_label_value_bytes: 64\n\t\tmax_histogram_buckets: 16\n\t\toverflow_policy: .overflow_bucket\n\t\tredactor: red_ref\n\t\tenable_heavy_hitters: true\n\t\theavy_hitters: meters.HeavyHitterConfig{\n\t\t\tscope: .all_accepted\n\t\t\tmax_buckets: 4\n\t\t\tmax_key_bytes: 64\n\t\t\tmax_total_key_bytes: 256\n\t\t}\n\t})!\n\tdefer { reg.destroy() }\n\tc := reg.register_counter("req_total", "1", "requests")!\n\treg.counter_inc(c, []meters.Label{})!\n\tmut sh := reg.new_worker_shard()!\n\tdefer { sh.destroy() }\n\tsh.counter_add(c, 2, []meters.Label{})!\n\tmut snap := reg.snapshot()!\n\tdefer { snap.destroy() }\n\tassert snap.metrics.len == 1\n\tassert snap.metrics[0].series[0].counter_val == 3\n\tmut hh := reg.heavy_hitters_snapshot()!\n\tdefer { hh.destroy() }\n\tassert hh.enabled && hh.metrics.len == 1 && hh.metrics[0].tracked_observations == 2\n\tmut tr := traces.new_tracer(traces.TracerConfig{\n\t\tscope_name: "probe"\n\t\tsampler: traces.SamplerConfig{ kind: .always_on }\n\t\tmax_attrs_per_span: 8\n\t\tmax_events_per_span: 8\n\t\tmax_attrs_per_event: 4\n\t\tmax_name_bytes: 64\n\t\toverflow: .reject\n\t\tredactor: red_ref\n\t\tclock: clk\n\t\tid_gen: gen_ref\n\t\tsink: ring.span_sink_ref()!\n\t})!\n\tdefer { tr.destroy() }\n\tmut sp := tr.start_span("op", .internal)!\n\tdefer { sp.destroy() }\n\tsp.end()!\n\tassert ring.span_len() == 1\n}\nfn main() {\n\tprobe() or {\n\t\terrors.destroy_error(err)\n\t\texit(1)\n\t}\n}\n' > "$$tmp/ext_probe.v"; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -o "$$tmp/ext_gc" "$$tmp/ext_probe.v"; \
	"$$tmp/ext_gc"; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -nocache -gc none -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined' -o "$$tmp/ext_lsan" "$$tmp/ext_probe.v"; \
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$$tmp/ext_lsan"

lint:
	@test -n '$(VLINT)' || { echo 'vlint not found in PATH' >&2; exit 2; }
	'$(VLINT)' check-config --config vlint.toml .
	'$(VLINT)' --config vlint.toml --fail-on-warn --check-suppressions .

check-imports:
	python3 tools/check_imports.py

check-docs: vmod-shim
	V='$(V)' VMODULES='$(VMODULES_PATH)' python3 tools/check_docs.py --check-snippets

drift-check:
	@test -n '$(DRIFT)' || { echo 'drift not found in PATH' >&2; exit 2; }
	'$(DRIFT)' check .drift

drift-gate: bridge-provenance vmod-shim
	@test -n '$(DRIFT)' || { echo 'drift not found in PATH' >&2; exit 2; }
	@rm -rf .build/events .build/mut-events .build/resolved
	@mkdir -p .build/resolved .build/events .build/mut-events
	'$(DRIFT)' show .drift/contracts --as json --out .build/resolved >/dev/null
	'$(DRIFT)' mutants .drift/contracts --out .build/mutants.json >/dev/null
	VJOBS=1 VMODULES='$(VMODULES_PATH):$(CURDIR)/tools/drift/bridges' DRIFT_CLI='$(DRIFT)' \
		DRIFT_RESOLVED=.build/resolved DRIFT_EVENTS=.build/events \
		DRIFT_MUTANTS=.build/mutants.json DRIFT_MUTATION_EVENTS=.build/mut-events \
		'$(V)' -W -gc none test tools/drift/tests
	'$(DRIFT)' gate .drift/contracts --events .build/events \
		--mutants .build/mutants.json --mutation-events .build/mut-events --explain

bridge-provenance:
	sha256sum -c --quiet tools/drift/bridges/drift_v/PROVENANCE.sha256

check: check-imports check-docs ext-probe fmt vet test lsan tsan lint drift-check drift-gate bridge-provenance

package:
	tools/package.sh observe '$(VERSION)' '$(EPOCH)' '$(OUT)' $(if $(BIN),'$(BIN)')

clean:
	rm -rf .build dist
