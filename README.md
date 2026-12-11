# observe

[![CI](https://github.com/radoxv/observe/actions/workflows/ci.yml/badge.svg)](https://github.com/radoxv/observe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![V 0.5.3](https://img.shields.io/badge/V-0.5.3-5d87bf.svg)
[![5 modules](https://img.shields.io/badge/modules-5-2ea44f.svg)](#modules)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-rad--ox-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Explicit-lifetime observability library for **V** with **zero mandatory global
singletons**: structured attributes and policy-driven secret redaction, W3C
Trace Context Level 1 (`traceparent`), bounded structured logging,
bounded-cardinality metrics (counters, gauges, histograms), deterministic
tracing and sampling, and neutral bounded sinks/exporters (JSON Lines and
canonical text exposition).

- **No mandatory global state:** every `Redactor`, `IdGenerator`, `Logger`,
  `MeterRegistry`, `Tracer`, and sink is explicitly constructed, injected,
  and destroyed by its caller.
- **Fail-closed secret redaction:** reuses `base.errors.RedactionPolicy`
  across logs, spans, events, and metric labels — scrubbing sensitive keys
  across **all** attribute types (strings, integers, floats, booleans) plus
  explicit sensitive value/message patterns before any record reaches a sink.
- **Strict cardinality bounds:** `MeterRegistry` enforces explicit per-metric
  and global series ceilings, label count/byte caps, and explicit
  `CardinalityOverflowPolicy` (`.reject` atomically or `.overflow_bucket`
  folding into reserved `__overflow__="true"` without exceeding bounds).
- **Controlled hot-path cost:** filtered log levels exit before sanitization,
  unsampled spans skip attribute/event allocation while preserving W3C trace
  propagation, `RingSink` performs O(1) slot replacement (bounded overwrite-oldest
  under mutex without returning full errors), and `WriterSink` reuses a bounded
  scratch buffer.
- **Dual memory mode (GC default & `-gc none`):** designed and gated for **0
  leaks** under GCC ASan/LSan/UBSan (`make lsan`) and **0 data races** under
  ThreadSanitizer (`make tsan`).
- **Acyclic Phase-05 DAG:** [`radoxv/base`](https://github.com/radoxv/base)
  (`v0.2.2`) is the **only** external runtime dependency.

## Installation

Add `observe` and its sole dependency `base` (`v0.2.2` pinned in CI) to your `v.mod`:

```v
Module {
	name: 'my_app'
	version: '0.1.0'
	dependencies: [
		'https://github.com/radoxv/observe',
		'https://github.com/radoxv/base',
	]
}
```

Or install directly into `VMODULES`:

```sh
v install https://github.com/radoxv/base
v install https://github.com/radoxv/observe
```

## Quick Start

Construct explicit redaction, deterministic clock, bounded ring sink,
structured logger, cardinality-bounded meter registry, and W3C tracer without
any global singleton, and release every resource cleanly under `-gc none`.

```v
module main

import base.clock as bclock
import base.errors
import observe
import observe.logs
import observe.meters
import observe.traces
import observe.sinks

fn run() ! {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := bclock.new_manual_clock(wall, 1_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	mut keys := ['password', 'token', 'secret']
	defer {
		unsafe { keys.free() }
	}
	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		max_key_bytes:   64
		max_value_bytes: 256
		max_input_bytes: 1024
		value_overflow:  .truncate
	})!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!

	// Constant seed 42 is for deterministic examples/tests only; supply unique
	// per-process entropy in production.
	mut gen := observe.new_id_generator(42)!
	defer {
		gen.destroy()
	}
	gen_ref := gen.ref()!

	mut ring := sinks.new_ring_sink(sinks.RingSinkConfig{
		log_capacity:  16
		span_capacity: 16
	})!
	defer {
		ring.destroy()
	}

	mut tr := traces.new_tracer(traces.TracerConfig{
		scope_name:          'api'
		sampler:             traces.SamplerConfig{
			kind: .always_on
		}
		max_attrs_per_span:  8
		max_events_per_span: 8
		max_attrs_per_event: 4
		max_name_bytes:      64
		overflow:            .reject
		redactor:            red_ref
		clock:               clk
		id_gen:              gen_ref
		sink:                ring.span_sink_ref()!
	})!
	defer {
		tr.destroy()
	}

	mut sp := tr.start_span('handle_request', .server)!
	defer {
		sp.destroy()
	}

	mut logger := logs.new_logger(logs.LoggerConfig{
		target:            'http'
		min_level:         .info
		max_attrs:         8
		max_message_bytes: 256
		overflow:          .reject
		redactor:          red_ref
		clock:             clk
		sink:              ring.log_sink_ref()!
	})!
	defer {
		logger.destroy()
	}

	mut log_attrs := [
		observe.attr_str('route', '/orders'),
		observe.attr_str('api_token', 'raw-secret-value'),
	]
	defer {
		unsafe { log_attrs.free() }
	}
	logger.emit_with_trace(.info, sp.context(), 'request accepted', log_attrs)!

	mut reg := meters.new_registry(meters.RegistryConfig{
		max_metrics:           8
		max_series_per_metric: 8
		max_total_series:      16
		max_labels_per_series: 4
		max_label_key_bytes:   32
		max_label_value_bytes: 64
		max_histogram_buckets: 16
		overflow_policy:       .reject
		redactor:              red_ref
	})!
	defer {
		reg.destroy()
	}

	req_total := reg.register_counter('http_requests_total', '1', 'Total HTTP requests')!
	mut labels := [meters.Label{
		key:   'route'
		value: '/orders'
	}]
	defer {
		unsafe { labels.free() }
	}
	reg.counter_inc(req_total, labels)!

	sp.set_status(.ok, '')!
	sp.end()!

	assert ring.log_len() == 1
	assert ring.span_len() == 1
}

fn main() {
	run() or {
		errors.destroy_error(err)
		eprintln('observe quick start failed')
		exit(1)
	}
}
```

See the [runnable example](examples/basic/main.v) for a full tour covering
redaction, W3C `traceparent` round-trip, structured logging, bounded-cardinality
metrics, deterministic tracing and sampling, and JSONL/text exporters.

## Modules

Root module `observe.v` (`import observe`) exposes `observe.version` alongside
four submodules (`logs`, `meters`, `traces`, `sinks` — named to avoid shadowing
V's `vlib/log`, `vlib/metrics`, and `vlib/trace` top-level modules):

| Module | Import | Use it for |
|---|---|---|
| [Observe (Root)](docs/modules/observe.md) | `import observe` | `ClockRef` (wall + monotonic), W3C `TraceId`/`SpanId`/`TraceFlags`/`TraceContext` (`traceparent` parse/format), seeded `IdGenerator`/`IdGeneratorRef`, typed `Attr`/`AttrView`, policy-driven `Redactor`/`RedactorRef` (`base.errors.RedactionPolicy`) |
| [Logs](docs/modules/logs.md) | `import observe.logs` | Explicit `Level`, zero-boxing `LogSinkRef`, `LogRecord`/`LogRecordView`, thread-safe `Logger` with level filtering, fail-closed redaction, bound attributes (`with_attrs`), and trace correlation |
| [Meters](docs/modules/meters.md) | `import observe.meters` | Cardinality-bounded `MeterRegistry`, registry-bound handles (`CounterHandle`, `GaugeHandle`, `HistogramHandle`), label redaction/canonicalization, `.reject` / `.overflow_bucket` policies, deterministic sorted `MeterSnapshot` |
| [Traces](docs/modules/traces.md) | `import observe.traces` | Deterministic `SamplerConfig` (`.always_on`, `.always_off`, `.trace_id_ratio`, `.parent_based`), `SpanSinkRef`, `Tracer` with `base.context.Context` propagation, `Span` attributes/events/status, monotonic duration |
| [Sinks](docs/modules/sinks.md) | `import observe.sinks` | Zero-network bounded sinks (`NullSink`, `MemorySink`, `RingSink`, `WriterSink`, immutable `LogFanoutSink`/`SpanFanoutSink`), `BufferWriter`/`ByteWriterRef`, and deterministic JSONL + Prometheus 0.0.4 text formatters |

Network transport / OTLP wire adapters belong in higher-layer repositories
(`radoxv/wire`, `radoxv/flow`) so `observe` stays lightweight and importable
across the entire ecosystem without cycles.

## Documentation

- [Architecture and acyclic DAG](docs/architecture.md) · [API design](docs/api-design.md)
- [Ownership, lifetime (`-gc none`), concurrency, and error atomicity](docs/ownership-lifetime.md) · [Mathematical laws](docs/laws.md)
- [DRIFT contracts](docs/contract.md) · [Testing](docs/testing.md) · [Governance](docs/governance.md) · [Evidence](docs/evidence.md)
- [Release checklist](docs/release.md)

## Verification & Development

Tool baselines are pinned in machine-readable files: **V 0.5.3** (`.v-version`,
`tools/v-commit`), `vlint` policy (`vlint.toml`), and DRIFT
(`tools/drift/cli-version`, `tools/drift/revision`; 5 contracts / 55 cases).
Install `radoxv/base` in `~/.vmodules/` or check it out as a sibling directory.
Note: `make drift-gate` (included in `make check`) turns green only after the
repository owner approves `.drift/config.toml` and `.drift/contracts/*.toml`.

```sh
export V_C_ERROR_BUG_REPORT_DISABLED=1
make check   # full gate: imports, docs, ext-probe, fmt, vet, test, lsan, tsan, lint, drift, provenance
make package # reproducible source archive and SHA256SUMS in .build/dist
```

<details>
<summary>Individual verification targets</summary>

```sh
make check-imports     # enforce acyclic DAG and strict radoxv/base + vlib allow-list
make check-docs        # verify version parity, Markdown links, DRIFT counts, and Quick Start snippet
make ext-probe         # verify external VMODULES consumer imports + execution (GC and -gc none + LSan)
make fmt               # verify V formatting
make vet               # reject any v vet diagnostic across all .v files (including *_test.v)
make test              # run all unit/law suites + example (GC default)
make lsan              # run all test suites + example under -gc none + ASan/LSan/UBSan (0 leaks)
make tsan              # run all concurrent suites under -gc none + ThreadSanitizer (0 data races)
make lint              # run vlint policy check (gc_none = true, v_version from .v-version)
make drift-check       # validate .drift/ config, profile, and 5 contracts
make drift-gate        # execute tools/drift/tests/ bridge suite + contract mutants and run drift gate
make bridge-provenance # verify SHA-256 digests of vendored tools/drift/bridges/drift_v
```

</details>

[Organization CI](https://github.com/radoxv/.github) runs documentation checks,
native Linux and Windows tests, and Linux sanitizer and lint checks under a
single `ci-gate`. It resolves the latest compatible `vlint` release for
`vlint.toml` and verifies the archive checksum. The local DRIFT gate is
separate from ordinary CI.

## Community & Support

- [Contributing](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/radoxv/.github/blob/main/CODE_OF_CONDUCT.md)
- [Support](https://github.com/radoxv/.github/blob/main/SUPPORT.md) · [Security reporting](.github/SECURITY.md) · [Changelog](CHANGELOG.md)
- Sponsor development on GitHub Sponsors: [rad-ox](https://github.com/sponsors/rad-ox)

## License

MIT License ([`LICENSE`](LICENSE)).
