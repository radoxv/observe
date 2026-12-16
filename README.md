# observe

[![CI](https://img.shields.io/github/actions/workflow/status/radoxv/observe/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/radoxv/observe/actions/workflows/ci.yml)
![V 0.5.3](https://img.shields.io/badge/V-0.5.3-5D87BF?style=flat-square)
[![License: MIT](https://img.shields.io/badge/license-MIT-455A64?style=flat-square)](LICENSE)
[![Sponsor](https://img.shields.io/badge/sponsor-rad--ox-EA4AAA?style=flat-square&logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Structured logging, bounded-cardinality metrics, W3C tracing, secret redaction,
and neutral sinks for V, without global singletons.

- **Caller-owned instances:** every `Redactor`, `IdGenerator`, `Logger`, `MeterRegistry`, `Tracer`, and sink is created, injected, and destroyed explicitly.
- **Redaction and cardinality caps:** scrubs sensitive keys across all attribute types before emission, and enforces per-metric and global series ceilings (`.reject` or `.overflow_bucket`).
- **Single dependency:** depends only on [`radoxv/base`](https://github.com/radoxv/base); builds with default GC or `-gc none` (Linux CI runs ASan/LSan/UBSan and TSan).

## Installation

Add `observe` and `base` to your `v.mod` (exact tested refs live in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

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

Or install into `VMODULES`:

```sh
v install https://github.com/radoxv/base
v install https://github.com/radoxv/observe
```

For verified multi-module installation from pinned release tarballs, see the
[organization distribution guide](https://github.com/radoxv/.github/blob/main/README.md#ecosystem-bill-of-materials-bom-and-clean-room-smoke-test)
([`ecosystem/versions.json`](https://github.com/radoxv/.github/blob/main/ecosystem/versions.json)
and [`tools/bootstrap_vmodules.py`](https://github.com/radoxv/.github/blob/main/tools/bootstrap_vmodules.py)).

## Quick Start

Wire up a redactor, bounded ring sink, and structured logger with no global
state:

```v
module main

import base.clock as bclock
import base.errors
import observe
import observe.logs
import observe.sinks

fn run() ! {
	wall := bclock.new_timestamp(1_700_000_000, 0, 0, .utc_z, 0, .manual)!
	mut mc := bclock.new_manual_clock(wall, 1_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: ['password', 'token', 'secret']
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

	mut ring := sinks.new_ring_sink(sinks.RingSinkConfig{
		log_capacity:  16
		span_capacity: 16
	})!
	defer {
		ring.destroy()
	}

	mut logger := logs.new_logger(logs.LoggerConfig{
		target:            'http'
		min_level:         .info
		max_attrs:         8
		max_message_bytes: 256
		overflow:          .reject
		redactor:          red.ref()!
		clock:             clk
		sink:              ring.log_sink_ref()!
	})!
	defer {
		logger.destroy()
	}

	logger.emit(.info, 'request accepted', [
		observe.attr_str('route', '/orders'),
		observe.attr_str('api_token', 'raw-secret-value'),
	])!
	assert ring.log_len() == 1
}

fn main() {
	run() or {
		errors.destroy_error(err)
		eprintln('observe quick start failed')
		exit(1)
	}
}
```

See [`examples/basic/main.v`](examples/basic/main.v) for W3C `traceparent`
tracing, cardinality-bounded meters, and JSONL/Prometheus text export
(verified leak-free under `-gc none` with `make lsan`).

## Modules

Submodules are named `logs`, `meters`, `traces`, and `sinks` to avoid colliding
with `vlib/log`, `vlib/metrics`, and `vlib/trace`.

| Module | Import | Summary |
| :--- | :--- | :--- |
| [Observe](docs/modules/observe.md) | `import observe` | `ClockRef`, W3C `TraceId`/`SpanId`/`TraceContext` (`traceparent`), `IdGenerator`, typed `Attr`, policy `Redactor` |
| [Logs](docs/modules/logs.md) | `import observe.logs` | `Level`, `LogSinkRef`, `LogRecord`, thread-safe `Logger` with level filtering, redaction, and trace correlation |
| [Meters](docs/modules/meters.md) | `import observe.meters` | Cardinality-bounded `MeterRegistry`, O(1) series index, explicit `WorkerMeterShard`, counter/gauge/histogram handles, `.reject`/`.overflow_bucket`, `MeterSnapshot`, opt-in Space-Saving heavy-hitter view |
| [Traces](docs/modules/traces.md) | `import observe.traces` | Deterministic `SamplerConfig`, `SpanSinkRef`, `Tracer` with `base.context` propagation, `Span` attributes and events |
| [Sinks](docs/modules/sinks.md) | `import observe.sinks` | Zero-network sinks (`NullSink`, `MemorySink`, `RingSink`, `WriterSink`, fanout), JSONL and Prometheus 0.0.4 formatters |

Network transport and OTLP wire adapters belong in higher-level packages such
as `radoxv/wire` and `radoxv/flow`.

## Documentation

- [Architecture & Import DAG](docs/architecture.md) · [API Design](docs/api-design.md)
- [Ownership, Lifetime & Concurrency](docs/ownership-lifetime.md) · [Mathematical Laws](docs/laws.md)
- [Behaviour Contracts (DRIFT)](docs/contract.md) · [Testing](docs/testing.md) · [Governance](docs/governance.md) · [Evidence](docs/evidence.md) · [Release Checklist](docs/release.md)

## Verification & Development

Pins live in [`.v-version`](.v-version), [`tools/v-commit`](tools/v-commit),
[`vlint.toml`](vlint.toml), [`tools/drift/cli-version`](tools/drift/cli-version),
and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (5 contracts / 67
cases). Install `radoxv/base` in `~/.vmodules` or as a
sibling checkout.

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make check   # full local verification gate (includes lsan + tsan)
make package                                  # reproducible source archive and SHA256SUMS in .build/dist
```

<details>
<summary>Individual verification targets</summary>

```sh
make check-imports     # enforce acyclic DAG and radoxv/base + vlib allow-list
make check-docs        # version parity, Markdown links, DRIFT counts, Quick Start check
make ext-probe         # external VMODULES consumer build (GC default and -gc none)
make fmt               # check V formatting
make vet               # reject v vet diagnostics across native production, test, and example files
make test              # run native unit/law suites + example (GC default)
make lsan              # run native suites + example under -gc none + ASan/LSan/UBSan
make tsan              # run concurrent suites under -gc none + ThreadSanitizer
make lint              # run vlint against vlint.toml
make drift-check       # validate .drift/ config, profile, and 5 contracts
make drift-gate        # run bridge suite + contract mutants + drift gate
make bridge-provenance # verify SHA-256 digests of vendored tools/drift/bridges/drift_v
```

</details>

Shared CI in [`radoxv/.github`](https://github.com/radoxv/.github) runs docs
checks, native Linux/Windows tests, Linux ASan/LSan/UBSan and TSan checks,
`vlint`, and DRIFT schema validation. The mutation-backed DRIFT gate runs
locally and on protected releases.

## Community & Support

- [Contributing](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/radoxv/.github/blob/main/CODE_OF_CONDUCT.md)
- [Support](https://github.com/radoxv/.github/blob/main/SUPPORT.md) · [Security reporting](.github/SECURITY.md) · [Changelog](CHANGELOG.md)
- Sponsor development on GitHub Sponsors: [rad-ox](https://github.com/sponsors/rad-ox)

## License

MIT — see [`LICENSE`](LICENSE).
