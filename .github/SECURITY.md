# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Do not disclose vulnerabilities in public issues, discussions, or pull requests.
Use one of these private channels:

1. [GitHub Private Vulnerability Reporting](https://github.com/radoxv/observe/security/advisories/new).
2. Email `rad-ox@users.noreply.github.com` with `[SECURITY] observe` in the subject.

Include the affected version, OS and architecture, V version (`v version`),
a minimal reproduction, and the impact and conditions needed to trigger it.

## Security Model and Verification

- **Minimal acyclic dependencies.** All 5 modules depend exclusively on
  `radoxv/base` (`v0.2.2`) and audited V 0.5.3 `vlib`, enforced by
  `python3 tools/check_imports.py`.
- **Fail-closed secret redaction.** `observe.Redactor` wraps
  `base.errors.RedactionPolicy` and scrubs sensitive keys across all attribute
  kinds (`string`, `i64`, `u64`, `f64`, `bool`) and metric labels, plus
  explicit value substrings and `sensitive_key` + `=`/`:` patterns in free text
  before truncation or sink emission. Redaction guarantees cover only
  caller-configured patterns and do not claim universal secret detection.
- **Cardinality & resource bounds.** `observe.meters.MeterRegistry` enforces
  strict per-metric and global series caps (rejecting reserved `__*` labels and
  collapsing sensitive labels), `observe.logs` and `observe.traces` bound
  attribute/event/message lengths, and `observe.sinks` bounds ring/memory
  capacities and JSONL line sizes without network I/O or background threads.
- **Manual-memory and concurrency safety.** `make lsan` compiles and runs every
  module test suite and example under `-gc none` with ASan, LSan, and UBSan
  (`0` leaks), `make tsan` checks all suites under GCC ThreadSanitizer (`0`
  data races), and `vlint` enforces all 68 semantic rules in `vlint.toml`.
- **Offline verification.** The Makefile exports
  `V_C_ERROR_BUG_REPORT_DISABLED=1` so V compiler checks do not send compile
  snippets externally. `make bridge-provenance` checks the vendored MIT DRIFT V
  bridge against `tools/drift/bridges/drift_v/PROVENANCE.sha256`.
