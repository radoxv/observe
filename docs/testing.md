# Verification Strategy — `radoxv/observe`

Verification separates native unit/boundary/concurrency suites, deterministic
mathematical law suites with independent oracles, Linux `-gc none`
ASan/LSan/UBSan checks, GCC ThreadSanitizer concurrency checks, static `vlint`
policy linting, documentation and import audits, external consumer probes,
Windows cross-checking, and owner-controlled DRIFT contract gates.

## Verification Gates

| Command | Scope | Pass criterion |
|---|---|---|
| `make check-imports` (`python3 tools/check_imports.py`) | All production `.v` files across root, 4 submodules, and `examples/` | 0 import cycles, 0 forbidden dependencies (`memory`, `kernels`, `collections`, `codec`, `tasks`, `storage`, `flow`, `wire`, `security`, `iot`, `ai`, `drift_v`, `cpu`, `data`, `geometry`, `state`, `check`), strictly allow-listed `radoxv/base` + `vlib` |
| `make check-docs` | Version parity, Markdown links, DRIFT counts, all 5 module docs, and README Quick Start | Documentation checks pass and Quick Start compiles under `-W -gc none -check` |
| `make ext-probe` | External `VMODULES` consumer importing `observe` and all 4 submodules | Compiles and **executes** cleanly under both default GC and `-gc none` + ASan/LSan/UBSan (`0` leaks) |
| `make fmt` | Root `*.v`, all submodule dirs, `examples/` | 0 formatting diffs (`v fmt -verify`) |
| `make vet` | Every `.v` file in root, submodules, and `examples/` (including `*_test.v` and `*_laws_test.v`) | 0 diagnostics (empty stdout/stderr) |
| `make test` (`python3 tools/test.py`) | Every `*_test.v` + `examples/**/main.v` (GC default) | All unit, boundary, negative, concurrency, model, and law suites pass; examples exit 0 |
| `make lsan` | Every `*_test.v` and `examples/*/main.v` compiled under `-gc none` + GCC ASan/LSan/UBSan | **0 leaks** (`LSAN_OPTIONS=exitcode=23`), 0 ASan/UBSan/UAF/OOB findings |
| `make tsan` | All dynamically discovered `*_test.v` suites under `-gc none` + GCC ThreadSanitizer with `setarch -R` | **0 data races** reported |
| `make lint` | `vlint` schema v2 config and all 68 semantic rules (`--format json --check-suppressions`) | Exit 0 and **0 JSON findings** (0 errors, 0 warnings, 0 stale suppressions) |
| `make drift-check` | `.drift/` config, profile, and 5 contracts | `drift check .drift` passes with 0 findings |
| `make drift-gate` | Local development DRIFT pilot (`bridge-provenance` + `tools/drift/tests/` + fresh contract mutants) | All 5 contracts `verified` and mutants `killed` (after owner approval; release uses `bash tools/drift/run-drift.sh release`) |
| `make bridge-provenance` | `tools/drift/bridges/drift_v/PROVENANCE.sha256` | All vendored bridge SHA-256 digests match |
| `v -os windows -check` | Cross-platform compilation check on root, submodules, and examples | 0 compile errors |

## Required Test Categories per Module

Every module ships both focused unit/boundary/negative/concurrency tests
(`<mod>_test.v`) and mathematical law / deterministic model tests
(`<mod>_laws_test.v`):

1. **Boundary & negative inputs:** zero values (`Struct{}`), `.unset` policy
   enums, zero/negative capacities and limits, empty or control-byte keys,
   invalid UTF-8, `NaN`/`Inf` floats, malformed W3C `traceparent` headers
   (uppercase hex, wrong lengths, all-zero IDs, version `ff`, unsupported
   versions `01`..`fe`, trailing whitespace), reserved `__*` metric labels,
   duplicate metric names and label keys, cross-registry handles, non-ascending
   or empty histogram bounds, counter `u64` overflow, `max_line_bytes`
   exceeded, zero-progress writer loops (`err_short_write`), operations after
   `close()` / `Span.end()`, and uninitialized/canceled `base.context.Context`.
2. **Secret-leak adversarial tests:** sensitive keys across mixed casing and
   **all** `AttrKind`s (`string`, `i64`, `u64`, `f64`, `bool`), sensitive value
   substrings before truncation boundaries, `key=secret` / `key: secret` in log
   messages and span names/events/status descriptions, bound logger attrs via
   `with_attrs`, and sensitive metric label keys collapsing to a single
   redacted bucket.
3. **Deterministic time & independent oracles (`base.clock.ManualClock`):**
   timestamp progression on logs/spans, monotonic span duration immune to
   backward wall-clock NTP jumps, histogram bin/min/max/sum oracle, metric
   cardinality enforcement and conservation under `.reject` vs
   `.overflow_bucket`, deterministic `trace_id_ratio` / `parent_based`
   sampling, `RingSink` / `MemorySink` FIFO eviction models, partial-write
   chunking invariance, and insertion-order-independent deterministic
   JSONL/text exposition.
4. **Concurrency & race stress under `make tsan`:** concurrent `IdGenerator`
   calls, multi-threaded `Logger.clone_handle()` emissions into `RingSink`,
   `MemorySink`, `WriterSink`, and `LogFanoutSink`, concurrent `MeterRegistry`
   counter/gauge/histogram updates interleaved with `snapshot()`, and
   concurrent `Tracer` span start/end emissions.
5. **Memory safety under `-gc none`:** every success and error path frees all
   owned handles, snapshots, strings, and caught `IError` values
   (`errors.destroy_error(err)`), proven by `make lsan` with 0 leaked bytes.

## Claim Boundaries

- Fixed-seed model tests and TSan stress runs provide strong empirical
  falsification, not formal exhaustive verification across all OS thread
  interleavings.
- Secret redaction guarantees non-leakage strictly for the caller's configured
  `sensitive_keys` and `sensitive_value_substrings` (plus `sensitive_key` +
  `=`/`:` in free text); it does not claim universal secret detection for
  unconfigured patterns.
- `observe` provides neutral in-process sinks and JSONL/text formatters, not
  network transport, OTLP gRPC/HTTP delivery, or durable WAL spooling.
- Ordinary CI is not the protected DRIFT release gate; see `docs/governance.md`.
