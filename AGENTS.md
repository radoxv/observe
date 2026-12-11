# AGENTS.md — radoxv/observe

V 0.5.3 explicit-lifetime observability library without mandatory global
singletons (pin: `tools/v-commit`). Supports default GC and `-gc none`.
`observe.v` is the root module; `logs`, `meters`, `traces`, and `sinks` are
submodules (named to avoid `vlib/log`, `vlib/metrics`, and `vlib/trace`
shadowing).

## Read by task

- **Orient:** start with `README.md`, the target module, and nearby tests. When
  DRIFT is active, use `drift recall query` to locate the relevant seam. Do not
  bulk-read `docs/` or all contracts.
- **Public API:** read `docs/api-design.md` and `docs/modules/<module>.md`.
- **Ownership, manual memory (`-gc none`), or concurrency:** read
  `docs/ownership-lifetime.md`.
- **Covered behaviour:** read only the affected
  `.drift/contracts/observe-<id>.toml` (`observe-core.toml` for root) and
  `docs/contract.md`.
- **V compiler or `vlib` bugs:** follow the
  [upstream V guide](https://github.com/radoxv/.github/blob/main/docs/upstream-v.md).

## Hard invariants

- **Strict acyclic DAG:** `radoxv/base` (`v0.2.2`) is the **only** external
  runtime dependency. `memory`, `kernels`, `collections`, `codec`, `tasks`,
  `storage`, `flow`, `wire`, `security`, `iot`, `ai`, `drift_v`, `cpu`, `data`,
  `geometry`, `state`, and `check` are forbidden in production. Run
  `make check-imports`.
- **Zero mandatory global singletons:** never introduce hidden global loggers,
  registries, tracers, sinks, or RNG state. All clocks, redactors, ID
  generators, and sinks are explicitly constructed and passed by the caller.
- **Fail closed, redaction, cardinality, & error atomicity:** reject `.unset`
  policies, zero values, non-positive limits, invalid UTF-8 / control bytes,
  `NaN`/`Inf`, malformed W3C `traceparent` headers, reserved `__*` metric
  labels, duplicate labels, and cross-registry handles. Redact sensitive keys
  across **all** attribute types and metric labels before emission, enforce
  strict per-metric and global series caps, and leave observable state
  unchanged on rejected operations.
- **Manual-memory (`-gc none`) & thread safety:** keep unsafe code confined,
  avoid interface boxing leaks by using zero-alloc heap-state-backed callback
  refs (`ClockRef`, `RedactorRef`, `IdGeneratorRef`, `LogSinkRef`,
  `SpanSinkRef`, `ByteWriterRef`), release `IError` via
  `errors.destroy_error(err)`, and make every owning type's `destroy()`
  idempotent. Never hold a `Logger`/`Tracer`/fanout mutex across user sink
  callbacks. Set `V_C_ERROR_BUG_REPORT_DISABLED=1`.
- **Evidence integrity:** never weaken checks or oracles, preserve negative
  cases and pinned seeds, never fabricate or replay proof, never edit trust
  roots or workflows without explicit owner approval, and never run
  `drift approve` on the owner's behalf.
- **Changelog & review:** update `CHANGELOG.md` under `## [Unreleased]` for
  code, build, and contract PRs (or apply `skip-changelog`). On green code PRs,
  consider [Countergreen](https://github.com/rad-ox/countergreen) before merge.
  Use [Assertide](https://github.com/rad-ox/assertide) to check scoped claims
  against their evidence.

## Verify

- Targeted: `make check-imports`, `make check-docs`, `make ext-probe`,
  `make fmt`, `make vet`, `make test`, `make lsan`, `make tsan`, `make lint`.
- Full: `make check` adds `drift-check`, `drift-gate` (requires owner approval of `.drift/`), and
  `bridge-provenance`.
