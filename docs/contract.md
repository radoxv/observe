# Behaviour Contracts (DRIFT) — `radoxv/observe`

DRIFT schema 0.3 is the sole authoritative behaviour contract layer for
`radoxv/observe`. Configuration lives in `.drift/config.toml`, the typed domain
profile in `.drift/profiles/observe-api@1.toml`, and 5 per-module contracts in
`.drift/contracts/observe-*.toml`. README and `docs/` explain and specify
design intent; approved DRIFT contracts define verified behaviour.

## Contract Inventory

| Contract ID | Surface | `bind.code` scope | Cases |
|---|---|---|---|
| `observe-core` | `observe` | `observe.v`, `observe_test.v`, `observe_laws_test.v` | 12 |
| `observe-logs` | `observe.logs` | `logs/**` | 11 |
| `observe-meters` | `observe.meters` | `meters/**` | 22 |
| `observe-traces` | `observe.traces` | `traces/**` | 11 |
| `observe-sinks` | `observe.sinks` | `sinks/**` | 11 |

Code ownership globs are strictly disjoint across all 5 contracts: `observe-core`
binds the explicit root source and test files, while each submodule contract
binds its dedicated directory tree.

## Assurance Rules

- **No self-approval:** `.drift/config.toml` and
  `.drift/contracts/observe-*.toml` are drafted without `[approval]` blocks;
  only the repository owner runs `drift approve`.
- **Real SUT execution:** Every driver in
  `tools/drift/tests/observe_*_drift_test.v` imports qualified production
  modules (`import observe`, `import observe.logs`, `import observe.meters`,
  `import observe.traces`, `import observe.sinks`), executes real production
  operations against fresh local instances, and records actual observed values,
  numeric error codes, and `base.errors.Code` category names.
- **Scoped claims:** `verified` proves observed expectations against the
  configured profile and driver; `killed` proves contract-mutant sensitivity,
  not full implementation mutation coverage.
- **No DRIFT in production:** `drift_v` is strictly forbidden from production
  modules by `python3 tools/check_imports.py`.

## Case Definitions

Individual case scenarios, inputs, and expected observations live exclusively in
`.drift/contracts/*.toml` and are verified via `make drift-check` and
`make drift-gate`. They are intentionally not duplicated in Markdown to avoid drift.
