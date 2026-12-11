# DRIFT Tooling & V Bridge — `radoxv/observe`

This directory holds pinned DRIFT metadata, the vendored MIT `drift_v` V
bridge (`bridges/drift_v/`, integrity-checked by `PROVENANCE.sha256`), the
bridge test drivers (`tests/observe_*_drift_test.v`), and the local/PR runner
scripts (`run-drift.sh`, `run-pr-tests.sh`).

- All five contracts live in `.drift/contracts/observe-*.toml` using the typed
  domain profile `.drift/profiles/observe-api@1.toml`.
- Drivers import qualified production modules (`observe`, `observe.logs`,
  `observe.meters`, `observe.traces`, `observe.sinks`), execute real production
  calls on fresh local instances, and emit actual observations and contract
  mutant outcomes.
- Never self-approve contracts or synthesize evidence; only the repository
  owner runs `drift approve`.

