# Release checklist — `radoxv/observe`

1. Pin V source revision (`.v-version`, `tools/v-commit`), `radoxv/base`
   dependency (`v0.2.2`), `vlint.toml` (schema v2), and DRIFT revision
   (`tools/drift/revision`, `tools/drift/cli-version`). Run full local pre-flight
   (`V_C_ERROR_BUG_REPORT_DISABLED=1 make check`) and cross-check
   `v -os windows -check`.
2. Obtain explicit owner review and approval on `.drift/config.toml` and all 5
   contracts in `.drift/contracts/observe-*.toml` (`drift approve` executed
   strictly by the owner). Verify `make drift-gate` and
   `bash tools/drift/run-drift.sh release` pass with fresh observations and
   killed contract mutants.
3. Verify green GitHub Actions CI (`ci / ci-gate`) on both Linux and Windows,
   then harden repository settings and branch/tag rulesets with
   `tools/harden-github-repo.sh --repo radoxv/observe --ci-check "ci / ci-gate" --topics "vlang,library,gc-none,observability,logging,metrics,tracing,telemetry" --discussions`.
4. Build reproducible source archive and inner/outer `SHA256SUMS` manifests via
   `make package` (verifying `sha256sum --strict -c .build/dist/SHA256SUMS`).
5. Review API compatibility, changelog (`CHANGELOG.md`), and evidence receipts
   on HEAD (Assertide-style evidence check over CI, DRIFT, and Countergreen
   results) before creating the annotated release tag and GitHub Release.
   Never claim certification or guarantees beyond observed test evidence.
