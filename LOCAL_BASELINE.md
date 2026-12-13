# Local Phase 0 Baseline

**Historical baseline; superseded.** This file records the initial Phase 0 observation only. Current status is in [LOCAL_TEST_REPORT_2.md](LOCAL_TEST_REPORT_2.md). Cloud-run claims remain separate from host-verified results.

## Repository and host

- Pulled `origin/main` by fast-forward from `a12084a` to `1f9eb5322f14466d05d642879203aa50309851decd80195536c0eef7cacc29ab`.
- Working tree was clean after safely stashing seven previously ignored local `bin/` wrappers. They remain preserved in `stash@{0}` and were not deleted or published.
- Windows 11 Home Single Language, build 26300; AMD Ryzen 5 4600H; 12 logical processors; 16,537,432,064 bytes RAM.
- PATH Node/npm were v22.14.0 / 11.18.0. The repository-pinned Node executable is v24.24.0. The default test and hygiene commands were launched using PATH `npm.cmd`, so they must be repeated with the pinned runtime before treating their results as final.
- Python on PATH is 3.13.5. C: free space at baseline was 78,393,749,504 bytes and after the checks 78,312,955,904 bytes.
- Machine/version details and the command transcript are in `evidence/runs/20261213T141725/host-metadata.txt` and `evidence/runs/20261213T141725/phase0-baseline.raw.txt`.

## Phase 0 results

| Check | Result | Evidence / details |
| --- | --- | --- |
| Doctor | **FAIL, 7/8 engines** | Native, ModelScan 0.8.8, Fickling 0.1.13, ModelAudit 0.3.0, cdxgen 13.9.0, OWASP AIBOM 1.0.2, and Garak 0.18.0 passed. Promptfoo's version probe returned a separator line, which failed version parsing. Full probe output is in the raw transcript. |
| Default tests | **FAIL** | 27 files passed, 4 failed; 138 tests passed, 1 failed (139 total). Three suites fail to import `pg` because `node_modules/pg` is absent. The persistent Python worker test exits 9009 on Windows. Raw stack traces are in the transcript. |
| Claims check | **PASS as a registry/evidence consistency check only** | 50 claims; 46 marked CLOUD_RUN verified and 4 UNVERIFIED_LOCAL; 6 managed docs and 128 references checked. This does not reproduce the cloud measurements on this host. See `claims-ledger-baseline.csv`. |
| Host verification kit | **BLOCKED at first step** | `scripts/verify-host.ps1` stops at `check:lockfile`: it detects both `bun.lock` and `package-lock.json`. It therefore did not execute later kit steps. Transcript is `evidence/host-runs/20261213-142005/01-lockfile-and-secrets.log`. |

The lockfile checker failure and missing `pg` package need diagnosis against the checked-in lock and install state. The worker error is consistent with the Windows Python executable resolution path and needs a Windows-native regression fix. These are baseline findings; no code was changed during Phase 0.

## Numeric claims inventory

All numeric-bearing lines in README and the current assessment/performance/architecture/scale reports were captured at `evidence/runs/20261213T141725/numeric-claim-source-lines.txt` (142 matching lines). The full 50-entry claim registry, including each expected value, label, environment, and evidence reference, was exported to `evidence/runs/20261213T141725/claims-ledger-baseline.csv`.

The documentation currently contains cloud-labeled claims including 152/153 tests, 1,000,000 synthetic graph nodes, 0.005 ms graph query p95, 184.54x synthetic codec ratio, 240/0 generated synthetic TP/FP, 30-iteration performance results, 123.25 mixed jobs/s, 15/15 OSV pairs, 17 endpoints, 74 fields, 55 routes, 5.62:1 minimum contrast, and 186,989-byte gzipped JavaScript. Those are **CLOUD_RUN claims, not reproduced locally in Phase 0**. Individual claims and their evidence pointers are in the registry export; local reproduction status remains pending.

## Model and bandwidth boundary

No model was downloaded or loaded during Phase 0. The prompt prohibits full large-model downloads and caps REAL large-model range inspection at 50 MB per model / 500 MB total through an independently counted proxy. A 3–4 GB model can therefore be assessed by bounded range reads only unless the user changes that budget. Small-model local runs remain capped at 100 MB per file and 1 GB total.

## Gate

Phase 0 initial run is not green; its findings were subsequently addressed and re-run. See the current status below.

## Phase 0 re-run and later phase status (2026-12-13)

The baseline above is retained as the initial observation. Current detailed status and raw evidence are in [LOCAL_TEST_REPORT_2.md](LOCAL_TEST_REPORT_2.md).

- Latest main was pulled to commit `1f9eb5322f14466d05d642879203aa50309851decd80195536c0eef7cacc29ab`; the tree now contains local uncommitted remediation changes.
- Doctor: 8/8 available with real versions and probe latencies after selecting pinned Node 24.24.0 for Node-based tool probes.
- Final local suite: 32 files, 158 passed, 0 skipped with PostgreSQL 15.20 available. See `evidence/runs/20261213T0019/full-suite-release.raw.txt`.
- Real small model differential and a real Hugging Face header scan completed within the stated limits. Accuracy fixtures are SYNTHETIC. The real-world benign false-positive rate is not established.
- PostgreSQL migration/queue suite, queue ramps, and worker lease/transient database failure drills ran. API-process crash and full database outage parity remain NOT_RUN.
- Phase 1A local environment cleanup is PARTIAL: Ubuntu unregister is complete and backed up, but automatic approval review blocked deletion of the exact project-local `.tools` and `.venvs` targets before PowerShell executed. No bypass was attempted.
- UI screen matrix, axe, and API wiring checks passed. Lighthouse and five timed end-to-end user journeys remain NOT_RUN.
- Cloud claim labels are not host evidence. See `LOCAL_TEST_REPORT_2.md`, `DEFECT_LOG.md`, and `INTEGRITY_AUDIT.md` for current status and unresolved work.
