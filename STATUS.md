# Validation status

Updated 2026-12-14. This is the current status source; private raw transcripts remain under ignored `evidence/runs/`.

## Routine validation

Use `bun run test:core` for normal development. It builds the UI, starts an isolated authenticated API with temporary SQLite/PostgreSQL, runs seven category suites, and tears down. Latest run: **40/40 passed**, 32.12 seconds of test execution (setup/build additional), Node 24.24.0 and PostgreSQL 15.20. Transcript: `evidence/runs/20261214T170410Z/test-instance/instance.raw.txt`.

Run only the affected category after a fix. Use the full suite for release changes to shared contracts, persistence, authentication, or scanner verdicts. Bulk corpus, load, mutation, repeated full-suite, and large statistical studies are optional explicit benchmarks, not the everyday development loop. Representative checks establish functionality; small samples do not establish general accuracy or paid-tool superiority.

## Current evidence

| Category | Verified behavior | Remaining limitation |
|---|---|---|
| Model scanning | 46 completed real pinned Hub repositories, 46 exact repository inventory matches; 243,083,106 accounted bytes for completed requests | Bulk run stopped at user's revised scope. Interrupted request bytes unknown. 50 explicit skip entries; range scans are partial; no independently measured paid-tool accuracy |
| Tool integration | Native doctor reports 8/8 engine versions under Node 24; optional ModelAudit H5 dependency installed with hashed lock | Availability is not format-level conformance; Fickling PyTorch ZIP handling needs review |
| Evidence | SQLite/PostgreSQL paths and signed chain checks pass; actual migration preserved 12 historical scans/signatures and 114 relations | Runtime capability registry instrumentation remains NOT_INSTRUMENTED |
| Duplicate findings | Fixed persistence failure on repeated fingerprints; preserve all tool/evidence observations and strongest severity; focused regression 4/4 | Fresh affected real-model regression remains pending |
| AI SBOM | Core OSV/security integration tests pass; previous real local assessment emitted 8 components | Full generator equivalence and completeness across ecosystems NOT_ESTABLISHED |
| Red teaming | Core governance/security suites pass; previous local real-model assessment persisted 5 probes (4 defended, 1 bypassed) | Those five probes are insufficient to establish ASR; independent human judge calibration and paid comparisons NOT_ESTABLISHED |
| UI | 40 rendered states: 0 axe violations, overflow cases, or page errors; built UI and API wiring checks passed | Representative browser audit is not a proof of every possible UI state |
| Performance | Fresh TinyGPT2 and T5-small regressions passed with signed evidence. Stable external route p95: findings 3.72 ms (4 rows), coverage 11.16 ms (69 rows), diff 2.40 ms (empty result), relationships 2.15 ms (1 row), 30 samples per route | No competitor timing benchmark; cached, range-only and full-file timings must be reported separately |

## Product fixes and cleanup

- Range-only model results preserve actual inspected bytes, file identity and coverage. Summary JSON is never passed off as original model content.
- Duplicate finding fingerprints merge observations in normalized evidence rather than aborting a file scan; signed source records retain originals.
- UI table keyboard access and dark-theme contrast corrected; audit fails on actual violations.
- Local server binds loopback by default; doctor selects the supported repository Node runtime.
- Hash-locked scanner environment includes `modelaudit[h5]==0.3.0` and h5py 3.16.0.
- Sixteen obsolete root plans/reports consolidated here; originals retained privately in `evidence/runs/20261214-doc-consolidation/`. Generated documentation no longer recreates retired reports.

## Release decision

**INCOMPLETE.** Core representative checks pass; open capability, format conformance, SBOM completeness, real red-team accuracy and competitor measurements prevent a claim of zero gaps or enterprise parity. No new main-branch push is part of this work. Continue focused fixes and bounded verification; avoid restarting bulk testing by default.

Latest real-model and external timing transcript: `evidence/runs/20261214T170506Z/test-instance/instance.raw.txt`. TinyGPT2: exact 9-file inventory; 8 selected files inspected, zero selected skips. T5-small: 20-file inventory with explicit partial range coverage. Timings are authenticated loopback round trips on a small stable dataset, not scale or competitor claims. Temporary data and credentials removed on successful teardown.
