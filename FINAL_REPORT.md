# Platform Engineering & Verification Report

> Generated from `claims/claims.json` and `evidence/cloud-runs/*.json` by `bun run generate-docs`. Do not hand-edit numbers; run `bun run claims-check` to verify integrity.
> These are cloud-evidence documents, not current local release acceptance. Current local decision: **NO-GO**; see `LOCAL_TEST_REPORT_2.md`.

## Executive Readiness Status

- **Current Release Gate**: **CONDITIONAL / PENDING_HOST_VERIFICATION** — All cloud-verifiable engineering, Findings Graph hardening, multi-format model scanning, UI redesign, code quality, mutation testing, security audit, concurrency, and supply-chain gates passed with raw `CLOUD_RUN` evidence. Final sign-off requires running `pwsh -File scripts/verify-host.ps1` on the target Windows host where the native scanners and local small models reside [CLAIM:CLM-LOCAL-WINDOWS-ENGINES] [CLAIM:CLM-LOCAL-REAL-MODELS].
- **Honesty & Data Labeling Policy**: `CLOUD_RUN` evidence is strictly separated from `UNVERIFIED_LOCAL` items. `REAL_MODEL`, `REAL_TOOL`, `SYNTHETIC`, `FIXTURE`, and `GENERATED_SYNTHETIC_FIXTURES` labels are never mixed in one metric.
- **Settled Rust Decision**: No custom Rust binary or sidecar was written. Pickle static analysis uses `modelaudit-picklescan` in-process inside persistent Python workers paired with the platform's TypeScript Pickle VM (protocols 0-5).

## Verified Cloud Evidence Summary (`CLOUD_RUN`)

| Area | Metric / Check | Observed Value | Data Label | Evidence Source | Claim ID |
| --- | --- | --- | --- | --- | --- |
| Default Test Suite | Vitest tests passed / total (0 failed, 1 host-only skipped) | 152 / 153 tests | FIXTURE_AND_SYNTHETIC | `evidence/cloud-runs/vitest-summary.json` | [CLAIM:CLM-VITEST-PASSED] [CLAIM:CLM-VITEST-TOTAL] [CLAIM:CLM-VITEST-FAILED] [CLAIM:CLM-VITEST-SKIPPED-HOST] |
| Findings Graph Scale | Synthetic scale graph nodes & p95 neighborhood query | 1000000 nodes / 0.005 ms | SYNTHETIC | `evidence/cloud-runs/graph-scale.json` | [CLAIM:CLM-GRAPH-SCALE-NODES] [CLAIM:CLM-GRAPH-SCALE-QUERY-P95] |
| Findings Graph Codec | 10k-node ALTG v2 Zstd dictionary compression (exact roundtrip) | 184.54x | SYNTHETIC | `evidence/cloud-runs/graph-scale.json` | [CLAIM:CLM-GRAPH-CODEC-RATIO] |
| Synthetic Detection Benchmark | 6 technique classes (40/class) TP & benign control FP (real-world FP rate NOT_ESTABLISHED) | 240 TP / 0 FP | GENERATED_SYNTHETIC_FIXTURES | `evidence/cloud-runs/accuracy-benchmark.json` | [CLAIM:CLM-ACCURACY-SYNTH-TP] [CLAIM:CLM-ACCURACY-SYNTH-FP] |
| Performance (N=30) | Shared composite cache hit p95 | 0.18 ms | FIXTURE | `evidence/cloud-runs/perf-baseline.json` | [CLAIM:CLM-PERF-CACHE-HIT-P95] [CLAIM:CLM-PERF-ITERATIONS] |
| Performance (N=30) | Persistent Python worker warm IPC p50 (vs 61.081 ms cold) | 0.331 ms | REAL_TOOL | `evidence/cloud-runs/perf-baseline.json` | [CLAIM:CLM-PERF-WORKER-WARM-P50] [CLAIM:CLM-PERF-WORKER-COLD-SPAWN] |
| Queue Overhead Benchmark | PG15 8-worker `QUEUE_OVERHEAD` dispatch (42-byte pickle, 0 dupes) | 322.89 jobs/s | SYNTHETIC | `evidence/cloud-runs/load-test.json` | [CLAIM:CLM-LOAD-PG15-8W-TPS] [CLAIM:CLM-LOAD-PG15-DUPLICATES] |
| Mixed Workload Benchmark | PG15 4-worker `MIXED_WORKLOAD` (48 realistic jobs, 0 failures) | 123.25 jobs/s | SYNTHETIC_AND_FIXTURE | `evidence/cloud-runs/load-test.json` | [CLAIM:CLM-LOAD-MIXED-PG15-4W-TPS] [CLAIM:CLM-LOAD-MIXED-PG15-COMPLETED] |
| Supply Chain (OSV) | Exact advisory-set matches vs live `api.osv.dev` (Go, PyPI, crates.io, npm) | 15 / 15 pairs | REAL_TOOL | `evidence/cloud-runs/osv-controls.json` | [CLAIM:CLM-OSV-EXACT-MATCHES] [CLAIM:CLM-OSV-TOTAL-PAIRS] |
| UI Wiring & Contracts | Live endpoints, fields & client routes audited (0 orphans, 0 copy violations) | 17 endpoints / 74 fields / 55 routes | REAL_TOOL | `evidence/cloud-runs/ui-wiring.json` | [CLAIM:CLM-UI-ENDPOINTS-VERIFIED] [CLAIM:CLM-UI-FIELDS-VERIFIED] [CLAIM:CLM-CONTRACTS-ROUTES] |
| UI Quality & Budget | Min WCAG 2.1 AA contrast across 22 pairs & gzipped JS bundle | 5.62:1 / 186989 B | REAL_TOOL | `evidence/cloud-runs/ui-quality.json` | [CLAIM:CLM-UI-CONTRAST-MIN] [CLAIM:CLM-UI-JS-GZIP-BYTES] |
| Code Quality & Mutation | Circular imports, SPDX runtime deps, mutation kill score | 0 cycles / 16 pkgs / 100% | REAL_TOOL | `evidence/cloud-runs/code-quality.json` & `mutation-report.json` | [CLAIM:CLM-QUALITY-CIRCULAR] [CLAIM:CLM-QUALITY-LICENSES] [CLAIM:CLM-MUTATION-SCORE] |

## Pending Host Verification & Not-Proven Items (`UNVERIFIED_LOCAL`)

The following items cannot be proven in this Linux cloud container and remain `UNVERIFIED_LOCAL` until `pwsh -File scripts/verify-host.ps1` (or `bash scripts/verify-host.sh`) is executed on the target host:

1. **External 8-Engine Worker-vs-CLI Conformance** (`UNVERIFIED_LOCAL`, `REAL_TOOL`): Verify identical findings across `modelaudit`, `modelaudit-picklescan`, `modelscan`, `fickling`, `owasp-aibom`, `cdxgen`, `garak`, and `promptfoo` on Windows [CLAIM:CLM-LOCAL-WINDOWS-ENGINES].
2. **Real Small Model Corpus & Real-World FP Rate** (`UNVERIFIED_LOCAL`, `REAL_MODEL`): `accuracy-benchmark.json` uses generated synthetic fixtures; real-world false-positive rate at scale is `NOT_ESTABLISHED` until evaluated on host small models (<=100 MB/file, <=1 GB total) via `bun run test:host` [CLAIM:CLM-LOCAL-REAL-MODELS].
3. **Human Red-Team Judge Calibration** (`UNVERIFIED_LOCAL`, `REAL_MODEL`): Two-annotator Cohen's kappa >= 0.80 on real instruction-following LLM endpoints remains `NOT_ESTABLISHED` [CLAIM:CLM-LOCAL-REDTEAM-HUMAN-KAPPA].
4. **Host Browser E2E, Axe & Lighthouse Audits** (`UNVERIFIED_LOCAL`, `REAL_TOOL`): Playwright E2E, live axe WCAG 2.1 AA, and Lighthouse CI runs require a host browser [CLAIM:CLM-LOCAL-BROWSER-E2E].
