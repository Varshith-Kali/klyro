# Platform Engineering & Verification Report

> Generated from `claims/claims.json` and `evidence/cloud-runs/*.json` by `npm run generate-docs`. Do not hand-edit numbers; run `npm run claims-check` to verify integrity.

## Executive Readiness Status

- **Current Release Gate**: **CONDITIONAL / PENDING_HOST_VERIFICATION** — All cloud-verifiable architecture, performance, concurrency, security, supply-chain, and UI wiring workstreams are implemented and backed by raw `CLOUD_RUN` transcripts. Final production sign-off requires running the host verification kit (`scripts/verify-host.ps1`) on the target Windows host where the eight external scanners and local real small models reside [CLAIM:CLM-LOCAL-WINDOWS-ENGINES] [CLAIM:CLM-LOCAL-REAL-MODELS].
- **Honesty & Data Labeling Policy**: `CLOUD_RUN` evidence is strictly separated from `UNVERIFIED_LOCAL` items. Synthetic, fixture, real-tool, and real-model datasets are never mixed in a single metric.
- **Settled Rust Decision**: No custom Rust binary or sidecar was created. Pickle static analysis uses `modelaudit-picklescan` inside persistent Python workers (when installed on the host) paired with the platform's full-stack TypeScript Pickle VM (protocols 0-5) for differential verification and zero-dependency fallback.

## Verified Cloud Evidence Summary (`CLOUD_RUN`)

| Area | Metric / Check | Observed Value | Data Label | Evidence Source | Claim ID |
| --- | --- | --- | --- | --- | --- |
| Automated Test Suite | Vitest test cases executed | 128 tests | FIXTURE_AND_SYNTHETIC | `evidence/cloud-runs/vitest-summary.json` | [CLAIM:CLM-VITEST-TOTAL] |
| Automated Test Suite | Vitest test cases passed | 127 tests | FIXTURE_AND_SYNTHETIC | `evidence/cloud-runs/vitest-summary.json` | [CLAIM:CLM-VITEST-PASSED] |
| Local-Only Test Gap | Cloud test failure due to gitignored local weights (`range_scan.test.ts`) | 1 test | REAL_MODEL | `evidence/cloud-runs/vitest-summary.json` | [CLAIM:CLM-VITEST-FAILED-LOCAL-ONLY] |
| Performance (N=30) | Shared composite cache hit p95 | 0.18 ms | FIXTURE | `evidence/cloud-runs/perf-baseline.json` | [CLAIM:CLM-PERF-CACHE-HIT-P95] [CLAIM:CLM-PERF-ITERATIONS] |
| Performance (N=30) | Persistent Python worker warm IPC ping p50 (vs 61.081 ms cold spawn) | 0.331 ms | REAL_TOOL | `evidence/cloud-runs/perf-baseline.json` | [CLAIM:CLM-PERF-WORKER-WARM-P50] [CLAIM:CLM-PERF-WORKER-COLD-SPAWN] |
| Scale & Durability | Load ramp (1/2/4/8 workers x 200 jobs) + 4 failure drills | true | SYNTHETIC_AND_FIXTURE | `evidence/cloud-runs/load-test.json` | [CLAIM:CLM-LOAD-ALL-PASSED] |
| Scale & Durability | PostgreSQL 15 8-worker throughput (0 duplicates) | 847.47 jobs/s | SYNTHETIC_AND_FIXTURE | `evidence/cloud-runs/load-test.json` | [CLAIM:CLM-LOAD-PG15-8W-TPS] [CLAIM:CLM-LOAD-PG15-DUPLICATES] |
| Scale & Durability | SQLite 8-worker throughput | 1019.46 jobs/s | SYNTHETIC_AND_FIXTURE | `evidence/cloud-runs/load-test.json` | [CLAIM:CLM-LOAD-SQLITE-8W-TPS] |
| Supply Chain (OSV) | Exact advisory-set matches vs live `api.osv.dev` (Go, PyPI, crates.io, npm) | 15 / 15 pairs | REAL_TOOL | `evidence/cloud-runs/osv-controls.json` | [CLAIM:CLM-OSV-EXACT-MATCHES] [CLAIM:CLM-OSV-TOTAL-PAIRS] |
| Supply Chain (OSV) | Offline warm cache hits on second batch query | 15 / 15 pairs | REAL_TOOL | `evidence/cloud-runs/osv-controls.json` | [CLAIM:CLM-OSV-WARM-CACHE-HITS] |
| API & UI Wiring | Live endpoints and response fields verified (0 copy violations) | 5 endpoints / 41 fields | REAL_TOOL | `evidence/cloud-runs/hygiene-checks.json` | [CLAIM:CLM-UI-ENDPOINTS-VERIFIED] [CLAIM:CLM-UI-FIELDS-VERIFIED] |
| API Contracts | Client routes matching OpenAPI paths | 53 routes | FIXTURE | `evidence/cloud-runs/hygiene-checks.json` | [CLAIM:CLM-CONTRACTS-ROUTES] |

## Pending Host Verification Items (`UNVERIFIED_LOCAL`)

The following items cannot be observed in this Linux cloud container because the eight native Windows scanner toolchains, real small model files, live target LLMs, and host Chromium browser are local to the user's machine. Execute `pwsh -File scripts/verify-host.ps1` (or `bash scripts/verify-host.sh`) on the host to generate local evidence:

1. **External 8-Engine Worker-vs-CLI Conformance** (`UNVERIFIED_LOCAL`, `REAL_TOOL`): Verify identical findings, severities, and codes across `modelaudit`, `modelaudit-picklescan`, `modelscan`, `fickling`, `owasp-aibom`, `cdxgen`, `garak`, and `promptfoo` [CLAIM:CLM-LOCAL-WINDOWS-ENGINES].
2. **Real Small Model Corpus & Range Scan** (`UNVERIFIED_LOCAL`, `REAL_MODEL`): Verify real small models (<=100 MB per file, <=1 GB total) and local `data/real-models/tiny-random-bert/model.safetensors` in `src/tests/range_scan.test.ts` [CLAIM:CLM-LOCAL-REAL-MODELS].
3. **Human Red-Team Judge Calibration** (`UNVERIFIED_LOCAL`, `REAL_MODEL`): Collect two-annotator labels on real instruction-following LLM endpoints to establish Cohen's kappa >= 0.80 (currently reported honestly as `NOT_ESTABLISHED`) [CLAIM:CLM-LOCAL-REDTEAM-HUMAN-KAPPA].
4. **Browser E2E, Accessibility & Lighthouse Audits** (`UNVERIFIED_LOCAL`, `REAL_TOOL`): Run Playwright end-to-end flows, axe WCAG 2.1 AA checks, and Lighthouse budgets using `lighthouserc.json` [CLAIM:CLM-LOCAL-BROWSER-E2E].
