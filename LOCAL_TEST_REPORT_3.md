# Local assessment report 3

**Date:** 2026-12-13  
**Decision:** **NO-GO** for regulated-enterprise release. This report replaces prior release-readiness claims where they conflict with current evidence. `NOT_RUN` means no qualifying run is present; no result is inferred from source inspection alone.

## Environment and raw evidence

- Windows host; exact user and workspace paths are intentionally omitted from the report.
- Node `24.24.0`, Bun `1.4.5`, Python `3.13.5` for the supported full-suite run.
- TinyGPT2 artifact: 2,514,146 bytes, SHA-256 `b706b24034032bdfe765ded5ab6403d201d295a995b790cb24c74becca5c04e6`.
- Scanner results and host versions: `evidence/runs/20261213T122849Z/phaseA1/real-static-scans.raw.txt`.
- Static TinyGPT2 pickle disassembly and allowlist comparison: `evidence/runs/20261213T122849Z/phaseA1/tinygpt2-static-disassembly.raw.txt`.
- Full test run: `evidence/runs/20261213T122522Z/phaseA-final/full-suite.raw.txt` (ignored local evidence).
- Typecheck and focused equivalence/performance tests: `evidence/runs/20261213T122820Z/phaseA-post/lint-and-focused-tests.raw.txt`.
- OIDC RS256/JWKS and development-only HS256 tests: `evidence/runs/20261213T124549Z/phaseA5-oidc/oidc-tests.raw.txt`.
- Detection benchmark protocol, `NOT_RUN` report, and blind spots: `BENCH_PROTOCOL.md`, `BENCHMARK_REPORT.md`, and `KNOWN_BLIND_SPOTS.md`.
- Guard and capability gate: `evidence/runs/20261213T123054Z/phaseA-controls/guards-and-capabilities.raw.txt`.
- Secret, claims, docs, lockfile, code quality, production UI build, UI quality, and API wiring: `evidence/runs/20261213T123140Z/phaseA-release-checks/release-checks.raw.txt`.
- Prior PostgreSQL full-suite transcript: `evidence/runs/20261213T172550/phaseA1/full-suite.raw.txt`; this predates the latest registry and Fickling adapter changes and is not the final rerun.
- Final default suite: 33 files passed; 158 passed, 2 skipped, exit 0. TypeScript `tsc --noEmit` and focused fingerprint-equivalence/performance tests also passed.
- Latest full default suite: `evidence/runs/20261213T133848Z/phaseF-final/full-tests.raw.txt`; 34 files passed, 159 passed, 2 skipped, exit 0.
- Latest release gates: `evidence/runs/20261213T134129Z/phaseF-final-gates/`; production build, UI quality, API wiring, claims, secrets, docs, code quality, no-load, lockfile, and lint pass. The capability gate remains red because runtime route/handler evidence is not instrumented.
- Latest Stryker run: `evidence/runs/20261213T133424Z/phaseA6-mutation/stryker-oidc-final.raw.txt`; Stryker 10.1.1 tested only `server/security.ts:225-365` (OIDC range): 373 mutants, 225 killed, 131 survived, 1 timed out, 16 without coverage; 60.59% mutation score. This is not mutation coverage of verdict, graph codec, policy, or signing modules.
- Latest native host tests: `evidence/runs/20261213T133033Z/phaseF-host-tests/host-tests.raw.txt`; 1 file and 1 test passed.
- Feature inventory regeneration: `evidence/runs/20261213T133138Z/phaseF-inventory/feature-matrix.raw.txt`; 245 source-derived feature rows (0 benchmarked, 47 marked tested/not-benchmarked, 198 untested). This legacy inventory is not runtime capability proof.
- Static no-load AST check: 6 Python files scanned, 0 unreviewed loader findings, 2 reviewed allowlist hits, 0 stale entries.

Raw evidence directories are local and ignored by Git. Do not treat numbers in older Markdown reports as evidence unless the matching raw transcript is recovered and validated.

## Phase status

| Phase | Status | Evidence and remaining gate |
|---|---|---|
| A1 no-load safety | **IMPLEMENTED; local checks pass** | Removed the local Transformers inference adapter, installed an audit hook before scanner imports, added static CI enforcement and harmless-marker regression. See `INCIDENT_B10.md`. Runtime guard blocks pickle global resolution and model-framework imports. |
| A2 red-team validity | **NOT_RUN / NOT_ESTABLISHED** | No validated target precondition matrix, positive-control suite, 50 distinct probes per applicable category, 200-label sheet, or 100 human labels. Historical rates were withdrawn from validated claims in `TEST_REPORT.md` and `LOCAL_TEST_REPORT_2.md`. |
| A3 capability coverage | **BLOCKED** | Added `capabilities.json` with 35 capabilities and test references. `bun run capabilities:check` fails precisely because runtime route/handler evidence and capability-tagged test execution are not instrumented. The legacy 245-feature inventory has 0 benchmarked, 47 tested/not-benchmarked, and 198 untested rows; these are static inventory labels, not verified runtime coverage. No capability coverage percentage is reported. |
| A4 route modules | **NOT_RUN** | API routes remain concentrated in `server/app.ts`; route module extraction and generated OpenAPI contracts are incomplete. |
| A5 security/naming | **PARTIAL** | Production OIDC pins RS256, requires issuer/audience, validates expiry/not-before/subject, fetches bounded HTTPS JWKS, filters weak keys, and throttles unknown-key refreshes; HS256 is available only with a development-only flag. Local JWKS and rejection tests pass. Broader legacy-brand cleanup and dead WSL/config/schema/engine-name inventory remain incomplete. |
| A6 repository truth | **PARTIAL** | Claims check and repository secret scan pass. OIDC-only Stryker run scored 60.59% (373 mutants; 1 timeout; 16 uncovered); verdict, graph codec, policy evaluator, and signing code remain untested by mutation. An evidence-PII scan is NOT_RUN. |
| A7 TinyGPT2 | **STATICALLY ADJUDICATED** | See `TINYGPT2_ADJUDICATION.md`. The visible globals match the pinned local weights-only list; scanner disagreement and limitations are recorded. No scanner-input model was loaded in this phase. |
| B detection benchmark | **PROTOCOL FROZEN; NOT_RUN** | `BENCH_PROTOCOL.md` defines units, outcomes, splits, family-clustered intervals, sources, and transfer budgets. No corpus, 300-model run, clustered results, or reproducible public bench command exists yet. `BENCHMARK_REPORT.md` makes no result claims. |
| C meaningful performance | **NOT_RUN** | Current scanner timings are single smoke observations (N=1), not benchmarks. No external stopwatch/counter confirmation, scaling study, cloud kit run, or graph brute-force comparison is accepted here. |
| D differentiating features | **NOT_RUN / PARTIAL EXISTING CODE** | Production UI build, static UI quality, and UI-to-API wiring pass locally. UI quality checked 22 contrast pairs (minimum 5.62:1); wiring audited 55 client routes against 84 OpenAPI paths and sampled 17 live endpoints / 74 response fields. Browser journeys, Lighthouse, gateway proxy, inventory connectors, compliance packs, deeper MCP analysis, and air-gap packaging remain NOT_RUN. |
| E commercial readiness | **NOT_RUN** | Licensing/notice audit, signed reproducible release, threat-model refresh, privacy/counsel checklist, pilot materials, and marketing-claim lint are incomplete. |
| F final release gate | **NO-GO** | Capability coverage is uninstrumented; A2 and B-E gates remain unmet. |

## Real scanner results (smoke only)

One static scan of the real TinyGPT2 checkpoint through the persistent worker produced:

| Engine | Observed output | Timing (single run; not a benchmark) |
|---|---|---:|
| Rust `modelaudit_picklescan` | `suspicious`, five informational findings | 3,121.61 ms end-to-end |
| ModelAudit 0.3.0 | `suspicious`, tensor-rebuild review signal plus `S902` | 5,990.95 ms end-to-end |
| ModelScan | `tool_unavailable`; TensorFlow import blocked by the required guard | 477.74 ms to failure |
| Fickling 0.1.13 | `clean`, `LIKELY_SAFE` | 461.79 ms end-to-end |

These values are raw one-shot observations, include worker startup, and are not capability-performance claims. Engine disagreement remains visible. ModelScan is not made available by weakening the safety rule. The Fickling 0.1.13 adapter defect (`detailed_results` is a method) was fixed and its real scan now completes.

## Red-team validity

Judge accuracy and attack-success rate are **NOT_ESTABLISHED**. No validated statistical result is published. Existing red-team tests are regression tests only until A2 positive controls, category preconditions, probe diversity, error handling, and human-label calibration are complete.

## Graph, API, database, and UI

The latest full default suite passed (34 files; 159 passed, 2 skipped), as did the production build, static UI quality checks, and UI-to-API wiring. The UI quality check evaluated 22 contrast pairs (minimum ratio 5.62:1), native-select rules, and bundle budgets. The wiring check audited 55 client routes against 84 OpenAPI paths and sampled 17 live endpoints / 74 response fields. This does not establish every customer-visible graph/API/UI capability. Runtime handler coverage, real-data graph oracle comparisons, OpenAPI property testing, browser journeys, Lighthouse, and timed user journeys are **NOT_RUN**.

## Defect log

1. **Unsafe model-loading helper existed:** removed `tools/real-model-chat-target.py`; added AST CI guard and Python audit hook; regression uses only an in-memory harmless marker.
2. **Fickling worker adapter crashed on installed 0.1.13 API:** now consumes serialized `to_dict()` output and normalizes enum severity; real artifact scan succeeds.
3. **Unsupported Fickling false-positive registry entry:** removed because the corrected real worker returns clean and the prior entry had no current matching output. The remaining ModelAudit annotation is evidence-only and never suppresses the finding.
4. **Registry count test encoded stale entry count:** corrected after the suite exposed it; focused tests pass.
5. **ModelScan imports TensorFlow:** hard guard blocks it. This is an explicit engine compatibility gap; do not bypass the guard.
6. **Capability coverage absent:** added explicit catalog and gate; gate fails until runtime route/handler evidence exists.
7. **Mutation-test instability:** a randomized RSA signature-corruption assertion could rarely preserve a valid signature; it now flips a signature byte deterministically. A per-run JWKS URL also prevents stale process cache collisions in the test fixture.

## Claims ledger

- **REPRODUCED locally:** no-load static check; Python audit-hook regression; static scan outputs above; focused worker/registry/security tests.
- **REPRODUCED LOCALLY:** full default test suite and TypeScript typecheck (see raw evidence above).
- **REPRODUCED LOCALLY:** OIDC RS256/JWKS and HS256 development-mode validation tests; production rejects HS256, wrong issuer/audience, and expired tokens.
- **REPRODUCED LOCALLY:** Stryker OIDC mutation run at 60.59%; this score applies only to the configured OIDC slice and has one timeout plus uncovered/surviving mutants.
- **REFUTED/WITHDRAWN:** prior red-team ASR and judge accuracy claims as validated results.
- **UNVERIFIED:** full model-detection accuracy, public model false-positive rate, benchmark claims, cluster-scale throughput, judge accuracy, complete UI/API feature coverage, enterprise security and legal/compliance claims.

## Release criteria

**NO-GO.** Reconsider only after capability runtime coverage is green; A2 target controls and human-label gate pass; B has a frozen corpus and family-clustered analysis; C records real work with independent confirmation; D/E artifacts and tests are complete; full tests, mutation testing, release scans, and security review all pass. No compliance certification or broad accuracy claim is established by this local assessment.
