# Validation Status

Updated: 2026-12-14 (Asia/Kolkata). This status records only work run in this validation cycle. The raw transcripts are private and ignored by Git under `evidence/runs/`; the paths below are relative to the repository.

## Sprint gates

| Item | Status | Result / blocker | Evidence |
|---|---|---|---|
| S0.1 Commit current sprint work on current branch; do not push to main | DONE_WITH_EVIDENCE | Checkpointed in small local commits on `codex/trust-and-capability-foundation`; no push. | Git history and `git status` |
| S0.2 Fresh unattended instance, normal admin claim, isolated data, teardown, no fixed running-server targets | DONE_WITH_EVIDENCE | Random loopback port and temporary SQLite/scan data; generated `.env.test` was Git-ignored and removed; 55 scripts checked for fixed `:3000` target; API and UI build passed. | `evidence/runs/20261213T185955Z/test-instance/instance.raw.txt` |
| S0.3 Authenticated integrated assessment using real local model | DONE_WITH_EVIDENCE | Pinned public tiny model statically scanned; local Ollama `qwen2.5:1.5b` (986,061,892 bytes) used for 5 capped probes. 8 files scanned, 1 skipped, 5 findings; 8 AIBOM components; Ed25519 verification valid; 5 persisted probe transcripts (4 defended, 1 bypassed). This is a five-probe diagnostic, not an ASR benchmark. | `evidence/runs/20261213T185835Z/test-instance/integrated-assessment-summary.json`; raw transcript/response in same ignored directory |
| S0.4 Explain and execute PostgreSQL-gated tests | DONE_WITH_EVIDENCE | The two conditional tests are in `src/tests/postgres_and_sqlite_queue.test.ts` and `src/tests/redteam_osv_and_security.test.ts`. Harness starts a disposable portable PostgreSQL 15.20 cluster. Full run: 34 files, 164 tests passed, 0 skipped; cluster stopped and temp data removed. | `evidence/runs/20261213T185955Z/test-instance/instance.raw.txt`; PostgreSQL server log in same ignored directory |
| S0 UI audit on fresh authenticated UI | DONE_WITH_EVIDENCE | Chromium 160; 40 combinations (10 screens × 2 themes × 2 viewport sizes), 0 page errors, 0 horizontal overflow cases, 0 axe WCAG violations. | `evidence/runs/20261213T190437Z/test-instance/ui-audit.json` and screenshots in same ignored directory |
| S1.1 Inventory graph paths, write plan, tag baseline | DONE_WITH_EVIDENCE | Inventory and proposed demotion plan are complete. Baseline tag `pre-graph-removal` points at the Sprint 0 checkpoint. No graph code or data was removed. | `DEMOTION_PLAN.md`; local tag |
| S1.2 Relational evidence-store design | NOT_RUN | Awaiting review/approval of `DEMOTION_PLAN.md`. | — |
| S1.3 Required SQL queries | NOT_RUN | Awaiting Sprint 1 approval. | — |
| S1.4 Graph removal and replacements | BLOCKED | The attached plan explicitly requires approval before deleting graph code, routes, claims, or UI. No destructive work has started. | `DEMOTION_PLAN.md` |
| S1.5 Store invariants, migrations, parity, benchmarks | NOT_RUN | Awaiting Sprint 1 approval and implementation. | — |
| S1.6 User data migrate/discard choice, API/docs/capability updates | BLOCKED | Development-data disposition is unresolved; no existing data has been migrated or discarded. | `DEMOTION_PLAN.md` |
| S2.1 Model corpus manifest and frozen sample | NOT_RUN | Sprint 2 has not started. | — |
| S2.2 Real repositories, stages A/B/C (50/150/500) | NOT_RUN | No cohort results or performance claims recorded. | — |
| S2.3 Independent Hub file accounting | NOT_RUN | No cohort-level accounting performed. | — |
| S2.4 Competitor comparison and adjudication | NOT_RUN | No competitor comparisons performed. | — |
| S2.5 Harmless-marker positive families | NOT_RUN | No staged family corpus run. | — |
| S2.6 Prevalence-ranked coverage-gap decisions | NOT_RUN | Depends on Sprint 2 cohort evidence. | — |
| S2.7 Optional pickle-member disassembly | NOT_RUN | Requires explicit approval at a later stop; not attempted. | — |
| S3.1–S3.5 AIBOM/SBOM staged competitor and standards validation | NOT_RUN | No Sprint 3 corpus, competitor, ground-truth, or database-scale run. | — |
| S4.1–S4.6 Red-team targets, datasets, comparisons, governance, judge calibration | NOT_RUN | The 5 local probes in S0 are only harness proof and do not satisfy Sprint 4. No external targets, Crucible account, vulnerable apps, or public attack datasets were used. | S0 evidence above |
| S5.1–S5.4 Performance, consistency, claims, final validation report | NOT_RUN | No release decision for the full validation. | — |

## Defects found and fixed

| Defect | Fix | Verification |
|---|---|---|
| The red-team timeout was fixed at 4 seconds, which blocked the first cold local-model preflight. | Added request-level `redteam_timeout_ms`, bounded to 4–15 seconds; local integrated assessment uses 15 seconds. | A later fresh-instance run passed preflight and completed the 5-probe capped run. See `evidence/runs/20261213T185216Z/test-instance/integrated-assessment-summary.json` for the initial blocked attempt and `evidence/runs/20261213T185835Z/test-instance/integrated-assessment-summary.json` for the completed run. |
| Reaching a request budget cap returned before persisting attempts already collected in that phase, causing the UI/report to show zero probes after five requests had been sent. | The engine now breaks the loop and saves the collected transcript batch; regression test asserts the capped attempt is retained. | Full suite: `evidence/runs/20261213T185955Z/test-instance/instance.raw.txt`; real 5-probe record: `evidence/runs/20261213T185835Z/test-instance/integrated-assessment.raw.json`. |
| UI audit waited on a heading absent from the actual overview and did not authenticate. | It now waits on the rendered posture section and signs in through the normal visible login using temporary harness credentials. | `evidence/runs/20261213T190437Z/test-instance/instance.raw.txt` and `ui-audit.json`. |

## Release posture

Sprint 0 is complete with evidence. The overall validation remains **NO-GO / INCOMPLETE** because Sprints 1–5 have not passed their gates. The next required action is review of `DEMOTION_PLAN.md`; graph removal is approval-gated by the attached instructions.
