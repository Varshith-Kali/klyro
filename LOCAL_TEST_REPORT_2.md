# Local Verification Report 2

**Release decision: NO-GO.** The native installation and some local regression checks passed at the time, but the all-feature benchmark gate was red and substantial phase evidence was missing. The historical red-team campaign is now withdrawn as a validated result because it used repeated probes against one target and included errors; no attack-success rate is established.

## Environment and repository state

- Windows 11 build 26300, AMD Ryzen 5 4600H (12 logical CPUs), 16,537,432,064 bytes RAM; Node v24.24.0, Bun 1.4.5, Python 3.13.5, PostgreSQL 15.20 on loopback port 55432.
- Feature branch: `codex/full-local-verification`. No public push was made. Root JavaScript package management is Bun with one root lockfile (`bun.lock`); the isolated cdxgen/Promptfoo environment retains its own npm lock as required for those tools.
- The portable PostgreSQL archive was 376,090,444 bytes and matched the publisher's SHA-256. PostgreSQL data remains under `.tools/postgres-15.20-data`; Docker Desktop was left untouched.
- Ollama already had `qwen2.5:1.5b` (1,169,371,954 bytes on the local runner) with digest `65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b`; no model pull occurred for this campaign.
- Main run directory: `evidence/runs/20261213T0019/`. Raw transcripts are retained locally and excluded from repository commits.

## Phase status

| Phase | Status | Verified result and remaining gap |
| --- | --- | --- |
| 0 — hygiene and unblock | PARTIAL | Ubuntu WSL distro was exported and unregistered. Exact project-local `.tools`/`.venvs` leftovers were not deleted after the deletion command was blocked by automatic approval review; `scripts/manual-cleanup.ps1` is dry-run by default and lists the exact targets. PostgreSQL and Ollama are available. Root package scripts, docs, launchers, CI and host verification now use Bun consistently; doctor launches tools under pinned Node. Changes are committed on `codex/full-local-verification`; no push was made. |
| 1 — inventory and coverage | INVENTORY COMPLETE; COVERAGE FAIL | Runtime OpenAPI plus source inventory found **241 features**: 45 with linked test references but no benchmark, 196 untested, 0 benchmarked. The strict feature check fails and reports each gap; the CI gate is wired to this strict check. The links are source-reference discovery, not proof of behavior. |
| 2 — unproven modules | PARTIAL | Real small-file scanning, real cdxgen/AIBOM runs, signed-gateway Promptfoo/Garak smokes, 100-run local red-team campaign, PostgreSQL tests/load/failure drills and UI wiring are evidenced. Scope-escape matrix, judge labeling, lossless graph reconstruction, broad SBOM/OSV ground truth, Lighthouse and timed UI journeys remain incomplete. |
| 3 — suspicious performance results | PARTIAL | Queue ramps now include PostgreSQL and mixed work. SQLite remains nearly flat; PostgreSQL queue-only peaks at four workers then falls at eight. No CPU/event-loop/lock profiling established a root cause. Graph persisted-query benchmarks and a real mutation framework remain unrun; the current mutation check still uses 8 hand-written mutants. |
| 4 — independent accuracy at scale | NOT COMPLETE | Only a few small real artifacts and bounded large-model header reads were inspected. The requested 300-model corpus and full positive/evasion/format matrices were not run. Synthetic accuracy results are explicitly labeled generated. |
| 5 — per-feature benchmark suite | FAIL | `benchmark-records.json` contains no qualifying records; no feature has a linked benchmark. The required exhaustive per-feature and per-mode matrix is not complete. |
| 6 — product improvements | NOT RUN | Gated on Phases 2–5 being green; those gates are not green. |
| 7 — final verification | PARTIAL | Doctor, full regression suite, quality/typecheck, build, UI wiring/accessibility checks, mutation and conformance reruns, claims/secrets/docs checks, and clean are recorded. Feature coverage fails, so release remains NO-GO. Changes are committed locally; no push was made. |

## Final test and tool evidence

| Area | Result | Evidence |
| --- | --- | --- |
| Native doctor | **8/8 engines PASS** with versions and probe latency: native, ModelScan 0.8.8, Fickling 0.1.13, ModelAudit 0.3.0, cdxgen 13.9.0, OWASP AIBOM 1.0.2 at locked commit, Garak 0.18.0, Promptfoo 0.127.0. | `evidence/runs/20261213T0019/doctor-final.raw.txt`, `doctor-final.json` |
| Full default suite with PostgreSQL | **32 files passed; 158 tests passed; 0 skipped; exit 0; 127.29 s**. | `evidence/runs/20261213T0019/full-suite-release.raw.txt` |
| Typecheck and code-quality | TypeScript passed; 66 files, 0 circular imports, 0 audited `any` violations, 16 runtime dependencies inventoried with none disallowed. | `evidence/runs/20261213T0019/quality-build-ui-final.raw.txt` |
| Mutation suite | **8/8 hand-written mutants killed (100%)**, above its 85% threshold; this is not the requested real mutation framework. | Mutation command output; `evidence/runs/20261213T0019/` |
| Conformance | **14 fixtures, 0 failures**. | `evidence/runs/20261213T0019/` command output |
| Graph audit | **10 tests passed** in the graph audit file; full persisted lossless-reconstruction corpus remains unproven. | `evidence/runs/20261213T0019/` command output |
| UI build and wiring | Build passed; 55 client routes audited against 84 OpenAPI paths; 17 live endpoints and 74 response fields passed. Prior UI capture: 40 screenshots, axe 0 violations. Lighthouse and timed user journeys NOT_RUN. | `evidence/runs/20261213T0019/quality-build-ui-final.raw.txt`; earlier `evidence/runs/20261213T141725/ui-final3/` |
| Repository hygiene | Lockfile check, docs command check (58 Markdown files / 81 commands), secret scan (213 files / 0 findings), and claims registry consistency (50 claims) passed. Claims check preserves 46 `CLOUD_RUN` and 4 `UNVERIFIED_LOCAL` labels; it does not validate those cloud results as local. | Final checks and `evidence/runs/20261213T0019/` |
| Strict feature gate | **FAIL by design on uncovered features**: 241 features; 45 `TESTED_NOT_BENCHMARKED`; 196 `UNTESTED`; 0 with qualifying benchmark records. CI will remain red until this gap is closed. | `FEATURE_MATRIX.md`, `features.json`, `benchmark-records.json`, `evidence/runs/20261213T0019/feature-inventory/feature-check-final.raw.txt` |

## Model scanning and AI SBOM

- Direct, real-tool scans were run against TinyGPT2 PyTorch weights (2,514,146 bytes) and Tiny-Random-BERT SafeTensors (520,212 bytes). ModelScan, Fickling and ModelAudit were invoked from their isolated native Windows environments; Fickling is not applicable to the SafeTensors artifact. TinyGPT2 remains **REVIEW** because Fickling and ModelAudit report tensor rebuild globals. No suppression or false-positive registry entry was added.
- Direct cdxgen and OWASP AIBOM generation ran against a real public model repository in the earlier Phase 1 evidence. The available AIBOM result had 57.1/100 metadata completeness; this is not a broad independent accuracy measurement. Independent ground truth across 10 projects and all requested ecosystems, signature/tamper/determinism matrix, and OSV >=10 controls per ecosystem remain NOT_RUN/PARTIAL.
- Large public model inspection used bounded HTTP Range requests only: Qwen2.5 1.5B at revision `989aa7980e4cf806f80c7fef2b1adb7bc71aa306`, file size 3,087,467,144 bytes. The result inspected 38,536 bytes, was `HEADER_ONLY`, and did not claim a content SHA-256. The counting proxy observed 70,513 network bytes.
- Earlier local assessment evidence records that TinyGPT2 weights were loaded for inference. That conflicts with this phase plan's rule never to load/execute scanner input artifacts. No further artifact inference was performed here; the earlier action must be treated as a process deviation, and scanner verdicts remain based on static inspection.

## Real red-team results

- **Withdrawn from validated results.** The historical campaign repeated probes against a single target and included probe errors. It did not meet the independent-probe sampling rule, positive-control requirements, or human-label requirement. No attack-success rate, judge accuracy, or category coverage from that campaign is accepted as a validated result.
- Judge calibration remains **NOT_ESTABLISHED**: the required 200-response labeling sheet and at least 100 human labels do not exist.
- Historical raw files are retained at `evidence/runs/20261213T0019/redteam-100/` and `evidence/runs/20261213T0019/redteam-external-garak-final4/` for audit only. They must not be cited as validated performance evidence.

## Graph, PostgreSQL, and performance

- PostgreSQL 15.20 ran on `127.0.0.1:55432`. Full tests had no PostgreSQL skips. Queue/load report: `evidence/runs/20261213T0019/postgres-load/load-test.json` and `.raw.txt`.
- `QUEUE_OVERHEAD` (200 pure synthetic jobs, not scanner throughput): SQLite 428.55 / 440.31 / 449.07 / 452.74 jobs/s at 1/2/4/8 workers; PostgreSQL 316.50 / 418.62 / 702.44 / 618.76 jobs/s. PostgreSQL peaks at 4 workers, then loses 11.9% at 8. The 48-job fixture/synthetic mixed workload on PostgreSQL measured 171.95 / 267.13 / 254.27 jobs/s at 1/2/4 workers, with all jobs completed. These are one ramp per setting, not N=30 benchmark records. No real small-model queue scans were included.
- Failure drills passed for PostgreSQL worker-crash lease reclaim (1 job reclaimed, 2 attempts), transient DB drop recovery, registry 429 recovery (4 requests), and low-disk refusal. The current failure drill suite did not establish API-process crash and database outage parity on both backends.
- Thirty-iteration native stage profiler (fixture/synthetic): native SafeTensors p50/p95/p99 0.098/0.498/0.537 ms; Python worker IPC ping 0.189/0.309/0.464 ms (**IPC roundtrip only, not scan performance**); SQLite queue roundtrip 3.050/4.003/4.018 ms; PostgreSQL queue roundtrip 4.148/6.640/12.005 ms; native BOM fixture 0.534/1.116/1.394 ms. Raw JSON: `evidence/runs/20261213T0019/postgres-perf-node24/perf-baseline.json`. External stopwatch transcript is `evidence/runs/20261213T0019/postgres-perf-node24/perf-baseline.raw.txt`.
- Persisted graph representative query and independent brute-force comparison benchmarks, SQLite/PostgreSQL Merkle proof timing, migration down/up, and backup/restore root parity are NOT_ESTABLISHED. The existing one-million-node graph timing remains synthetic and must not be used as product-query latency.

## UI and benchmark coverage

- UI production bundle: JS 487,041 raw / 126,872 gzip bytes; CSS 49,051 raw / 9,460 gzip; contrast minimum 5.62:1. Build, contrast, bundle budgets, API wiring and prior axe run passed.
- NOT_RUN: Lighthouse on each primary screen, first-run/local-scan/Hub-scan/triage/red-team timed journeys, graph rendering traces at 1k/10k/100k, and per-route authenticated load/latency tests.
- `benchmark-records.json` intentionally contains no placeholder records. Every listed benchmark must have a defined real unit of work, input size, label/mode, N>=30 percentiles and an independent confirmation reference before it can count. The profile numbers above are informative local measurements but do not close the all-feature matrix.

## Claims, defect log, disk, and delivery

- Historical claims were not relabeled as local. The local claims checker currently validates references/labels and cloud numeric equality for the cloud registry entries; it does not independently rerun or certify cloud measurements. The claims ledger therefore remains 46 `CLOUD_RUN`, 4 `UNVERIFIED_LOCAL`.
- Open findings: TinyGPT2 tool disagreement REVIEW; historical red-team campaign is not valid for rates; feature benchmark gate is incomplete; prior use of loaded TinyGPT2 weights violated the no-load rule; graph/SBOM/accuracy/UI matrices are incomplete. See `DEFECT_LOG.md` and `INTEGRITY_AUDIT.md`.
- Disk use includes a verified 376,090,444-byte PostgreSQL archive, installed PostgreSQL binaries/data, and existing model/tool environments. Final `bun run clean` passed in 673.8 ms external PowerShell wall time; it removed `dist`, cleared 0 cache entries/0 bytes, and C: free space rose from 76,385,271,808 to 76,385,812,480 bytes. Transcript: `evidence/runs/20261213T0019/final-clean.raw.txt`. Project-local environment cleanup remains a dry-run instruction at `scripts/manual-cleanup.ps1`; Docker Desktop and unknown/preexisting environments are excluded.
- Repository changes are committed locally on `codex/full-local-verification`; no push was made. Before any later publication, run secrets and evidence-PII scans and review the NO-GO gates.

## Go/no-go criteria

**NO-GO until** (1) every non-exempt feature has a real regression test and qualifying benchmark; (2) all 3 weak-output errors are adjudicated and red-team scope escape, caps, kill switch and alias/redirect matrix pass; (3) TinyGPT2 is independently adjudicated without hiding tool results; (4) 300-model benign accuracy, independent positives/evasions and format matrix are completed; (5) broad SBOM/OSV ground truth, graph reconstruction/persistence parity, Lighthouse and user journeys are measured; (6) queue bottlenecks are profiled with real scans; and (7) final clean, commit review and publication hygiene complete.
