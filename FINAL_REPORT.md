# Final Assessment

**Assessment:** 2026-12-13
**Release decision:** **NO-GO for full acceptance.** The native application builds and the bounded checks below pass, but several requested production capabilities are not implemented or proven. The phase table is in [WORKSTREAM_STATUS.md](WORKSTREAM_STATUS.md).

## Verified on this Windows host

- Pinned runtime: Node `v24.24.0`, npm `11.21.3`. `npm run doctor` reported **8/8 engines available**, with versions and probe latencies; the transcript is `evidence/runs/20261213T1140/doctor-final.raw.txt`.
- Strict TypeScript check: passed. `npm test`: **22 files, 108 tests passed**. Vite production build passed. `npm run verify-all` passed, including the real small-model scanner runs and live OSV positive control. Raw output is in `evidence/runs/20261213T1140/final-acceptance-retry.raw.txt`.
- The production UI audit covered **40 screens** (desktop/tablet, light/dark): 0 page errors, 0 horizontal-overflow cases, and 0 axe violations. Report: `evidence/runs/20261213T1140/ui-final/ui-audit.json`.
- `/ready`, `/api/diagnostics`, and `/api/doctor` returned HTTP 200. Diagnostics reported disk `ok`; the doctor endpoint exposed eight engines.
- `npm run clean` removed the repository build output and **4,893,795 bytes** from the platform-owned temporary Hub cache; the production build was then restored successfully.

## Real-model and scanner results

Only the two already-present artifacts were used (combined size **3,034,358 bytes**, below the 1 GB aggregate cap). Files were statically inspected; neither model was loaded or executed.

| Input | Native | ModelScan 0.8.8 | Fickling 0.1.13 | ModelAudit 0.3.0 | Merged |
|---|---|---|---|---|---|
| TinyGPT2 pickle, 2,514,146 bytes; SHA-256 `b706b24034032bdfe765ded5ab6403d201d295a995b790cb24c74becca5c04e6` | CLEAN | CLEAN | SUSPICIOUS | SUSPICIOUS | **REVIEW** |
| tiny-random-bert SafeTensors, 520,212 bytes; SHA-256 `965f02b6a7e5520fc12f710e4e3b6132f697f1c8f648819553c5ade86752d2de` | CLEAN | Not applicable | Not applicable | CLEAN | **CLEAN** |

One-shot TinyGPT2 tool times in the latest real run were ModelScan **409 ms**, Fickling **244 ms**, and ModelAudit **3,379 ms**. On SafeTensors, ModelAudit took **2,361 ms**. These are individual observations, not latency distributions. The TinyGPT2 disagreement is correctly retained as REVIEW; it is not evidence that the model is malicious.

The live OSV control passed for `lodash@4.17.20` matching GHSA-29mw-wpgm-hmr9 and that advisory being absent for `lodash@4.17.21`. The API still reported other lodash advisories for the fixed version; the check therefore evaluates the selected advisory range and reports all returned IDs. Evidence: `evidence/runs/20261213T1140/osv-control-fixed.raw.txt`.

## Performance measurements

The full N=30 baseline, p50/p95/p99, and limits are in [PERF_BASELINE.md](PERF_BASELINE.md). Representative p50s on TinyGPT2 were native analysis **22.64 ms**, ModelScan **415.56 ms**, Fickling **239.59 ms**, ModelAudit **4,496.48 ms** (`--no-cache`), and cdxgen manifest-only scan **12,389.76 ms**. These were fresh-process/warm-filesystem samples, not cold-disk measurements. No before/after optimization gain is claimed. Queue, DB, network-stage, true cold-cache, and multi-worker timings remain NOT_RUN.

The virtual registry proves only the implemented SafeTensors header path: a **140,000,000,000-byte SYNTHETIC** object was inspected with two HTTP ranges and fewer than 1 KiB transferred. This does not measure peak RSS or production Hub integration. Other large-format paths and real large-model tests remain unverified; see [SCALE_VALIDATION_PLAN.md](SCALE_VALIDATION_PLAN.md).

## Disk footprint

At the start, C: had **72,592,678,912 bytes free**. At the end it had **76,851,294,208 bytes free**. Workspace directory totals at the end: `node_modules` 213,268,515 B; `.venvs` 4,085,236,499 B; `.tools` 312,723,314 B; `.uv-cache` 323,281,633 B; `evidence` 3,149,602,658 B; `data` 9,181,154 B; `target` 37,061,094 B; `dist` 498,839 B. The evidence directory includes a retained WSL export; it is excluded from the Git delivery.

## Release blockers

- Garak and Promptfoo do not execute through the platform's signed-scope gate; compliant real-model runs, request-budget gateway enforcement, human-annotated judge validation, and attack-success intervals are NOT_RUN.
- SafeTensors range scanning is a tested prototype, not wired into the production Hub route. PyTorch ZIP central-directory/member ranges, GGUF, ONNX, shard-set validation, full integrity verification, and legacy streamed pickle are incomplete.
- There is no Postgres-backed queue, S3-compatible content store, separate worker service, 200-job worker ramp, or API/worker/database failure drill. Current storage is single-host SQLite via experimental `node:sqlite`.
- Exact pickle opcode/stack semantics and a representative independent real-model accuracy set are incomplete. Real benign false-positive rate is not established.
- The platform BOM path still uses its bundled offline advisory data, without a persistent live OSV freshness cache. A prior real project comparison found cdxgen missed 18 of 314 lock tuples; that discrepancy remains unresolved. Signing and deterministic diff acceptance are also open.
- Lighthouse was NOT_RUN. PostgreSQL parity, cluster throughput, large real models, and broad model-format coverage remain UNVERIFIED_LOCAL.
- Phase 1A remains partial: the approved Ubuntu project distribution was exported and unregistered, while the pre-existing Docker distribution was preserved. Removal of remaining project environments did not complete. No additional WSL cleanup is claimed.

The raw local transcripts are under `evidence/runs/20261213T1140/`; they contain host paths and are kept out of the public Git payload. The published report summarizes their results without those paths.
