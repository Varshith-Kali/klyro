# Performance Baseline & Profiling Report

> Generated from `claims/claims.json` and `evidence/cloud-runs/*.json` by `bun run generate-docs`. Do not hand-edit numbers; run `bun run claims-check` to verify integrity.
> These are cloud-evidence documents, not current local release acceptance. Current local decision: **NO-GO**; see `LOCAL_TEST_REPORT_2.md`.

## Methodology & Measurement Labels

- **Execution Environment**: `CLOUD_RUN` (linux/x64, Node v22.23.5)
- **Data Label**: `FIXTURE_AND_SYNTHETIC` (no external ML scanners installed in container)
- **Iterations**: N = 30 per stage, separating cold execution from warm cache-off and cache-on runs [CLAIM:CLM-PERF-ITERATIONS]
- **Evidence File**: `evidence/cloud-runs/perf-baseline.json` (command: `bun run perf-baseline-cloud`)

## Per-Stage Latency Breakdown (`CLOUD_RUN`)

| Stage | Mode | Cold (ms) | Warm p50 (ms) | Warm p95 (ms) | Warm p99 (ms) | Claim ID |
| --- | --- | --- | --- | --- | --- | --- |
| Pickle VM Parse & Scan | Cache-off | 2.541 | 0.043 | 0.175 | 0.733 | [CLAIM:CLM-PERF-PICKLE-COLD] [CLAIM:CLM-PERF-PICKLE-WARM-P50] [CLAIM:CLM-PERF-PICKLE-WARM-P95] |
| Native SafeTensors Scan | Cache-off | 2.817 | 0.292 | 1.194 | 1.537 | [CLAIM:CLM-PERF-SAFETENSORS-WARM-P50] [CLAIM:CLM-PERF-SAFETENSORS-WARM-P95] |
| Shared Composite Cache Hit | Cache-on | — | 0.044 | 0.18 | 0.181 | [CLAIM:CLM-PERF-CACHE-HIT-P50] [CLAIM:CLM-PERF-CACHE-HIT-P95] |
| Persistent Python Worker IPC | Warm vs Cold Spawn | 61.081 | 0.331 | 0.709 | 0.936 | [CLAIM:CLM-PERF-WORKER-COLD-SPAWN] [CLAIM:CLM-PERF-WORKER-WARM-P50] [CLAIM:CLM-PERF-WORKER-WARM-P95] |
| SQLite Enterprise Queue | Enqueue+Claim+Complete | — | 0.898 | 1.176 | 1.705 | [CLAIM:CLM-PERF-SQLITE-QUEUE-P50] |
| PostgreSQL 15 Queue | Enqueue+Claim+Complete | — | 5.616 | 12.513 | 18.28 | [CLAIM:CLM-PERF-PG15-QUEUE-P50] |
| Native CycloneDX ML-BOM | Cache-off | 17.524 | 0.545 | 1.339 | 2.379 | [CLAIM:CLM-PERF-SBOM-WARM-P50] [CLAIM:CLM-PERF-SBOM-WARM-P95] |

## Batch Hang Root Cause & Permanent Fix

- **Root Cause**: Unbounded directory recursion over hard-linked/symlinked files without inode deduplication or per-item hard deadlines caused batch scans to stall indefinitely on Windows junctions and repeated links.
- **Architectural Fix**: `server/workers/batch-runner.ts` deduplicates files by `(dev, ino)` hard-link identity, skips symlinks safely with structured warnings, enforces per-item timeouts with full process-tree kill (`taskkill /T /F` on Windows, process-group `SIGKILL` on POSIX), and returns partial results so one stalled item can never hang a batch.
- **Persistent Worker Speedup**: Eliminating per-file Python process spawning reduces worker IPC overhead from 61.081 ms cold spawn to 0.331 ms warm p50 [CLAIM:CLM-PERF-WORKER-COLD-SPAWN] [CLAIM:CLM-PERF-WORKER-WARM-P50].
- **Local Host Note (`UNVERIFIED_LOCAL`)**: Measure real `modelaudit`, `modelaudit-picklescan`, `modelscan`, `fickling`, `owasp-aibom`, and `cdxgen` flag timings on Windows via `pwsh -File scripts/verify-host.ps1` [CLAIM:CLM-LOCAL-WINDOWS-ENGINES].
