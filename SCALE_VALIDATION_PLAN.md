# Scale, Concurrency & Failure-Drill Validation

> Generated from `claims/claims.json` and `evidence/cloud-runs/*.json` by `bun run generate-docs`. Do not hand-edit numbers; run `bun run claims-check` to verify integrity.
> These are cloud-evidence documents, not current local release acceptance. Current local decision: **NO-GO**; see `LOCAL_TEST_REPORT_2.md`.

## Benchmark Definitions (Honest Workload Separation)

- **`QUEUE_OVERHEAD`** (`SYNTHETIC`): 200 jobs per step executing in-memory 42-byte synthetic pickle VM analysis; measures pure queue dispatch/lease/completion overhead, NOT real model scan throughput.
- **`MIXED_WORKLOAD`** (`SYNTHETIC_AND_FIXTURE`): 48 jobs per step evenly split across (a) full SHA-256 + static inspection of 256 KiB SafeTensors fixtures, (b) HTTP Range header scan of a 140 GB virtual SafeTensors registry artifact, and (c) native CycloneDX 1.6 ML-BOM generation.

Executed via `bun run load-test` (`evidence/cloud-runs/load-test.json`) across SQLite and live PostgreSQL 15 [CLAIM:CLM-LOAD-ALL-PASSED].

### 1. `QUEUE_OVERHEAD` — SQLite Ramp (200 synthetic 42-byte jobs/step)

| Workers | Completed / Total | Duplicates | Wall Time (ms) | Throughput (jobs/s) | Queue Wait p95 (ms) | Peak RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 200 / 200 | 0 | 278.7 | 717.63 | 281.111 | 192.5 |
| 2 | 200 / 200 | 0 | 212.15 | 942.71 | 203.647 | 195.9 |
| 4 | 200 / 200 | 0 | 211.45 | 945.86 | 211.489 | 197.3 |
| 8 | 200 / 200 | 0 | 169.98 | 1176.59 | 189.407 | 197.6 | <!-- [CLAIM:CLM-LOAD-SQLITE-8W-TPS] -->

Peak SQLite 8-worker `QUEUE_OVERHEAD` throughput: **1176.59 jobs/s** (0 duplicates) [CLAIM:CLM-LOAD-SQLITE-8W-TPS].

### 2. `QUEUE_OVERHEAD` — PostgreSQL 15 Ramp (200 synthetic 42-byte jobs/step)

| Workers | Completed / Total | Duplicates | Wall Time (ms) | Throughput (jobs/s) | Queue Wait p95 (ms) | Peak RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 200 / 200 | 0 | 1092.55 | 183.06 | 1064.475 | 200.9 |
| 2 | 200 / 200 | 0 | 891.85 | 224.25 | 860.38 | 218.9 |
| 4 | 200 / 200 | 0 | 703.57 | 284.26 | 867.186 | 221.9 |
| 8 | 200 / 200 | 0 | 619.41 | 322.89 | 635.644 | 224.4 |

PostgreSQL 15 `QUEUE_OVERHEAD` scaled from **183.06 jobs/s** (1w) to **322.89 jobs/s** (8w) with **0 duplicates** [CLAIM:CLM-LOAD-PG15-1W-TPS] [CLAIM:CLM-LOAD-PG15-8W-TPS] [CLAIM:CLM-LOAD-PG15-DUPLICATES].

### 3. `MIXED_WORKLOAD` — PostgreSQL 15 Realistic Ramp (48 mixed jobs/step)

| Workers | Completed / Total | Failed | Duplicates | Wall Time (ms) | Throughput (jobs/s) | Run p95 (ms) | Peak RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 48 / 48 | 0 | 0 | 596.56 | 80.46 | 22.573 | 224.9 |
| 2 | 48 / 48 | 0 | 0 | 406.93 | 117.96 | 10.185 | 219.8 |
| 4 | 48 / 48 | 0 | 0 | 389.45 | 123.25 | 39.423 | 219.3 |

PostgreSQL 15 4-worker `MIXED_WORKLOAD` completed **48 / 48 jobs** at **123.25 jobs/s** with zero failures and zero duplicates [CLAIM:CLM-LOAD-MIXED-PG15-4W-TPS] [CLAIM:CLM-LOAD-MIXED-PG15-COMPLETED].

### 4. Findings Graph Scale Benchmark (`CLOUD_RUN`, `SYNTHETIC`)

- **Nodes / Edges**: 1000000 nodes, 995000 edges built in 154.25 ms (peak RSS 258 MB) [CLAIM:CLM-GRAPH-SCALE-NODES].
- **Neighborhood Query Latency**: p50 = 0.004 ms, p95 = 0.005 ms, p99 = 0.011 ms [CLAIM:CLM-GRAPH-SCALE-QUERY-P95].
- **ALTG v2 Codec (10k slice)**: 184.54x Zstd-dictionary ratio (`roundtrip_exact=true`) [CLAIM:CLM-GRAPH-CODEC-RATIO].

## Failure Drills (`CLOUD_RUN`)

| Drill | Result | Observed Evidence | Claim ID |
| --- | --- | --- | --- |
| Worker crash & expired-lease reclamation (PostgreSQL 15) | PASS | Reclaimed 1 lease, completed on attempt 2 | [CLAIM:CLM-DRILL-PG15-LEASE-RECLAIM] |
| Transient DB connection error recovery | PASS | Worker survived injected DB error; job reached state `done` | [CLAIM:CLM-DRILL-TRANSIENT-DB] |
| Virtual registry HTTP 429 burst backoff | PASS | Recovered after 4 range requests with `HEADER_ONLY` / `CLEAN` | [CLAIM:CLM-DRILL-429-BURST] |
| Disk-guard low-free-space fail-closed refusal | PASS | Refused reservation with `LOW_FREE_SPACE` watermark error | [CLAIM:CLM-DRILL-DISK-GUARD] |

## Host Scale Validation (`UNVERIFIED_LOCAL`)

To validate diskless range scanning against local real model weights, real-world false-positive rates, and host tool concurrency on Windows, run `pwsh -File scripts/verify-host.ps1` [CLAIM:CLM-LOCAL-REAL-MODELS] [CLAIM:CLM-LOCAL-WINDOWS-ENGINES].
