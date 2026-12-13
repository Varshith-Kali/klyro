# Scale, Concurrency & Failure-Drill Validation

> Generated from `claims/claims.json` and `evidence/cloud-runs/*.json` by `npm run generate-docs`. Do not hand-edit numbers; run `npm run claims-check` to verify integrity.

## Cloud Load Ramp Results (`CLOUD_RUN`, `SYNTHETIC_AND_FIXTURE`)

Executed via `npm run load-test` (`evidence/cloud-runs/load-test.json`) across 1, 2, 4, and 8 concurrent workers processing 200 mixed jobs per step on both SQLite and live PostgreSQL 15 [CLAIM:CLM-LOAD-ALL-PASSED].

### SQLite Ramp

| Workers | Completed / Total | Duplicates | Wall Time (ms) | Throughput (jobs/s) | Queue Wait p95 (ms) | Peak RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 200 / 200 | 0 | 222.24 | 899.93 | 224.786 | 192.1 |
| 2 | 200 / 200 | 0 | 200.76 | 996.19 | 195.705 | 194.7 |
| 4 | 200 / 200 | 0 | 215.98 | 926.02 | 228.806 | 196.3 |
| 8 | 200 / 200 | 0 | 196.18 | 1019.46 | 200.905 | 197.3 | <!-- [CLAIM:CLM-LOAD-SQLITE-8W-TPS] -->

Peak SQLite 8-worker throughput observed: **1019.46 jobs/s** with zero duplicate executions [CLAIM:CLM-LOAD-SQLITE-8W-TPS] [CLAIM:CLM-LOAD-ALL-PASSED].

### PostgreSQL 15 Ramp

| Workers | Completed / Total | Duplicates | Wall Time (ms) | Throughput (jobs/s) | Queue Wait p95 (ms) | Peak RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 200 / 200 | 0 | 1019.39 | 196.2 | 990.535 | 202.4 |
| 2 | 200 / 200 | 0 | 473.97 | 421.97 | 492.457 | 220.7 |
| 4 | 200 / 200 | 0 | 345.09 | 579.57 | 376.874 | 222.9 |
| 8 | 200 / 200 | 0 | 236 | 847.47 | 295.35 | 224.9 |

PostgreSQL 15 scaled from **196.2 jobs/s** (1 worker) to **847.47 jobs/s** (8 workers) with **0 duplicate executions** [CLAIM:CLM-LOAD-PG15-1W-TPS] [CLAIM:CLM-LOAD-PG15-8W-TPS] [CLAIM:CLM-LOAD-PG15-DUPLICATES].

## Failure Drills (`CLOUD_RUN`)

| Drill | Result | Observed Evidence | Claim ID |
| --- | --- | --- | --- |
| Worker crash & expired-lease reclamation (PostgreSQL 15) | PASS | Reclaimed 1 lease, completed on attempt 2 | [CLAIM:CLM-DRILL-PG15-LEASE-RECLAIM] |
| Transient DB connection error recovery | PASS | Worker survived injected DB error; job reached state `done` | [CLAIM:CLM-DRILL-TRANSIENT-DB] |
| Virtual registry HTTP 429 burst backoff | PASS | Recovered after 4 range requests with `HEADER_ONLY` / `CLEAN` | [CLAIM:CLM-DRILL-429-BURST] |
| Disk-guard low-free-space fail-closed refusal | PASS | Refused reservation with `LOW_FREE_SPACE` watermark error | [CLAIM:CLM-DRILL-DISK-GUARD] |

## Host Scale Validation (`UNVERIFIED_LOCAL`)

To validate diskless range scanning against local real model weights and host tool concurrency on Windows, run `pwsh -File scripts/verify-host.ps1` [CLAIM:CLM-LOCAL-REAL-MODELS] [CLAIM:CLM-LOCAL-WINDOWS-ENGINES].
