# Performance Baseline (Before Optimization)

Run: `20261213T1034` on Windows 10.0.26300, AMD Ryzen 5 4600H, 12 logical CPUs, 16,537,432,064 bytes RAM, Node 24.24.0. At baseline the C: drive had 72,592,678,912 bytes free. The workspace held 2 real model files totaling 3,034,358 bytes. Full initial footprint is in [disk-footprint-start.raw.txt](evidence/runs/20261213T1034/disk-footprint-start.raw.txt).

This profile was run before the current phase's source optimizations. Model files were scanned statically; no model was loaded or executed. The scan workload uses existing TinyGPT2 (2,514,146 bytes, SHA-256 `b706b24034032bdfe765ded5ab6403d201d295a995b790cb24c74becca5c04e6`). The 50-path comparison uses zero-additional-data NTFS hard links to this same model, not 50 distinct models.

## Repeated timings

Each timed tool group has N=30. Percentiles are nearest-interpolated from the 30 raw samples. Every external-tool sample is a newly spawned process after one unmeasured warm-up; Windows' filesystem cache was not flushed. Consequently these are **fresh-process / warm-filesystem** timings, not cold-disk results. Exit 1 from Fickling and ModelAudit is the tools' expected “suspicious finding” status for TinyGPT2; it is not an execution failure.

| Stage / command | N | p50 ms | p95 ms | p99 ms | Min–max ms | Evidence class |
|---|---:|---:|---:|---:|---:|---|
| Native taxonomy parse + scan, in process (file read excluded) | 30 | 22.64 | 31.12 | 42.31 | 22.03–42.31 | REAL_MODEL |
| Result JSON serialization, in process | 30 | 0.01 | 0.02 | 0.02 | 0.01–0.02 | REAL_MODEL |
| ModelScan 0.8.8, one TinyGPT2 file | 30 | 415.56 | 459.66 | 494.57 | 402.45–494.57 | REAL_TOOL (input: REAL_MODEL) |
| Fickling 0.1.13, one TinyGPT2 file | 30 | 239.59 | 250.32 | 253.81 | 224.97–253.81 | REAL_TOOL (input: REAL_MODEL) |
| ModelAudit 0.3.0, `--no-cache`, one TinyGPT2 file | 30 | 4,496.48 | 6,214.75 | 7,039.86 | 4,126.82–7,039.86 | REAL_TOOL (input: REAL_MODEL) |
| ModelAudit 0.3.0, default cache, one TinyGPT2 file | 30 | 5,164.60 | 6,542.62 | 6,947.80 | 4,204.72–6,947.80 | REAL_TOOL (input: REAL_MODEL) |
| ModelScan 0.8.8, directory of 50 hard links, one process | 30 | 432.58 | 465.82 | 496.26 | 417.16–496.26 | REAL_TOOL (input: one REAL_MODEL via 50 hard links) |
| cdxgen 13.9.0, project manifest-only (`--no-recurse`, ML profile) | 30 | 12,389.76 | 13,687.76 | 21,522.08 | 12,003.92–21,522.08 | REAL_TOOL |
| OWASP AIBOM 1.0.2, TinyGPT2 Hub metadata | 1 | 7,503.79 | NOT_RUN | NOT_RUN | single sample | REAL_TOOL (input: REAL_MODEL metadata) |

Raw per-sample data and commands are in [perf-baseline.raw.txt](evidence/runs/20261213T1034/perf-baseline.raw.txt), [perf-baseline-samples.jsonl](evidence/runs/20261213T1034/perf-baseline-samples.jsonl), and [scripts/perf-baseline.mjs](scripts/perf-baseline.mjs). Tool versions are corroborated by [doctor-post-shell-fix.raw.txt](evidence/runs/20261213T0225/doctor-post-shell-fix.raw.txt).

## Stage attribution and bottleneck ranking

The external tools do not expose separate process-spawn, interpreter import, file-parse, or scan timers through the CLI. Their wall time is therefore reported as one combined stage; no split is inferred. Native JSON serialization is negligible at this model size. Native analysis takes tens of milliseconds. On this input ModelAudit is the largest model-scanner wall-time component (p50 4.50–5.16 seconds), followed by ModelScan (0.42 seconds) and Fickling (0.24 seconds). One 50-path ModelScan invocation is only about 17 ms slower at p50 than one file, which supports batching for this tool on repeated paths.

Network timing is not separable from the single OWASP AIBOM call. cdxgen's 12.39-second p50 is a combined process, manifest traversal, analysis, and serialization time; no sub-stage split is available. File-read time, application database writes, queue wait, and API serialization were **NOT_RUN** in this CLI baseline. No before/after optimization comparison is claimed yet.

## Incomplete / anomalous observations

- A 50-hard-link directory scan by ModelAudit was started with `modelaudit scan <directory> --format json --no-cache`. It continued without completing while the process was idle for several minutes and was interrupted. The first run was discarded when the harness was stopped; there is no valid latency sample. Treat ModelAudit batch behavior as a blocker, not as a benchmark number.
- Cold-disk cache samples (N=30) are NOT_RUN because this Windows run did not flush the OS cache. The groups above are process-cold only.
- OWASP AIBOM has N=1 only; do not compare it statistically to N=30 distributions.
- The existing SafeTensors model was not included in the repeated timing groups. Its prior single-run tool results remain separate evidence; no SafeTensors p50/p95/p99 is claimed.
- There is no 50-distinct-model throughput result, large-model result, or multi-machine scaling claim.
