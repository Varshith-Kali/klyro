# Verified claim reference

Generated from the checked claim registry. Every row retains its environment and evidence scope. See [STATUS.md](STATUS.md) for current release acceptance and limitations.

| Claim | Environment / input | Measurement | Recorded value | Status | Evidence |
|---|---|---|---|---|---|
| [CLAIM:CLM-VITEST-TOTAL] | CLOUD_RUN / FIXTURE_AND_SYNTHETIC | Total automated Vitest test cases in the default cloud verification suite | 153 | verified | evidence/cloud-runs/vitest-summary.json |
| [CLAIM:CLM-VITEST-PASSED] | CLOUD_RUN / FIXTURE_AND_SYNTHETIC | Automated Vitest test cases passed in the default cloud verification suite | 152 | verified | evidence/cloud-runs/vitest-summary.json |
| [CLAIM:CLM-VITEST-FAILED] | CLOUD_RUN / FIXTURE_AND_SYNTHETIC | Automated Vitest test cases failed in the default cloud verification suite | 0 | verified | evidence/cloud-runs/vitest-summary.json |
| [CLAIM:CLM-VITEST-SKIPPED-HOST] | CLOUD_RUN / REAL_MODEL | Host-only real-model test cases explicitly skipped in default run (executed via bun run test:host) | 1 | verified | evidence/cloud-runs/vitest-summary.json |
| [CLAIM:CLM-PERF-ITERATIONS] | CLOUD_RUN / FIXTURE_AND_SYNTHETIC | Per-stage cloud performance benchmark iteration count (N>=30) | 30 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-PICKLE-COLD] | CLOUD_RUN / SYNTHETIC | Native Pickle VM cold parse and scan latency | 2.541 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-PICKLE-WARM-P50] | CLOUD_RUN / SYNTHETIC | Native Pickle VM warm cache-off p50 latency | 0.043 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-PICKLE-WARM-P95] | CLOUD_RUN / SYNTHETIC | Native Pickle VM warm cache-off p95 latency | 0.175 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-SAFETENSORS-WARM-P50] | CLOUD_RUN / FIXTURE | Native SafeTensors fingerprint and static inspection warm cache-off p50 latency | 0.292 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-SAFETENSORS-WARM-P95] | CLOUD_RUN / FIXTURE | Native SafeTensors fingerprint and static inspection warm cache-off p95 latency | 1.194 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-CACHE-HIT-P50] | CLOUD_RUN / FIXTURE | Shared composite cache-on hit p50 latency | 0.044 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-CACHE-HIT-P95] | CLOUD_RUN / FIXTURE | Shared composite cache-on hit p95 latency (below 50 ms target) | 0.18 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-WORKER-COLD-SPAWN] | CLOUD_RUN / REAL_TOOL | Persistent Python worker cold process spawn and first IPC health ping latency | 61.081 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-WORKER-WARM-P50] | CLOUD_RUN / REAL_TOOL | Persistent Python worker warm framed-JSON IPC ping p50 latency | 0.331 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-WORKER-WARM-P95] | CLOUD_RUN / REAL_TOOL | Persistent Python worker warm framed-JSON IPC ping p95 latency | 0.709 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-SQLITE-QUEUE-P50] | CLOUD_RUN / FIXTURE | SQLite enterprise queue enqueue-claim-complete p50 latency | 0.898 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-PG15-QUEUE-P50] | CLOUD_RUN / REAL_TOOL | PostgreSQL 15 enterprise queue enqueue-claim-complete p50 latency | 5.616 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-SBOM-WARM-P50] | CLOUD_RUN / FIXTURE | Native CycloneDX 1.6 ML-BOM generation warm cache-off p50 latency | 0.545 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-PERF-SBOM-WARM-P95] | CLOUD_RUN / FIXTURE | Native CycloneDX 1.6 ML-BOM generation warm cache-off p95 latency | 1.339 | verified | evidence/cloud-runs/perf-baseline.json |
| [CLAIM:CLM-LOAD-ALL-PASSED] | CLOUD_RUN / SYNTHETIC_AND_FIXTURE | Cloud load test (QUEUE_OVERHEAD + MIXED_WORKLOAD on SQLite & PostgreSQL 15 + 4 failure drills) passed with zero job loss and zero duplicates | true | verified | evidence/cloud-runs/load-test.json |
| [CLAIM:CLM-LOAD-SQLITE-8W-TPS] | CLOUD_RUN / SYNTHETIC | SQLite 8-worker QUEUE_OVERHEAD dispatch throughput across 200 synthetic 42-byte pickle jobs | 1176.59 | verified | evidence/cloud-runs/load-test.json |
| [CLAIM:CLM-LOAD-PG15-1W-TPS] | CLOUD_RUN / SYNTHETIC | PostgreSQL 15 1-worker QUEUE_OVERHEAD dispatch throughput across 200 synthetic 42-byte pickle jobs | 183.06 | verified | evidence/cloud-runs/load-test.json |
| [CLAIM:CLM-LOAD-PG15-8W-TPS] | CLOUD_RUN / SYNTHETIC | PostgreSQL 15 8-worker QUEUE_OVERHEAD dispatch throughput across 200 synthetic 42-byte pickle jobs | 322.89 | verified | evidence/cloud-runs/load-test.json |
| [CLAIM:CLM-LOAD-PG15-DUPLICATES] | CLOUD_RUN / SYNTHETIC | PostgreSQL 15 8-worker concurrent duplicate job executions | 0 | verified | evidence/cloud-runs/load-test.json |
| [CLAIM:CLM-LOAD-MIXED-PG15-4W-TPS] | CLOUD_RUN / SYNTHETIC_AND_FIXTURE | PostgreSQL 15 4-worker MIXED_WORKLOAD throughput across 48 realistic jobs (256 KiB SafeTensors hash+scan, 140 GB virtual range scan, CycloneDX ML-BOM) | 123.25 | verified | evidence/cloud-runs/load-test.json |
| [CLAIM:CLM-LOAD-MIXED-PG15-COMPLETED] | CLOUD_RUN / SYNTHETIC_AND_FIXTURE | PostgreSQL 15 4-worker MIXED_WORKLOAD jobs completed with zero failures and zero duplicates | 48 | verified | evidence/cloud-runs/load-test.json |
| [CLAIM:CLM-DRILL-PG15-LEASE-RECLAIM] | CLOUD_RUN / REAL_TOOL | Worker crash expired-lease reclamation drill on live PostgreSQL 15 | true | verified | evidence/cloud-runs/load-test.json |
| [CLAIM:CLM-DRILL-TRANSIENT-DB] | CLOUD_RUN / REAL_TOOL | Transient database error recovery drill inside EnterpriseWorkerService | true | verified | evidence/cloud-runs/load-test.json |
| [CLAIM:CLM-DRILL-429-BURST] | CLOUD_RUN / FIXTURE | Virtual registry HTTP 429 burst backoff recovery drill | true | verified | evidence/cloud-runs/load-test.json |
| [CLAIM:CLM-DRILL-DISK-GUARD] | CLOUD_RUN / FIXTURE | Disk-guard low-free-space fail-closed refusal drill | true | verified | evidence/cloud-runs/load-test.json |
| [CLAIM:CLM-ACCURACY-SYNTH-TP] | CLOUD_RUN / GENERATED_SYNTHETIC_FIXTURES | True positives detected across 6 technique classes (40 generated synthetic harmless-marker positives per class) | 240 | verified | evidence/cloud-runs/accuracy-benchmark.json |
| [CLAIM:CLM-ACCURACY-SYNTH-FP] | CLOUD_RUN / GENERATED_SYNTHETIC_FIXTURES | False positives across 120 generated synthetic benign controls | 0 | verified | evidence/cloud-runs/accuracy-benchmark.json |
| [CLAIM:CLM-OSV-TOTAL-PAIRS] | CLOUD_RUN / REAL_TOOL | Live OSV positive and negative control pairs queried across Go, PyPI, crates.io, and npm | 15 | verified | evidence/cloud-runs/osv-controls.json |
| [CLAIM:CLM-OSV-EXACT-MATCHES] | CLOUD_RUN / REAL_TOOL | Live OSV advisory-set exact matches between platform client and authoritative api.osv.dev | 15 | verified | evidence/cloud-runs/osv-controls.json |
| [CLAIM:CLM-OSV-WARM-CACHE-HITS] | CLOUD_RUN / REAL_TOOL | Offline warm cache hits after persistent OSV batch query | 15 | verified | evidence/cloud-runs/osv-controls.json |
| [CLAIM:CLM-UI-ENDPOINTS-VERIFIED] | CLOUD_RUN / REAL_TOOL | Live HTTP API endpoints verified across full web console wiring audit | 17 | verified | evidence/cloud-runs/ui-wiring.json |
| [CLAIM:CLM-UI-FIELDS-VERIFIED] | CLOUD_RUN / REAL_TOOL | Live JSON response fields verified across wired web console endpoints with zero copy violations | 74 | verified | evidence/cloud-runs/ui-wiring.json |
| [CLAIM:CLM-CONTRACTS-ROUTES] | CLOUD_RUN / REAL_TOOL | Client API routes audited against OpenAPI paths with zero orphan routes | 55 | verified | evidence/cloud-runs/ui-wiring.json |
| [CLAIM:CLM-UI-CONTRAST-MIN] | CLOUD_RUN / REAL_TOOL | Minimum WCAG 2.1 AA contrast ratio across all 22 light and dark theme token pairs (target >= 4.5) | 5.62 | verified | evidence/cloud-runs/ui-quality.json |
| [CLAIM:CLM-UI-JS-GZIP-BYTES] | CLOUD_RUN / REAL_TOOL | Production frontend gzipped JS bundle size (budget <= 204,800 bytes) | 186989 | verified | evidence/cloud-runs/ui-quality.json |
| [CLAIM:CLM-QUALITY-CIRCULAR] | CLOUD_RUN / REAL_TOOL | Circular ESM imports detected across server/ and src/ | 0 | verified | evidence/cloud-runs/code-quality.json |
| [CLAIM:CLM-QUALITY-LICENSES] | CLOUD_RUN / REAL_TOOL | Direct runtime dependencies audited with permissive SPDX licenses (0 copyleft/disallowed) | 16 | verified | evidence/cloud-runs/code-quality.json |
| [CLAIM:CLM-MUTATION-SCORE] | CLOUD_RUN / REAL_TOOL | Targeted programmatic mutation testing kill score across server/verdict.ts and server/lattice/codec.ts | 100 | verified | evidence/cloud-runs/mutation-report.json |
| [CLAIM:CLM-LOCAL-WINDOWS-ENGINES] | UNVERIFIED_LOCAL / REAL_TOOL | Worker-vs-CLI verdict conformance for modelaudit, modelaudit-picklescan, modelscan, fickling, owasp-aibom, cdxgen, garak, and promptfoo on Windows host | null | unverified_local | scripts/verify-host.ps1 |
| [CLAIM:CLM-LOCAL-REAL-MODELS] | UNVERIFIED_LOCAL / REAL_MODEL | Real small model corpus scanning (under 100 MB per file, under 1 GB total), real-world FP rate at scale, and host range_scan_host.test.ts against local weights | null | unverified_local | scripts/verify-host.ps1 |
| [CLAIM:CLM-LOCAL-REDTEAM-HUMAN-KAPPA] | UNVERIFIED_LOCAL / REAL_MODEL | Two-annotator human judge calibration (Cohen kappa >= 0.80) on real instruction-following LLM endpoints | null | unverified_local | scripts/verify-host.ps1 |
| [CLAIM:CLM-LOCAL-BROWSER-E2E] | UNVERIFIED_LOCAL / REAL_TOOL | Playwright end-to-end flows, axe WCAG 2.1 AA accessibility checks, and Lighthouse performance budgets on host browser | null | unverified_local | scripts/verify-host.ps1 |
| [CLAIM:CLM-REMOTE-20B-N] | LOCAL_RUN / REAL_REMOTE_MODEL | Observed benign remote latency requests for GPT-OSS 20B; five repeated prompts, not independent accuracy probes | 40 | verified | benchmarks/remote-api-summary.json |
| [CLAIM:CLM-REMOTE-120B-N] | LOCAL_RUN / REAL_REMOTE_MODEL | Observed benign remote latency requests for GPT-OSS 120B; five repeated prompts | 40 | verified | benchmarks/remote-api-summary.json |
| [CLAIM:CLM-REMOTE-20B-P50] | LOCAL_RUN / REAL_REMOTE_MODEL | Descriptive remote request p50 milliseconds excluding quota wait, GPT-OSS 20B | 495.49099999999453 | verified | benchmarks/remote-api-summary.json |
| [CLAIM:CLM-PROMPTGUARD86-TP] | LOCAL_RUN / PUBLIC_LABELED_DATASET_AND_REAL_REMOTE_CLASSIFIER | Detected positive labels on forty frozen public short inputs; not red-team exploit accuracy | 7 | verified | benchmarks/remote-api-summary.json |
| [CLAIM:CLM-PROMPTGUARD86-FN] | LOCAL_RUN / PUBLIC_LABELED_DATASET_AND_REAL_REMOTE_CLASSIFIER | Missed positive labels on that same frozen set; threshold unchanged | 13 | verified | benchmarks/remote-api-summary.json |
