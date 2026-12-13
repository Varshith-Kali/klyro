# AI Security Assurance Platform

> Generated from `claims/claims.json` and `evidence/cloud-runs/*.json` by `bun run generate-docs`. Do not hand-edit numbers; run `bun run claims-check` to verify integrity.
> These are cloud-evidence documents, not current local release acceptance. Current local decision: **NO-GO**; see `LOCAL_TEST_REPORT_2.md`.

Static model artifact inspection, multi-format zero-disk range scanning, AI SBOM/AIBOM generation with live OSV advisory matching, scoped LLM red teaming, policy evaluation, lossless Findings Graph, and Ed25519-signed evidence bundles.

## Quick Start

For a native Windows installation, including pinned runtimes, isolated scanner setup, first administrator sign-in, and UI walkthrough, see [INSTALLATION.md](INSTALLATION.md).

```bash
bun install --frozen-lockfile
bun run dev          # Start API server + React console on port 3000 (after tools are installed)
bun run worker       # Run standalone decoupled queue worker (SQLite or PostgreSQL)
bun run build        # Production frontend bundle
```

Windows / POSIX native launchers: `pwsh -File run-native.ps1` or `bash run-native.sh`.

## Verification & Evidence Commands

| Command | Purpose | Status / Scope |
| --- | --- | --- |
| `bun run test` | Default unit, integration, graph & security suite | `CLOUD_RUN`: 152/153 passed, 0 failed, 1 host-only skipped [CLAIM:CLM-VITEST-PASSED] [CLAIM:CLM-VITEST-FAILED] [CLAIM:CLM-VITEST-SKIPPED-HOST] |
| `bun run test:host` | Host-only real small model tests | `UNVERIFIED_LOCAL` [CLAIM:CLM-LOCAL-REAL-MODELS] |
| `bun run check:quality` | Circular imports, strict `any` hygiene & SPDX license inventory | `CLOUD_RUN`: 0 cycles, 16 permissive deps [CLAIM:CLM-QUALITY-CIRCULAR] [CLAIM:CLM-QUALITY-LICENSES] |
| `bun run test:mutation` | Programmatic source mutation gate (`verdict.ts`, `codec.ts`) | `CLOUD_RUN`: 100% kill score [CLAIM:CLM-MUTATION-SCORE] |
| `bun run bench:graph` | 1M-node Findings Graph scale & ALTG v2 codec benchmark | `CLOUD_RUN`: 1000000 nodes, p95 0.005 ms, 184.54x Zstd [CLAIM:CLM-GRAPH-SCALE-NODES] [CLAIM:CLM-GRAPH-CODEC-RATIO] |
| `bun x tsx scripts/accuracy-benchmark.mjs` | 6-class synthetic detection benchmark (40/class, Wilson 95% CI) | `CLOUD_RUN` (`GENERATED_SYNTHETIC_FIXTURES`): 240 TP / 0 FP [CLAIM:CLM-ACCURACY-SYNTH-TP] [CLAIM:CLM-ACCURACY-SYNTH-FP] |
| `bun run perf-baseline-cloud` | N=30 per-stage cold/warm latency profiler | `CLOUD_RUN`: cache hit p95 0.18 ms [CLAIM:CLM-PERF-CACHE-HIT-P95] |
| `bun run load-test` | `QUEUE_OVERHEAD` + `MIXED_WORKLOAD` ramps + 4 failure drills | `CLOUD_RUN`: PG15 mixed 123.25 jobs/s (48/48) [CLAIM:CLM-LOAD-MIXED-PG15-4W-TPS] [CLAIM:CLM-LOAD-ALL-PASSED] |
| `bun run osv-controls` | Live OSV control parity across Go, PyPI, crates.io, npm | `CLOUD_RUN`: 15/15 exact matches [CLAIM:CLM-OSV-EXACT-MATCHES] |
| `bun run ui-wiring-check` | Full-surface live HTTP wiring & OpenAPI parity audit | `CLOUD_RUN`: 17 endpoints, 74 fields, 55 routes [CLAIM:CLM-UI-ENDPOINTS-VERIFIED] [CLAIM:CLM-UI-FIELDS-VERIFIED] [CLAIM:CLM-CONTRACTS-ROUTES] |
| `node scripts/check-ui-quality.mjs` | WCAG 2.1 AA contrast, zero native `<select>` & bundle budget gate | `CLOUD_RUN`: min contrast 5.62:1, JS gzip 186989 B [CLAIM:CLM-UI-CONTRAST-MIN] [CLAIM:CLM-UI-JS-GZIP-BYTES] |
| `bun run claims-check` | Verify every doc claim against `claims/claims.json` & raw evidence | Fails build on missing/drifted evidence |
| `bun run check:doc-commands` | Verify every documented script & file reference resolves | Fails build on broken commands |
| `bun run check:lockfile` | Enforce single lockfile (`bun.lock`) | Fails build if conflicting lockfiles exist |
| `bun run check:secrets` | Scan repository for hardcoded secrets & key material | Fails build on credential leaks |
| `python scripts/check-no-model-load.py` | AST scan for model/pickle deserialization and inference APIs in repository Python | Fails on unreviewed model-loader calls |
| `node bin/verify-bundle.mjs <bundle.json>` | Zero-dependency offline Ed25519 evidence bundle verification | Exits 0 valid, 1 tampered (1-release alias: `bin/warden-verify.mjs`) |
| `pwsh -File scripts/verify-host.ps1` | Fail-fast host verification kit for native engines, real models & browser audits | `UNVERIFIED_LOCAL` [CLAIM:CLM-LOCAL-WINDOWS-ENGINES] [CLAIM:CLM-LOCAL-REAL-MODELS] [CLAIM:CLM-LOCAL-BROWSER-E2E] |

## Security & Safety Guarantees

- **Static model scanning**: Scanner inputs are inspected statically or through bounded HTTP range reads. The worker now blocks pickle global resolution and model-runtime imports; CI checks Python sources for model loaders. A prior assessment violated this boundary; see [INCIDENT_B10.md](INCIDENT_B10.md) and [LOCAL_TEST_REPORT_2.md](LOCAL_TEST_REPORT_2.md).
- **Approved model execution**: Red-team model targets must be served by Ollama from a GGUF model through the signed localhost gateway. Scanner inputs and local model directories must never be loaded as targets.
- **Scoped Red Teaming**: All outbound red-team requests require an Ed25519-signed scope, explicit host allowlist, redirect refusal, hard request/token/USD/time budgets, and a live kill switch.
- **Honest Tool Reporting**: Missing external scanners always surface `TOOL_UNAVAILABLE` with the underlying OS or import error—never fabricated results.

## Assessment and Benchmark Status

The current independent assessment is [LOCAL_TEST_REPORT_3.md](LOCAL_TEST_REPORT_3.md). Detection benchmark methodology and its `NOT_RUN` status are documented in [BENCH_PROTOCOL.md](BENCH_PROTOCOL.md) and [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md); known coverage limits are listed in [KNOWN_BLIND_SPOTS.md](KNOWN_BLIND_SPOTS.md).
- **Zero-Trust API & Graph Isolation**: Strict SSRF guards, argv-only subprocess execution (zero `shell: true`), log/XSS/prompt-injection sanitization, secret redaction, RBAC, and tenant-scoped Findings Graph isolation.
