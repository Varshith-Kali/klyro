# AI Security Assurance Platform

> Generated from `claims/claims.json` and `evidence/cloud-runs/*.json` by `npm run generate-docs`. Do not hand-edit numbers; run `npm run claims-check` to verify integrity.

Static model artifact inspection, multi-format zero-disk range scanning, AI SBOM/AIBOM generation with live OSV advisory matching, scoped LLM red teaming, policy evaluation, findings graph, and Ed25519-signed evidence bundles.

## Quick Start

```bash
npm install
npm run dev          # Start API server + React console on port 3000
npm run worker       # Run standalone decoupled queue worker (SQLite or PostgreSQL)
npm run build        # Production frontend bundle
```

## Verification & Evidence Commands

| Command | Purpose | Status / Scope |
| --- | --- | --- |
| `npm test` | Run full Vitest suite | `CLOUD_RUN`: 127/128 passed (1 local real-model test pending host) [CLAIM:CLM-VITEST-PASSED] [CLAIM:CLM-VITEST-FAILED-LOCAL-ONLY] |
| `npm run perf-baseline-cloud` | N=30 per-stage cold/warm latency profiler | `CLOUD_RUN`: cache hit p95 0.18 ms [CLAIM:CLM-PERF-CACHE-HIT-P95] |
| `npm run load-test` | 1/2/4/8 worker ramp on SQLite + PostgreSQL 15 + 4 failure drills | `CLOUD_RUN`: all passed (847.47 jobs/s on PG15) [CLAIM:CLM-LOAD-ALL-PASSED] [CLAIM:CLM-LOAD-PG15-8W-TPS] |
| `npm run osv-controls` | Live OSV control parity across Go, PyPI, crates.io, npm | `CLOUD_RUN`: 15/15 exact matches [CLAIM:CLM-OSV-EXACT-MATCHES] |
| `npm run ui-wiring-check` | Live HTTP endpoint wiring & copy guard | `CLOUD_RUN`: 5 endpoints, 41 fields verified [CLAIM:CLM-UI-ENDPOINTS-VERIFIED] [CLAIM:CLM-UI-FIELDS-VERIFIED] |
| `npm run claims-check` | Verify every doc claim against `claims/claims.json` & raw evidence | Fails build on missing/drifted evidence |
| `node bin/warden-verify.mjs <bundle.json>` | Zero-dependency offline Ed25519 evidence bundle verification | Exits 0 valid, 1 tampered |
| `pwsh -File scripts/verify-host.ps1` | Host verification kit for 8 native Windows engines, local real models & browser audits | `UNVERIFIED_LOCAL` [CLAIM:CLM-LOCAL-WINDOWS-ENGINES] [CLAIM:CLM-LOCAL-REAL-MODELS] [CLAIM:CLM-LOCAL-BROWSER-E2E] |

## Security & Safety Guarantees

- **No Model Execution**: Model artifacts are inspected purely statically or via bounded HTTP range reads; model weights and pickles are never loaded or executed.
- **Scoped Red Teaming**: All outbound red-team requests require an Ed25519-signed scope, explicit host allowlist, redirect refusal, hard request/token/USD/time budgets, and a live kill switch.
- **Honest Tool Reporting**: Missing external scanners always surface `TOOL_UNAVAILABLE` with the underlying OS or import error—never fabricated results.
