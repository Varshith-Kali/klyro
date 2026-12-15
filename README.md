# AI Security Assurance Platform

> Historical measurement references resolve through `claims/claims.json`; current acceptance is maintained in `STATUS.md`.
> Publication scope: documented source/local preview. Enterprise production/GA, universal-model coverage and paid-platform parity remain **NO-GO**; see `STATUS.md` and `COMPETITIVE_MATRIX.md`.

Static model artifact inspection, multi-format zero-disk range scanning, AI SBOM/AIBOM generation with live OSV advisory matching, scoped LLM red teaming, policy evaluation, signed relational evidence chain, and Ed25519-signed evidence bundles.

Real remote Groq/Hugging Face observations are available in the Benchmarks UI and [LIVE_TEST_REPORT.md](LIVE_TEST_REPORT.md). Remote latency/integration checks passed, but measured defensive attack recall was inadequate; do not treat this preview as production protection. [INSTALLATION.md](INSTALLATION.md) covers private key setup, model permissions, quota configuration and remote commands. Input classification and target-exploitation testing are separate capabilities.

## Quick Start

On Windows, run the native preflight, version checks, build, and local server with:

```powershell
pwsh -File run-native.ps1
```

This starts the UI and API at `http://127.0.0.1:3000`. The launcher uses the repository-pinned Node and Bun under `.tools` when present. For direct commands in PowerShell, add the pinned Bun to this shell's `PATH` first:

```powershell
$env:PATH = "$((Resolve-Path .tools/node-v24.24.0/node-v24.24.0-win-x64).Path);$((Resolve-Path .tools/bun-1.4.5/bin).Path);$env:PATH"
bun install --frozen-lockfile
bun run dev          # Build the React console, then start the API + UI on port 3000
bun run worker       # Run standalone decoupled queue worker (SQLite or PostgreSQL)
bun run build        # Production frontend bundle
```

POSIX native launcher: `bash run-native.sh`.

## Verification & Evidence Commands

| Command | Purpose | Status / Scope |
| --- | --- | --- |
| `bun run test` | Default unit, integration, evidence-store & security suite | `CLOUD_RUN`: 152/153 passed, 0 failed, 1 host-only skipped [CLAIM:CLM-VITEST-PASSED] [CLAIM:CLM-VITEST-FAILED] [CLAIM:CLM-VITEST-SKIPPED-HOST] |
| `bun run test:host` | Host-only real small model tests | `UNVERIFIED_LOCAL` [CLAIM:CLM-LOCAL-REAL-MODELS] |
| `bun run check:quality` | Circular imports, strict `any` hygiene & SPDX license inventory | `CLOUD_RUN`: 0 cycles, 16 permissive deps [CLAIM:CLM-QUALITY-CIRCULAR] [CLAIM:CLM-QUALITY-LICENSES] |
| `bun run test:mutation` | Programmatic source mutation gate (`verdict.ts`, `codec.ts`) | `CLOUD_RUN`: 100% kill score [CLAIM:CLM-MUTATION-SCORE] |
 | `bun run bench:evidence -- --database <migrated-db>` | 30-sample real-data SQLite evidence-query timings; host-specific and not a scale claim | See local evidence run referenced in `STATUS.md` |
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
| `node bin/verify-bundle.mjs <bundle.json>` | Zero-dependency offline Ed25519 evidence bundle verification | Exits 0 valid, 1 tampered (1-release alias: `bin/warden-verify.mjs`) |
| `pwsh -File scripts/verify-host.ps1` | Fail-fast host verification kit for native engines, real models & browser audits | `UNVERIFIED_LOCAL` [CLAIM:CLM-LOCAL-WINDOWS-ENGINES] [CLAIM:CLM-LOCAL-REAL-MODELS] [CLAIM:CLM-LOCAL-BROWSER-E2E] |

## Security & Safety Guarantees

- **No Model Execution**: Model artifacts are inspected purely statically or via bounded HTTP range reads; model weights and pickles are never loaded or executed.
- **Scoped Red Teaming**: All outbound red-team requests require an Ed25519-signed scope, explicit host allowlist, redirect refusal, hard request/token/USD/time budgets, and a live kill switch.
- **Honest Tool Reporting**: Missing external scanners always surface `TOOL_UNAVAILABLE` with the underlying OS or import error—never fabricated results.
- **Zero-Trust API & Evidence Isolation**: Strict SSRF guards, argv-only subprocess execution (zero `shell: true`), log/XSS/prompt-injection sanitization, secret redaction, RBAC, and tenant-scoped relational evidence isolation.

Routine development check: `bun run test:core` (focused category suites in an isolated authenticated instance). Current results and remaining gaps: [STATUS.md](STATUS.md). Public product research and comparison limits: [COMPETITIVE_MATRIX.md](COMPETITIVE_MATRIX.md).

Remote assessment workflow: [INSTALLATION.md](INSTALLATION.md#remote-model-assessment). Large-model results and bounded coverage: [STATUS.md](STATUS.md).
