# AI Model Security Platform

This repository contains a native Windows application for static model-artifact scanning, AI SBOM/AIBOM generation, scoped red-team workflows, findings and policy, signed evidence, an API, and a web console.

## Current assessment

The application builds and its bounded local acceptance checks pass. Full release acceptance is **NO-GO** while distributed Postgres/S3 processing, production range-scan integration, gated Garak/Promptfoo execution, and several large-format and accuracy suites remain incomplete. See [FINAL_REPORT.md](FINAL_REPORT.md), [WORKSTREAM_STATUS.md](WORKSTREAM_STATUS.md), and [PERF_BASELINE.md](PERF_BASELINE.md) for exact results and limitations.

The default verification command runs the full local regression suite, external scanner checks on the two existing small model files (2.5 MB and 520 KB), and a live OSV vulnerable/fixed advisory control. Statistical corpus results are explicitly marked FIXTURE and are not real-world accuracy estimates. No model is loaded or executed.

## Native Windows requirements

- Node.js `v24.24.0` is pinned under `.tools/` and is selected by `run-native.ps1`.
- Python scanner environments and tool versions are recorded by the doctor command.
- WSL and Docker are not required. No Rust sidecar is shipped because no speedup was demonstrated.
- Model test inputs are capped at 100 MB per file and 1 GB total; do not download larger models in this local phase.

## Commands

```powershell
npm ci
npm run doctor
npm run lint
npm test
npm run build
npm run verify-osv-positive-control
npm run verify-all
.\run-native.ps1
```

`npm run clean` removes repository-local build/test output and the platform-owned temporary Hub cache. It does not remove model/tool environments, downloaded model files, or evidence backups.

## Architecture and scale limits

See [ARCHITECTURE.md](ARCHITECTURE.md). The current storage path is single-host SQLite. SafeTensors range inspection is a tested prototype with a test-only zero-disk virtual registry; it is not connected to the production Hugging Face route. [SCALE_VALIDATION_PLAN.md](SCALE_VALIDATION_PLAN.md) contains future-runner templates marked `UNVERIFIED_LOCAL`.
