# AI Security Assurance Platform

A native Windows UI and API for static model inspection, AI SBOM generation, scoped AI red teaming and signed evidence. Model files are inspected statically; remote classification and inference use separately governed endpoints.

This is a **source/local preview**. General attack recall, independent judge calibration, universal-model coverage and paid-platform parity are not established. See [current status](STATUS.md) and [real remote results](LIVE_TEST_REPORT.md) before using findings for security decisions.

## Run the app

```powershell
pwsh -File run-native.ps1
```

Open `http://127.0.0.1:3000`. The launcher checks the native environment, builds the UI and starts the backend. Follow [installation and setup](INSTALLATION.md) for pinned runtimes, scanner environments, first-run credentials and ignored `.env` configuration. No WSL is required. A POSIX native launcher is available as `bash run-native.sh`.

OpenRouter setup is documented in [the free-only configuration guide](INSTALLATION.md#openrouter-free-only-setup). Add `OPENROUTER_API_KEY` privately to `.env`, confirm today's prior usage, and discover eligible models from **AI Red Teaming → OpenRouter · free models**.

## What the platform does

- **Model Scanning:** inventories repository files, applies format-specific static inspection and external engines, and reports scanned, skipped, unsupported and header-only coverage explicitly. Hashing all bytes does not prove model behavior safe.
- **AI SBOM:** builds component inventories, matches supported OSV advisories and exports CycloneDX 1.6 with separate signature proofs.
- **AI Red Teaming:** plans authorized probes from declared target capabilities, runs supported Garak/Promptfoo profiles and retains scope, budget and result provenance. Defensive input classification is separate from target exploitation.
- **Evidence:** stores tenant-scoped results in SQLite or PostgreSQL and verifies signed evidence bundles.

## Development checks

Use the repository-pinned Node/Bun versions described in [INSTALLATION.md](INSTALLATION.md).

```powershell
bun install --frozen-lockfile
bun run lint
bun run test:core
bun run build
bun run capabilities:inventory
bun run check:secrets
bun run claims-check
```

`capabilities:inventory` checks source metadata only. The separate strict `bun run capabilities:check` release gate still requires runtime instrumentation; preview CI does not certify release readiness.

`test:core` uses an isolated authenticated instance. Run broader suites when a change affects them. Generated regression controls do not measure real-model accuracy. Older verified measurements remain in `claims/claims.json` and [PERF_BASELINE.md](PERF_BASELINE.md); they are historical evidence, not current release acceptance.

## Repository map

| Location | Purpose |
| --- | --- |
| `server/`, `server.ts` | API, engines, provider adapters, storage and workers |
| `src/` | React UI and focused regression tests |
| `tools/`, `scripts/` | Pinned engine setup, launchers and reproducible checks |
| `tests/`, `schemas/`, `migrations/` | Integration controls, contracts and database migrations |
| `benchmarks/`, `claims/`, `evidence/cloud-runs/` | Redacted measured summaries and referenced verification evidence |
| `data/`, `.env`, `evidence/runs/` | Ignored local state, credentials and private transcripts |

[Architecture](ARCHITECTURE.md) · [Tool comparison and limits](COMPETITIVE_MATRIX.md) · [Provider authorization](AUTHORIZATION_REGISTER.md) · [Contributing](CONTRIBUTING.md)
