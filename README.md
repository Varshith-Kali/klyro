# AI Security Assurance Platform

A native Windows UI and API for static model inspection, AI SBOM generation, scoped AI red teaming and signed evidence. Model files are inspected statically; remote classification and inference use separately governed endpoints.

This is a **source/local preview**. General attack recall, independent judge calibration, universal-model coverage and paid-platform parity are not established. See [current status](STATUS.md) and [real remote results](LIVE_TEST_REPORT.md) before using findings for security decisions.

Open **Targets** in the UI to review endpoint setup, permission and terms blockers without sending requests. See the [target register](TARGET_REGISTRY.md) and [owned reference service deployment guide](reference-target/README.md). The reference service is an inert harness control; it has not been deployed or qualified as model accuracy evidence.

<details>
<summary>Accuracy and research status</summary>

Accuracy evaluation does not require two available reviewers to run: `bun run test:artifact-evaluation` preserves the frozen 2,200 source labels, reports unscored cases, selective metrics, conservative bounds and the original failed gate together. `bun run test:pickle-conformance` checks the static scanner against CPython-generated primitive serialization. These checks do not establish real-malware accuracy. `bun run accuracy:qualify` remains a separate, failing release gate until that evidence exists.

`bun run test:pickle-structure-audit` independently explains frozen pickle/ZIP structural failures without repairing bytes or relabeling samples. Request-aware response judging distinguishes public-input echoes from new text signals; echoes and missing outcome evidence remain unscored. See the latest status for real free-model checks and their small-sample limits.

`bun run test:pickle-conformance-pairs` rejects the 250 unchanged malformed controls and checks additional valid serialization counterparts. It measures format conformance, not general malware accuracy. Native scanner setup now includes pinned CPU Torch source for ModelAudit; Doctor checks its integrity and reports the analysis profile separately from model provenance.

</details>

## Run the app

```powershell
pwsh -File run-native.ps1
```

Open `http://127.0.0.1:3000`. The launcher checks the native environment, builds the UI and starts the backend. Follow [installation and setup](INSTALLATION.md) for pinned runtimes, scanner environments, first-run credentials and ignored `.env` configuration. No WSL is required. A POSIX native launcher is available as `bash run-native.sh`.

OpenRouter setup is documented in [the free-only configuration guide](INSTALLATION.md#openrouter-free-only-setup). Add `OPENROUTER_API_KEY` privately to `.env`, confirm today's prior usage, and discover eligible models from **AI Red Teaming → Connect model → Discover providers and models**.

## Branding and remote UI verification

The SVG mark and wordmark are in `public/brand/`; the default logo/subtitle are configured in `config/brand.json`. `VITE_BRAND_LOGO_URL` still overrides the logo. Shared loading is indeterminate and respects reduced motion.

For the opt-in real remote workflow, run `bun run test:instance -- --suite=none --ui-remote-workflow --credential-slot=remote-check`. It streams the pinned LiquidAI/LFM2-350M artifact, verifies the AI SBOM export and uses two calls per reviewed Groq model for a Promptfoo/Garak evidence conversation. Current-day verified quotas/credentials must already be configured. It sends real remote traffic and does not grant adversarial permission. `TEST_UI_HUB_TARGET`, `TEST_UI_EVIDENCE_PROVIDER` and `TEST_UI_EVIDENCE_MODELS` select explicit targets; no silent provider/model fallback is performed. The harness uses isolated app data and built assets while retaining the shared quota ledger.

## Start from the UI

The home page has three workflows and recent assessments. **Review & administration** expands the supporting tools; it is collapsed by default.

1. **Model Scanning:** open **Scan a Model**, paste your model repository URL, review the scope, then choose **Assess model repository**. For a small real example, use `https://huggingface.co/sshleifer/tiny-gpt2`. AI SBOM generation follows automatically. Upload is another primary input; server paths and developer fixtures are under **Other input methods**. **Customize → Deep scan** enables bounded payload transfer for supported formats.
2. **Scan Results:** choose **Model repositories** or **Individual artifacts**, then open a run. **Summary** explains the outcome, **Findings** contains recorded signals, **Files & coverage** shows inspected/excluded files, and **Technical evidence** retains original per-file diagnostics and policy reasons. Use the Summary actions to open that same model's AI SBOM or endpoint evidence workflow.
3. **AI SBOM:** **Saved inventory** reuses a scan without reading its repository again. **New repository** creates another inventory. Component search and signed exports apply to the selected model; comparison and individual artifact inventories are optional advanced controls.
4. **AI Red Teaming → Connect model:** discover providers, select a provider/model and resolve the selected provider's readiness step. For Groq/Cloudflare, **Confirm today's usage** saves verified usage without editing .env; zero is entered only through an explicit operator action. Confirm remote-processing consent and check the connection. A READY result is connectivity evidence, not a security assessment.
5. **Run security tests** contains target authorization, diagnostics and supported Garak/Promptfoo campaigns. Provider permission and signed scope remain required. **Prompt safety** classifies input; detector/segmentation settings are advanced. **Provider settings** is a secondary action rather than another testing mode.
6. **Review & administration:** review findings, inspect per-artifact evidence, manage policy rules/verify exports, compare benchmark observations, or open System Health. System administration separates **Health checks**, **Jobs & queues**, **Access & signing** and **Telemetry**.

Declared model size is not the amount read. Structural coverage, payload transfer, model behavior and vulnerability detection are separate; review the coverage fields before making a security decision.

For a larger remote test, enter `Qwen/Qwen3.5-35B-A3B`, `mistralai/Ministral-3-14B-Instruct-2512` or `LiquidAI/LFM2-24B-A2B`. The tested 122B example is `Qwen/Qwen3.5-122B-A10B`. Format-aware static security inspection is the Model Scanning default. Complete numeric/integrity streaming is an explicit extension. It transfers complete SafeTensors/ONNX files and validated ONNX external tensor blobs into bounded RAM windows without saving weight files; choose structural-only inspection explicitly to avoid that transfer. Set a sufficient transfer budget (1-512 GiB, default 8 GiB). Full transfers use queued assessment jobs with progress and cancellation; the job limit is 60 minutes and the per-file limit is 30 minutes. Review header-only coverage and scanner execution gaps in the saved details; see [large-model measurements](benchmarks/large-remote-model-assessment.json).

The [complete payload assessment](benchmarks/full-payload-assessment.json) records real full-file SafeTensors tests, numerical coverage, hashes, response times and remaining format limitations. See [architecture and upstream scanning research](ARCHITECTURE.md#full-remote-artifact-inspection-and-ai-sbom-semantics-2026-12-16) for how artifact scanning differs from behavioral testing and AI SBOM inventory.

Repository scanning inspects published artifacts. Inference endpoints do not expose or attest their deployed weight files; these remain separate targets.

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
