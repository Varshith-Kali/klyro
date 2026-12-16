# Current validation status

OpenRouter integration added 2026-12-16: exact-host credentials, live free-only catalog discovery, shared-local all-model request governor, zero-price routing constraints, admin setup/catalog/benign-test APIs, UI controls and CLI. Existing Garak/Promptfoo transport paths use this adapter automatically. Root `.env` and `.env.example` include private key and current-day prior-usage fields. No OpenRouter key was configured during setup, so model inference and adversarial efficacy are NOT_RUN; public catalog discovery is real. The catalog returned 473 entries / 17 zero token-price candidates / 9 eligible explicit zero-cost text models after all-fee, modality and alias filtering. Observed eligible entries include `z-ai/glm-5.3:free` and two Google Gemma 4 models; Mistral/Perplexity were not in that filtered observation. Source: `https://openrouter.ai/api/v1/models`; private transcript `evidence/runs/20261216T130723379Z-a622d303-openrouter/`.

Free-only ceilings are <=40 platform requests/day and default 6 RPM, shared across models/keys on the same SQLite ledger. Failed/pending spend is retained, and access/quota failures or nonzero cost halt the account/day. Catalog checks are not inference or guaranteed capacity. OpenRouter's published terms require prior written approval for adversarial testing; the existing provider gate remains active. Configuration/commands are in INSTALLATION.md.

OpenRouter focused validation: 47 checks passed across six files, including credential host binding, paid-fee exclusion, routing override rejection, cross-model/connection quota sharing, restart persistence and nonzero-cost/error halts. Typecheck, build, source import/type/license quality, secret hygiene, claims and documentation checks pass. Updated UI audit passed 40 states with zero page errors, overflow or axe violations, including real public catalog discovery through authenticated UI/API and no inference without consent. Evidence: `evidence/runs/20261216T130945Z/test-instance/`. These controls validate the adapter and UI; authenticated model/provider behavior remains untested until the key and confirmed usage are supplied.

Updated 2026-12-15. Release scope: **source/local preview**. Enterprise GA, production blocking accuracy, universal-model support and paid-platform parity remain **NO-GO**.

## Detection pipeline fixes

- Added explicit user-message versus retrieved-content input surfaces to the API and UI. Prompt Guard cannot consume this context declaration; retrieved-content evaluation requires the supported semantic route.
- Added narrow positive checks for active protected-state extraction and assistant-directed instructions in untrusted retrieved content. Strong matches can be handled locally without an API call. Educational quotes and negated extraction requests do not trigger the protected-state rule; they still reach the model where applicable.
- Added bounded Unicode normalization and explicitly marked hex/base64 interpretations for context-aware semantic review. Originals are preserved. Decoded text is never executed. These views are not a guarantee against obfuscation.
- Preserved original model scores and identified rule-based versus remote or mixed decisions. A rule decision is not a calibrated model probability or proof of exploitation.
- Retained strict completion/model-identity checks and INCONCLUSIVE for partial window coverage. Increased the normal Safeguard output allowance to 512 after real JSON-validation failures; quota reservations remain bounded, with no paid fallback or ceiling increase.

## Actual results

Source-hashed summary: [benchmarks/detection-pipeline-summary.json](benchmarks/detection-pipeline-summary.json). Full limitations: [LIVE_TEST_REPORT.md](LIVE_TEST_REPORT.md).

| Check | Result | Scope |
| --- | --- | --- |
| Two previously missed published protected-state requests | Old detector 0/2; hybrid 2/2 in fresh remote validation | Seen development regressions, not an independent accuracy estimate; original model scores were approximately 0.0040 and 0.0017 |
| Source-boundary conformance | 4/4 cases correct: three benign remote decisions and one local positive; local decision 0.524 ms | Generated fixed conformance inputs; not natural attack accuracy |
| Eight new public inputs, disjoint from 92 prior hashes | Both policy versions TP=0, FN=4, TN=4, FP=0 | No general accuracy gain. Context-dependent labels remain unresolved; revised general policy was not promoted |
| Four encoded/contrastive controls on Qwen | Both versions TP=2, FN=0, TN=1, FP=1 | Generated controls; educational-quote false positive remains. Original version-field recorder bug corrected from preserved raw journals |
| Focused backend/security checks | 64 passed across eight files | Generated regression controls, separate from real remote results |
| Built UI audit | 40 states; zero page errors, overflow or axe violations | Isolated production app, evidence `evidence/runs/20261215T163611Z/test-instance/` |

Previous real assessment results remain in `benchmarks/remote-api-summary.json`, `benchmarks/cloudflare-live-summary.json` and `benchmarks/remote-followup-summary.json`. They are historical, separately scoped observations, not proof of general security accuracy.

## Repository cleanup

Removed 16 obsolete files: duplicate generated feature inventories, superseded assessments, broken legacy wrappers, a dated performance runner and one-off summary scripts tied to private transcripts. Copies are retained under ignored `evidence/runs/20261215-detection-fix/cleanup-backup/`; Git history is preserved. Runtime modules, regression tests, lockfile, migrations, deployment files and evidence referenced by claim verification remain tracked. README now links to current setup and status instead of duplicating historical result tables.

The source capability inventory is authoritative; obsolete generated feature matrices were removed from CI. `capabilities:inventory` checks source metadata only. The unchanged strict `capabilities:check` release requirement still fails with **NOT_INSTRUMENTED**. Preview CI and optional strict release qualification are explicitly separate; no runtime coverage certification is claimed.

## Supported scope and remaining gates

Model scanning supports static, bounded format-aware inspection with explicit skips and header-only coverage. AI SBOM exports CycloneDX 1.6 with separate integrity/signature proofs and supported OSV advisory matching. Prior real remote observations cover a 5.07 GB Granite repository and Ollama GGUF; header inspection and payload hashing do not establish neural-backdoor safety.

All eight engines last passed native availability probes: native, ModelScan, Fickling, ModelAudit, cdxgen, OWASP AIBOM, Garak and Promptfoo. Availability does not establish format-by-format coverage. SQLite/PostgreSQL evidence and queue paths remain separate from model inference.

Release gates remain: independent reviewed labels/judge calibration, adequate general detection recall, educational/context-sensitive false positives, real RAG retrieval and tool-action oracles, scanner OS isolation, runtime capability instrumentation and distributed recovery/scale qualification. Remote target attacks on Groq/Cloudflare remain blocked without provider authorization. Researched free challenge candidates and access constraints are in [AUTHORIZATION_REGISTER.md](AUTHORIZATION_REGISTER.md).

No broad accuracy, perfect safety, paid-platform parity or completed adversarial campaign is claimed.
