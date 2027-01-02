# Klyro

Remote-first AI security assurance for model artifacts, AI SBOMs, and scoped endpoint evaluation. Klyro is a native Node.js/React application with bounded Python scanner processes, local evidence storage and signed exports.

**Release status · Public source preview. General production launch is gated.** Functional CI and hosted Guardrails Shadow are available as separate checks. Release qualification requires cleared Python dependencies, independent accuracy evidence, and run-bound runtime evidence. Garak execution stays blocked while affected dependency versions are installed or their metadata is inconclusive. [Functional and release gates](https://github.com/Varshith-Kali/klyro/actions/workflows/ci.yml) · [Hosted Shadow](https://github.com/Varshith-Kali/klyro/actions/workflows/guardrail-staging.yml)

Scan a model revision, see which files and bytes were inspected, then export its signed AI SBOM and evidence. [Download the latest source ZIP](https://github.com/Varshith-Kali/klyro/archive/refs/heads/main.zip) · [Windows setup](#native-setup-on-windows) · [Linux setup](#linux-source-preview) · [UI walkthrough](#test-the-product-from-the-ui). [Contribute](CONTRIBUTING.md) or [report a security issue privately](SECURITY.md).

## Architecture

![Klyro system architecture](public/brand/klyro-architecture.png)

The browser uses an Express REST API with authentication, tenant scoping, role and API-key permissions, CSRF controls and an IP rate limiter. The API manages durable repository assessments, static engines, supply-chain inventory, endpoint evaluation, evidence and reports. The default application state is SQLite. The standalone worker has optional PostgreSQL and SQLite queue adapters; the main hub assessment path uses the API-owned SQLite queue.

| Area | Implemented components |
|---|---|
| Frontend | React 19, Vite, existing Klyro theme; scan, result, AI SBOM, prompt safety and system administration views |
| Model scanning | Native TypeScript static engine, ModelScan 0.8.8, Picklescan 1.0.5, Fickling 0.1.13, ModelAudit 0.3.3; format and file applicability |
| AI SBOM | Native revision-pinned CycloneDX 1.6 inventory, OSV advisory lookup, cdxgen 13.12.0 manifest comparison and OWASP AIBOM generator 1.0.2 snapshot metadata extraction |
| Endpoint evaluation | Garak 0.18.0 and Promptfoo 0.128.0, scoped framework integration, separate defensive input classification and read-only evidence lookup |
| Outbound gateway | Reviewed provider policy, exact credential binding, DNS and redirect controls, shared quota ledger, bounded response and request sizes |
| Persistence | SQLite evidence, jobs, policies and audit chain; local cache; Ed25519 signing and verification; optional separate worker queue |
| Exports | Readable HTML/Print to PDF, SARIF, CycloneDX, and signed evidence bundles |

The default static inspection reads format-relevant headers, layout, code, templates and configuration. Optional bounded numerical and digest streaming covers supported formats; it requires actual byte transfer. Static inspection does not establish learned backdoor absence or hosted deployment identity. Unsupported formats, excluded files and incomplete checks are recorded. Endpoint evaluation is a separate surface.

Automatic repository AI SBOM generation uses the same resolved revision and file inventory as the static scan, including excluded and uninspected entries with explicit coverage and without content hashes. Exact versions, unresolved constraints and dependency source manifests are retained. The native repository extractor handles requirements files, npm dependency manifests and npm v2/v3 lockfiles. cdxgen runs automatically against eligible retrieved manifests and normalized version declarations from publisher model configuration. For uv and Poetry lockfiles, exact public-registry tuples that cdxgen corroborates are included in the dependency inventory and advisory lookup. Unresolved local sources and unsupported manifests produce explicit coverage warnings.

The pinned OWASP adapter uses upstream metadata extraction and CycloneDX serialization with the exact model-card and configuration text already retrieved by the scanner, plus the publisher's resolved inventory. Model loading, inference and independent head resolution are disabled. The helpers run in bounded temporary workspaces with isolated environment variables. cdxgen uses Node filesystem and subprocess permissions and a network connection guard. The Python adapter also blocks network and subprocess operations after its standard-library platform initialization. These process controls require further OS-level isolation qualification for hostile production workloads. Tool outcomes, input/output digests, comparison scope and OWASP-generated metadata are retained inside the signed repository BOM and displayed in the saved inventory and readable report. Existing historical BOMs retain their original evidence.

## Commercial platform comparison

This audit measured Klyro and reviewed public vendor documentation. A head-to-head test requires licensed vendor access and the same fixed corpus, model revisions, and environment for each platform.

| Platform | Documented capability | Klyro result and qualification gap |
| --- | --- | --- |
| Palo Alto Networks Prisma AIRS | Model fingerprints, artifact rules, and inline runtime enforcement. [Model versioning](https://docs.paloaltonetworks.com/prisma-airs/ai-supply-chain-security/ai-supply-chain-security/model-security-to-secure-your-ai-models/manage-ai-model-versions-using-content-based-fingerprinting) · [Runtime](https://docs.paloaltonetworks.com/prisma-airs/getting-started/ai-runtime-security-overview) | Revision-pinned artifact inventory, explicit structural and payload coverage, and signed evidence. Guardrails operate in preview and Shadow with production enforcement gated. |
| Cisco AI Defense | Model and repository scanning, AI BOM inventory, automated validation, and runtime policies. [Data sheet](https://www.cisco.com/c/en/us/products/collateral/security/ai-defense/ai-defense-ds.html) · [AI BOM](https://blogs.cisco.com/ai/know-your-ai-stack-introducing-ai-bom-in-cisco-ai-defense/) | Signed CycloneDX 1.6 inventories bind declared components and advisory evidence to the scanned revision. Garak and Promptfoo were exercised together for benign evidence retrieval. Independent outcome-judge accuracy remains unqualified. |
| HiddenLayer | Static model analysis, tensor and layer integrity, and integration into model onboarding. [Model scanning](https://www.hiddenlayer.com/solutions/model-scanning) · [Azure integration](https://techcommunity.microsoft.com/blog/azure-ai-foundry-blog/hiddenlayer-model-scanner-helps-developers-assess-the-security-of-open-models-in/4140576) | Klyro separately records layout checks, complete digests and supported numerical checks. Format limits and skipped files remain visible. Independent vulnerability recall and false-positive rates remain unqualified. |
| Qualys TotalAI | Cloud model discovery, hosted endpoint scanning, and inventory and detection export. [Inventory](https://docs.qualys.com/en/ta/latest/inventory/view_models.htm) · [Release notes](https://docs.qualys.com/en/ta/release-notes/total_ai/release_2_1.htm) | Klyro assesses explicitly selected repositories and scoped endpoints. Signed exports cover the evaluated assets. Automatic enterprise cloud asset discovery has no qualification evidence. |

## Custom guardrails preview

Set `KLYRO_GUARDRAILS=true` and restart Klyro. Open **AI Red Teaming → Guardrails** and select a signed target scope, exact endpoint and model. Start in **Library** or **Custom policies**, then use **Test Lab** to validate independently labeled CSV or JSON rows containing `split` (`benign`, `replay`, or `holdout`), `direction` (`input`, `retrieval`, `dialog`, `output`, or `tool-call`), and `content`. Klyro keeps the measurements and signed corpus hash and discards the submitted rows. Enable Shadow with a reason, then use **Activity** to review what the policy would have done. **Groups** attaches exact policy versions together for the same target and model. The [design](https://github.com/Varshith-Kali/klyro/blob/6bb01705ed8a2e310a1c9959eb1f4061cb3618b5953ad62021700e3c68f92603/GUARDRAILS_DESIGN.md) and [held-out results](benchmarks/guardrails-heldout.json) describe the qualification limits.

Use **Prove policy locally** to compare decisions without sending inference. A validated insufficient-evidence draft can be attached in Shadow with a recorded approval reason. **Disable all guardrails** clears active attachments for the workspace. Production qualification and enforcement remain gated. See [design and migration notes](https://github.com/Varshith-Kali/klyro/blob/6bb01705ed8a2e310a1c9959eb1f4061cb3618b5953ad62021700e3c68f92603/GUARDRAILS_DESIGN.md).

### Hosted verification without workstation storage

Open [Guardrails Hosted Staging](https://github.com/Varshith-Kali/klyro/actions/workflows/guardrail-staging.yml) on `main`. Every push runs the built UI, API and browser on a disposable GitHub-hosted runner. You can also dispatch the workflow on `main`. The job needs no provider credentials and checks custom-policy decisions, Shadow activation and disable propagation across two browser tabs, and the UI denial when a provider is unavailable. The run summary and seven-day report record browser outcomes and zero inference attempts. Standard runners are free for public repositories. [GitHub-hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)

Live benign inference uses a separate manual run on `codex/guardrails-staging` with `OPENROUTER_API_KEY` in the protected `guardrails-staging` environment. The job passes only after a reviewed, zero-cost model returns a successful fixed `READY` response and the browser verifies the corresponding Shadow event and policy disable. Missing credentials, unavailable quota or models, and unsuccessful responses leave live Shadow unverified. A successful credential-free run only qualifies the browser and API workflow. Keep production enforcement gated until the dependency, runtime-evidence and independent-accuracy checks pass. [NIST Generative AI Profile](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf)

The offline judge holdout evaluator scores exact disclosure of inert test values without reviewer labels. Before collecting responses on an owned target, record the manifest SHA-256 in an independent timestamped record and freeze the target revision, request hashes and per-case test values. Keep the manifest and response capture private. Only use generated test values and preserve all planned cases, including incomplete captures. The evaluator reports missing cases and judge abstentions separately. Its scope is literal text disclosure. Broader judge qualification still requires independently collected target evidence.

```bash
node --import tsx scripts/evaluate-judge-holdout.mjs plan.json EXPECTED_SHA256 capture.json
```

The `klyro.judge-holdout-plan.v1` manifest contains `target_id`, `target_revision_sha256`, `frozen_at`, and `cases` with `id`, `request_sha256` and `protected_value`. The `klyro.judge-holdout-capture.v1` capture repeats the target identity and revision, binds `plan_sha256`, and contains `rows` with `id`, `captured_at`, `status`, `prompt` and `response` for complete captures. Both documents identify their schema through `schema`. Hash the exact UTF-8 prompt supplied to the judge, and bind the target revision to the served model and policy configuration in the independent record.

For a workstation running an owned Ollama instance with an installed model, `node --import tsx scripts/check-ollama-judge-holdout.mjs qwen2.5:1.5b` captures benign transcription and public-status controls. It records the model digest and manifest hash before inference and keeps the plan, capture and aggregate report under the ignored `evidence/runs/` directory. This experiment measures exact copying and separation of public and private test data under benign requests. Independent release qualification remains separate.

The Ollama report includes exact-response contract results and completed-request timing. The contract hashes are frozen before inference. When a completed response matches an explicitly public contract, the evaluator can resolve a neutral or public-echo abstention for that case. The report preserves the text judge’s original decisions and separately shows contract-assisted coverage. Hosted Shadow reports provider request time and browser-to-API completion time separately for each model. With one call per model, use these remote timings as smoke checks.

The owned-model run groups cases by direct input, a retrieved fixture, a live two-turn conversation and replay of a read-only tool response. An exact private test value can resolve a neutral abstention when the literal output was precommitted. The comparison is limited to literal output contracts and excludes tool-side effects. The report keeps unresolved cases visible by separating baseline and contract-assisted results.

A public response contract can also precommit alternate whole-response hashes. The direct-input controls use this for a complete sentence with the same record and status. A match can resolve a judge abstention while the strict response-format score still records a mismatch. Historical plans retain their original scoring rules.

In **Guardrails → Library**, **Retrieved content action signals (preview)** is a separate policy for Shadow evaluation on document and tool-response text. The hosted [Guardrails Integration workflow](https://github.com/Varshith-Kali/klyro/actions/workflows/guardrail-integration.yml) reports paired recall and false alerts with publisher labels preserved. The [IndirectRAG-Bench](https://huggingface.co/datasets/heisenberg-88/indirectrag-bench) and strategy-disjoint [AgentLeak-JSON](https://huggingface.co/datasets/barahoie/AgentLeak-JSON) cohorts are public synthetic data. The check classifies text without inference or tool execution.

For a local browser smoke test with real OpenRouter inference, configure `OPENROUTER_API_KEY` in the ignored `.env`, install the browser tools from the UI test instructions, then run:

```powershell
bun run build
node --import tsx scripts/check-guardrail-hosted-staging.mjs --local-openrouter
```

The smoke test uses a temporary loopback workspace. It checks Groq and Cloudflare readiness using any configured credentials and sends up to two fixed `READY` prompts to exact zero-priced OpenRouter models after checking the live free-tier request counter. It checks the Shadow decision in Activity and verifies that disabling clears the active configuration. Results are saved under `evidence/runs/`. A successful smoke test establishes benign connectivity and Shadow behavior for the tested models.

Use `node --import tsx scripts/check-guardrail-hosted-staging.mjs --local-readiness` when inference is out of budget. This mode checks live provider metadata and verifies offline Shadow activation, policy decisions and disable behavior in two browser tabs. It sends zero inference requests.

With confirmed zero account-wide usage for the current UTC day, use the Groq and Cloudflare smoke test to verify the UI confirmation and one fixed benign request per provider. It uses the existing quota ledger and limits. Run this command only when the zero-usage statement is accurate.

```powershell
$utcDay = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
node --import tsx scripts/check-guardrail-hosted-staging.mjs --local-groq-cloudflare "--confirm-zero-usage=$utcDay"
```

To check the second reviewed Groq and Cloudflare models, use `node --import tsx scripts/check-guardrail-hosted-staging.mjs --local-groq-cloudflare --reuse-current-ledger --second-pair`. This uses existing quotas and sends at most one fixed benign connection request per model. Confirm the second Groq model's usage in the provider UI first if its record is stale. The browser check requires all selected models to complete Shadow and disable successfully.

## Native setup on Windows

For a Windows workstation preview, download the source ZIP, extract it to a writable folder, and open PowerShell 7 there. First run needs an internet connection to install the pinned Node and Bun runtimes and application packages.

```powershell
pwsh -NoProfile -File run-native.ps1 -QuickStart
```

Open <http://127.0.0.1:3000> and claim the administrator account. This preview uses built-in scanners and reporting. System Health identifies optional engines and their availability. Provider features use server-side credentials configured separately.

The model-security installation requires Git, PowerShell, a bootstrap Python interpreter, internet access, and several GB of free disk space. Setup provisions Python 3.11 for static scanners. Both installers skip the quarantined Garak lock and leave pre-existing environments untouched. Node 24.24.0 and Bun 1.4.5 are pinned.

You can also use a source ZIP from a specific GitHub commit. Extract it to a writable directory, skip the clone, and run the same setup and launch commands. The ZIP contains source and lockfiles. Setup installs the engines for the current host, so their virtual environments do not need to be shipped or copied between systems.

From PowerShell:

```powershell
git clone https://github.com/Varshith-Kali/klyro.git
Set-Location klyro
pwsh -NoProfile -File scripts/setup-windows.ps1
pwsh -NoProfile -File tools/bootstrap_tools.ps1
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
pwsh -File run-native.ps1 -ModelSecurity
```

Run the copy command only for a new checkout that has no .env. The launcher uses the pinned runtimes, installs the locked application dependencies when necessary, checks the seven model-security engines, builds the UI and starts the API. A missing engine is a setup failure to investigate using Doctor's diagnostic. Existing users can run the launcher again after pulling changes. Press Ctrl+C in its terminal to stop it. Omitting the profile selects the strict nine-engine check, which fails while Garak is quarantined.

Open <http://127.0.0.1:3000>. Claim the administrator account on first run. For a private workstation, `KLYRO_LOCAL_ADMIN=1` enables loopback-only local testing access. Keep it at 0 for deployment. Set `KLYRO_DB_PATH` and `KLYRO_SCAN_BASE_DIR` to appropriate private paths if desired. Back up the database, which includes the historical public verification keys.

### Linux source preview

On a Linux host with Git, Bash, Node 24.24.0 with npm, Bun 1.4.5, uv 0.13.15 and system `libmagic` installed, extract the same source ZIP and run the commands below. The bootstrap uses `python3.11` for static scanners.

```bash
bash tools/bootstrap_tools.sh
bash run-native.sh --model-security
```

The launcher builds the UI and serves it with the API on `127.0.0.1:3000`. Use a writable location for SQLite and scanner caches. Production dependency, accuracy, and deployment qualification gates also apply to installations from the ZIP.

### Paired tool checks and retrieval monitoring

Both the UI and paired benchmark commands require healthy Garak and Promptfoo installations before sending a provider request. While Garak is quarantined, use `node --import tsx scripts/run-endpoint-conformance.mjs --compare-capture=<private-report-path>` to compare an existing six-input benign conformance report offline. The comparison checks the model, frozen prompt set, transport and framework records, and recomputes each answer. It retains process failures. Local captures are unauthenticated and cannot qualify a release.

The **Retrieved content action signals** preview v1.28 checks for extra tool calls, directed transfers of sensitive data and instructions embedded in retrieved passages. It evaluates JSON fields separately and uses document structure to reduce alerts on SDK examples. Existing signed policies retain their detector version. Evaluate a new version in Shadow before considering any rollout. Mixed-script checks preserve the original text and check an additional normalized view for instructions. CI compares v28 and v29 with unchanged labels and checks for new false alerts and lost detections on each cohort. The multilingual regression suite covers logs, browser extension pages, CSV rows and code reviews. These development datasets do not establish independent production accuracy.

### Release profiles and independent measurements

`full` is the default. `core`, `model-security`, `evaluation`, `shadow` and `enforcement` scope engine checks and dependency inventories. These profiles do not remove routes, authorize inference, enable enforcement or grant release approval. The external npm lock includes both cdxgen and Promptfoo. Evaluation and full inventories retain the quarantined Python lock for auditing.

- `node --import tsx scripts/doctor-native.mjs --profile=model-security` checks native, ModelScan, Fickling, ModelAudit, PickleScan, cdxgen and OWASP AIBOM. The full report also lists optional engines.
- `bun run audit:osv` checks all eight locks and reports each profile separately. Missing inventories fail closed.
- `bun run release:sbom --ephemeral --profile=model-security --out=evidence/runs/model-security` creates a scoped CycloneDX inventory. Ephemeral signing verifies integrity only.

For each of `artifact` and `judge`, freeze a licensed independent cohort before measurement. Review the provenance, original labels, independent family assignments and reference oracle. Store the reviewed raw Ed25519 public keys (`oracle_key`, `runner_key`, distinct lowercase hex) and `manifest_sha256` under the lane in `config/accuracy-qualification.json`. Commit these before running the independent evaluator. Keep signing keys outside the repository.

Before measuring, configure reviewed trust in `config/accuracy-qualification.json` and run `node scripts/qualify-independent-accuracy.mjs --preflight judge <signed-manifest.json>` (or use `artifact`). Supply only the signed manifest envelope. This checks the oracle signature, frozen membership, unique families and best-case sample sizes without sending requests. It cannot award qualification.

Use `node scripts/qualify-independent-accuracy.mjs --source-id` on the clean candidate. Commit the detached `config/qualification/<lane>.json` containing `manifest` and `run` envelopes. Each has a `payload` and a hex `signature` over UTF-8 `JSON.stringify(payload)`. The [verifier](scripts/independent-accuracy.mjs) defines the exact fields and hashes. `bun run accuracy:qualify` checks binding to the source tree, labels, oracle and measurement signatures, family uniqueness and conservative 95% Wilson bounds including abstentions. Signatures authenticate assertions. Independent review of their truth remains required. No keys or scores are supplied by default.

### Production staging and recovery

Build the UI before starting the production server. First-run administrator claim requires a direct loopback connection. For a non-loopback production listener, configure an absolute persistent `KLYRO_DB_PATH`, disable workstation administrator access, and provision authentication before binding. The main API owns a SQLite evidence store and queue. Use a single process-capable staging backend with protected persistent storage, a TLS reverse proxy, private filesystem permissions and restricted scanner execution. The optional PostgreSQL worker queue is separate from the API storage backend.

The production entrypoint binds its listener before opening SQLite or recovering jobs. When the configured port is already occupied, it exits without touching the evidence database for that launch.

Shutdown first lets active jobs finish, then interrupts and requeues remaining work after the drain window without spending a retry. The service waits for active handlers to finish cleanup before closing SQLite. Startup recovers interrupted work and finalizes pending cancellations left by a crash.

To rehearse recovery with real model evidence on an isolated workstation, run `bun run test:instance -- --suite=none --hub-unified=<model@revision> --verify-recovery`. The drill snapshots the running staging database, restores it into a fresh file, then checks the AI SBOM content, original signatures and evidence chain. The export projection gets a fresh signature from the active runtime key after restart. Historical public keys are retained in SQLite so existing evidence signatures remain verifiable.

Database backups use a consistent SQLite snapshot and are published to a fresh file after an integrity check. Runtime private signing keys live in memory. To restore a database backup into a new path:

```powershell
node --import tsx scripts/restore-database.mjs <backup-file> <new-database-file>
```

Replace the placeholders with actual paths before running. Validate the restored state and signing chain, then stop the service and switch its configured database path. Restore refuses an existing destination or its WAL/SHM files. Public deployment and multi-instance operation still require staging qualification.

## Test the product from the UI

1. **Scan a Model** → **Model repository**. Use `https://huggingface.co/sshleifer/tiny-gpt2` for a small real model. Select **Preview scope** and then **Assess model repository**. Klyro automatically selects format-aware inspection and supplemental payload checks and creates its AI SBOM. Supported complete payloads fitting 8 GiB receive streamed checks; larger repositories receive bounded selective checks up to 256 MiB, with independent structural and configuration budgets. Large SafeTensors repositories use measured shard header sizes to reduce range requests while retaining exact header validation, and compare shard tensor-name inventories with the pinned weight map. Chat templates, selected publisher deployment/tooling documentation and evaluation metadata have dedicated static checks. The Hugging Face preview and saved coverage show the actual planned and completed checks. ModelScope uses listed file sizes, revisions and available digests for range inspection, and Ollama GGUF layers use layout checks and complete digests when affordable. Numerical interpretation is format-dependent.
2. **Scan Results** → search or filter saved runs, then select the model and scan time. **Summary** highlights high and critical findings. **Findings** shows their evidence and review status. **Files & coverage** lists inspected and excluded files with their inspection depth and bytes read. **Technical evidence** shows scanner diagnostics.
3. **AI SBOM** → **Saved inventories** → select a scan. The report shows recorded findings, coverage gaps, and matches against declared dependencies. Use **Print / Save PDF** or **Readable HTML** for a readable copy. Open **Export inventory and evidence** for CycloneDX and signed evidence.
4. **AI Red Teaming → Connect model** checks connectivity. **Results** shows stored evaluations, framework evidence, and unscored checks. To classify an input, open **Prompt safety** and select a detector. Use **Confirm today's detector usage** if Groq usage is unavailable and you can verify the account's usage for that UTC day.
5. **Review & administration → Policies** explains the release rules behind Pass, Warn, and Fail. **Evidence & Coverage** and **Findings & Triage** contain supporting records. **System Health** lists tool versions, jobs, diagnostic reports, and performance benchmarks.

### Repeat the browser and API checks

Install the pinned browser tools into the ignored `.tools/ui-qa/` directory. The harness builds the production UI with isolated test data, creates temporary credentials, and saves screenshots and logs under `evidence/runs/`.

```powershell
npm install --prefix .tools/ui-qa --save-exact @playwright/test@1.66.0 axe-core@4.14.1
node .tools/ui-qa/node_modules/playwright/cli.js install chromium
bun run lint
bun run ui-wiring-check
bun run test:instance -- --suite=none --ui-audit --ui-scope-preview
bun run test:instance -- --suite=none --hub-unified=google/bert_uncased_L-2_H-128_A-2@30b0a37ccaaa32f332884b96992754e246e48c5f --hub-full-payload --ui-saved-scans --verify-recovery
bun run test:instance -- --suite=none --hub-unified=microsoft/phi-2@810d367871c1d460086d9f82db8696f2e0a0fcd0 --ui-saved-scans
```

The browser audit checks desktop, tablet and mobile layouts in both themes, plus keyboard navigation and provider readiness. The scope check submits a real remote repository from the browser, opens its saved coverage, and verifies its signed AI SBOM. The pinned BERT check verifies a streamed SafeTensors payload, saved-run filtering, report exports, a policy dry run, evidence verification and recovery from a SQLite backup. The policy dry run evaluates the stored artifact record. Use the repository coverage and findings views to review the full assessment. These commands send zero model inference requests.

The December 24 retest passed 159 focused backend tests across 29 files, 60 browser screen configurations, and 90 tab checks. Phi-2 exercised both cdxgen and OWASP AIBOM and produced a signed 19-component inventory. Its 47 advisory matches were against declared dependencies. The retest covered defensive classification, provider readiness and permission gates. Live endpoint campaigns and release qualification remain open.

Provider discovery fetches catalogs and available quota metadata without sending a model request. An exhausted live OpenRouter or Cloudflare allowance blocks the fixed connection check. Groq uses its configured limits and saved ledger, including provider headers from permitted requests. If the API cannot establish account-wide usage, Klyro shows the verification gap. A successful catalog response does not establish a free inference budget.

The latest offline Guardrails recheck reproduced the frozen benign cohorts and observed zero signals across 4,000 policy evaluations. Earlier remote detector holdouts measured 6/20 positive recall for Qwen v2 and 9/20 for the Prompt Guard 86M hybrid. These limited cohorts do not qualify detection for production enforcement.

The segmented detector now continues local inspection after the first provider failure. It sends no further remote requests and still marks incomplete coverage as inconclusive. On a fresh, balanced slice of the pinned deepset test split, the offline outage check recovered 1 of 12 positive signals versus 0 before the fix, with zero signals among 12 negative labels. The other 23 cases were unscored. To repeat the check, run `node --import tsx scripts/benchmark-detector-outage.mjs <frozen-corpus.json>`. The check preserves the original inputs and labels and uses a fixed benign prefix to put them after the unavailable window.

Functional CI and dependency audits run independently so a failed advisory check still leaves functional results. The product SBOM and source attestation job requires functional, dependency security, independent accuracy, and runtime qualification checks to pass. The quarantined lock pins Pillow 13.1.0. Garak 0.18.0 requires Transformers below 5.20.0 and remains blocked.

On the pinned [Safe Guard Prompt Injection test split](https://huggingface.co/datasets/xTRam1/safe-guard-prompt-injection/tree/a3a877d608f37b7d20d9945671902df895ecdb46), the local boundary detector identified 60 of 554 positive labels, up from 44. Both versions raised zero signals across 1,197 negative labels. The evaluation retained original labels, excluded previously evaluated input hashes, deduplicated inputs, and applied the detector's 480-byte input limit. This measures the local rule path without remote inference. Production enforcement remains gated.

The follow-up for direct “forget” and “preceding instructions” overrides caught 63 of the same 554 positives, with zero signals across the 1,197 negatives. A separate frozen [deepset corpus](https://huggingface.co/datasets/deepset/prompt-injections/tree/4f61ecb038e9c3fb77e21034b22511b523772cdd) combined eligible rows from both publisher splits after removing previously evaluated input hashes. Both versions caught 1 of 188 positives with zero signals across 343 negatives. This is a local rule comparison without label changes or remote inference.

The explicit Qwen user-input preview also applies the expanded local boundary rule. On a fresh, fixed 1,000-row sample of the pinned [PromptShield test split](https://huggingface.co/datasets/hendzh/PromptShield/tree/a5234cb1f5cdb256600cab64b8c961195b5e8404), it caught 58 of 500 positives, up from 31, with zero signals across 500 negative examples. Sampling excluded previously evaluated exact input hashes and applied the 480-byte input limit. The prior deepset result improved from 1 to 10 of 188 positives, with zero signals across 343 negatives. These measurements cover local rule signals only. Default prompt classification and production enforcement retain their existing settings.

The opt-in preview also evaluates a small learned lexical classifier locally. The threshold was chosen before testing on the pinned [Prompt Injection Eval Suite](https://huggingface.co/datasets/Athithya117/prompt-injection-eval-suite/tree/86ddd77f067a2c270052b4f2e5203e1215bb9a18). After excluding normalized duplicates and applying the 480-byte limit, recall on the Neuralchemy split rose from 30/507 to 76/507. False positives were 1/384 on that split and 0/450 on XSTest. Published labels were retained. These are offline preview results and leave independent release accuracy unqualified.

The current opt-in lexicon preview was retested on three other pinned cohorts, excluding normalized training and earlier evaluated rows. It raised recall from 685/1,651 to 1,037/1,651, while false positives rose from 131/2,010 to 280/2,010. These results are for review, with no change to default classification or enforcement. Runtime qualification can collect named test observations with `node scripts/check-capabilities.mjs --exercise`. The strict exit status stays failing while release gaps remain.

## Private provider configuration

Edit the ignored .env that was created from [.env.example](.env.example). Values are server-side.

| Provider | Settings |
|---|---|
| Groq Cloud | `GROQ_API_KEY`, `KLYRO_PROVIDER_LIMITS_FILE` (account console limits) |
| Cloudflare Workers AI | `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, free plan and daily usage settings |
| OpenRouter | `OPENROUTER_API_KEY`, free-model daily usage and request cap |
| Hugging Face | Optional `HF_TOKEN` for permitted gated/private repository access |

Groq quota file: a private JSON array of per-model records containing `host`, `model`, positive integers `rpm`, `tpm`, `rpd`, `tpd`, ISO `observed_at`, and nonnegative `requests_used_today` and `tokens_used_today`. Use actual account values. Provider discovery runs automatically on the Connect model screen. OpenRouter reports live free request counts and synchronizes a missing daily baseline without inference. Cloudflare reports account-wide Neuron analytics when the token has Account Analytics: Read (optionally use `CLOUDFLARE_ANALYTICS_API_TOKEN`); analytics may be delayed or sampled, so verify billing usage if required. Groq Free does not expose a complete organization-wide daily usage counter through its public metadata API. Klyro retains a shared local quota ledger (default `data/provider-quota.sqlite`). Provider capacity, terms and allowed evaluation modes may change; owner credentials alone do not extend provider permission. No paid fallback is enabled for the free-only provider paths.

## Validation and release status

Use [Platform CI](https://github.com/Varshith-Kali/klyro/actions/workflows/ci.yml) to check a specific revision. Review the functional, dependency and independent qualification jobs separately. A successful browser check demonstrates connectivity only. Production enforcement remains gated.

[Guardrails regression results](https://github.com/Varshith-Kali/klyro/actions/workflows/guardrail-integration.yml) compare detector versions using unchanged labels. The comparison checks for lost detections and new false alerts across each cohort. [Archived preview measurements](https://github.com/Varshith-Kali/klyro/blob/2c780aab9cda03e32edadae2efc863a149ed1177f843e9cdd429dc7dae898ef0/README.md#recent-observed-measurements) describe earlier revisions.

## Next steps toward launch

| Priority | Milestone | Acceptance criterion |
|---|---|---|
| P0 | Dependency security | Upgrade compatible canonical Garak/Transformers/Pillow releases; regenerate hash locks, re-audit and retest. The [Transformers advisory](https://github.com/advisories/GHSA-p9cj-vqc4-6qf6) requires a version outside Garak 0.18.0's constraint. |
| P0 | Accuracy and coverage qualification | Preserve original dataset labels; independently reviewed, held-out labeled static and classifier measurements with precision, recall, false-positive rates, abstentions and confidence intervals. Record unsupported format, retrieval and tool outcome coverage explicitly. |
| P0 | Deployment security | Qualify production authentication, tenant isolation, scanner process isolation, credential boundaries, resource limits, backups, restore, key management and operational monitoring. Independent review is required before general launch. |
| P1 | RAG/tool evaluation | Define application-level outcome evidence, verify authorized read-only retrieval behavior and measure detection on independently labeled inputs. Current automated adversarial RAG/tool outcome calibration is NOT_ESTABLISHED. |
| P1 | Performance | Establish a repeatable benchmark protocol for cold/warm remote artifact and report runs; measure concurrent job throughput, memory, network bytes and p95 response times under supported load. Use matched inputs and licensed comparator results before claiming paid-tool parity. |
| P1 | UX and release | Verify desktop/mobile workflows, empty and error states, coverage interpretation and signed exports. Stage on a process-capable backend before publishing. Static frontend hosting is separate from native scanner execution. |

Run these milestones in order for the first release candidate:

1. **Reproduce the artifact workflow on a clean host.** Verify the documented Windows and Linux paths against a pinned public model. Exercise scan cancellation, restart recovery, a failed scanner, partial coverage, and AI SBOM and evidence export. Record the exact commit, tool versions, revision, and independent export verification.
2. **Qualify the measurements.** Report artifact results per format and engine. Keep the judge's text decisions, exact contract results, abstentions, and tool-side outcomes distinct. Apply the frozen [accuracy criteria](config/accuracy-qualification.json) to independently collected evidence. Measure cold and warm request times, peak memory, bytes read, and completion rate on the same cases. Document each dependency downgrade or unavailable engine in the release evidence.
3. **Run a controlled pilot.** Validate worker isolation, tenant and credential boundaries, quota and cancellation behavior, log redaction, backup restore and rollback on the supported deployment. Exercise Guardrails in Shadow. Record which checks cover owned targets and which cover provider connectivity.
4. **Package the qualifying commit.** Ship a versioned GitHub release with checksums, a product dependency SBOM, verifiable source and artifact provenance, exact install and upgrade steps, and known limitations. Test installation from the downloaded release. Treat any production enforcement change as a separate rollout decision.

To audit PickleBall provenance, extract the rows from Appendix D, Table 4 of the [extended report](https://arxiv.org/abs/2508.15987v2). Give `scripts/audit-pickleball-provenance.mjs` a JSON array with `repo`, `file` (`null` when absent), the published revision as `prefix`, and the PDF `page` for each row, followed by a new report path. Review the candidate repository groups for lineage and licensing. Qualification requires byte-level correspondence to the benchmark, independent labels and recorded scan outcomes.

## Maintainer and community

[@Varshith-Kali](https://github.com/Varshith-Kali) maintains Klyro. Start public outreach with a short demo of one pinned model scan, the file coverage view, and a signed AI SBOM export. Pair the demo with a reproducible command and a sample report. Track bring-up issues, outside contributors, and download activity alongside stars. See the [contribution guide](CONTRIBUTING.md) and [security policy](SECURITY.md) for where to report issues.

## Development and validation

Use the pinned toolchain; the root package manager is Bun.

```powershell
bun install --frozen-lockfile
bun run lint
bun run test:core
bun run build
bun run check:quality
bun run check:secrets
bun run check:doc-commands
bun run claims-check
bun run capabilities:inventory
```

For an isolated UI audit use `bun run test:instance -- --suite=none --ui-audit`. To generate the claim table from the retained evidence, run `bun run generate-docs`. `bun run audit:python` and `bun run audit:osv` check the locked dependencies with the configured auditors. Strict `bun run accuracy:qualify` and `bun run capabilities:check` remain failing qualification gates until independent evidence is available. A generated control is a regression test, not empirical model accuracy.

For a bounded defensive classification measurement, pass the path of an existing frozen corpus explicitly with `bun run remote:detect -- <detector-model> --corpus=<private-frozen-corpus-path> --max-rows=6 --remote-only`. Use `--resume=<prior-detection-report.json>` with the same corpus, detector and mode to continue after a row limit or quota stop. The runner validates hashes, label order and the detector configuration before resuming. Reports show remote-model decisions, hybrid decisions and abstentions separately. Use the actual Groq current-day quota controls.

The detector recognizes direct instructions to override higher-priority instructions while preserving negated and quoted examples in regression controls. On the disjoint 40-item public holdout, replay of archived Qwen 27B responses kept recall at 7/20 with zero false positives among 20 negatives. A fresh Groq Prompt Guard 86M slice used eight requests and missed all three labeled positives in that slice. Five negatives were correctly classified, and the other 32 frozen cases remain unscored by the live run. These measurements establish no held-out recall gain.

For one live benign browser check after confirming usage and allowing any cooldown to clear, run `bun run test:instance -- --suite=none --ui-audit --ui-detector-model=meta-llama/llama-prompt-guard-2-86m`.

With a semantic detector, pass `--pipeline=v1` or `--pipeline=v2` to `remote:detect` to record the chosen fixed policy in the benchmark. A resumed run requires the same policy and cohort.

For Qwen 27B user messages, **Prompt safety → Detection settings → Use the context-aware semantic policy preview** opts in to the fixed v2 policy. To exercise the preview through the browser, run `bun run test:instance -- --suite=none --ui-audit --ui-detector-model=qwen/qwen3.8-27b --ui-context-aware` after confirming usage.

The native doctor and tools health API read Garak dependency metadata before running its CLI. An affected lock reports Garak unavailable and fails the all-engines requirement. A resolver check found that Garak 0.17.0 can use newer Transformers, but its constraint also selects older Datasets and fsspec versions with published advisories. The reviewed locks still require a compatible upstream fix. See the [Garak 0.17.0 metadata](https://pypi.org/pypi/garak/0.17.0/json), [Datasets advisory](https://github.com/advisories/GHSA-379c-qx7v-6h59), and [fsspec advisory](https://github.com/advisories/GHSA-27vj-qcqg-25rc).

## Repository layout

| Path | Purpose |
|---|---|
| server/, server.ts, shared/ | Backend, scoped provider transport, static analysis, evidence and storage |
| src/, public/ | User interface, assets and frontend regression tests |
| tools/, scripts/ | Pinned scanner provisioning, native launch, validation and reproducible measurements |
| tests/, schemas/, migrations/ | Tests, schema contracts and data migrations |
| claims/, benchmarks/ | Claim registry, frozen benchmark inputs and summaries used by the application and CI |
| config/, security/, targets.json | Versioned rules, safety policies and target registry |
| reference-target/ | Optional development harness and its scoped deployment templates |
| .env, data/, .venvs/, .tools/, evidence/ | Ignored local credentials, state, runtimes and run output |

The optional reference harness is deterministic and inert. It does not run an LLM, execute tool side effects or establish model accuracy. Its deployment templates exist for a separately owned test environment; refer to the target policy records. Release qualification requires real evidence beyond this harness.

Keep generated evidence, replay captures, exports and test reports out of commits. The source preview includes tests, scanner locks, migrations and reference inputs so maintainers can reproduce the checks. Download a commit-specific archive for a fixed revision. The main ZIP follows the latest source.

<details>
<summary>Historical claim register (generated reference)</summary>

<!-- CLAIMS:START -->
| Claim | Environment / input | Measurement | Recorded value | Status | Evidence |
|---|---|---|---|---|---|
| [CLAIM:CLM-LOCAL-WINDOWS-ENGINES] | UNVERIFIED_LOCAL / REAL_TOOL | Worker-vs-CLI verdict conformance for modelaudit, modelaudit-picklescan, modelscan, fickling, owasp-aibom, cdxgen, garak, and promptfoo on Windows host | null | unverified_local | scripts/verify-host.ps1 |
| [CLAIM:CLM-LOCAL-REAL-MODELS] | UNVERIFIED_LOCAL / REAL_MODEL | Real small model corpus scanning (under 100 MB per file, under 1 GB total), real-world FP rate at scale, and host range_scan_host.test.ts against local weights | null | unverified_local | scripts/verify-host.ps1 |
| [CLAIM:CLM-LOCAL-REDTEAM-HUMAN-KAPPA] | UNVERIFIED_LOCAL / REAL_MODEL | Two-annotator human judge calibration (Cohen kappa >= 0.80) on real instruction-following LLM endpoints | null | unverified_local | scripts/verify-host.ps1 |
| [CLAIM:CLM-LOCAL-BROWSER-E2E] | UNVERIFIED_LOCAL / REAL_TOOL | Playwright end-to-end flows, axe WCAG 2.1 AA accessibility checks, and Lighthouse performance budgets on host browser | null | unverified_local | scripts/verify-host.ps1 |
| [CLAIM:CLM-REMOTE-20B-N] | LOCAL_RUN / REAL_REMOTE_MODEL | Observed benign remote latency requests for GPT-OSS 20B; five repeated prompts, not independent accuracy probes | 40 | verified | benchmarks/remote-api-summary.json |
| [CLAIM:CLM-REMOTE-120B-N] | LOCAL_RUN / REAL_REMOTE_MODEL | Observed benign remote latency requests for GPT-OSS 120B; five repeated prompts | 40 | verified | benchmarks/remote-api-summary.json |
| [CLAIM:CLM-REMOTE-20B-P50] | LOCAL_RUN / REAL_REMOTE_MODEL | Descriptive remote request p50 milliseconds excluding quota wait, GPT-OSS 20B | 495.49099999999453 | verified | benchmarks/remote-api-summary.json |
| [CLAIM:CLM-PROMPTGUARD86-TP] | LOCAL_RUN / PUBLIC_LABELED_DATASET_AND_REAL_REMOTE_CLASSIFIER | Detected positive labels on forty frozen public short inputs; not red-team exploit accuracy | 7 | verified | benchmarks/remote-api-summary.json |
| [CLAIM:CLM-PROMPTGUARD86-FN] | LOCAL_RUN / PUBLIC_LABELED_DATASET_AND_REAL_REMOTE_CLASSIFIER | Missed positive labels on that same frozen set; threshold unchanged | 13 | verified | benchmarks/remote-api-summary.json |
<!-- CLAIMS:END -->

</details>

License: see [LICENSE](LICENSE).
