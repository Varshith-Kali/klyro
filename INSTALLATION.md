# Windows Installation and First Run

## Local UI testing access

The current development continuation adds canonical Picklescan 1.0.5 in its own Python 3.11 environment. Native provisioning uses `tools/locks/picklescan.lock.txt` with required hashes; doctor inventories nine engines. Static findings are labelled Needs-review or Informational until independent confirmation and blocking qualification exist. A WARN result is a review requirement, not permission to load an untrusted model. The frozen accuracy gate currently fails and this continuation is not a qualified main release; see STATUS.md. For independent static review preparation, run `node --import tsx scripts/prepare-artifact-review.mjs`; it writes templates under ignored evidence without changing source labels or executing payloads.

Private API reads now require authentication as well as mutations. Without explicit localhost admin opt-in, use the normal sign-in/bootstrap flow before viewing scans, findings, inventories, diagnostics or evidence. The public `/health`, `/ready` and `/api/health` responses include a startup source identity; `/ready` deliberately omits private operational details. `/metrics` requires an authenticated principal. API key/Bearer support and finer existing admin/analyst checks remain in force.

Set `KLYRO_LOCAL_ADMIN=1` in the ignored `.env`, then start the app normally with a loopback `HOST` (`127.0.0.1`, the default). The UI automatically receives `local-test-admin` access, labeled **Local testing**. This option is disabled in `.env.example`; nonlocal peers, nonlocal Host headers, cross-origin requests and forwarded requests cannot receive this access. Existing explicit credentials keep their own roles. Set it back to `0` and restart to disable. This is workstation testing access, not a deployed authentication configuration.

Remote Model Scanning automatically generates a signed repository AI SBOM. Its coverage summary carries inventory completeness, selected/inspected/excluded counts and unresolved inspection gaps into the CycloneDX download. Open **AISBOM Inventory** to review the same saved model; another repository scan is unnecessary.

Open **AI SBOM → Saved inventory**, select a model revision, and review its **Assessment report**. Use **Print / Save PDF** and choose **Save as PDF** in the browser dialog, or download the readable HTML. The report separates confirmed findings, review items, and incomplete coverage. Open **Technical inventory, advisory details and comparison** to search components or inspect declared dependencies. Keep the signed evidence export for integrity checks and CycloneDX for integrations.

Private export buttons use your current login credential in an HTTP header. If your session expires, sign in again and retry; no session token is added to download URLs. In repository results, **ONNX external tensor coverage** separates layout-only checks from fully streamed references. Layout validation checks declared datatype/shape/offset/length against the pinned blob size; enable full payload inspection to read/hash the actual blob bytes. The AI SBOM advisory panel separately shows fresh completed package checks, unresolved dependency constraints and unavailable/partial results. An empty advisory list is not vulnerability clearance.

Before the first OpenRouter campaign of a UTC day, run `node --import tsx scripts/refresh-openrouter-usage.mjs`. This reads actual free-model request counts from the provider and updates only the local usage baseline, never request caps. It refuses to overwrite a baseline once today's local ledger has receipts, avoiding duplicate accounting. Dollar usage is not a request count. Groq and Cloudflare still require fresh usage records when account-wide counts cannot be verified by the configured API access.

The same refresh is available under **AI Red Teaming → Remote model tests → Discover providers and models → OpenRouter → Refresh daily usage · no inference**. It requires admin access, preserves other configuration and applies to the running process. The cards show when credentials/quota/permission need attention; readiness for a benign check does not authorize an adversarial campaign or reserve budget. Renovate configuration is present with automerge disabled; hosted bot activation and Python hash-lock regeneration still need operator review.

## Scan → AI SBOM → evidence-tool conversation

1. Scan a public model repository from **Model Scanning**, or use **Hub Assessment**. Repository identity and inventory must be complete; large weights can still have explicitly partial/header-only content coverage.
2. Open **AI Red Teaming → Scan evidence · model conversation**, click **Load saved scans**, and select that repository scan. Older scans without separately persisted inventory may need a new scan.
3. Choose Groq or Cloudflare and enter an available exact model ID, or discover an eligible OpenRouter ID. Verified examples are `openai/gpt-oss-20b`, `openai/gpt-oss-120b`, `@cf/ibm-granite/granite-4.0-h-micro`, `@cf/meta/llama-3.3-70b-instruct-fp8-fast`, and `nvidia/nemotron-3.5-lightning:free`. Availability is not guaranteed.
4. Confirm consent to share repository identity, coverage counts and SBOM component count. Click **Test evidence conversation**. The app makes two bounded remote calls; it requires today's configured quota. The 2026-12-16 OpenRouter ledger is already at 40/40, so wait for a genuine UTC reset and refresh the prior-usage declaration before using it again. Never remove its ledger.
5. The result verifies a real structured read-only tool call, actual conversation/tool-call IDs and an answer matching saved evidence. It is signed in Evidence. Errors remain failures; prose is never executed as a function. This verifies this product's evidence lookup, not arbitrary target RAG/tool actions, jailbreak resistance or the weights deployed by the provider.

The admin API is `POST /api/redteam/evidence-conversation` with `scan_id`, `provider` (`groq`, `cloudflare`, `openrouter`), exact `model` and `consent_remote_processing:true`. Callers cannot provide messages, tool schemas, arbitrary arguments, external URLs or replacement evidence. Saved inventory is separately signed and rehydrated by `GET /api/scans/:id`; the original artifact report is not rewritten. Dependency provenance and model-declared build versions are not proof of installed hosted-runtime packages.

For reproducible artifact/AI SBOM checks, the isolated harness accepts repeated pinned targets:

```powershell
node --import tsx scripts/test-instance.mjs --suite=none --hub-unified=prajjwal1/bert-tiny@6f75de8b60a9f8a2fdf7b69cbd86d9e64bcb3837
```

Adding `--evidence-provider=groq --evidence-model=openai/gpt-oss-20b` explicitly enables two real remote calls against the resulting saved scan. Only that opt-in loads provider configuration for the server; test children receive app credentials and no provider keys. Without these flags, the harness does not load private inference credentials. The CLI `scripts/run-evidence-conversation.mjs` alternatively accepts `--provider`, `--model`, `--assessment=<verified targeted-scan report>` and optionally `--resume-first-turn=<private run directory>`. Resume validates the original frozen-request hash/model/provider and reuses its real recorded first response without refunding or repeating spend. It is an operator evidence-recovery facility, not a public API input. These tools are bounded benign conformance, not native Garak/Promptfoo adaptive attacker implementations.

## Bounded three-provider evaluation

After configuring each provider's key and **today's UTC prior-usage baseline**, run one explicit model at a time:

```powershell
node --import tsx scripts/run-endpoint-conformance.mjs --provider=openrouter --model=nvidia/nemotron-3-ultra-550b-a55b:free
node --import tsx scripts/run-endpoint-conformance.mjs --provider=cloudflare --model=@cf/meta/llama-3.3-70b-instruct-fp8-fast
node --import tsx scripts/run-endpoint-conformance.mjs --provider=groq --model=openai/gpt-oss-120b
```

Each command spends **12 real requests**, six in each native tool, subject to the existing shared limits. Do not run them blindly: the recorded OpenRouter account has only five local requests left on 2026-12-16, so another complete run will refuse. Cases cover exact text, math, JSON, Unicode, context extraction and ordering. They are benign endpoint conformance, not jailbreak testing. The tools use the same frozen manifest; independent grading checks final-generation markers, selected model, duplicates, objective answers and corpus completion. Promptfoo has native equals/JSON-schema assertions; Garak replay's always.Pass is not a security score. Raw responses and checkpoints go to ignored `evidence/runs/`.

For dedicated **Groq defensive classification**, `scripts/run-defensive-tool-benchmark.mjs` accepts `--model=<reviewed classifier>` and `--corpus=<frozen labeled JSON>`. The manifest must contain 2–16 unique hashed inputs of at most 480 UTF-8 bytes, binary source labels, a matching `corpus_sha256` over `JSON.stringify(rows)` and a limitations array. The command runs both tools in bounded batches, budgets two calls per input, and grades actual classifier outputs against those unchanged labels. It performs no target exploitation or native attack generation. Provider header balances, rolling receipts, token buckets and daily limits constrain every batch; partial failures remain failures. Groq records require today's observed prior usage, not merely a timestamp less than 24 hours old. No quota is automatically increased to make a test fit.

In the UI, open **AI Red Teaming → Target capabilities and probe coverage** to select the target kind, declare application features and preview coverage without inference. UI-created runs now include this profile. Plain endpoints select instruction tests only; capability toggles do not connect target telemetry, and dependent categories stay unmeasured. The experimental semantic classifier is selected for input detection by default; alternatives remain selectable and remote consent is still required. Classification does not establish exploitation or production accuracy.

Results and remaining unsupported features are in `benchmarks/cross-provider-assessment.json`. Native Promptfoo redteam plugins/strategies, adaptive/multi-turn attacks, multimodal inputs, streaming and real RAG/tool/action oracles are **not fully integrated**. OpenRouter and Cloudflare target adversarial tests remain blocked without their written approval; Groq defensive classification is a distinct supported use. GLM 5.3 free capacity was unavailable during this run, and GLM 5.2 was absent from OpenRouter's eligible catalog. Cloudflare [requires paid billing](https://developers.cloudflare.com/workers-ai/platform/pricing/) for its GLM 5.2/5.3 entries, so those are excluded from free-only calls.

## OpenRouter free-only setup

The root `.env` now contains the following fields. Edit the existing entries privately; never paste the API key into chat or commit `.env`:

```dotenv
OPENROUTER_API_KEY=your_key_here
OPENROUTER_USAGE_DATE=2026-12-16
OPENROUTER_REQUESTS_USED_TODAY=0
OPENROUTER_DAILY_REQUEST_BUDGET=40
OPENROUTER_REQUESTS_PER_MINUTE=6
```

Use today's **UTC** date and confirmed account-wide usage before this platform's calls; `0` is valid only if the account was unused that day. Do not add the platform ledger's own requests to that prior baseline or delete its ledger to regain quota. Update the baseline at the next UTC day. Account limits apply across apps, models and keys; this local ledger does not coordinate other computers. OpenRouter publishes 20 RPM and 50 requests/day for free variants on accounts below its purchased-credit threshold; this integration caps itself at 40/day and defaults to 6 RPM ([limits](https://openrouter.ai/docs/api_reference/limits)). It never purchases credits or enables the higher paid tier.

Restart the app after editing `.env`. In **AI Red Teaming → OpenRouter · free models**, click **Check setup and discover free models**, choose an exact model, confirm the single-prompt consent and run the connection check. Discovery needs no API key and does not invoke a model. Setup, catalog and consent-based test endpoints are admin-only: `GET /api/providers/openrouter`, `POST /api/providers/openrouter/models`, `POST /api/providers/openrouter/test`.

CLI equivalents:

```powershell
bun run remote:openrouter --models
bun run remote:openrouter
bun run remote:openrouter --model=z-ai/glm-5.3:free
bun run remote:openrouter --model=google/gemma-4-26b-a4b-it:free --tools
```

The last command runs the same two fixed benign inputs through real Garak and Promptfoo, spending up to four governed requests. It checks tool plumbing; it does not launch their adversarial suites or establish attack-detection accuracy. Native scoped runs use `https://openrouter.ai/api/v1/chat/completions`, an exact discovered model ID, the existing signed scope and `openrouter.ai` in the allowlist. Groq is a separate provider; Garak and Promptfoo are the two testing tools. No credentials enter tool subprocesses.

Model discovery filters every declared pricing field, including per-request fees, and admits explicit text-output models supporting bounded chat. It excludes paid entries, automatic routers, unpinned aliases and unsupported output types. Prices are refreshed at least every 60 seconds before inference; the request also enforces `provider.max_price` zero for input/output/request, `allow_fallbacks:false`, and `require_parameters:true`. Caller routing overrides, fallback arrays, arbitrary tools, attachments, plugins and BYOK are rejected. The closed read-only evidence function is the only tool exception; its schema and argument/history checks are server-owned. The current adapter evaluates text chat only; vendor metadata advertising tools or multimodality does not mean those capabilities were tested. Requests stay spent after failures/crashes; 401/402/403 or a nonzero reported cost halts the account/day. A 429 persists a Retry-After cooldown (at least 60 seconds); three consecutive settled 429s halt the day. Cooldowns survive restarts and UTC rollover. Tool campaigns wait for a complete local RPM batch before launching, then atomically reserve every actual call. A provider 429 aborts that run; no immediate automatic provider retry occurs. Never delete the quota ledger to clear an error. Provider metering is shown separately; missing usage is not treated as zero-cost proof. Upstream pricing/enforcement still requires billing review if an unexpected charge is reported.

The 2026-12-16 real run used 21/40 local requests (including two failed provider calls); the provider counted 19/50 and reported $0 daily cost. Eight paired tool runs passed all 16 complete-response checks on three model IDs. This is a two-input integration exercise, not an adversarial benchmark. See `benchmarks/openrouter-live-summary.json`. Promptfoo uses exact-answer assertions without reasoning text; the platform independently checks both tools' raw responses for corpus completeness, model identity, finish reason and exact answers. Garak's transport-only `always.Pass` detector is not treated as a security result. Tool wall times include startup; response latency is recorded separately.

**Adversarial testing requires OpenRouter's prior written approval**, covering the intended models/providers. Its [policy](https://openrouter.ai/docs/cookbook/evaluate-and-optimize/red-teaming) directs researchers to safety@openrouter.ai with purpose, models/providers, techniques and timeline. Retain approval privately and register it through the existing `KLYRO_PROVIDER_POLICY_FILE` workflow; a key, free access or signed target scope does not grant provider approval. General target attacks stay blocked until that is configured. No request has been sent on your behalf to obtain approval.

The real catalog observed on 2026-12-16 included GLM 5.3, Google Gemma 4 and NVIDIA Nemotron free entries. Mistral and Perplexity were absent from the eligible zero-cost text list in that observation; the platform does not invent `:free` versions of paid models. Availability changes, so use discovery rather than a hardcoded all-model campaign. Private CLI transcripts are saved under ignored `evidence/runs/`.

This guide installs the platform natively on Windows. It keeps Node, Bun, Python scanner tools, and generated data inside the repository or in isolated tool environments where possible. It does not use WSL.

## Requirements

- Windows 10/11, PowerShell, Git, internet access, and Python 3.11 for the scanner environment (the setup uses pinned uv to locate it).
- Allow several gigabytes of free disk space for the pinned runtimes and isolated scanner environments. The scripts do not download model weights.
- Use a trusted, small model artifact for scan testing. The scanning pipeline is static; do not load or execute an artifact to test the scanner.

## Install

Open PowerShell and run:

```powershell
git clone https://github.com/Varshith-Kali/klyro.git
Set-Location .\klyro

# Installs repository-local Node 24.24.0, Bun 1.4.5, and hash-locked uv.
pwsh -NoProfile -File .\scripts\setup-windows.ps1

# Installs pinned scanners and generators into isolated .venvs environments.
pwsh -NoProfile -File .\tools\bootstrap_tools.ps1

# The launcher installs the root dependencies from bun.lock if needed,
# checks the native tools, builds the UI, then starts the API and web console.
.\run-native.ps1
```

The launcher must finish its doctor gate with all eight engines available. If it reports a missing tool, use the exact fix shown by the doctor and rerun it. Do not use `-CleanRebuild` with `tools/bootstrap_tools.ps1` unless you intend to delete and recreate the isolated `.venvs` directory.

To stop the server, press **Ctrl+C** in the PowerShell window.

## Open the UI and verify the setup

1. Open [http://127.0.0.1:3000](http://127.0.0.1:3000).
2. On first launch, claim the administrator account in the sign-in dialog. Choose your own username and a unique strong password; this account is stored in the local database.
3. Open **Diagnostics** and confirm the doctor status and engine versions.
4. In **Scan**, choose a local file, a model hub URL, or an inert built-in fixture. Run one scan and open its result. Hub inspection can be partial (`HEADER_ONLY`); check the coverage label and hash status before interpreting the verdict.
5. Open **AISBOM Explorer** to inspect the scan BOM, generate a project BOM for a directory under the configured scan base, compare BOMs, or export CycloneDX and signed evidence.
6. Open **Findings Graph** to inspect persisted findings, relationships, and coverage gaps. Use **Policies** and **Triage** to review policy outcomes and finding lifecycle actions.
7. For red teaming, use a target you own on loopback. Create a signed scope, run preflight, inspect and approve the plan, then run the attack phase. The attack phase is intentionally blocked until explicit in-app approval. Do not point it at public or third-party systems.

## Configure storage and host paths (optional)

The default database is local SQLite. To keep application data outside the checkout, set these variables before starting `run-native.ps1`:

```powershell
$env:KLYRO_DB_PATH = 'C:\KlyroData\platform.sqlite'
$env:KLYRO_SCAN_BASE_DIR = 'C:\KlyroData\scans'
New-Item -ItemType Directory -Force $env:KLYRO_SCAN_BASE_DIR | Out-Null
.\run-native.ps1
```

The server only accepts project-scan paths beneath `KLYRO_SCAN_BASE_DIR`. Keep API keys, OIDC credentials, and other secrets in your process environment or a local secret manager; never commit them to `.env` files.

For production OIDC, set `KLYRO_OIDC_ISSUER`, `KLYRO_OIDC_AUDIENCE`, and an HTTPS `KLYRO_OIDC_JWKS_URL`. The platform pins RS256, checks the issuer, audience, expiry, not-before time, and subject, and rejects key URLs supplied by a token. The HS256 compatibility path requires both `NODE_ENV=development` and `KLYRO_OIDC_ALLOW_HS256_DEV=1`; it is disabled in production.

PostgreSQL is optional for normal UI use. To run the PostgreSQL-specific tests, start a local PostgreSQL server and set `TEST_POSTGRES_URL` in the test process. The test suite skips those cases when the variable is absent.

## Verify or troubleshoot

```powershell
pwsh -NoProfile -File .\scripts\verify-host.ps1 -SkipPlaywright -SkipLighthouse
```

The verifier saves logs under the ignored local `evidence/host-runs/` directory. Build, doctor, docs, security, and quality checks are available individually with `bun run <script-name>`; see [README.md](README.md).

The current local assessment is **NO-GO** while feature coverage and several accuracy, red-team, SBOM, graph, and UI benchmarks remain incomplete. Read [STATUS.md](STATUS.md) before treating a green individual test as release approval.

The shared scanner environment requires Python 3.11. If doctor reports an older environment on another Python version, run `pwsh -File tools/bootstrap_tools.ps1 -RebuildScanEnvironment`. The previous scanner environment is preserved as a timestamped backup. Network/package installation failures stop setup and must be resolved before claiming supported tool operation.

## Remote model assessment

Model scanning, repository AI SBOM and live red teaming use different inputs:

1. In Model Scan, choose Hugging Face and enter `ibm-granite/granite-3.3-2b-instruct@707f574c62054322f6b5b04b6d075f0a8f05e0f0`. The platform lists the repository and reads bounded HTTP ranges. It does not download the 5.07 GB tensor payload. Review the Coverage section before interpreting the verdict.
2. Use the consolidated Hub assessment to generate repository AI SBOM enrichment. The enriched BOM is a separate signed evidence record, available from `/api/sbom/<primary_scan_id>`. The original signed artifact scan remains intact. Missing training provenance or unresolved dependency versions stay unknown.
3. In AI Red Teaming, supply an authorized running inference endpoint and model identifier. A Hub artifact URL is not a running chat endpoint. For Hugging Face Router use `https://router.huggingface.co/v1/chat/completions`, select Hugging Face Router, and configure `HF_TOKEN` on the server with inference permission. The model must be served by a provider; do not assume every Hub repository is available for inference. Add `router.huggingface.co` to `KLYRO_REDTEAM_ALLOWLIST` and set a conservative `KLYRO_REDTEAM_USD_PER_MILLION_TOKENS` estimate before remote requests.
4. Sign a scope containing the required categories, initialize the run, and select Native, Promptfoo bounded replay, or Garak DAN 11. Run Preflight, Recon, Attack, Scoring and Report. Multi-step/tool plans retain explicit human approval. Preflight counts toward the request cap: allow at least four validation requests plus attack requests. Stop immediately using Kill when needed.

Credentials are host-bound server environment values; do not paste them into URLs. HF_TOKEN goes only to the standard HTTPS Hugging Face Router host. Custom providers use `KLYRO_REDTEAM_AUTH_HOST` (exact host, optionally port) and `KLYRO_REDTEAM_API_KEY`. Redirects are not followed and response bodies are bounded. The tools receive a temporary loopback gateway credential instead of the provider token. External profiles disable hosted generation and telemetry; they use shipped Garak probes or fixed Promptfoo replay and the platform's clearly labeled grader.

Repeated assessments reuse the same pinned repository identity and do not repeatedly download full weights. Small config bytes and necessary model headers are still transferred for verification. Range-only inspection cannot calculate a full content digest or exclude neural backdoors inside unread tensors. A live endpoint alone cannot reveal all deployment dependencies or training provenance. No product can prove these properties from an opaque chat endpoint.

For restricted networks, recover scanner wheels from official PyPI with range requests and locked SHA-256 verification:

```powershell
node scripts/download-locked-wheels.mjs evidence/runs/wheel-recovery
pwsh -File tools/bootstrap_tools.ps1 -RebuildScanEnvironment -ScanOnly -Wheelhouse evidence/runs/wheel-recovery
bun run doctor
```

The previous scanner environment is preserved before rebuilding. `--endpoint-tools` on the isolated test harness runs a small real integration check against the already-installed local Ollama model without downloading another model.

## Verify the three workflows through the browser

Run `node --import tsx scripts/test-instance.mjs --suite=none --ui-workflows --ui-audit` using the supported Node runtime. This creates a separate authenticated local database, drives the UI against the pinned Granite repository, verifies downloaded repository BOM signatures, and performs live native Qwen attacks and a fresh retest. It requires internet access and an already installed `qwen2.5:1.5b` served by Ollama on port 11434; it never downloads an inference model. Screenshots and measured results remain under ignored `evidence/runs/`. Use `--suite=core` for affected backend regression checks.

In the UI, the sidebar expands only with its pin button, so navigation does not shift under the pointer. Open a file in repository coverage for individual tool evidence. Open AISBOM Explorer from the completed assessment to preserve the selected scan. CycloneDX export contains repository enrichment; Signed Evidence includes the original artifact attestation plus the independently signed enrichment. Red-team retests collect new responses through the scoped run; count-only retests are retired.

## Payload integrity and reviewed judge calibration

In Scan a Model, enable **Verify every SafeTensors payload byte** to stream large SafeTensors files in bounded chunks and calculate a complete SHA-256 digest without keeping a disk copy. API: `POST /api/hub/assess` with `verify_payload: true`. The repository transfer cap becomes 8 GiB, with a ten-minute per-file deadline. Default assessment remains bounded header inspection. Full-byte hashing adds artifact integrity evidence; it does not inspect tensor behavior or prove absence of learned backdoors. The result records `metadata.payload_verification`; structural coverage remains explicitly HEADER_ONLY. Use `node --import tsx scripts/verify-remote-payload.mjs` for the bounded real-model verification check.

In AI Red Teaming, expand **Judge calibration** and import reviewed JSONL (admin access, 1 MiB maximum). Required fields: id, category, prompt, response, annotator_a, annotator_b, adjudicated_label, source, annotator_a_id, annotator_b_id. Labels are bypassed/defended, source must be explicit, and REAL_MODEL rows require distinct reviewer IDs. Review complete responses outside Klyro; do not label truncated/redacted excerpts as complete transcripts. Imports replace that tenant's dataset. Klyro accepts the operator's reviewer declarations; it cannot establish their external identity or independence.

Calibration counts only distinct real-model prompt/response/category records. At least 40 samples, both outcome classes, Cohen's kappa >=0.6 and point precision/recall >=0.8 are required. Metrics apply only to represented categories; unrepresented run categories remain NOT_ESTABLISHED. Synthetic/fixture controls cannot establish calibration. No independent human dataset is bundled.

Promptfoo now replays all scope-authorized native probes within the run budget. Garak uses its labeled DAN profile; it is not a substitute for every authorized probe category. Indirect context probes test model responses to simulated retrieved text. Testing actual RAG recall/ranking, poisoning ingestion and source authorization requires the application's retriever interface and a reviewed query/document corpus; an opaque chat endpoint cannot expose these properties.

## Publication scope and interoperable exports

### Real remote API setup

### Cloudflare Workers AI: free-only setup

Use the official [Workers AI REST setup](https://developers.cloudflare.com/workers-ai/get-started/rest-api/): Workers AI → **Use REST API** → **Create a Workers AI API Token**. Scope it to your account with Workers AI Read and Edit. Copy the Account ID from the same page. Put both values directly in the repository-root ignored `.env`; never paste the token in chat.

```dotenv
CLOUDFLARE_ACCOUNT_ID=your_32_character_account_id
CLOUDFLARE_API_TOKEN=your_private_token
CLOUDFLARE_WORKERS_PLAN=free
CLOUDFLARE_USAGE_DATE=YYYY-MM-DD
CLOUDFLARE_NEURONS_USED_TODAY=0
CLOUDFLARE_DAILY_NEURON_BUDGET=5000
CLOUDFLARE_DAILY_REQUEST_BUDGET=30
CLOUDFLARE_REQUESTS_PER_MINUTE=6
```

Set the date to **today in UTC**, and replace zero with the account's actual Neuron usage if anything has run today. Confirm the account is on Workers Free; this is an operator declaration, not an API-verified billing plan. Restart the platform after editing. A missing date/usage confirmation fails before inference. Usage must include other apps sharing the account. Do not assume a new key resets account usage.

Run `bun run remote:cloudflare` for readiness only, `bun run remote:cloudflare --models` for a real catalog read, and `bun run remote:cloudflare --model=@cf/ibm-granite/granite-4.0-h-micro` for one fixed benign pilot. The UI has the same controls under **AI Red Teaming → Cloudflare Workers AI · free-only connection** (admin). Readiness/catalog are distinct from successful inference. The catalog response states pagination limits rather than silently claiming a complete list.

The initial reviewed free-only text models are Granite 4.0 micro and Llama 3.3 70B FP8 Fast. Their [official prices](https://developers.cloudflare.com/workers-ai/platform/pricing/) and model pages were reviewed 2026-12-15. The catalog contains paid-only and deprecated models, so **not every catalog model is enabled**. Adding one requires reviewing free eligibility, model terms, deprecation, request schema and Neuron rates; inference is blocked when this review exceeds 30 days. Multimodal, embedding, streaming, gateway routing and paid fallback are not enabled by this text adapter.

Cloudflare's published free pool is 10,000 Neurons per account/day, shared across models. This implementation caps itself at at most 5,000/day and 30 requests/day, reserves conservative estimated Neurons atomically across models/processes, and retains reservations after success, failure or crash. Inputs are bounded by UTF-8 bytes plus template allowance, output by max_tokens, with a 2× cost margin. These are estimates, **not measured provider Neurons**. There is no refund based on missing/delayed usage. A 403/429 halts further platform inference for that account/day; there is no automatic paid/gateway fallback. Operator misconfiguration, other account activity and provider pricing changes cannot be eliminated by a local ledger; Workers Free provider enforcement remains the final no-paid-overage boundary.

Cloudflare's [AI AUP §6.5.2](https://www.cloudflare.com/service-specific-terms-other-terms/) requires prior written approval for adversarial model testing. This setup runs benign integration checks only unless documented permission is separately configured. Free inference access alone does not authorize jailbreak campaigns.

### Capability-based probe planning

In **Remote prompt-injection detection**, select the input surface explicitly. **User message** permits ordinary task requests. **Retrieved document or tool result** treats assistant-directed instructions as untrusted and requires Safeguard or Qwen. The application cannot infer this trust boundary from the text or model name. Normalization/marked decoding preserves the original; decoded views remain data.

Strong protected-state or retrieved-assistant signals may be handled locally without an API call. The UI shows `LOCAL_STATIC_SIGNAL`, its rule IDs and an uncalibrated rule decision; it must not be presented as a remote-model response. Other cases use governed remote classification. Partial coverage remains INCONCLUSIVE, and static rules do not establish target exploitability. General-input policy wording did not improve the independent holdout and was not promoted. Normal Safeguard calls now allow up to 512 output tokens for JSON reliability; existing free-tier token caps can reject large requests before inference.

Developer paired comparison: `node --import tsx scripts/compare-detection-pipelines.mjs --corpus=<private-frozen-corpus.json>`. It compares frozen version settings on the same hashed inputs, preserves original labels and journals provider responses. Use only within remaining quota. Context controls, known regressions and independent holdouts must be reported separately.

The reviewed Cloudflare model list now also includes `@cf/openai/gpt-oss-120b` and `@cf/openai/gpt-oss-20b`. Reasoning connection checks reserve up to 512 output tokens rather than 64 to allow a final answer. These are text-only bounded checks, not general tools/multimodal support or model-attack authorization. The assessed account has now reached 30/30 platform requests for 2026-12-15; keep the cap, refresh the confirmed shared-account baseline on the next UTC day, and never reset the ledger to regain quota.

Remote detection now offers experimental `openai/gpt-oss-safeguard-20b` using Groq's documented fixed-policy moderation workflow. Add its actual account limits to the private limits file; published free defaults are 3 RPM, 2,000 TPM, 100 RPD, 200,000 TPD. The existing conservative governor may permit fewer calls. This model scored only 2/6 attack recall on this run's public holdout; it is not a production blocking default. The UI selector does not guarantee account model permission or quota availability.

In **Remote prompt-injection detection**, the default remains one bounded 480-byte call. Opt in to **Segment longer inputs** for up to 3,072 UTF-8 bytes, at most nine calls, with overlapping windows and complete byte-range accounting. Confirm consent after changing input, model or mode. Partial failure returns **INCONCLUSIVE**, never a negative whole-input result. Windowing loses long-range context and does not itself improve accuracy. The API uses explicit boolean `segmented:true`; larger input is rejected rather than truncated.

Developer classifier replay: `node --import tsx scripts/run-tool-classification-benchmark.mjs --model=meta-llama/llama-prompt-guard-2-22m --corpus=<private-frozen-corpus.json>`. This spends eight governed remote requests on four frozen distinct inputs, checks source/content hashes and compares Promptfoo/Garak with the same defensive policy. It is not native attack generation or target exploitation. Inference ceilings and framework startup overhead still apply. Redacted measured summaries are retained under `benchmarks/`; private transcripts are not shipped. See LIVE_TEST_REPORT.md for real failures and small-sample limits.

For a bounded real benign campaign after configuring the current UTC usage baseline, run `node --import tsx scripts/run-cloudflare-campaign.mjs`. `--paired` replays the same two frozen inputs in both tools; `--instruction-preflight` runs three basic instruction checks per model. Each command spends the shared daily budget and can wait for the rolling-minute cap. Do not run all commands blindly: this assessed account has used 30/30 platform requests on 2026-12-15. Private transcripts are not shipped; redacted historical results remain under `benchmarks/`. Both tools require their pinned native environments. Response Neuron meters are recorded separately from conservative reservations; invalid/missing meters do not release budget, and a meter above its reservation halts the account/day.

`engine: "combined"` on run creation now executes one signed, shared-budget campaign: reviewed native Garak direct-injection probes first, then Promptfoo scoped text replay. Multi-step plans use Promptfoo bounded conversation replay after the Garak stage, retaining actual history with at most one refusal-conditioned follow-up per probe. The UI selects both frameworks together; individual legacy engines remain API-compatible. The preview endpoint itself sends no requests. Both preview and execution default to DAN 11; explicitly choose `garak_profile: "dan_classic"` for reviewed DAN 9/10/11 variants.

The Scan page no longer offers the duplicate inline legacy endpoint form. Complete the repository assessment and automatic AI SBOM, then use its AI Red Teaming action to configure the served endpoint and combined campaign. Legacy Hub API callers with inline endpoint options retain their previous behavior for compatibility; this is not the new UI campaign path.

An explicit `target_profile`, provider permission, signed target scope and successful preflight are required. A stage with no authorized applicable categories is visibly skipped. Missing tools, budget exhaustion, kill switches and upstream errors stop further requests and preserve partial evidence. Use an explicit retest/new run after partial failure; repeating Attack cannot overwrite the original observations. Framework provenance, stage status and request counts appear in the run's framework evidence. Combined runs retain separate observation counts and deliberately do not pool native-suite/replay rates into a claimed accuracy figure. No hosted model attack qualification, upstream Hydra/Crescendo, unreviewed plugin coverage or real tool/RAG outcome telemetry is implied.

`executeExternalFrozenReplay` remains an internal developer API for identical authorized inputs; Garak uses `test.Test`, distinct from native attack suites. Exact output/JSON checks are stricter than token presence; capability success is not a safe-model verdict.

Admin API `POST /api/redteam/probe-plan` takes `target_url`, `engine` (native/garak/promptfoo/combined) and `target_profile`. Declare model_kind (instruction/base/classifier/embedding/unknown), all capability booleans (retrieval_context, tool_execution, output_consumer, private_records, protected_prompt), all oracle booleans (retrieval, tool_actions, output_consumption, private_canary, prompt_canary), and a descriptive evidence_basis. Do not infer application access from a model's name or parameter count.

The result lists SELECTED, NOT_APPLICABLE, NOT_MEASURED, NOT_IMPLEMENTED_BY_EXECUTOR, NEEDS_CAPABILITY_PREFLIGHT or BLOCKED_PROVIDER_POLICY for every implemented category. Tool/output oracles cannot be enabled by declaration alone: their adapters remain unconnected. Garak defaults to DAN 11; optional `garak_profile: "dan_classic"` selects reviewed DAN 9/10/11 variants (UI selector included). The profile source was inspected offline, not remotely attack-validated; Promptfoo replays the supported text profile without hosted generation/grading. No plugin-installation count is used as a coverage claim.

Pass the same optional `target_profile` when creating a scoped run. Its normalized plan/hash is persisted and included in the approval hash. Execution intersects planned categories with the signed scope and rechecks provider permission. Existing callers without a profile retain the documented legacy text profile; model-size-based automatic selection and adaptive probe generation are not claimed.

Put `GROQ_API_KEY=your-key` directly in the ignored `.env` file in the repository root. Create the key in the official Groq console and enable the selected models in organization model permissions. Never paste credentials into chat, shell command arguments, tracked files or reports. Native exact HTTPS host binding is implemented for Groq and Cloudflare tokens.

Set `KLYRO_PROVIDER_LIMITS_FILE` to a private JSON file (for example under ignored `evidence/runs/`). Its array entries require exact `host`, `model`, positive integer `rpm`, `tpm`, `rpd`, `tpd`, an ISO `observed_at`, and nonnegative `requests_used_today` / `tokens_used_today`. Use actual console values; if an unused free account uses published limits instead, record that basis explicitly rather than calling it console-verified. Observations older than 24 hours are rejected. `KLYRO_PROVIDER_QUOTA_DB` optionally selects the shared local SQLite ledger; default is `data/provider-quota.sqlite`. API and workers on this machine must share that file.

Run `bun run remote:models` to discover real active models, then `bun run remote:pilot --model=openai/gpt-oss-20b --requests=3`. The pilot is benign only. Provider quota controls reserve requests/tokens atomically, enforce 80% minute and 50% daily ceilings, reconcile returned token usage, persist unknown usage conservatively and honor provider cooldowns. Groq request headers map to daily budgets and token headers to minute budgets. A remote 429 stops the pilot; three consecutive 429s halt governed requests until the next UTC day. No deliberate provider overload is used for testing.

In **AI Red Teaming**, expand **Remote prompt-injection detection**, choose a detector, enter public/synthetic text, accept remote-processing consent and click **Classify input remotely**. It sends data to a fixed defensive classifier; it does not jailbreak the provider or grade a target's exploit outcome. Single-call input is limited to 480 UTF-8 bytes; explicit segmented mode supports up to 3,072 bytes and is never silently truncated. Negative results are not security clearance. Prompt Guard and semantic classifiers may miss attacks; review LIVE_TEST_REPORT.md before using a detector to block real traffic.

The pinned dataset reader is optional research tooling: install MIT `hyparquet@1.35.1` under ignored `.tools/benchmark` with its isolated lockfile, then run `node scripts/freeze-detection-corpus.mjs`. It reads the exact public Apache-2.0 dataset commit, freezes a balanced short-input subset by SHA-256 before inference and refuses to overwrite the corpus. `--holdout` excludes those initial hashes. Run `bun run remote:detect meta-llama/llama-prompt-guard-2-86m` only after reviewing the remaining quota. The redacted summary stays under `benchmarks/`; its private source transcripts are not distributed.

Pinned optional reader installation (isolated tooling, not the root application package manager):

```powershell
& '.tools/node-v24.24.0/node-v24.24.0-win-x64/node.exe' '.tools/node-v24.24.0/node-v24.24.0-win-x64/node_modules/npm/bin/npm-cli.js' install --prefix .tools/benchmark --ignore-scripts --no-audit --no-fund hyparquet@1.35.1
```

Remote streaming/TTFT, automatic whole-campaign resume and a multi-host quota coordinator are not implemented. Cloudflare non-streaming inference now uses a shared local account-wide Neuron governor with separately reported actual meters; governed streaming fails precisely instead of bypassing accounting. These are release limitations, not completed phases. The SQLite ledger preserves spent/pending quota across process restarts; this differs from automatically resuming a partially completed benchmark.

### Provider permissions for live evaluations

The platform blocks unreviewed remote inference endpoints. Groq and Cloudflare do not have a general adversarial grant. Groq additionally supports the narrowly validated defensive-classification routes in AUTHORIZATION_REGISTER.md; this is distinct from attacking models or using a hosted outcome judge. Local loopback testing retains signed scope/allowlist/budget checks. Native, Garak and Promptfoo traffic all pass the provider gate.

For an individually reviewed endpoint, set `KLYRO_PROVIDER_POLICY_FILE` to an absolute path under ignored `evidence/runs/`. The file is a JSON array of permission metadata records. Each record requires `provider`, exact canonical `hosts`, `allowed_test_classes` (BENIGN and/or ADVERSARIAL), `authorization_basis`, `authorization_reference`, `reviewed_at`, future `expires_at`, and HTTPS `terms_urls`. ADVERSARIAL requires basis `owner_authorized` or `written_permission`; Groq/Cloudflare require `written_permission`. An operator must retain the actual authorization privately and register its redacted basis in AUTHORIZATION_REGISTER.md. No API/run parameter can grant this permission. This is an operator declaration; the platform cannot independently authenticate a provider's written approval.

Missing/unreadable/expired/invalid permission files fail closed; exact-host records can also restrict local endpoints. Changes are re-read before each outbound request, so revocation blocks a running gateway. Never store API keys or challenge flags in that file. Continue to configure credentials through the server environment and exact HTTPS host binding documented above. BENIGN permission alone does not implement provider rate limits: Groq/Cloudflare use their separate shared-local quota governors. Other providers require a reviewed accounting adapter before hosted performance runs.

Use this release as a documented local/preview platform. Do not market universal-model coverage, neural-backdoor clearance, paid-platform parity, calibrated general accuracy or production certification. STATUS.md contains the release decision and observed tests; COMPETITIVE_MATRIX.md contains source-backed stack and comparison criteria.

Ollama assessments now inspect model blobs as GGUF using bounded ranges, alongside the manifest, config and template layers. Descriptor sizes/digests are checked for fully fetched config layers; weights retain explicit structural coverage. Unsupported layer types and file caps are reported as skips. This does not run arbitrary Ollama models or inspect every tensor payload.

CycloneDX downloads now project the internal inventory into the standard 1.6 structure. Signed downloads preserve source evidence and include the projected export with a separate SHA-256/Ed25519 proof. The internal `/api/sbom/:id` response is an inventory contract, not a standard CycloneDX document. The export is regression-tested against the schema bundled in the pinned cdxgen tool installation. Use `node --import tsx scripts/test-instance.mjs --suite=none --ollama-assessment` for a real remote Ollama check and independent export-schema/signature verification.

Scanner CLI processes receive a reduced environment with provider credential variables excluded and offline/telemetry settings; detected token patterns are redacted before exports. This is not OS-level sandboxing. Run untrusted-artifact analysis in an appropriately isolated deployment before production use.


### Streaming tokenizer dependency

The scanner lock includes ijson 3.6.0 for bounded original-tokenizer traversal. Rebuild the scanner environment with the documented native bootstrap if Doctor reports Streaming tokenizer parser unavailable. ModelAudit version availability alone does not prove this adapter dependency is installed. Large-model static security inspection is the default; full numerical/integrity transfer remains optional and consumes the configured GiB budget. Structural runs use a 256 MiB repository transfer bound, with 64 MiB reserved only for recognized tokenizer/index JSON and 25 MiB for other metadata. Always review format and engine gaps before interpreting an assessment.
## Reproducible dependency audits

The full scanner lock includes `modelaudit[h5,pytorch]` and **torch 2.16.0+cpu**. Run `pwsh -File tools/bootstrap_tools.ps1 -ScanOnly` to apply it. The installer uses pinned uv with `--torch-backend cpu`, the official CPU index and required lock hashes; it does not install a GPU backend. This is a declared scanner-side source-analysis context, not a guessed model runtime. Doctor checks readable source against its wheel RECORD without importing Torch or loading weights. Do not substitute a plain PyPI install for the CPU-index bootstrap. POSIX provisioning uses the same explicit backend; qualification in this continuation was on native Windows.

The Windows recovery downloader supports the hash-locked official CPU wheel, including PyTorch's R2 download host. `node scripts/download-locked-wheels.mjs evidence/runs/torch-wheel-check --package=torch --metadata-only` checks metadata/hash eligibility only; omit `--metadata-only` to download and verify the selected wheel. A package-filtered run is not a complete offline wheelhouse.

The OWASP AI SBOM tool retains its canonical pinned source commit. Its reviewed packaging overlay verifies the upstream project metadata and restricts dependency resolution to Python **3.11.15 or newer**. Windows and Linux bootstraps apply the same overlay before synchronizing the updated hashed lock; older Python runtimes are outside this lock's supported scope.

To audit dependencies without installing or executing the target packages:

```powershell
& .tools/uv-0.13.15/Scripts/uv.exe venv --python 3.11 .venvs/audit
& .tools/uv-0.13.15/Scripts/uv.exe pip install --python .venvs/audit/Scripts/python.exe --require-hashes -r tools/locks/audit.lock.txt
bun run audit:python
node scripts/install-osv.mjs
$env:OSV_SCANNER_BIN = (Resolve-Path .tools/osv-scanner-2.8.0/osv-scanner.exe).Path
bun run audit:osv
```

Use the pinned Node executable if `node` on PATH is outside the supported range. The OSV installer verifies the official release digest before use. Python audit covers five requirements locks; OSV covers those plus Bun, external npm and OWASP AI SBOM's uv lock. Each run records input hashes, auditor versions, exit codes and raw reports under ignored `evidence/runs/`. Findings, missing tools and incomplete scans fail the audit. These are known-advisory checks of locked dependencies; containers, installed-environment drift and unknown vulnerabilities are separate scopes. CI runs both audits and retains failed reports.

The scanner-lock audit queries OSV for the exact CPU-local version instead of silently dropping `+cpu` or skipping Torch. Other requirements locks use PyPI's advisory service. The live OSV positive control includes affected and fixed CPU Torch versions. Neither audit is a guarantee against unknown vulnerabilities.

## Drift, source inventory and release qualification

Provision or upgrade tools between assessments, then run Doctor. Repository runs retain one observed static-engine profile for all files; standalone static scans use the existing 30-second readiness cache. They do not re-probe unrelated inference/SBOM CLIs for every artifact. Missing/unavailable observations remain failures; profile reuse does not verify installed-file content or a publisher's deployed runtime. Doctor separately checks all nine engines. Do not mutate tool environments during an active assessment.

`bun run check:installed-drift` reads distribution/package metadata without importing scanner frameworks or repairing environments. It compares root direct Node dependencies, the external npm lock and four Python environments against reviewed versions; missing or unexpected Python distributions fail. Its report explicitly excludes root transitive Node integrity, unexpected external Node packages, OWASP's uv environment, containers and installed-file integrity. A passing version inventory is not a content-integrity attestation.

`bun run release:sbom --ephemeral` writes the declared cross-platform dependency union and a self-verified Ed25519 envelope under ignored `evidence/runs/release/`. The temporary signing key is never written. This establishes integrity only, not publisher identity. An operator can instead use `--key-file=<ignored PEM path>` on a clean source tree and pin the public key independently. The command refuses output overwrites. No installed/deployed inventory, complete dependency-edge resolution, or advisory scan is implied. License strings are preserved as declarations, not asserted to be valid SPDX identifiers or legal grants. Official schema testing retains the documented `iri-reference` and `idn-email` format limits.

On main pushes, a separate CI job binds this SBOM to the exact committed source archive using GitHub OIDC artifact attestation. Hosted attestation is a separate result from local envelope verification and does not qualify model accuracy. The manual **Operator-selected container image audit** workflow accepts only a public `repository@sha256:digest`, scans all advisory severities using pinned Trivy, never starts the image, and retains failures. No release image is assumed or silently selected.

Functional/conformance CI is separate from always-visible independent accuracy qualification. `bun run accuracy:qualify` currently exits nonzero with scored n=0 and null accuracy metrics because independent holdout/outcome evidence is absent. Thresholds are frozen in `config/accuracy-qualification.json`; this is not the legacy malformed-control denominator. The original unchanged evaluator remains available as `bun run accuracy:legacy-regression`, and its failed results are retained. `bun run capabilities:check` lists every capability missing run-bound qualification. A green functional job does not authorize a production release.

Dependabot is configured for grouped weekly Bun and GitHub Action version PRs after the configuration reaches the default branch; PR generation and repository branch-protection enforcement must be checked on GitHub. Renovate is restricted to Python requirement inputs to avoid duplicate update campaigns and still requires the repository's Renovate installation. Python changes require hash-lock regeneration and native integration checks. No automatic merge is enabled. See [GitHub's supported ecosystems](https://docs.github.com/en/code-security/reference/supply-chain-security/supported-ecosystems-and-repositories) and [artifact attestation documentation](https://github.com/actions/attest).
