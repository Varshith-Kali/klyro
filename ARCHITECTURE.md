# Platform Architecture

## High-level deployment and trust boundaries

The current Klyro application is a remote-first model artifact and AI inventory assessment service with separately scoped endpoint evaluation. The default deployment is a native Node.js/Express API serving a React/Vite console, with local scanner environments and SQLite evidence. The diagram shows the implemented boundaries. PostgreSQL queue support is a separate worker deployment option; the main repository assessment path currently uses the API-owned durable SQLite job queue.

```mermaid
flowchart TB
  subgraph CLIENT["Level 1 · Operator browser"]
    UI["React 19 / Vite · Klyro console<br/>Overview · Scan · Results · AI SBOM · Endpoint evaluation"]
  end
  subgraph API["Level 2 · Application / tenant boundary"]
    EDGE["Express API<br/>Security headers · CSRF · IP rate limit"]
    AUTH["Authentication and scoped RBAC<br/>Local admin (loopback dev) · sessions · API keys · OIDC"]
    JOB["Durable assessment jobs<br/>Validation · cancellation · checkpoints"]
    REPORT["Read-only report API<br/>HTML/PDF print · CycloneDX 1.6 · SARIF · signed exports"]
    EVAL["Endpoint evaluation controller<br/>Provider permission · signed scope · shared quotas"]
  end
  subgraph STATIC["Level 3A · Static artifact inspection boundary"]
    RESOLVE["Hub resolver · pinned revision<br/>Allowlist / SSRF checks · bounded range reads"]
    NATIVE["Native TypeScript engine<br/>Taxonomy · serialization · format/layout checks"]
    PY["Bounded Python subprocesses<br/>ModelScan · Fickling · ModelAudit · Picklescan"]
    MERGE["Verdict and finding aggregation<br/>Coverage · provenance · policy · triage"]
  end
  subgraph BOM["Level 3B · Supply-chain inventory boundary"]
    INVENTORY["Model and dependency extraction<br/>Files · architecture · manifests · license · provenance"]
    GENERATORS["CycloneDX enrichment<br/>cdxgen · OWASP AIBOM generator (project inventory)"]
    ADVISORY["OSV lookup and cache<br/>Declared package advisories"]
  end
  subgraph ENDPOINT["Level 3C · Endpoint assessment boundary"]
    TOOLS["Garak + Promptfoo<br/>Scoped evaluation frameworks"]
    TOOLREAD["Read-only assessment lookup<br/>Strict JSON tool contract"]
    JUDGE["Response evidence and scoring<br/>Unscored outcomes retained"]
    GATE["Outbound transport gateway<br/>DNS pinning · no redirects · credential binding<br/>Free-only quotas · timeouts · kill switch"]
  end
  subgraph STATE["Level 4 · Persistence / signing boundary"]
    DB["SQLite · tenant-owned evidence<br/>Jobs · scans · findings · BOMs · policies"]
    KEYS["Ed25519 signing keyring<br/>Evidence chain · signature verification"]
    CACHE["Bounded local object cache<br/>Separate provider quota ledger"]
    OPTIONAL["Optional standalone worker<br/>PostgreSQL or SQLite queue adapter"]
    PG["PostgreSQL<br/>Optional worker queue"]
  end
  subgraph NETWORK["Level 5 · External services"]
    HF["Model repositories<br/>Hugging Face · ModelScope · GitHub · Ollama"]
    OSV["OSV advisory service"]
    LLM["Reviewed model APIs<br/>Groq · Cloudflare Workers AI · OpenRouter<br/>Explicit authorized targets"]
  end
  UI --> EDGE --> AUTH
  AUTH --> JOB
  AUTH --> REPORT
  AUTH --> EVAL
  JOB --> RESOLVE
  RESOLVE --> HF
  RESOLVE --> NATIVE
  RESOLVE --> PY
  NATIVE --> MERGE
  PY --> MERGE
  MERGE --> INVENTORY
  INVENTORY --> GENERATORS
  GENERATORS --> ADVISORY
  ADVISORY --> OSV
  MERGE --> DB
  ADVISORY --> DB
  EVAL --> TOOLS
  TOOLS --> GATE --> LLM
  TOOLS --> TOOLREAD
  TOOLREAD --> DB
  TOOLS --> JUDGE --> DB
  JOB --> DB
  REPORT --> DB
  REPORT --> KEYS
  DB --> KEYS
  RESOLVE --> CACHE
  GATE --> CACHE
  OPTIONAL -. SQLite queue .-> DB
  OPTIONAL -. PostgreSQL queue .-> PG
```

### Component inventory and implementation boundaries

| Layer | Main implementation | Responsibility |
| --- | --- | --- |
| Browser | `src/App.tsx`, `src/pages`, `src/api/client.ts` | Model selection, job progress, evidence reports, login and provider readiness. |
| API and tenancy | `server/app.ts`, `security.ts`, `api-access.ts`, `api-rate-limit.ts` | Route access, tenant isolation, request admission, authentication and authorization. |
| Model acquisition | `hf-resolver.ts`, `hub-plan.ts`, `hub-orchestrator.ts`, `ssrf.ts` | Pinned repository identity, selection, guarded reads and resource budgets. |
| Static scanning | `taxonomy.ts`, `tiered-range-scanner.ts`, `pickle-engine.ts`, `scanner.ts` | Native checks and applicable external ModelScan, Fickling, ModelAudit and Picklescan results. |
| Coverage | `static-security-scope.ts`, `repository-result.ts`, tensor/ONNX stream analyzers | Distinct inventory, selected-format, byte-transfer and numerical analysis evidence. |
| AI SBOM | `aibom-analyzer.ts`, `cyclonedx-export.ts`, `osv-client.ts` | Native repository BOM; cdxgen and OWASP AIBOM integration for supported project workflows; declared-dependency advisories. |
| Reports | `model-report.ts`, `ModelAssessmentReport.tsx` | Confirmed and review findings, coverage, component inventory, printable HTML and separate signed exports. |
| Endpoint evaluation | `redteam-engine.ts`, `external-redteam.ts`, `probe-planner.ts`, `redteam-judge.ts` | Scoped Garak and Promptfoo framework execution, response evidence, applicability and calibrated/unscored results. |
| Read-only evidence conversation | `evidence-conversation.ts`, `evidence-tool-contract.ts` | Bounded structured tool request against a selected tenant assessment. |
| Provider access | `endpoint-transport.ts`, `provider-policy.ts`, `endpoint-auth.ts`, `provider-quota.ts`, provider-specific modules | Exact endpoint credentials, free budget reservations, cooldown, timeout, permission and transport controls. |
| State and runtime | `db.ts`, `jobs.ts`, `lattice/store.ts`, `storage/`, `worker-main.ts` | Local evidence, signatures, queues, optional PostgreSQL worker adapters, health and audit records. |

### Launch boundaries

- Static artifact scanning uses format-aware coverage. Optional full-byte and numerical analysis has explicit format and transfer limits. Learned backdoors and hosted deployment identity require additional evidence.
- Endpoint conformance and read-only assessment retrieval have separate results from attack/security accuracy. The combined framework UI exists, but independent detection calibration and actual adversarial RAG/tool outcome coverage remain unqualified.
- Native tools require a process-capable backend host. Worker deployment parity, real distributed queue scale, production key management, and independent isolation/tenancy review must be qualified for the intended deployment.
- The current release has two unresolved Garak dependency advisories. See `STATUS.md` for actual audit results and upgrade constraints.

## Independent security review before production release

The Windows static path does not provide Linux behavioral isolation. The operator has skipped sandbox implementation; no sample may be executed on this basis. A future independent reviewer must examine the worker runtime, host boundary, no-network configuration, credential isolation, resource exhaustion, output framing, per-sample disposal and failed-self-test behavior on a real Linux host before loader results become usable evidence.

Review authentication and tenancy with two isolated tenants: first-run ownership, role/scoped-key enforcement, cross-tenant scan/job/export/evidence access, redirects and DNS rebinding, queue cancellation, and stored/DOM injection. Verify that missing tools, incomplete ranges, unsupported formats and unscored judgments cannot produce clean or blocking-qualified findings. Review new observations separately from immutable legacy signatures and codecs.

Review key storage/rotation, independent verifier trust anchors, restore/key-loss behavior, archive/export leakage and signing-context binding. A local self-verified ephemeral SBOM signature establishes integrity only; GitHub OIDC attestation and operator-key identity need their own verification. The reviewer should deliver reproducible findings and severity, remediation/retest evidence and an explicit residual-risk acceptance. No independent review or production approval is claimed by this plan. Hosted lab/account, qualified isolation, licensed datasets, comparator access and organizational key/identity decisions remain operator prerequisites.

> Historical measurement references resolve through `claims/claims.json`; current acceptance is maintained in `STATUS.md`.
> These are cloud-evidence documents, not current local release acceptance. Current local decision: **NO-GO**; see `STATUS.md`.

## Core Subsystems

The scan console's `POST /api/hub/plan` is an authenticated Hugging Face model metadata/configuration preview, not an assessment. It uses the existing SSRF/DNS/redirect-protected resolver with a bounded metadata budget, no weight fetches, explicit unknown sizes, file-count limits and no fabricated duration estimate. The UI binds the subsequent run to the resolved full revision, invalidates edited/stale previews, and keeps numerical/endpoint options in Customize. Other hubs retain their current scan paths; equivalent planning is not implemented for them. Actual parser limits, external tensor discovery and transfer failures may change coverage during the run. Plan data is not signed scan evidence or independent accuracy measurement.

1. **Static Model Inspection & Differential Engine**:
   - Primary local pickle analyzer: `modelaudit-picklescan` executed in-process inside persistent Python workers (`tools/python_tool_worker.py`, managed by `server/workers/tool-worker-pool.ts`) over a framed JSON stdio protocol with health pings, memory ceilings, job-count recycling, and process-tree kill on timeout [CLAIM:CLM-PERF-WORKER-WARM-P50].
   - Native TypeScript Pickle VM (`server/pickle-engine.ts`): full stack-machine evaluator for protocols 0-5 paired with exact-match PyTorch `weights_only` safe globals (`tools/pytorch-safe-globals.json`) and an expiring confirmed false-positive registry (`config/fp-registry.json`) [CLAIM:CLM-PERF-PICKLE-WARM-P50].
   - Multi-Format Hub & Zero-Disk Range Scanner (`server/tiered-range-scanner.ts`, `server/taxonomy.ts`, `server/scanner.ts`, `server/verdict.ts`): inspects weights (SafeTensors OOB/overlapping offsets/`__metadata__` SSTI, PyTorch ZIP64/symlinks/Zip-Slip, GGUF, ONNX), custom Hub Python files (`.py`), configs/tokenizers/chat templates, and MCP/agent manifests.

2. **Relational Evidence Store (`server/storage/`)**:
   - Tenant-scoped parameterized queries cover findings, coverage gaps, scan diffs, recursive relationships, and signed evidence-chain verification. SQLite and PostgreSQL share migrations and parity tests.
   - Historical graph snapshots are migrated and cryptographically checked by `scripts/migrate-legacy-evidence.mjs`; source tables and old signatures are retained during compatibility.

3. **Execution DAG, Batch Isolation & Shared Cache**:
   - `server/workers/scan-dag.ts` orchestrates content-hash lookup -> composite cache short-circuit -> parallel static stages -> off-critical-path SBOM enrichment [CLAIM:CLM-PERF-CACHE-HIT-P95].
   - `server/workers/batch-runner.ts` prevents directory hangs via `(dev, ino)` hard-link deduplication, symlink refusal, and per-item timeout isolation.

4. **Enterprise Durable Queue & Decoupled Worker Process**:
   - Unified `EnterpriseJobQueue` contract implemented for SQLite (`server/storage/sqlite-queue-adapter.ts`) and PostgreSQL 15 (`server/storage/postgres-queue.ts`, schema in `migrations/postgres.sql` and `migrations/postgres_down.sql`) with priority lanes, idempotency keys, per-tenant fairness, lease heartbeats, expired-lease reclamation, and DLQ quarantine [CLAIM:CLM-LOAD-ALL-PASSED].
   - Standalone worker entry point: `server/worker-main.ts` (`bun run worker`).

5. **Scoped Red-Teaming Gateway & Judge Discipline**:
   - `server/redteam-gateway.ts` enforces Ed25519-signed scope verification, explicit host allowlists, 3xx redirect refusal, hard request/token/USD/time caps, live kill switch, and hash-chained audit logs.
   - `server/redteam-judge.ts` (zero circular dependency with `server/redteam-engine.ts`) runs instruction-following preflight checks and keeps human judge calibration explicitly `NOT_ESTABLISHED` until two-annotator real-model labels exist [CLAIM:CLM-QUALITY-CIRCULAR] [CLAIM:CLM-LOCAL-REDTEAM-HUMAN-KAPPA].

6. **Supply Chain (AI SBOM / AIBOM) & Offline Verifier**:
   - `server/osv-client.ts` queries `api.osv.dev/v1/querybatch` with persistent SQLite/PostgreSQL caching and multi-ecosystem version range matching [CLAIM:CLM-OSV-EXACT-MATCHES].
   - Deterministic Ed25519-signed CycloneDX 1.6 ML-BOMs (`server/aibom-analyzer.ts`) checked offline by `bin/verify-bundle.mjs` [CLAIM:CLM-VITEST-PASSED].

7. **Minimal Modern Web Console & API Parity**:
   - Express API (`server/app.ts`) and redesigned React console (`src/App.tsx`, `src/components/Dropdowns.tsx`, `src/pages/EvidencePage.tsx`) enforce zero native `<select>` elements, >= 5.62:1 WCAG 2.1 AA contrast across 22 token pairs, 186989 B gzipped JS bundle, and verified parity across 55 client routes and 74 live fields [CLAIM:CLM-UI-CONTRAST-MIN] [CLAIM:CLM-UI-JS-GZIP-BYTES] [CLAIM:CLM-CONTRACTS-ROUTES] [CLAIM:CLM-UI-FIELDS-VERIFIED].

## Full remote artifact inspection and AI SBOM semantics (2026-12-16)

Enterprise documentation describes format-aware artifact security, not a universal guarantee that every numeric weight is harmless. [JFrog's local scanner](https://docs.jfrog.com/security/docs/scan-your-ml-models) consumes actual files; [Xray binary scanning](https://docs.jfrog.com/security/docs/xray-ml-models) works on repository artifacts. [ModelScan](https://github.com/protectai/modelscan) inspects serialization hazards; its [stream abstraction](https://github.com/protectai/modelscan/blob/main/modelscan/model.py) seeks and therefore is not automatically a forward-only HTTP adapter. [ModelAudit](https://github.com/promptfoo/modelaudit/blob/main/docs/user/security-model.md) explicitly describes static analysis and excludes runtime-only safety guarantees. No undocumented paid-product internals or performance parity is assumed.

The platform distinguishes four dimensions: format/structural analysis; complete-file digest verification; numerical payload checks; and behavioral model testing. SafeTensors encodes metadata and a tensor buffer. Its [format specification](https://github.com/huggingface/safetensors#format) disallows duplicate keys and unassigned holes and notes that tensor NaN/Infinity values are not intrinsically validated by the format. Our full mode validates layout, reads every byte through bounded public HTTPS ranges, hashes in file order and numerically inspects every F16/BF16/F32/F64 scalar. Other dtypes are streamed/hashed but remain numerically opaque. NaN/Infinity is a numerical-health review signal, not proof of malware. Finite poisoned weights, learned backdoors, training-data integrity and steganographic meaning remain untested.

Eight parallel 4 MiB ranges form at most a 32 MiB payload window, plus HTTP buffers, header state, analyzer state and ordinary application memory. No complete weight file or persistent payload cache is created. Metadata and external-tool temporary metadata files are separate. Range length/host/DNS/redirect controls remain active; cross-origin authorization is stripped. The repository byte budget is reserved before parallel dispatch and settled against received bytes; budget failure, cancellation and transfer failure do not produce a complete digest. Header identity is rechecked against the streamed file. This architecture can inspect a file larger than RAM, but every byte still crosses the network. It does not make all existing CLI engines streaming-compatible. Unsupported formats and engine errors stay explicit.

POST /api/hub/assessments creates a tenant-scoped durable hub_assessment job; GET /api/hub/assessments/:id polls progress/result. The existing job cancel endpoint aborts payload requests. The background pump processes only this job kind. Full jobs have one attempt, a 60-minute limit and a 30-minute per-file bound. Ordinary job limits remain unchanged. Progress metadata survives refresh; byte-level transfer resumption across process restarts is not implemented. Configuration scans may finish their bounded subprocess before cancellation takes effect. The synchronous assessment endpoint remains available but long HTTP clients/proxies can time out; the UI uses jobs for full inspection. Transfer budgets default to 8 GiB and permit explicit selection up to 512 GiB. These bounds are operational limits, not universal full-model coverage.

A [CycloneDX AI/ML-BOM](https://cyclonedx.org/capabilities/mlbom/) inventories models, data and dependencies with available provenance. It does not infer undisclosed training datasets from tensors or prove runtime packages are installed. Repository exports now identify the model as metadata.component, emit declared architecture/task in modelCard and link inventoried components with dependency references. Publisher declarations are labelled separately, and training-data completeness is NOT_ESTABLISHED. Full-byte hashes are included only when computed; repository identity hashes are never substituted for content digests. Missing artifact analysis remains NOT_INSPECTED. Signed exports attest our observation, not the trustworthiness of all publisher assertions. A deployment-grade BOM also needs the actual serving environment/container, resolved dependencies, dataset/base-model provenance and deployment identity.


## ONNX external tensors and ModelAudit vocabularies (2026-12-16 UTC)

Full mode now streams the entire ONNX protobuf, including nested, training and function graphs beyond the former 512 KiB prefix. It inventories operator types/domains, checks protobuf message bounds and singular-field ambiguity, flags potentially executable operators and unsafe external-data keys/paths, and checks supported embedded floating-point payloads. The [ONNX external-data specification](https://onnx.ai/onnx/repo-docs/ExternalData.html) places tensor blobs outside the graph; the platform resolves only safe relative paths present in the pinned repository inventory, promotes previously unclassified referenced blobs into the selected scope, and streams each blob with its own publisher digest and declared offset/length/datatype checks. Missing references, caps and transfer failures stay explicit. Path and attribute checks follow [ONNX security guidance](https://onnx.ai/onnx/repo-docs/ExternalDataSecurity.html). Arbitrary external URLs are never followed.

This is STRUCTURAL static inspection plus complete hashing/numerical coverage, not execution of the official ONNX semantic/shape checker. Non-floating/quantized encodings, ambiguous overlapping interpretations and padding remain separately labelled. Parsing is bounded by depth, fields, metadata and findings; hitting a limit yields incomplete analysis rather than clearance. Every payload byte still traverses the network. No weights are persisted. The UI and signed per-file AI SBOM properties retain the distinctions between structural, streamed, numerical and opaque coverage; signed repository inventory includes external-reference dispositions.

For original vocab.json and Tekken JSON, tools/modelaudit_vocab_scan.py validates the complete vocabulary schema before running the installed upstream ModelAudit TokenizerPrivacyAnalysis. This avoids generic MXNet/JAX configuration routing on a token map. The adapter uses ModelAudit's validated-format preflight contract with os.path.abspath, matching the upstream check even for Windows short temporary paths; resolving to the long path reintroduced the generic parser and a 30-second failure. Tekken v13 image metadata is validated explicitly. Decoded UTF-8 tokens and supplied token_str fields are separate observations; invalid byte fragments are not fabricated text. The profile is vocabulary privacy only, not every ModelAudit scanner. Native configuration inspection remains separate. Upstream private interfaces are version-sensitive and covered by integration checks.


## Large-model static security scope (2026-12-17 UTC)

Static artifact inspection targets format-specific attack surfaces, not a blanket read of every numeric tensor. SafeTensors requires complete header, dtype/shape/offset/layout validation and metadata inspection. Executable serialization and graph formats have different requirements; a prefix-only ONNX or incomplete pickle/archive analysis remains a gap. The console now separates selected format scope, physical bytes read, optional numerical analysis and behavioral testing. SELECTED_FORMAT_SCOPE_REVIEWED is a scoped observation, never a 100% detection or model-safety guarantee. Native support includes current upstream SafeTensors F4/F6/F8_E8M0/C64 bit widths, alignment and non-zero-dimension overflow bounds; opaque numeric interpretation remains separate.

All artifact-only console assessments use durable jobs, including structural runs, avoiding synchronous response timeouts on repositories with many shards. Four structural weight scans overlap under per-file reservations against the shared 256 MiB repository transfer cap. Each gets at most 32 MiB for bounded format reads; full numerical jobs retain sequential file processing and their explicit GiB budget. Structural/full file caps are 512/128; listing remains capped at 10,000. Overruns or unavailable analyses remain visible gaps. Known large tokenizer/index JSON may use a 64 MiB file bound; other metadata retains 25 MiB. This does not relax weight-download limits or authorize remote model execution.

Original Hugging Face tokenizer fields are visited using pinned ijson 3.6.0 and the installed ModelAudit privacy detector, with whole-document duplicate-key/schema/depth/event/string bounds, per-section entry limits and unchanged upstream token/merge handling. This avoids the upstream decoded-object working-memory rejection for GPT-OSS's 27.9 MB tokenizer. The adapter profile covers privacy; native inspection separately checks active configuration rather than misclassifying passive vocabulary strings as code. Tiktoken base64/rank vocabularies, usage policy and dtype manifests are selected explicitly.

Validated plain SafeTensors indexes use upstream ModelAudit manifest checks with a narrow subclass: only inert tensor/shard mappings and primitive bounded metadata qualify; the generic template-field collector is inapplicable to these proven fields. Unknown/template-bearing fields use the unmodified upstream path. This fixes a measured stall in ModelAudit's evidence-redaction walk. No installed upstream package was patched. ModelAudit's explicit zero-files/zero-bytes success report is NOT_APPLICABLE rather than a fake clean or a tool error; native source checks remain separate. Doctor checks the streaming parser dependency independently.

The assessment-list API view groups completed repository parents instead of hiding them behind shard records. It returns up to 200 assessments/standalone scans from 1,000 recent records plus 100 retained repository inventory records; per-file results remain reachable from each assessment. These are bounded views, not exhaustive historical search. Signed original observations are unchanged. Hugging Face tree authentication/network errors no longer silently fall back to a potentially incomplete siblings list.
