# Platform Architecture

> Historical measurement references resolve through `claims/claims.json`; current acceptance is maintained in `STATUS.md`.
> These are cloud-evidence documents, not current local release acceptance. Current local decision: **NO-GO**; see `STATUS.md`.

## Core Subsystems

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

POST /api/hub/assessments creates a tenant-scoped durable hub_assessment job; GET /api/hub/assessments/:id polls progress/result. The existing job cancel endpoint aborts payload requests. The background pump processes only this job kind. Full jobs have one attempt, a 30-minute limit and a 15-minute per-file bound. Ordinary job limits remain unchanged. Progress metadata survives refresh; byte-level transfer resumption across process restarts is not implemented. Configuration scans may finish their bounded subprocess before cancellation takes effect. The synchronous assessment endpoint remains available but long HTTP clients/proxies can time out; the UI uses jobs for full inspection. Transfer budgets default to 8 GiB and permit explicit selection up to 512 GiB. These bounds are operational limits, not universal full-model coverage.

A [CycloneDX AI/ML-BOM](https://cyclonedx.org/capabilities/mlbom/) inventories models, data and dependencies with available provenance. It does not infer undisclosed training datasets from tensors or prove runtime packages are installed. Repository exports now identify the model as metadata.component, emit declared architecture/task in modelCard and link inventoried components with dependency references. Publisher declarations are labelled separately, and training-data completeness is NOT_ESTABLISHED. Full-byte hashes are included only when computed; repository identity hashes are never substituted for content digests. Missing artifact analysis remains NOT_INSPECTED. Signed exports attest our observation, not the trustworthiness of all publisher assertions. A deployment-grade BOM also needs the actual serving environment/container, resolved dependencies, dataset/base-model provenance and deployment identity.
