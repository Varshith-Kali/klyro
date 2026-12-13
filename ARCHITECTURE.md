# Platform Architecture

> Generated from `claims/claims.json` and `evidence/cloud-runs/*.json` by `npm run generate-docs`. Do not hand-edit numbers; run `npm run claims-check` to verify integrity.

## Core Subsystems

1. **Static Model Inspection & Differential Engine**:
   - Primary local pickle analyzer: `modelaudit-picklescan` executed in-process inside persistent Python workers (`tools/python_tool_worker.py`, managed by `server/workers/tool-worker-pool.ts`) over a framed JSON stdio protocol with health pings, memory ceilings, job-count recycling, and process-tree kill on timeout [CLAIM:CLM-PERF-WORKER-WARM-P50].
   - Native TypeScript Pickle VM (`server/pickle-engine.ts`): full stack-machine evaluator for protocols 0-5 (`GLOBAL`, `STACK_GLOBAL`, `REDUCE`, `NEWOBJ_EX`, `INST`, memoization, bounded nested base64 recursion) paired with exact-match PyTorch `weights_only` safe globals (`tools/pytorch-safe-globals.json`) and an expiring confirmed false-positive registry (`config/fp-registry.json`) [CLAIM:CLM-PERF-PICKLE-WARM-P50].
   - Zero-disk Multi-Format Tiered Range Scanner (`server/tiered-range-scanner.ts`): inspects remote SafeTensors headers, PyTorch ZIP64/hostile ZIP structures, GGUF metadata/`chat_template`, ONNX `external_data`, tokenizer/config SSTI, and legacy pickle streams via HTTP Range requests without downloading full model weights.

2. **Execution DAG, Batch Isolation & Shared Cache**:
   - `server/workers/scan-dag.ts` orchestrates content-hash lookup -> composite cache short-circuit -> parallel static stages -> off-critical-path SBOM enrichment [CLAIM:CLM-PERF-CACHE-HIT-P95].
   - `server/cache/object-cache.ts` keys results by `(content_sha256, tool_name, tool_version, normalized_args, rules_version)` so any tool or rule update automatically invalidates stale hits.
   - `server/workers/batch-runner.ts` prevents directory hangs via `(dev, ino)` hard-link deduplication, symlink refusal, and per-item timeout isolation.

3. **Enterprise Durable Queue & Decoupled Worker Process**:
   - Unified `EnterpriseJobQueue` contract implemented for both SQLite (`server/storage/sqlite-queue-adapter.ts`) and PostgreSQL 15 (`server/storage/postgres-queue.ts`, schema in `migrations/postgres.sql` and `migrations/postgres_down.sql`) with priority lanes (`urgent`, `normal`, `bulk`), idempotency keys, per-tenant concurrency & bytes-in-flight fairness, lease heartbeats, expired-lease reclamation, and poison-job quarantine to DLQ [CLAIM:CLM-LOAD-ALL-PASSED].
   - Standalone worker process entry point: `server/worker-main.ts` (`npm run worker`) backed by `server/worker-service.ts`.

4. **Scoped Red-Teaming Gateway & Judge Discipline**:
   - `server/redteam-gateway.ts` enforces Ed25519-signed scope verification, explicit host allowlists, 3xx redirect refusal, hard request/token/USD/time caps, live kill switch, and hash-chained audit logs.
   - `server/redteam-judge.ts` runs instruction-following preflight checks, prohibits claiming "safe" on zero-bypass runs (using `"no evidence of success"`), and keeps judge calibration explicitly `NOT_ESTABLISHED` until two-annotator real-model human labels exist [CLAIM:CLM-LOCAL-REDTEAM-HUMAN-KAPPA].

5. **Supply Chain (AI SBOM / AIBOM) & Persistent OSV Client**:
   - `server/osv-client.ts` queries `api.osv.dev/v1/querybatch` with persistent SQLite/PostgreSQL caching, multi-ecosystem version range comparison (npm, PyPI, Go, crates.io), and explicit freshness states [CLAIM:CLM-OSV-EXACT-MATCHES].
   - Deterministic Ed25519-signed CycloneDX 1.6 ML-BOMs (`server/aibom-analyzer.ts`) and offline verification CLI (`bin/warden-verify.mjs`).

6. **Web Console & API Contract Parity**:
   - Express API (`server/app.ts`) exposes `/ready`, `/api/diagnostics`, `/api/overview`, `/api/redteam`, `/api/doctor`, and RBAC-enforced mutation routes verified across 53 client routes and 41 live UI fields [CLAIM:CLM-CONTRACTS-ROUTES] [CLAIM:CLM-UI-FIELDS-VERIFIED].
