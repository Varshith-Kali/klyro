# Platform Architecture

> Generated from `claims/claims.json` and `evidence/cloud-runs/*.json` by `bun run generate-docs`. Do not hand-edit numbers; run `bun run claims-check` to verify integrity.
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
