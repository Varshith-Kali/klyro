# Platform Architecture

This describes the current single-host implementation. The dotted future path is planned, not implemented or validated.

```mermaid
flowchart LR
  UI[React console] --> API[Express API]
  API --> HF[Hugging Face resolver]
  HF --> SC[Native format analysis]
  API --> TOOLS[External scanner adapters]
  SC --> VERDICT[Verdict merger and policy]
  TOOLS --> VERDICT
  VERDICT --> DB[(SQLite via node:sqlite)]
  API --> BOM[SBOM and AIBOM analysis]
  BOM --> DB
  API --> RT[Scoped red-team engine]
  RT --> DB
  DB --> GRAPH[Findings and evidence graph]
  GRAPH --> API
  API -. planned .-> QUEUE[Durable multi-worker queue]
  QUEUE -. planned .-> PG[(PostgreSQL)]
  QUEUE -. planned .-> OBJ[(S3-compatible object store)]
```

## Current module boundaries

- `src/` contains the browser console and typed API client.
- `server/app.ts` owns HTTP routes, request validation, authentication, diagnostics, and orchestration.
- `server/hf-resolver.ts` validates Hub references, selects security-relevant files, downloads bounded artifacts, and verifies available hashes.
- `server/scanner.ts`, `server/taxonomy.ts`, and `server/range-scan.ts` implement local static inspection, scanner adapters, and the SafeTensors range-header prototype. The range prototype is not wired into the production Hub scan route.
- `server/verdict.ts` merges scanner results and applies versioned verdict rules; disagreement maps to REVIEW.
- `server/redteam-engine.ts` implements scoped, audited platform-native phases. Garak and Promptfoo are installed and probed, but their execution is not integrated through this gate.
- `server/aibom-analyzer.ts` creates project/model BOM data and uses a bundled offline advisory table. A separate live OSV positive control validates one advisory boundary; the production BOM path does not use that live result cache.
- `server/jobs.ts`, `server/db.ts`, and `server/lattice/` persist local jobs and findings in SQLite. A Postgres queue, S3 store, and independent worker service are not present.
- `server/disk-guard.ts` exposes free-space/scratch controls and limits Hugging Face download admission.

## Runtime and storage decisions

Native startup pins the extracted Node `v24.24.0` binary under `.tools/`; this satisfies the declared `>=22.15.0 <25` range and the cdxgen runtime floor. SQLite uses Node's built-in `node:sqlite` API and is experimental in the tested runtime. The current choice avoids another native addon, but remains a stability limitation. PostgreSQL-backed parity has not been demonstrated.

## Deployment boundary

The current UI/API/database combination is a single-host application. PostgreSQL, durable distributed workers, S3-compatible content storage, multi-tenant fairness, and cluster-scale recovery remain future architecture work and must not be presented as deployed capabilities.
