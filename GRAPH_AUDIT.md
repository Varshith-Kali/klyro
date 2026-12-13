# Findings Graph Audit & Verification Report

**Audit Date:** 2026-12-13  
**Execution Scope:** `CLOUD_RUN` (SQLite + PostgreSQL 15.20 live instance + synthetic 1M-node scale benchmark)  
**Host-Only Items:** Marked `UNVERIFIED_LOCAL` where dependent on the user's Windows host toolchains.

---

## 1. Defects Found During Direct Code Audit & Fixed

| # | Severity | Module | Defect Found | Fix Implemented |
|---|---|---|---|---|
| G-01 | High | `server/lattice/store.ts` | `shortId()` used `crypto.randomUUID()` for `ToolRun`, `PolicyDecision`, `Evidence`, `Remediation`, and all `Edge` IDs, breaking deterministic re-ingest and causing unbounded node/edge duplication. | Replaced with deterministic content-addressed SHA-256 `deterministicId()` across all node/edge types and added idempotent re-ingest check in `commitSnapshot()`. |
| G-02 | High | `server/lattice/store.ts` | `ingestScan()` omitted explicit `Coverage` (`HEADER_ONLY`, `bytes_inspected`, `bytes_skipped`) and `Seal` attestation nodes, omitted SBOM component vulnerabilities & freshness, and collapsed `error`/`timed_out`/`not_applicable` outcomes. | Added `Coverage`, `Seal`, `Attempt`, and `Response` node types; preserved exact per-tool outcomes, SBOM vulnerabilities/freshness, and cryptographic seals; proved lossless capture via `reconstructScanReport()`. |
| G-03 | High | `server/lattice/store.ts` | No schema validation of `(source.type, edge.type, target.type)`, no dangling-edge check, and no per-node metadata size cap before snapshot commit. | Added `LATTICE_EDGE_SCHEMA` and `validateGraphIntegrity()` invoked unconditionally inside `commitSnapshot()` (rejecting duplicate IDs, dangling edges, illegal edge triples, tenant mismatches, and meta > 64 KiB). |
| G-04 | High | `server/lattice/codec.ts` | `canonicalNodeHash()` hashed only 8 fields (omitting `meta`, `tags`, `provenance_tools`, `agreement_score`, `disagreement`) and `encodeLatticeColumnar()` dropped `edge.meta`. Single-byte tampering in `meta` or `tags` was invisible to the Merkle root. | Upgraded codec to `LATTICE_FRAME_VERSION = 2` with lossless `edge.meta` columnar serialization, deep sorted `canonicalJsonStringify()`, full-node & full-edge canonical Merkle hashing, and strict frame length/truncation validation. |
| G-05 | Medium | `server/lattice/store.ts` | Finding correlation keyed only on `(artifact_hash, rule_id, title.slice(0,48))`, risking false merges when the same rule fires at two distinct offsets/locations in one artifact. | Included normalized location/offset key in correlation key (false-merge guard) and added cross-shard `duplicates` edge linkage via `logical_key`. |
| G-06 | Medium | `server/lattice/store.ts` | No scan deletion or snapshot compaction with Merkle re-chaining; `verifySnapshot()` lacked tenant ownership check; no PostgreSQL persistence adapter; no paginated/neighborhood API. | Implemented `deleteScan()`, `compactSnapshots()`, tenant-scoped `verifySnapshot()`, `queryGraph()` paginated neighborhood API (`/api/lattice/query`, `/api/lattice/reconstruct/:scanId`, `DELETE /api/lattice/scans/:scanId`), and `PostgresLatticeStore` (`server/lattice/postgres-store.ts`). |
| G-07 | Medium | `server/lattice/store.ts` | Red-team retest ingestion threw duplicate edge errors when prior + retest transcripts shared `(probe_id, attempt)` pairs; legacy retired brand names remained in `store.ts` and `codec.ts`. | Indexed attempt/response/evidence IDs by transcript sequence, deduplicated batch edges via `pushEdge()`, and replaced retired brand strings with neutral `redteam-v2` identifiers. |

---

## 2. Invariant Verification Matrix

| Invariant | Verification Method | Evidence / Test | Status |
|---|---|---|---|
| **3.1 Lossless Scan Capture** | `ingestScan` -> `reconstructScanReport` field-by-field assertion covering Artifact, Coverage (`HEADER_ONLY`, inspected/skipped bytes), 5 ToolRun outcomes, correlated Findings + provenance, Evidence, Remediation, SBOM Components + vulns + freshness, PolicyDecision, Seal. | `src/tests/graph_audit.test.ts` (test 1) | `CLOUD_RUN` PASS |
| **3.1 Lossless Red-Team Capture** | `ingestCrucibleRun` -> `Scope`, `Artifact` (`endpoint`), `ToolRun`, `Attempt`, `Response`, `Evidence`, `Finding`, `Coverage`, plus retest diff. | `src/tests/aurelion_lattice_taxonomy.test.ts` (test 7) | `CLOUD_RUN` PASS |
| **3.2 Strict Schema & Referential Integrity** | Negative unit test asserting `validateGraphIntegrity` rejects `DUPLICATE_NODE_ID`, `META_SIZE_EXCEEDED`, `DANGLING_EDGE_SOURCE`, `INVALID_EDGE_SCHEMA`, `TENANT_MISMATCH`. | `src/tests/graph_audit.test.ts` (test 3) | `CLOUD_RUN` PASS |
| **3.3 Idempotent Re-Ingest** | Re-ingesting identical scan twice yields `idempotent_hit === true`, identical `snapshot_id`, identical `merkle_root`, zero node/edge/snapshot growth. | `src/tests/graph_audit.test.ts` (test 2) | `CLOUD_RUN` PASS |
| **3.4 Cross-Shard Dedup & False-Merge Guard** | Distinct offsets on same artifact remain 2 separate Finding nodes; identical logical finding on second shard links via `duplicates` edge without merging nodes. | `src/tests/graph_audit.test.ts` (test 4) | `CLOUD_RUN` PASS |
| **3.4 Query Correctness vs Naive Oracle** | Property-based test across 50 deterministic randomized multi-scan graphs comparing `queryWhatChanged` and `queryBlastRadius` against independent brute-force set/reachability oracles. | `src/tests/graph_audit.test.ts` (test 5) | `CLOUD_RUN` PASS |
| **3.5 Codec Round-Trip, Tamper & Corruption** | Columnar + Zstd frame round-trip preserving `edge.meta`; single-byte flip in `meta`, `tags`, and `edge.meta` invalidates Merkle root; truncated frame, bad magic, wrong dict, and forged raw length throw crisp errors. | `src/tests/graph_audit.test.ts` (test 6) | `CLOUD_RUN` PASS |
| **3.5 Deletion, Compaction & Reload** | `deleteScan` + `compactSnapshots` removes scan, prunes dangling edges, re-chains remaining snapshots with valid Merkle roots & Ed25519 seals, and survives full SQLite DB reload. | `src/tests/graph_audit.test.ts` (test 7) | `CLOUD_RUN` PASS |
| **3.5 PostgreSQL 15 Persistence** | Live PG 15.20 `PostgresLatticeStore` `ensureSchema`, `saveSnapshot`, `verifyAllTenantSnapshots`, and `deleteScan`. | `src/tests/graph_audit.test.ts` (test 8) | `CLOUD_RUN` PASS |
| **3.6 Scale Benchmark (1M+ Synthetic Nodes)** | `bun run bench:graph` (`SYNTHETIC`): 1,000,000 nodes + 995,000 edges built, 200 bounded blast-radius queries timed, plus 10,000-node real ALTG Zstd-dict frame round-trip. | `evidence/cloud-runs/graph-scale.json` | `CLOUD_RUN` PASS |
| **3.7 Tenant Isolation & Safe Annotations** | Cross-tenant `reconstructScanReport`, `verifySnapshot`, `queryGraph`, and `queryBlastRadius` return zero cross-tenant data; `safeAnnotateFinding` strips injection directives & `<script>` without mutating verdicts. | `src/tests/graph_audit.test.ts` (test 7) | `CLOUD_RUN` PASS |
| **3.8 Host Native Real-Tool Graph E2E** | Ingesting real Windows native `modelaudit`/`fickling`/`cdxgen` outputs on the user's host. | `scripts/verify-host.ps1` | `UNVERIFIED_LOCAL` |
