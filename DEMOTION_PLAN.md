# Findings Graph Demotion Plan

**State: inventory complete; no graph code or data removed.** This plan was prepared for Sprint 1.1 of the attached validation instructions. Approval is required before beginning implementation or destructive changes.

## 1. Current implementation inventory

| Surface | Files / symbols | Role and planned disposition |
|---|---|---|
| Graph data model and engine | `server/lattice/types.ts`, `server/lattice/store.ts` (`LatticeEngine`, `ingestScan`, `ingestCrucibleRun`, reconstruction, diff, coverage, queries, delete/compaction, annotation) | Replace graph nodes/edges and snapshot persistence with the relational evidence-store interface. Keep scan/report semantics, coverage, findings, diff, triage, and audit capabilities. |
| Binary codec and integrity | `server/lattice/codec.ts` (ALTG columnar framing, CAS/string interning, Zstd dictionary framing, Merkle tree and inclusion proofs) | Remove graph-specific codec and Merkle proofs after evidence-chain replacement and compatibility period. Preserve canonical record hashing, append-only evidence chain, Ed25519 signatures, and offline verification. |
| PostgreSQL adapter | `server/lattice/postgres-store.ts` (`lattice_snapshots`, `lattice_coverage`, `frame_blob`) | Replace with the same relational evidence-store contract and migration parity as SQLite. It currently persists compressed frames/coverage, not the full relational finding model. |
| SQLite schema / hydration | `server/lattice/store.ts` schema and hydration for `lattice_snapshots` and `lattice_coverage` | Migrate behind a SQLite/PostgreSQL-parity repository. Existing store initializes/hydrates graph data at runtime. |
| App construction and scan signing | `server/app.ts`: `createWardenApp`, `LatticeEngine` construction near line 188; scan ingest near lines 471–530; evidence `signed_payload` incorporates the Lattice Merkle root near line 493; `/api/bundles/verify` consumes signed bundle records. | Replace the root inside the signed canonical evidence record with the new evidence-chain hash. Preserve signature verification and provide an offline verifier. |
| Red-team ingestion / attestation | `server/redteam-engine.ts` (`lattice_snapshot_id`, `lattice_merkle_root`, `attachLatticeMetadataToRun`); `server/app.ts` v2 advance route near lines 2286–2306; `server/hub-orchestrator.ts` live-run ingest near lines 1618–1638 | Store red-team run/attempt records and their evidence-chain reference; remove graph snapshot identifiers only after clients and historical record migration policy are settled. |
| Other server consumers | `server/accuracy.ts`, `server/taxonomy.ts`, `server/brand-config.ts` | Replace graph-specific type imports, coverage/report helpers, and branded module metadata with evidence-store concepts. Preserve any unrelated taxonomy and accuracy behavior. |
| HTTP routes and OpenAPI | `server/app.ts` routes: `GET /api/lattice/overview`, `/blast-radius`, `/diff`, `/unconfirmed`, `/evidence-path/:nodeId`, `/query`, `/reconstruct/:scanId`; `DELETE /api/lattice/scans/:scanId`; `POST /api/lattice/verify/:snapshotId`, `/annotate/:nodeId`. OpenAPI descriptions are near lines 2842–2851. | During one compatibility release return `410 Gone` with the replacement route pointer for removed graph routes; then remove routes and update OpenAPI. Add new coverage, findings, diff, evidence, and verify endpoints backed by SQL. |
| Client API and navigation | `src/api/client.ts` lattice methods near lines 842–898; `src/App.tsx` screen ID `lattice`, nav item “Relationship Graph”, and page mount; `src/pages/LatticePage.tsx` graph/coverage/diff/taxonomy/accuracy tabs and graph interactions. | Remove graph explorer interactions and API types. Keep/rebuild buyer-visible Coverage, Diff, Evidence, and Findings tables, filters, row detail drawers; preserve taxonomy/accuracy only if still useful and not graph-bound. |
| UI consumers | `src/pages/ScanPage.tsx`, `src/pages/RedTeamPage.tsx`, `src/api/client.ts` scan and red-team response types | Replace display and links that expose graph snapshot IDs/roots with scan IDs and evidence-chain verification references. |
| Test inventory | `src/tests/graph_audit.test.ts`; graph sections and imports in `src/tests/aurelion_lattice_taxonomy.test.ts`; graph assertions in `src/tests/platform_security_audit.test.ts`, `src/tests/hub_assessment_pipeline.test.ts`; `tests/e2e/klyro.spec.ts`; graph-related UI controls in feature/wiring checks. | Replace graph/codec tests with SQL-store, evidence-chain, migration, reconstruction, accounting, dedup, diff, tamper, parity, and UI journey tests. Keep security, red-team, and pipeline coverage while updating graph expectations. |
| Benchmarks and generated measurement code | `scripts/bench-graph-scale.mjs`, `scripts/bench-lattice.mjs`; `scripts/verify-all.mjs` graph benchmark execution and parsing; benchmark references in `scripts/generate-feature-matrix.mjs`, `scripts/check-code-quality.mjs`, `scripts/check-ui-quality.mjs`, `scripts/check-ui-wiring.mjs`, `scripts/mutation-test.mjs` | Remove million-node graph benchmarks and graph-specific output. Add realistic SQL query benchmarks for findings list, two-scan diff, and coverage gaps (N≥30, external timer confirmation) after the new store is implemented. |
| Capability and feature registries | `capabilities.json` (`CAP-GRAPH-INGEST`, `QUERY`, `VERIFY`, `DIFF`); `features.json`; `FEATURE_MATRIX.md`; `WIRING_MATRIX.md`; generated docs and checks | Replace graph capabilities with relational evidence-store capabilities and regenerate registries/documents. |
| Claims and generated reports | `claims/claims.json`: `CLM-GRAPH-SCALE-NODES`, `CLM-GRAPH-SCALE-QUERY-P95`, `CLM-GRAPH-CODEC-RATIO`; generated/consumer docs include `ARCHITECTURE.md`, `FINAL_REPORT.md`, `GRAPH_AUDIT.md`, `AUDIT.md`, `AUDIT_NOW.md`, `FAILURE_MODES.md`, `README.md`, `INSTALLATION.md`, `CHANGELOG.md`, `PLAN.md`, `SCALE_VALIDATION_PLAN.md`, `TEST_PLAN.md`, `TEST_REPORT.md`, `VALIDATION_PLAN.md`, `VALIDATION_REPORT.md`, `LOCAL_TEST_REPORT_2.md`, `WORKSTREAM_STATUS.md`, `docs/RUNBOOKS.md`. | Reconcile/remove graph claims; do not regenerate unsupported numbers. Regenerate documents only after claims and capability source files are updated. Keep historical audit notes only if clearly labeled as historical. |
| Branding and repository metadata | `config/brand.json` lattice block and API prefix; `config/repo-metadata.json` graph/Merkle keywords; `server/app.ts` OpenAPI service description; `README.md` and installation copy | Rename the feature as evidence/coverage, remove graph branding and stale route references. |

This inventory was produced by searching source, UI, tests, scripts, claims, generated registries, and Markdown documents for `lattice`, `graph`, `Merkle`, `ALTG`, `Zstd`, and snapshot references. Some listed files have broad scope and only specific graph-related sections should change.

## 2. Proposed relational evidence store

Implement a backend-neutral storage interface with SQLite and PostgreSQL adapters and parity tests. Proposed normalized tables:

- `scans`: tenant, scan/model identity, pinned source/revision, timestamps, final verdict, policy decision, canonical report reference.
- `artifacts`: scan, relative/member path, size, SHA-256, format, disposition, coverage class, bytes inspected, skip/error reason.
- `tool_runs`: tool/version/status (`available`, `unavailable`, `not_applicable`, `timed_out`, `error`), duration, raw-output reference.
- `findings`: stable fingerprint, artifact, severity/category/rule, agreeing tools, evidence JSON, lifecycle status.
- `policy_decisions`: scan, policy/version, decision, reasons, evaluation time.
- `sbom_components` and `vulnerabilities`: ecosystem/name/version/license/dependency edges and advisory source/freshness.
- `redteam_runs` and `redteam_attempts`: signed scope, target/model/adapter, probe/seed, oracle result, request/token/cost counters, status, redacted transcript reference.
- `evidence_records`: canonical JSON hash, prior hash, Ed25519 signature/key ID, timestamp, record type and subject. Append-only by database policy; offline verifier validates canonicalization, chain and signatures.

Required query API should use parameterized SQL for findings by scan, dedup across tools by fingerprint, coverage gaps first, scan-to-scan diffs/regressions, recursive “everything touching this component/model” relationships where modeled, and evidence-chain tamper verification.

## 3. Compatibility, evidence and signing migration

1. Add new schema and migrations without removing graph tables; add a dual-write/read comparison period on disposable fixtures first.
2. Define canonical field mapping for old snapshots: graph nodes/edges, artifact coverage, findings, policy, tool outcomes, SBOM vulnerabilities/freshness, red-team transcripts, and signed scan report fields. Record unmappable fields as explicit migration gaps.
3. Reconstruct each stored scan using both old and new paths and compare every report field. Verify count accounting and deterministic fingerprints before switching reads.
4. Sign new canonical evidence-record hashes with the existing key management interface; do not sign graph roots. Specify how historical signatures that included a Merkle root remain verifiable after migration.
5. Ship `/api/lattice/*` compatibility responses as `410 Gone` with a replacement pointer for one release. Remove graph UI/routes only after the replacement screen/API wiring and compatibility tests pass.
6. Keep an offline verifier for both historical signed bundles and new evidence chains during the transition; document a deprecation date rather than silently invalidating existing attestations.

## 4. Required implementation and acceptance gates

- Full report reconstruction equals the source record field by field; independently enumerated file counts reconcile exactly.
- Ingest idempotency, dedup, and diff match brute-force oracles on generated randomized fixtures and fresh real scan records.
- Flip a byte in every stored record class and prove verification fails; validate chain ordering, canonical JSON, key rotation metadata, and signatures.
- SQLite/PostgreSQL parity; migrations up/down; backup/restore; tenant isolation; retention behavior.
- At least 30 independent latency samples per required SQL query, with raw timings and a second external timing method. No synthetic million-node graph benchmark.
- `npm run test:instance`, `npm run ui-wiring-check`, claims check, capability check, migration checks, and UI browser checks all pass. Static search finds no removed graph module/route/claim references except clearly labeled historical migration material.

## 5. Approval and data disposition gate

No deletion, destructive migration, graph route removal, or existing development-data change has been performed. Before implementation, please approve this plan and choose one data policy:

- **Migrate** existing graph-backed development records to the relational evidence store, retaining old signed bundles and their historical verifier; or
- **Discard** existing development records after an export/backup, retaining only code and historical signature-verification capability.

Until approval and the data choice are received, implementation of S1.2–S1.6 remains stopped. No WSL, Docker, existing PostgreSQL, or user data is touched by this plan.
