import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { initDatabase } from "../server/db.ts";
import { SigningKeyring } from "../server/security.ts";
import { EvidenceStore, canonicalJson } from "../server/storage/evidence-store.ts";
import { decompressLatticeFrame } from "../server/lattice/codec.ts";

const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
function value(name) {
  const i = args.indexOf(name);
  return i < 0 ? "" : args[i + 1] || "";
}

const databasePath = value("--database");
if (!databasePath) throw new Error("Usage: migrate-legacy-evidence.mjs --database <sqlite-file> --apply");
if (!flag("--apply")) throw new Error("Migration is non-destructive but writes new tables. Pass --apply for the explicitly selected database copy.");
const resolvedDb = path.resolve(databasePath);
if (!fs.existsSync(resolvedDb)) throw new Error(`Database not found: ${resolvedDb}`);
const evidenceDir = path.resolve(process.env.EVIDENCE_RUN_DIR || "evidence/runs/current/graph-migration");
if (!evidenceDir.startsWith(`${path.resolve("evidence/runs")}${path.sep}`)) throw new Error("Migration evidence must stay under evidence/runs/.");
fs.mkdirSync(evidenceDir, { recursive: true });

const startedAt = new Date().toISOString();
const report = {
  evidence_class: "REAL_TOOL",
  operation: "idempotent non-destructive legacy graph to relational evidence migration",
  started_at_utc: startedAt,
  host: { hostname: os.hostname(), platform: process.platform, arch: process.arch, node: process.version, sqlite: process.versions.sqlite },
  database: resolvedDb,
  apply: true,
  source_tables_retained: true,
};

let db;
try {
  db = initDatabase(resolvedDb);
  const keyring = new SigningKeyring(db);
  const store = new EvidenceStore(db, keyring);
  const scanRows = db.prepare("SELECT tenant_id, payload_json FROM scans ORDER BY created_at, id").all();
  const summary = { scans: 0, tools: 0, findings: 0, components: 0, vulnerabilities: 0, coverage_gaps: 0, snapshots: 0, legacy_unique_nodes: 0, legacy_node_occurrences: 0, legacy_relations: 0, redteam_runs: 0, redteam_attempts: 0 };
  const legacyNodeIds = new Set();
  const expectedReports = [];

  for (const row of scanRows) {
    const reportPayload = JSON.parse(row.payload_json);
    reportPayload.tenant_id ||= row.tenant_id || "default";
    const covRow = db.prepare("SELECT payload_json FROM lattice_coverage WHERE tenant_id = ? AND scan_id = ?")
      .get(reportPayload.tenant_id, reportPayload.scan_id);
    const coverage = covRow ? JSON.parse(covRow.payload_json) : null;
    const record = store.ingestScan(reportPayload, coverage);
    const reconstructed = db.prepare("SELECT report_json FROM evidence_scans WHERE tenant_id = ? AND scan_id = ?")
      .get(reportPayload.tenant_id, reportPayload.scan_id);
    const migratedReport = reconstructed ? JSON.parse(reconstructed.report_json).report : null;
    if (canonicalJson(migratedReport) !== canonicalJson(reportPayload)) {
      throw new Error(`Field-by-field report reconstruction mismatch for ${reportPayload.scan_id}`);
    }
    if (!keyring.verify(record.record_hash, record.signature_ed25519_hex, record.key_id).valid) {
      throw new Error(`New evidence record signature failed for ${reportPayload.scan_id}`);
    }
    summary.scans += 1;
    summary.tools += (reportPayload.consensus?.per_tool || []).length;
    summary.findings += (reportPayload.findings || []).length;
    summary.components += (reportPayload.sbom?.components || []).length;
    summary.vulnerabilities += (reportPayload.sbom?.vulnerabilities || []).length;
    summary.coverage_gaps += (coverage?.gaps || []).length;
    expectedReports.push({ tenant_id: reportPayload.tenant_id, scan_id: reportPayload.scan_id, record_hash: record.record_hash });
  }

  const snapshots = db.prepare("SELECT * FROM lattice_snapshots ORDER BY created_at, snapshot_id").all();
  for (const snap of snapshots) {
    const verified = keyring.verify(snap.merkle_root, snap.seal_signature_hex, snap.seal_key_id).valid;
    if (!verified) throw new Error(`Historical graph signature verification failed for snapshot ${snap.snapshot_id}`);
    const decoded = decompressLatticeFrame(Buffer.from(snap.frame_blob));
    if (decoded.nodes.length !== Number(snap.node_count) || decoded.edges.length !== Number(snap.edge_count)) {
      throw new Error(`Historical graph frame accounting mismatch for snapshot ${snap.snapshot_id}`);
    }
    store.migrateLegacyGraphSnapshot({ ...snap, compression: JSON.parse(snap.compression_json) }, decoded.nodes, decoded.edges);
    summary.snapshots += 1;
    summary.legacy_node_occurrences += decoded.nodes.length;
    for (const node of decoded.nodes) legacyNodeIds.add(`${snap.tenant_id}:${node.id}`);
    summary.legacy_relations += decoded.edges.length;
  }
  summary.legacy_unique_nodes = legacyNodeIds.size;

  const redteamRows = db.prepare("SELECT payload_json FROM redteam_v2_runs ORDER BY created_at, run_id").all();
  for (const row of redteamRows) {
    const run = JSON.parse(row.payload_json);
    store.ingestRedTeamRun(run);
    summary.redteam_runs += 1;
    summary.redteam_attempts += (run.transcripts || run.attempts || []).length;
  }

  const finalChainChecks = new Map();
  for (const tenantId of new Set([...scanRows.map((row) => JSON.parse(row.payload_json).tenant_id || row.tenant_id || "default"), ...snapshots.map((row) => row.tenant_id)])) {
    finalChainChecks.set(tenantId, store.verifyChain(tenantId));
  }
  for (const [tenantId, result] of finalChainChecks) {
    if (!result.valid) throw new Error(`Evidence chain verification failed for tenant ${tenantId}: ${result.reason || "unknown"}`);
  }

  report.summary = summary;
  report.report_reconstruction = { checked: expectedReports.length, field_by_field_equal: true };
  report.historical_snapshot_signatures = { checked: snapshots.length, valid: true };
  report.new_evidence_chain = { tenants: Object.fromEntries(finalChainChecks), valid: true };
  report.database_integrity = db.prepare("PRAGMA integrity_check").get().integrity_check;
  report.finished_at_utc = new Date().toISOString();
  report.exit_code = 0;
  const reportPath = path.join(evidenceDir, "migration-summary.json");
  fs.writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`, { flag: "wx" });
  console.log(JSON.stringify({ ...report, database: "[path redacted in console; stored in ignored raw evidence]", report: path.relative(process.cwd(), reportPath) }, null, 2));
} catch (error) {
  report.finished_at_utc = new Date().toISOString();
  report.exit_code = 1;
  report.failure = error instanceof Error ? error.message : String(error);
  const reportPath = path.join(evidenceDir, "migration-failure.json");
  fs.writeFileSync(`${reportPath}.partial`, `${JSON.stringify(report, null, 2)}\n`, { flag: "wx" });
  console.error(JSON.stringify({ ...report, database: "[path redacted]" }, null, 2));
  process.exitCode = 1;
} finally {
  db?.close();
}
