import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { initDatabase } from "../../server/db.ts";
import { SigningKeyring } from "../../server/security.ts";
import { EvidenceStore, type EvidenceScanInput } from "../../server/storage/evidence-store.ts";

const tempDirs: string[] = [];
function fixture(scanId: string, findings: EvidenceScanInput["findings"]): EvidenceScanInput {
  return {
    scan_id: scanId,
    tenant_id: "tenant-evidence-test",
    timestamp: "2026-01-01T00:00:00.000Z",
    artifact: { file_name: "model.safetensors", sha256: "a".repeat(64), format: "safetensors", size_bytes: 128 },
    consensus: {
      merged_verdict: "review",
      per_tool: [{ tool: "native", tool_version: "1.0", outcome: "review", duration_ms: 12, command_hash: "abc" }],
    },
    findings,
    sbom: {
      components: [{ type: "machine-learning-model", name: "encoder", version: "1", purl: "pkg:huggingface/encoder@1", licenses: [{ id: "MIT" }] }],
      vulnerabilities: [],
      osv_cache_status: { status: "live_checked", updated_at: "2026-01-01T00:00:00.000Z", advisory_count: 0 },
    },
    policy_result: { policy_name: "test", policy_version: "1", verdict: "WARN", reasons: ["coverage review"] },
  };
}

function finding(fingerprint: string, title: string) {
  return { id: `old-${fingerprint}`, fingerprint, severity: "medium", category: "format", title, tool: "native", evidence: ["header offset 4"] };
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe("relational evidence store", () => {
  it("retains signed repository inventory independently of the original artifact and isolates tenants",()=>{
    const db=initDatabase(":memory:"),store=new EvidenceStore(db,new SigningKeyring(db));
    try{
      store.ingestScan(fixture("repository-parent",[]));
      const coverage={repo_id:"generated/control",resolved_revision:"a".repeat(40),repository_file_count:3};
      const record=store.recordRepositoryInventory("tenant-evidence-test","repository-parent",coverage);
      expect(store.getRepositoryInventory("tenant-evidence-test","repository-parent")).toMatchObject({coverage,record_hash:record.record_hash});
      expect(store.getRepositoryInventory("other-tenant","repository-parent")).toBeNull();
      expect(()=>store.recordRepositoryInventory("other-tenant","repository-parent",coverage)).toThrow("absent from this tenant");
      expect(store.verifyChain("tenant-evidence-test").valid).toBe(true);
    }finally{db.close();}
  });
  it("ingests reports idempotently and answers findings, coverage-first, diff, and recursive relationship queries", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "evidence-store-"));
    tempDirs.push(dir);
    const db = initDatabase(path.join(dir, "evidence.sqlite"));
    try {
      const keyring = new SigningKeyring(db);
      const store = new EvidenceStore(db, keyring);
      const coverage = { coverage_class: "HEADER_ONLY", bytes_inspected: 48, gaps: [{ gap_id: "gap-1", analyzer: "onnx", reason: "not applicable", support_tier: "TIER_2", remediation: "Review format support" }] };
      const first = fixture("scan-1", [finding("fp-shared", "Header finding")]);
      const second = fixture("scan-2", [finding("fp-shared", "Header finding"), finding("fp-new", "New finding")]);
      const one = store.ingestScan(first, coverage);
      const duplicate = store.ingestScan(first, coverage);
      const two = store.ingestScan(second);

      expect(one.record_id).toBe(duplicate.record_id);
      expect(store.listFindings("tenant-evidence-test", "scan-2")).toHaveLength(2);
      expect(store.listCoverageGaps("tenant-evidence-test").map((gap) => gap.gap_id)).toEqual(["gap-1"]);
      expect(store.diffScans("tenant-evidence-test", "scan-1", "scan-2").map((row) => row.change).sort()).toEqual(["added", "persisting"]);
      const artifact = db.prepare("SELECT artifact_id FROM evidence_artifacts WHERE scan_id = 'scan-1'").get() as { artifact_id: string };
      const component = db.prepare("SELECT component_id FROM evidence_components WHERE scan_id = 'scan-1'").get() as { component_id: string };
      expect(store.everythingTouching("tenant-evidence-test", artifact.artifact_id)).toContainEqual({ id: component.component_id, depth: 1 });
      expect(store.verifyChain("tenant-evidence-test")).toEqual({ valid: true, records: 2 });
      expect(two.previous_hash).toBe(one.record_hash);
    } finally {
      db.close();
    }
  });

  it("rejects evidence updates and detects a byte-level record mutation", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "evidence-store-"));
    tempDirs.push(dir);
    const db = initDatabase(path.join(dir, "tamper.sqlite"));
    try {
      const store = new EvidenceStore(db, new SigningKeyring(db));
      store.ingestScan(fixture("scan-tamper", [finding("fp-1", "Finding")]), null);
      expect(() => db.prepare("UPDATE evidence_records SET canonical_json = canonical_json || ' '").run()).toThrow(/append-only/i);
      db.exec("DROP TRIGGER evidence_records_no_update");
      db.prepare("UPDATE evidence_records SET canonical_json = replace(canonical_json, 'scan-tamper', 'scan-tampeR')").run();
      expect(store.verifyChain("tenant-evidence-test")).toMatchObject({ valid: false, reason: "record_hash_mismatch" });
    } finally {
      db.close();
    }
  });

  it("merges duplicate finding fingerprints without dropping tool or evidence observations", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "evidence-findings-"));
    tempDirs.push(dir);
    const db = initDatabase(path.join(dir, "findings.sqlite"));
    try {
      const store = new EvidenceStore(db, new SigningKeyring(db));
      store.ingestScan(fixture("scan-duplicate-findings", [
        { ...finding("fp-duplicate", "Unsafe serialization"), severity: "medium", tools: ["modelscan"], evidence: [{ path: "weights.bin", offset: 16 }] },
        { ...finding("fp-duplicate", "Unsafe serialization"), severity: "high", tools: ["modelaudit"], evidence: [{ path: "weights.bin", offset: 32 }] },
      ]));
      const rows = store.listFindings("tenant-evidence-test", "scan-duplicate-findings") as Array<{ severity: string; agreeing_tools_json: string; evidence_json: string; finding_json: string }>;
      expect(rows).toHaveLength(1);
      expect(rows[0].severity).toBe("high");
      expect(JSON.parse(rows[0].agreeing_tools_json)).toEqual(["modelscan", "modelaudit"]);
      expect(JSON.parse(rows[0].evidence_json)).toHaveLength(2);
      expect(JSON.parse(rows[0].finding_json).occurrences).toHaveLength(2);
    } finally {
      db.close();
    }
  });

  it("appends repository BOM enrichment without rewriting the signed artifact evidence", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "evidence-hub-bom-"));
    tempDirs.push(dir);
    const db = initDatabase(path.join(dir, "bom.sqlite"));
    try {
      const store = new EvidenceStore(db, new SigningKeyring(db));
      const original = fixture("scan-hub-bom", []);
      const record = store.ingestScan(original);
      const before = db.prepare("SELECT canonical_json FROM evidence_records WHERE record_id=?").get(record.record_id);
      const bom = { components: [{ name: "model.safetensors", hashes: [], properties: [{ name: "coverage", value: "HEADER_ONLY" }] }] };
      store.recordHubSbom(original.tenant_id, original.scan_id, bom);
      expect(db.prepare("SELECT canonical_json FROM evidence_records WHERE record_id=?").get(record.record_id)).toEqual(before);
      expect(store.getHubSbom(original.tenant_id, original.scan_id)?.bom).toEqual(bom);
      expect(store.getHubSbom("other-tenant", original.scan_id)).toBeNull();
      expect(store.verifyChain(original.tenant_id)).toEqual({ valid: true, records: 2 });
    } finally { db.close(); }
  });

  it("rolls the evidence schema down and reapplies it cleanly", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "evidence-migration-"));
    tempDirs.push(dir);
    const dbPath = path.join(dir, "migration.sqlite");
    const db = initDatabase(dbPath);
    try {
      const downSql = fs.readFileSync(path.resolve("migrations/sqlite_evidence_store_down.sql"), "utf8");
      db.exec(downSql);
      expect(db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='evidence_scans'").get()).toBeUndefined();
      expect(db.prepare("SELECT version FROM schema_migrations WHERE version=5").get()).toBeUndefined();
    } finally {
      db.close();
    }
    const reapplied = initDatabase(dbPath);
    try {
      expect(reapplied.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='evidence_scans'").get()).toBeTruthy();
      expect(reapplied.prepare("SELECT version FROM schema_migrations WHERE version=5").get()).toBeTruthy();
    } finally {
      reapplied.close();
    }
  });
});
