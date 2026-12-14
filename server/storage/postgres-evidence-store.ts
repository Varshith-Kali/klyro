import crypto from "node:crypto";
import type { Pool, PoolClient } from "pg";
import { canonicalJson, deduplicateFindings, type EvidenceCoverageInput, type EvidenceRecordResult, type EvidenceScanInput } from "./evidence-store.ts";

type Obj = Record<string, any>;
export interface EvidenceSigner {
  sign(message: string): { key_id: string; signature_hex: string; verifying_key_hex: string };
  verify(message: string, signatureHex: string, keyId?: string): { valid: boolean; key_id: string | null };
}

function sha256(value: string): string { return crypto.createHash("sha256").update(value).digest("hex"); }
function stableId(prefix: string, ...parts: string[]): string {
  return `${prefix}-${sha256(parts.join("\u001f")).slice(0, 24).toUpperCase()}`;
}
function text(value: unknown, fallback = ""): string { return typeof value === "string" ? value : fallback; }

/** PostgreSQL adapter with the same normalized evidence records and queries as SQLite. */
export class PostgresEvidenceStore {
  constructor(private readonly pool: Pool, private readonly signer: EvidenceSigner) {}

  async ingestScan(input: EvidenceScanInput, coverage: EvidenceCoverageInput | null = null): Promise<EvidenceRecordResult> {
    const tenantId = text(input.tenant_id, "default");
    const scanId = text(input.scan_id);
    if (!scanId) throw new Error("Evidence scan requires scan_id.");
    const reportJson = canonicalJson({ report: input, coverage });
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      // Serialize the idempotency check with evidence-chain appends for this tenant.
      await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [tenantId]);
      const existing = await client.query("SELECT report_json, evidence_record_id FROM evidence_scans WHERE tenant_id=$1 AND scan_id=$2", [tenantId, scanId]);
      if (existing.rowCount) {
        const saved = canonicalJson(existing.rows[0].report_json);
        if (saved !== reportJson) throw new Error(`Conflicting evidence re-ingest for scan '${scanId}'.`);
        const record = await client.query("SELECT * FROM evidence_records WHERE tenant_id=$1 AND record_id=$2", [tenantId, existing.rows[0].evidence_record_id]);
        if (!record.rowCount) throw new Error(`Evidence record is missing for existing scan '${scanId}'.`);
        const keyRow = await client.query("SELECT public_key_der_hex FROM signing_keys WHERE key_id=$1", [record.rows[0].key_id]);
        await client.query("COMMIT");
        const row = record.rows[0];
        return { record_id: row.record_id, record_hash: row.record_hash, previous_hash: row.previous_hash,
          signature_ed25519_hex: row.signature_ed25519_hex, key_id: row.key_id,
          verifying_key_hex: keyRow.rows[0]?.public_key_der_hex || "", canonical_json: canonicalJson(row.canonical_json) };
      }

      const artifact = input.artifact || {};
      const policy = input.policy_result || {};
      const artifactPath = text(artifact.file_name, scanId);
      const artifactId = stableId("ART", tenantId, scanId, text(artifact.sha256));
      const record = await this.appendRecord(client, tenantId, "scan", scanId, {
        scan_id: scanId, tenant_id: tenantId, scanned_at: input.timestamp, artifact,
        consensus: input.consensus, findings: input.findings, sbom: input.sbom, policy_result: policy, coverage,
      });
      await client.query(
        `INSERT INTO evidence_scans(scan_id,tenant_id,scanned_at,model_ref,revision,verdict,policy_verdict,report_json,evidence_record_id)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9)`,
        [scanId, tenantId, text(input.timestamp, new Date().toISOString()), artifactPath, text(artifact.revision) || null,
          text(input.consensus?.merged_verdict, "unknown"), text(policy.verdict, "unknown"), reportJson, record.record_id],
      );
      await client.query(
        `INSERT INTO evidence_artifacts(artifact_id,tenant_id,scan_id,path,size_bytes,sha256,format,disposition,coverage_class,bytes_inspected,skip_reason,artifact_json)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb)`,
        [artifactId, tenantId, scanId, artifactPath, Number(artifact.size_bytes || 0), text(artifact.sha256),
          text(artifact.format, "unknown"), coverage?.coverage_class === "NOT_INSPECTED" ? "not_inspected" : (coverage?.gaps?.length ? "scanned_with_gaps" : "scanned"),
          text(coverage?.coverage_class, "FULL"), Number(coverage?.bytes_inspected ?? artifact.size_bytes ?? 0),
          Number(coverage?.bytes_skipped || 0) > 0 ? `${Number(coverage?.bytes_skipped)} bytes were not inspected` : null,
          canonicalJson({ ...artifact, support_tier: coverage?.support_tier || null, bytes_skipped: coverage?.bytes_skipped || 0 })],
      );
      for (const [i, tool] of (input.consensus?.per_tool || []).entries()) {
        const toolName = text(tool.tool, `tool-${i + 1}`);
        await client.query(
          `INSERT INTO evidence_tool_runs(tool_run_id,tenant_id,scan_id,tool,version,status,duration_ms,raw_output_ref,output_json)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)`,
          [stableId("TR", tenantId, scanId, toolName), tenantId, scanId, toolName, text(tool.tool_version) || null,
            text(tool.outcome, "unknown"), Number(tool.duration_ms || 0), text(tool.command_hash) || null, canonicalJson(tool)],
        );
      }
      for (const finding of deduplicateFindings(input.findings || [], text(artifact.sha256))) {
        const fingerprint = text(finding.fingerprint) || stableId("FP", text(artifact.sha256), text(finding.rule_id || finding.category), text(finding.title));
        await client.query(
          `INSERT INTO evidence_findings(finding_id,tenant_id,scan_id,fingerprint,artifact_id,severity,category,rule,title,agreeing_tools_json,evidence_json,lifecycle_status,finding_json)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,'open',$12::jsonb)`,
          [stableId("FND", tenantId, scanId, fingerprint), tenantId, scanId, fingerprint, artifactId,
            text(finding.severity, "info"), text(finding.category, "unknown"), text(finding.rule_id) || null,
            text(finding.title, "Untitled finding"), canonicalJson(Array.isArray(finding.tools) ? finding.tools : [text(finding.tool)].filter(Boolean)),
            canonicalJson(finding.evidence || []), canonicalJson(finding)],
        );
      }
      await client.query(
        `INSERT INTO evidence_policy_decisions(tenant_id,scan_id,policy_name,policy_version,verdict,reasons_json,decision_json)
         VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb)`,
        [tenantId, scanId, text(policy.policy_name, "unknown"), text(policy.policy_version, "unknown"), text(policy.verdict, "unknown"), canonicalJson(policy.reasons || []), canonicalJson(policy)],
      );
      const byName = new Map<string, string>();
      for (const [i, component] of (input.sbom?.components || []).entries()) {
        const name = text(component.name, `component-${i + 1}`);
        const componentId = stableId("CMP", tenantId, scanId, text(component.purl), name, text(component.version));
        byName.set(name.toLowerCase(), componentId);
        await client.query(
          `INSERT INTO evidence_components(component_id,tenant_id,scan_id,name,version,purl,license,component_json)
           VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb)`,
          [componentId, tenantId, scanId, name, text(component.version) || null, text(component.purl) || null, canonicalJson(component.licenses || []), canonicalJson(component)],
        );
        await client.query("INSERT INTO evidence_relations(tenant_id,source_id,target_id,relationship,evidence_json) VALUES($1,$2,$3,'contains_component','{}'::jsonb) ON CONFLICT DO NOTHING", [tenantId, artifactId, componentId]);
      }
      const freshness = text(input.sbom?.osv_cache_status?.status, "not_queried");
      for (const [i, vulnerability] of (input.sbom?.vulnerabilities || []).entries()) {
        const advisoryId = text(vulnerability.id, `advisory-${i + 1}`);
        await client.query(
          `INSERT INTO evidence_vulnerabilities(vulnerability_id,tenant_id,scan_id,component_id,advisory_id,source,severity,data_freshness,vulnerability_json)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)`,
          [stableId("VUL", tenantId, scanId, advisoryId, text(vulnerability.component_name)), tenantId, scanId,
            byName.get(text(vulnerability.component_name).toLowerCase()) || null, advisoryId, text(vulnerability.source) || null,
            text(vulnerability.severity) || null, freshness, canonicalJson(vulnerability)],
        );
      }
      for (const [i, gap] of (coverage?.gaps || []).entries()) {
        await client.query(
          `INSERT INTO evidence_coverage_gaps(gap_id,tenant_id,scan_id,artifact_path,analyzer,reason,support_tier,remediation,gap_json)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)`,
          [text(gap.gap_id) || stableId("GAP", tenantId, scanId, String(i), canonicalJson(gap)), tenantId, scanId,
            text(gap.artifact_label, artifactPath), text(gap.analyzer, "unknown"), text(gap.reason, "not inspected"),
            text(gap.support_tier, "TIER_3"), text(gap.remediation), canonicalJson(gap)],
        );
      }
      await client.query("COMMIT");
      return record;
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async listFindings(tenantId: string, scanId?: string): Promise<Obj[]> {
    const result = scanId
      ? await this.pool.query("SELECT * FROM evidence_findings WHERE tenant_id=$1 AND scan_id=$2 ORDER BY severity,fingerprint", [tenantId, scanId])
      : await this.pool.query("SELECT * FROM evidence_findings WHERE tenant_id=$1 ORDER BY scan_id,severity,fingerprint", [tenantId]);
    return result.rows;
  }

  async listCoverageGaps(tenantId: string, scanId?: string): Promise<Obj[]> {
    const result = scanId
      ? await this.pool.query("SELECT * FROM evidence_coverage_gaps WHERE tenant_id=$1 AND scan_id=$2 ORDER BY support_tier,artifact_path,analyzer", [tenantId, scanId])
      : await this.pool.query("SELECT * FROM evidence_coverage_gaps WHERE tenant_id=$1 ORDER BY support_tier,scan_id,artifact_path", [tenantId]);
    return result.rows;
  }

  async diffScans(tenantId: string, baseScanId: string, targetScanId: string): Promise<Obj[]> {
    const result = await this.pool.query(`
      WITH fingerprints AS (
        SELECT fingerprint FROM evidence_findings WHERE tenant_id=$1 AND scan_id=$2
        UNION SELECT fingerprint FROM evidence_findings WHERE tenant_id=$1 AND scan_id=$3
      )
      SELECT f.fingerprint,b.severity AS base_severity,t.severity AS target_severity,
        CASE WHEN b.fingerprint IS NULL THEN 'added' WHEN t.fingerprint IS NULL THEN 'resolved' ELSE 'persisting' END AS change
      FROM fingerprints f
      LEFT JOIN evidence_findings b ON b.tenant_id=$1 AND b.scan_id=$2 AND b.fingerprint=f.fingerprint
      LEFT JOIN evidence_findings t ON t.tenant_id=$1 AND t.scan_id=$3 AND t.fingerprint=f.fingerprint
      ORDER BY change,f.fingerprint`, [tenantId, baseScanId, targetScanId]);
    return result.rows;
  }

  async everythingTouching(tenantId: string, subjectId: string, maxDepth = 16): Promise<Obj[]> {
    const depth = Math.max(1, Math.min(32, Math.floor(maxDepth)));
    const result = await this.pool.query(`
      WITH RECURSIVE touching(id,depth) AS (
        SELECT $1::text,0
        UNION
        SELECT CASE WHEN r.source_id=t.id THEN r.target_id ELSE r.source_id END,t.depth+1
        FROM evidence_relations r JOIN touching t ON r.source_id=t.id OR r.target_id=t.id
        WHERE r.tenant_id=$2 AND t.depth<$3
      ) SELECT id,MIN(depth) AS depth FROM touching GROUP BY id ORDER BY depth,id`, [subjectId, tenantId, depth]);
    return result.rows;
  }

  async verifyChain(tenantId: string): Promise<{ valid: boolean; records: number; invalid_record_id?: string; reason?: string }> {
    const rows = (await this.pool.query("SELECT * FROM evidence_records WHERE tenant_id=$1 ORDER BY sequence", [tenantId])).rows;
    let previous = "0".repeat(64);
    for (let index = 0; index < rows.length; index++) {
      const row = rows[index];
      const canonical = canonicalJson(row.canonical_json);
      if (Number(row.sequence) !== index + 1) return { valid: false, records: rows.length, invalid_record_id: row.record_id, reason: "sequence_gap" };
      if (row.previous_hash !== previous) return { valid: false, records: rows.length, invalid_record_id: row.record_id, reason: "previous_hash_mismatch" };
      if (sha256(`${previous}\n${canonical}`) !== row.record_hash) return { valid: false, records: rows.length, invalid_record_id: row.record_id, reason: "record_hash_mismatch" };
      if (!this.signer.verify(row.record_hash, row.signature_ed25519_hex, row.key_id).valid) return { valid: false, records: rows.length, invalid_record_id: row.record_id, reason: "signature_invalid" };
      previous = row.record_hash;
    }
    return { valid: true, records: rows.length };
  }

  private async appendRecord(client: PoolClient, tenantId: string, type: string, subjectId: string, payload: unknown): Promise<EvidenceRecordResult> {
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [tenantId]);
    const latest = await client.query("SELECT sequence,record_hash FROM evidence_records WHERE tenant_id=$1 ORDER BY sequence DESC LIMIT 1 FOR UPDATE", [tenantId]);
    const previousHash = latest.rowCount ? latest.rows[0].record_hash : "0".repeat(64);
    const sequence = (latest.rowCount ? Number(latest.rows[0].sequence) : 0) + 1;
    const canonical = canonicalJson(payload);
    const recordHash = sha256(`${previousHash}\n${canonical}`);
    const signed = this.signer.sign(recordHash);
    const recordId = stableId("EVR", tenantId, String(sequence), recordHash);
    const createdAt = new Date().toISOString();
    await client.query(
      `INSERT INTO evidence_records(record_id,tenant_id,sequence,record_type,subject_id,canonical_json,record_hash,previous_hash,signature_ed25519_hex,key_id,created_at)
       VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11)`,
      [recordId, tenantId, sequence, type, subjectId, canonical, recordHash, previousHash, signed.signature_hex, signed.key_id, createdAt],
    );
    return { record_id: recordId, record_hash: recordHash, previous_hash: previousHash,
      signature_ed25519_hex: signed.signature_hex, key_id: signed.key_id,
      verifying_key_hex: signed.verifying_key_hex, canonical_json: canonical };
  }
}
