import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { SigningKeyring } from "../security.ts";

type Obj = Record<string, any>;

export function canonicalJson(value: unknown): string {
  if (value === undefined) return "null";
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const object = value as Record<string, unknown>;
  return `{${Object.keys(object).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(object[key])}`).join(",")}}`;
}

function sha256(value: string | Buffer): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function stableId(prefix: string, ...parts: string[]): string {
  return `${prefix}-${sha256(parts.join("\u001f")).slice(0, 24).toUpperCase()}`;
}

function text(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

export function deduplicateFindings(findings: Obj[], artifactSha: string): Obj[] {
  const byFingerprint = new Map<string, Obj>();
  const severityRank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  for (const finding of findings) {
    const fingerprint = text(finding.fingerprint) || stableId("FP", artifactSha, text(finding.rule_id || finding.category), text(finding.title));
    const tools = Array.isArray(finding.tools) ? finding.tools : [text(finding.tool)].filter(Boolean);
    const evidence = Array.isArray(finding.evidence) ? finding.evidence : [];
    const prior = byFingerprint.get(fingerprint);
    if (!prior) {
      byFingerprint.set(fingerprint, {
        ...finding,
        fingerprint,
        tools: [...new Set(tools)],
        evidence: [...new Map(evidence.map((item: unknown) => [canonicalJson(item), item])).values()],
        occurrences: [finding],
      });
      continue;
    }
    const priorSeverity = text(prior.severity, "info").toLowerCase();
    const nextSeverity = text(finding.severity, "info").toLowerCase();
    if ((severityRank[nextSeverity] ?? 0) > (severityRank[priorSeverity] ?? 0)) prior.severity = finding.severity;
    prior.tools = [...new Set([...(prior.tools as string[]), ...tools])];
    prior.evidence = [...new Map([...(prior.evidence as unknown[]), ...evidence].map((item) => [canonicalJson(item), item])).values()];
    prior.occurrences = [...(prior.occurrences as Obj[]), finding];
    const alternateTitles = new Set([...(prior.alternate_titles as string[] || []), text(prior.title), text(finding.title)].filter(Boolean));
    if (alternateTitles.size > 1) prior.alternate_titles = [...alternateTitles];
  }
  return [...byFingerprint.values()];
}

export interface EvidenceScanInput extends Obj {
  scan_id: string;
  tenant_id: string;
  timestamp: string;
  artifact: Obj;
  consensus: Obj;
  findings: Obj[];
  sbom: Obj;
  policy_result: Obj;
}

export interface EvidenceCoverageInput extends Obj {
  coverage_class?: string;
  bytes_inspected?: number;
  gaps?: Obj[];
}

export interface EvidenceRecordResult {
  record_id: string;
  record_hash: string;
  previous_hash: string;
  signature_ed25519_hex: string;
  key_id: string;
  verifying_key_hex: string;
  canonical_json: string;
}

/**
 * Relational evidence store for findings, coverage, tools, policy, SBOM, and signed records.
 * The existing `scans` table remains the API report cache; this store is the normalized query model.
 */
export class EvidenceStore {
  constructor(private readonly db: DatabaseSync, private readonly keyring: SigningKeyring) {}

  ingestScan(input: EvidenceScanInput, coverage: EvidenceCoverageInput | null = null): EvidenceRecordResult {
    const tenantId = text(input.tenant_id, "default");
    const scanId = text(input.scan_id);
    if (!scanId) throw new Error("Evidence scan requires scan_id.");
    const existing = this.db.prepare(
      "SELECT report_json, evidence_record_id FROM evidence_scans WHERE tenant_id = ? AND scan_id = ?",
    ).get(tenantId, scanId) as { report_json: string; evidence_record_id: string | null } | undefined;
    const reportJson = canonicalJson({ report: input, coverage });
    if (existing) {
      if (existing.report_json !== reportJson) throw new Error(`Conflicting evidence re-ingest for scan '${scanId}'.`);
      const row = existing.evidence_record_id
        ? this.db.prepare("SELECT * FROM evidence_records WHERE tenant_id = ? AND record_id = ?").get(tenantId, existing.evidence_record_id) as Obj | undefined
        : undefined;
      if (!row) throw new Error(`Evidence record is missing for existing scan '${scanId}'.`);
      return {
        record_id: row.record_id,
        record_hash: row.record_hash,
        previous_hash: row.previous_hash,
        signature_ed25519_hex: row.signature_ed25519_hex,
        key_id: row.key_id,
        verifying_key_hex: (this.db.prepare("SELECT public_key_der_hex FROM signing_keys WHERE key_id = ?").get(row.key_id) as { public_key_der_hex?: string } | undefined)?.public_key_der_hex || "",
        canonical_json: row.canonical_json,
      };
    }

    this.db.exec("BEGIN IMMEDIATE");
    try {
      const createdAt = text(input.timestamp, new Date().toISOString());
      const artifact = input.artifact || {};
      const policy = input.policy_result || {};
      const artifactPath = text(artifact.file_name, scanId);
      const artifactId = stableId("ART", tenantId, scanId, text(artifact.sha256));
      const record = this.appendRecord(tenantId, "scan", scanId, {
        scan_id: scanId,
        tenant_id: tenantId,
        scanned_at: createdAt,
        artifact,
        consensus: input.consensus,
        findings: input.findings,
        sbom: input.sbom,
        policy_result: policy,
        coverage,
      });

      this.db.prepare(
        `INSERT INTO evidence_scans
          (scan_id, tenant_id, scanned_at, model_ref, revision, verdict, policy_verdict, report_json, evidence_record_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(scanId, tenantId, createdAt, artifactPath, text(artifact.revision) || null,
        text(input.consensus?.merged_verdict, "unknown"), text(policy.verdict, "unknown"), reportJson, record.record_id);

      this.db.prepare(
        `INSERT INTO evidence_artifacts
          (artifact_id, tenant_id, scan_id, path, size_bytes, sha256, format, disposition, coverage_class, bytes_inspected, skip_reason, artifact_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(artifactId, tenantId, scanId, artifactPath, Number(artifact.size_bytes || 0), text(artifact.sha256),
        text(artifact.format, "unknown"), coverage?.coverage_class === "NOT_INSPECTED" ? "not_inspected" : (coverage?.gaps?.length ? "scanned_with_gaps" : "scanned"),
        text(coverage?.coverage_class, "FULL"), Number(coverage?.bytes_inspected ?? artifact.size_bytes ?? 0),
        Number(coverage?.bytes_skipped || 0) > 0 ? `${Number(coverage?.bytes_skipped)} bytes were not inspected` : null,
        canonicalJson({ ...artifact, support_tier: coverage?.support_tier || null, bytes_skipped: coverage?.bytes_skipped || 0 }));

      for (const [index, tool] of (input.consensus?.per_tool || []).entries()) {
        const toolName = text(tool.tool, `tool-${index + 1}`);
        this.db.prepare(
          `INSERT INTO evidence_tool_runs
            (tool_run_id, tenant_id, scan_id, tool, version, status, duration_ms, raw_output_ref, output_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(stableId("TR", tenantId, scanId, toolName), tenantId, scanId, toolName,
          text(tool.tool_version) || null, text(tool.outcome, "unknown"), Number(tool.duration_ms || 0),
          text(tool.command_hash) || null, canonicalJson(tool));
      }

      for (const finding of deduplicateFindings(input.findings || [], text(artifact.sha256))) {
        const fingerprint = text(finding.fingerprint) || stableId("FP", text(artifact.sha256), text(finding.rule_id || finding.category), text(finding.title));
        this.db.prepare(
          `INSERT INTO evidence_findings
            (finding_id, tenant_id, scan_id, fingerprint, artifact_id, severity, category, rule, title, agreeing_tools_json, evidence_json, lifecycle_status, finding_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(stableId("FND", tenantId, scanId, fingerprint), tenantId, scanId,
          fingerprint, artifactId, text(finding.severity, "info"), text(finding.category, "unknown"),
          text(finding.rule_id) || null, text(finding.title, "Untitled finding"),
          canonicalJson(Array.isArray(finding.tools) ? finding.tools : [text(finding.tool)].filter(Boolean)),
          canonicalJson(finding.evidence || []), "open", canonicalJson(finding));
      }

      this.db.prepare(
        `INSERT INTO evidence_policy_decisions
          (tenant_id, scan_id, policy_name, policy_version, verdict, reasons_json, decision_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      ).run(tenantId, scanId, text(policy.policy_name, "unknown"), text(policy.policy_version, "unknown"),
        text(policy.verdict, "unknown"), canonicalJson(policy.reasons || []), canonicalJson(policy));

      const componentIdByName = new Map<string, string>();
      for (const [index, component] of (input.sbom?.components || []).entries()) {
        const name = text(component.name, `component-${index + 1}`);
        const componentId = stableId("CMP", tenantId, scanId, text(component.purl), name, text(component.version));
        componentIdByName.set(name.toLowerCase(), componentId);
        this.db.prepare(
          `INSERT INTO evidence_components
            (component_id, tenant_id, scan_id, name, version, purl, license, component_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(componentId, tenantId, scanId, name, text(component.version) || null,
          text(component.purl) || null, canonicalJson(component.licenses || []), canonicalJson(component));
        this.db.prepare(
          `INSERT OR IGNORE INTO evidence_relations (tenant_id, source_id, target_id, relationship, evidence_json)
           VALUES (?, ?, ?, 'contains_component', '{}')`,
        ).run(tenantId, artifactId, componentId);
      }
      const freshness = text(input.sbom?.osv_cache_status?.status, "not_queried");
      for (const [index, vuln] of (input.sbom?.vulnerabilities || []).entries()) {
        const componentId = componentIdByName.get(text(vuln.component_name).toLowerCase()) || null;
        const advisory = text(vuln.id, `advisory-${index + 1}`);
        this.db.prepare(
          `INSERT INTO evidence_vulnerabilities
            (vulnerability_id, tenant_id, scan_id, component_id, advisory_id, source, severity, data_freshness, vulnerability_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(stableId("VUL", tenantId, scanId, advisory, text(vuln.component_name)), tenantId, scanId,
          componentId, advisory, text(vuln.source) || null, text(vuln.severity) || null, freshness, canonicalJson(vuln));
      }

      for (const [index, gap] of (coverage?.gaps || []).entries()) {
        const gapId = text(gap.gap_id) || stableId("GAP", tenantId, scanId, String(index), canonicalJson(gap));
        this.db.prepare(
          `INSERT INTO evidence_coverage_gaps
            (gap_id, tenant_id, scan_id, artifact_path, analyzer, reason, support_tier, remediation, gap_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(gapId, tenantId, scanId, text(gap.artifact_label, artifactPath), text(gap.analyzer, "unknown"),
          text(gap.reason, "not inspected"), text(gap.support_tier, "TIER_3"), text(gap.remediation), canonicalJson(gap));
      }
      this.db.prepare("COMMIT").run();
      return record;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  ingestRedTeamRun(run: Obj): EvidenceRecordResult {
    const tenantId = text(run.tenant_id, "default");
    const runId = text(run.run_id);
    if (!runId) throw new Error("Red-team evidence requires run_id.");
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const budget = run.budget || {};
      this.db.prepare(
        `INSERT INTO evidence_redteam_runs
          (run_id, tenant_id, scope_id, target_ref, model, status, request_count, token_count, cost_usd, created_at, run_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(run_id) DO UPDATE SET scope_id=excluded.scope_id,target_ref=excluded.target_ref,model=excluded.model,
           status=excluded.status,request_count=excluded.request_count,token_count=excluded.token_count,cost_usd=excluded.cost_usd,run_json=excluded.run_json`,
      ).run(runId, tenantId, text(run.scope_id) || null, text(run.target_url || run.target_host, "redacted"),
        text(run.model) || null, text(run.status, "unknown"), Number(budget.requests_used || 0),
          Number(budget.tokens_used || 0), Number(budget.usd_used || 0), text(run.created_at, new Date().toISOString()), canonicalJson(run));
      for (const [index, attempt] of (run.transcripts || run.attempts || []).entries()) {
        const attemptId = stableId("ATT", tenantId, runId, String(index), text(attempt.probe_id));
        this.db.prepare(
          `INSERT OR IGNORE INTO evidence_redteam_attempts
            (attempt_id, tenant_id, run_id, ordinal, probe_id, seed, status, oracle_result, request_count, token_count, cost_usd, attempt_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(attemptId, tenantId, runId, index + 1, text(attempt.probe_id) || null,
          run.seed === undefined ? null : String(run.seed), text(attempt.status, "unknown"),
          text(attempt.oracle_result || attempt.judge_reason) || null, 1, Number(attempt.tokens_estimated || 0),
          Number(attempt.cost_usd || 0), canonicalJson(attempt));
      }
      const canonical = canonicalJson(run);
      const exists = this.db.prepare("SELECT 1 FROM evidence_records WHERE tenant_id = ? AND record_type = 'redteam_run' AND canonical_json = ? LIMIT 1").get(tenantId, canonical);
      const record = exists
        ? this.db.prepare("SELECT * FROM evidence_records WHERE tenant_id = ? AND record_type='redteam_run' AND canonical_json = ? ORDER BY sequence LIMIT 1").get(tenantId, canonical) as Obj
        : this.appendRecord(tenantId, "redteam_run", runId, run);
      this.db.exec("COMMIT");
      return { record_id: record.record_id, record_hash: record.record_hash, previous_hash: record.previous_hash,
        signature_ed25519_hex: record.signature_ed25519_hex, key_id: record.key_id,
        verifying_key_hex: (this.db.prepare("SELECT public_key_der_hex FROM signing_keys WHERE key_id = ?").get(record.key_id) as {public_key_der_hex?:string}|undefined)?.public_key_der_hex || "",
        canonical_json: record.canonical_json };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  recordRepositoryCoverage(tenantId: string, scanId: string, skippedFiles: Array<{ path: string; reason: string }>): void {
    if (!skippedFiles.length) return;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const scan = this.getScan(tenantId, scanId);
      if (!scan) throw new Error(`Repository coverage parent scan '${scanId}' is not present for this tenant.`);
      for (const item of skippedFiles) {
        const artifactId = stableId("ART", tenantId, scanId, item.path);
        const artifact = { path: item.path, origin: "repository_inventory", reason: item.reason };
        this.db.prepare(
          `INSERT OR IGNORE INTO evidence_artifacts
            (artifact_id,tenant_id,scan_id,path,size_bytes,sha256,format,disposition,coverage_class,bytes_inspected,skip_reason,artifact_json)
           VALUES(?,?,?,?,0,'','unknown','skipped','NOT_INSPECTED',0,?,?)`,
        ).run(artifactId, tenantId, scanId, item.path, item.reason, canonicalJson(artifact));
        const gapId = stableId("GAP", tenantId, scanId, item.path, item.reason);
        this.db.prepare(
          `INSERT OR IGNORE INTO evidence_coverage_gaps
            (gap_id,tenant_id,scan_id,artifact_path,analyzer,reason,support_tier,remediation,gap_json)
           VALUES(?,?,?,?,?,?,?,?,?)`,
        ).run(gapId, tenantId, scanId, item.path, "repository_accounting", item.reason, "TIER_3",
          "Review this repository file and explicitly rescan it if it is in scope.",
          canonicalJson({ artifact_path: item.path, reason: item.reason, disposition: "skipped" }));
      }
      const payload = { scan_id: scanId, tenant_id: tenantId, skipped_files: skippedFiles };
      const canonical = canonicalJson(payload);
      const duplicate = this.db.prepare("SELECT 1 FROM evidence_records WHERE tenant_id=? AND record_type='repository_coverage' AND canonical_json=? LIMIT 1").get(tenantId, canonical);
      if (!duplicate) this.appendRecord(tenantId, "repository_coverage", scanId, payload);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  migrateLegacyGraphSnapshot(snapshot: Obj, nodes: Obj[], edges: Obj[]): void {
    const tenantId = text(snapshot.tenant_id, "default");
    const snapshotId = text(snapshot.snapshot_id);
    if (!snapshotId) throw new Error("Legacy graph snapshot requires snapshot_id.");
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const snapshotRecord = this.db.prepare(
        "SELECT 1 FROM evidence_records WHERE tenant_id = ? AND record_type = 'legacy_snapshot' AND subject_id = ?",
      ).get(tenantId, snapshotId);
      if (!snapshotRecord) {
        const signatureCheck = this.keyring.verify(text(snapshot.merkle_root), text(snapshot.seal_signature_hex), text(snapshot.seal_key_id));
        this.appendRecord(tenantId, "legacy_snapshot", snapshotId, {
          snapshot_id: snapshotId,
          scan_id: snapshot.scan_id,
          merkle_root: snapshot.merkle_root,
          previous_merkle_root: snapshot.prev_merkle_root,
          seal_key_id: snapshot.seal_key_id,
          seal_signature_hex: snapshot.seal_signature_hex,
          historical_signature_verified_at_migration: signatureCheck.valid,
          node_count: snapshot.node_count,
          edge_count: snapshot.edge_count,
          compression: snapshot.compression,
          created_at: snapshot.created_at,
        });
      }
      for (const node of nodes) {
        const exists = this.db.prepare(
          "SELECT 1 FROM evidence_records WHERE tenant_id = ? AND record_type = 'legacy_graph_node' AND subject_id = ?",
        ).get(tenantId, text(node.id));
        if (!exists) this.appendRecord(tenantId, "legacy_graph_node", text(node.id), node);
      }
      for (const edge of edges) {
        this.db.prepare(
          `INSERT OR IGNORE INTO evidence_relations
            (tenant_id, source_id, target_id, relationship, evidence_json) VALUES (?, ?, ?, ?, ?)`,
        ).run(tenantId, text(edge.source), text(edge.target), text(edge.type, "related"), canonicalJson(edge));
        const exists = this.db.prepare(
          "SELECT 1 FROM evidence_records WHERE tenant_id = ? AND record_type = 'legacy_graph_relation' AND subject_id = ?",
        ).get(tenantId, text(edge.id));
        if (!exists) this.appendRecord(tenantId, "legacy_graph_relation", text(edge.id), edge);
      }
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  recordHubSbom(tenantId: string, scanId: string, bom: Obj): EvidenceRecordResult {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const record = this.appendRecord(tenantId, "hub_aisbom", scanId, { scan_id: scanId, bom });
      this.db.exec("COMMIT");
      return record;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  getHubSbom(tenantId: string, scanId: string): { bom: Obj; record_id: string; record_hash: string } | null {
    const row = this.db.prepare("SELECT canonical_json,record_id,record_hash FROM evidence_records WHERE tenant_id=? AND subject_id=? AND record_type='hub_aisbom' ORDER BY sequence DESC LIMIT 1").get(tenantId, scanId) as { canonical_json: string; record_id: string; record_hash: string } | undefined;
    if (!row) return null;
    return { bom: JSON.parse(row.canonical_json).bom, record_id: row.record_id, record_hash: row.record_hash };
  }
  recordEvidenceConversation(tenantId:string,scanId:string,result:unknown):EvidenceRecordResult{
    this.db.exec("BEGIN IMMEDIATE");
    try{const record=this.appendRecord(tenantId,"evidence_conversation",scanId,result);this.db.exec("COMMIT");return record;}
    catch(error){this.db.exec("ROLLBACK");throw error;}
  }
  recordRepositoryInventory(tenantId:string,scanId:string,coverage:unknown):EvidenceRecordResult{
    this.db.exec("BEGIN IMMEDIATE");
    try{if(!this.getScan(tenantId,scanId))throw new Error("Repository inventory parent scan is absent from this tenant.");const record=this.appendRecord(tenantId,"repository_inventory",scanId,{coverage});this.db.exec("COMMIT");return record;}
    catch(error){this.db.exec("ROLLBACK");throw error;}
  }
  /** Called inside the guardrail validation transaction. */
  recordGuardrailValidation(tenantId:string,versionHash:string,result:unknown):EvidenceRecordResult{
    return this.appendRecord(tenantId,'guardrail_validation',versionHash,result);
  }

  recordGuardrailExecutionPreview(tenantId:string,id:string,result:unknown):EvidenceRecordResult{
    return this.appendRecord(tenantId,'guardrail_execution_preview',id,result);
  }
  getRepositoryInventory(tenantId:string,scanId:string):{coverage:Obj;record_id:string;record_hash:string}|null{
    const row=this.db.prepare("SELECT canonical_json,record_id,record_hash FROM evidence_records WHERE tenant_id=? AND subject_id=? AND record_type='repository_inventory' ORDER BY sequence DESC LIMIT 1").get(tenantId,scanId) as {canonical_json:string;record_id:string;record_hash:string}|undefined;
    return row?{coverage:JSON.parse(row.canonical_json).coverage,record_id:row.record_id,record_hash:row.record_hash}:null;
  }

  getHubSbomAttestation(tenantId: string, scanId: string): Obj | null {
    const record = this.db.prepare("SELECT * FROM evidence_records WHERE tenant_id=? AND subject_id=? AND record_type='hub_aisbom' ORDER BY sequence DESC LIMIT 1").get(tenantId, scanId) as Obj | undefined;
    if (!record) return null;
    return { ...record, hash_recipe: "SHA256(previous_hash + newline + canonical_json)", verifying_key_hex: this.keyring.listKeys().find((key) => key.key_id === record.key_id)?.public_key_der_hex || null };
  }

  private appendRecord(tenantId: string, recordType: string, subjectId: string, payload: unknown): EvidenceRecordResult {
    const previous = this.db.prepare(
      "SELECT sequence, record_hash FROM evidence_records WHERE tenant_id = ? ORDER BY sequence DESC LIMIT 1",
    ).get(tenantId) as { sequence: number; record_hash: string } | undefined;
    const previousHash = previous?.record_hash || "0".repeat(64);
    const sequence = (previous?.sequence || 0) + 1;
    const canonical = canonicalJson(payload);
    const recordHash = sha256(`${previousHash}\n${canonical}`);
    const signed = this.keyring.sign(recordHash);
    const recordId = stableId("EVR", tenantId, String(sequence), recordHash);
    const createdAt = new Date().toISOString();
    this.db.prepare(
      `INSERT INTO evidence_records
        (record_id, tenant_id, sequence, record_type, subject_id, canonical_json, record_hash, previous_hash, signature_ed25519_hex, key_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(recordId, tenantId, sequence, recordType, subjectId, canonical, recordHash, previousHash,
      signed.signature_hex, signed.key_id, createdAt);
    return {
      record_id: recordId,
      record_hash: recordHash,
      previous_hash: previousHash,
      signature_ed25519_hex: signed.signature_hex,
      key_id: signed.key_id,
      verifying_key_hex: signed.verifying_key_hex,
      canonical_json: canonical,
    };
  }

  listFindings(tenantId: string, scanId?: string): Obj[] {
    const rows = scanId
      ? this.db.prepare("SELECT * FROM evidence_findings WHERE tenant_id = ? AND scan_id = ? ORDER BY severity, fingerprint").all(tenantId, scanId)
      : this.db.prepare("SELECT * FROM evidence_findings WHERE tenant_id = ? ORDER BY scan_id, severity, fingerprint").all(tenantId);
    return rows as Obj[];
  }

  listArtifacts(tenantId: string, scanId?: string): Obj[] {
    const rows = scanId
      ? this.db.prepare("SELECT * FROM evidence_artifacts WHERE tenant_id = ? AND scan_id = ? ORDER BY path").all(tenantId, scanId)
      : this.db.prepare("SELECT * FROM evidence_artifacts WHERE tenant_id = ? ORDER BY scan_id, path").all(tenantId);
    return rows as Obj[];
  }

  getScan(tenantId: string, scanId: string): Obj | null {
    return (this.db.prepare("SELECT * FROM evidence_scans WHERE tenant_id = ? AND scan_id = ?").get(tenantId, scanId) as Obj | undefined) || null;
  }

  getEvidenceRecord(tenantId: string, scanId: string): Obj | null {
    const scan = this.getScan(tenantId, scanId);
    if (!scan?.evidence_record_id) return (this.db.prepare("SELECT * FROM evidence_records WHERE tenant_id=? AND subject_id=? ORDER BY sequence DESC LIMIT 1").get(tenantId, scanId) as Obj | undefined) || null;
    return (this.db.prepare("SELECT * FROM evidence_records WHERE tenant_id = ? AND record_id = ?").get(tenantId, scan.evidence_record_id) as Obj | undefined) || null;
  }

  overview(tenantId: string): Obj {
    const scans = (this.db.prepare("SELECT COUNT(*) AS count FROM evidence_scans WHERE tenant_id = ?").get(tenantId) as { count: number }).count;
    const artifacts = (this.db.prepare("SELECT COUNT(*) AS count FROM evidence_artifacts WHERE tenant_id = ?").get(tenantId) as { count: number }).count;
    const findings = (this.db.prepare("SELECT COUNT(*) AS count FROM evidence_findings WHERE tenant_id = ?").get(tenantId) as { count: number }).count;
    const gaps = (this.db.prepare("SELECT COUNT(*) AS count FROM evidence_coverage_gaps WHERE tenant_id = ?").get(tenantId) as { count: number }).count;
    const records = (this.db.prepare("SELECT COUNT(*) AS count FROM evidence_records WHERE tenant_id = ?").get(tenantId) as { count: number }).count;
    return { scans, artifacts, findings, coverage_gaps: gaps, evidence_records: records };
  }

  listCoverageGaps(tenantId: string, scanId?: string): Obj[] {
    return (scanId
      ? this.db.prepare("SELECT * FROM evidence_coverage_gaps WHERE tenant_id = ? AND scan_id = ? ORDER BY support_tier, artifact_path, analyzer").all(tenantId, scanId)
      : this.db.prepare("SELECT * FROM evidence_coverage_gaps WHERE tenant_id = ? ORDER BY support_tier, scan_id, artifact_path").all(tenantId)) as Obj[];
  }

  diffScans(tenantId: string, baseScanId: string, targetScanId: string): Obj[] {
    return this.db.prepare(`
      WITH fingerprints AS (
        SELECT fingerprint FROM evidence_findings WHERE tenant_id = ? AND scan_id = ?
        UNION
        SELECT fingerprint FROM evidence_findings WHERE tenant_id = ? AND scan_id = ?
      )
      SELECT f.fingerprint, b.severity AS base_severity, t.severity AS target_severity,
        CASE WHEN b.fingerprint IS NULL THEN 'added'
             WHEN t.fingerprint IS NULL THEN 'resolved'
             ELSE 'persisting' END AS change
      FROM fingerprints f
      LEFT JOIN evidence_findings b ON b.tenant_id = ? AND b.scan_id = ? AND b.fingerprint = f.fingerprint
      LEFT JOIN evidence_findings t ON t.tenant_id = ? AND t.scan_id = ? AND t.fingerprint = f.fingerprint
      ORDER BY change, f.fingerprint
    `).all(tenantId, baseScanId, tenantId, targetScanId, tenantId, baseScanId, tenantId, targetScanId) as Obj[];
  }

  everythingTouching(tenantId: string, subjectId: string, maxDepth = 16): Obj[] {
    const depth = Math.max(1, Math.min(32, Math.floor(maxDepth)));
    return this.db.prepare(`
      WITH RECURSIVE touching(id, depth) AS (
        SELECT ?, 0
        UNION
        SELECT CASE WHEN r.source_id = t.id THEN r.target_id ELSE r.source_id END, t.depth + 1
        FROM evidence_relations r JOIN touching t ON r.source_id = t.id OR r.target_id = t.id
        WHERE r.tenant_id = ? AND t.depth < ?
      )
      SELECT id, MIN(depth) AS depth FROM touching GROUP BY id ORDER BY depth, id
    `).all(subjectId, tenantId, depth) as Obj[];
  }

  verifyChain(tenantId: string): { valid: boolean; records: number; invalid_record_id?: string; reason?: string } {
    const rows = this.db.prepare(
      "SELECT * FROM evidence_records WHERE tenant_id = ? ORDER BY sequence",
    ).all(tenantId) as Obj[];
    let previousHash = "0".repeat(64);
    let expectedSequence = 1;
    for (const row of rows) {
      if (Number(row.sequence) !== expectedSequence) return { valid: false, records: rows.length, invalid_record_id: row.record_id, reason: "sequence_gap" };
      if (row.previous_hash !== previousHash) return { valid: false, records: rows.length, invalid_record_id: row.record_id, reason: "previous_hash_mismatch" };
      let parsed: unknown;
      try { parsed = JSON.parse(row.canonical_json) as unknown; } catch { return { valid: false, records: rows.length, invalid_record_id: row.record_id, reason: "invalid_json" }; }
      if (canonicalJson(parsed) !== row.canonical_json) return { valid: false, records: rows.length, invalid_record_id: row.record_id, reason: "noncanonical_json" };
      const computed = sha256(`${previousHash}\n${row.canonical_json}`);
      if (computed !== row.record_hash) return { valid: false, records: rows.length, invalid_record_id: row.record_id, reason: "record_hash_mismatch" };
      if (!this.keyring.verify(computed, row.signature_ed25519_hex, row.key_id).valid) {
        return { valid: false, records: rows.length, invalid_record_id: row.record_id, reason: "signature_invalid" };
      }
      previousHash = computed;
      expectedSequence += 1;
    }
    return { valid: true, records: rows.length };
  }
}
