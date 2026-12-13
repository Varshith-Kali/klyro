import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { escapeLogControlChars, scrubSecrets, type Finding } from "./scanner.ts";
import { computeFindingFingerprint, type ExtendedFinding } from "./verdict.ts";

export type TriageStatus = "new" | "confirmed" | "accepted-risk" | "fixed" | "false-positive";

export const VALID_TRIAGE_STATUSES: ReadonlySet<TriageStatus> = new Set([
  "new",
  "confirmed",
  "accepted-risk",
  "fixed",
  "false-positive",
]);

export interface TriageItem {
  fingerprint: string;
  tenant_id: string;
  scan_id: string;
  finding_id: string;
  title: string;
  severity: string;
  category: string;
  status: TriageStatus;
  assignee: string | null;
  updated_by: string;
  updated_at: string;
  active_suppression: SuppressionRecord | null;
  comments_count: number;
}

export interface SuppressionRecord {
  suppression_id: string;
  tenant_id: string;
  fingerprint: string;
  reason: string;
  created_by: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  active: boolean;
}

export interface TriageComment {
  comment_id: string;
  tenant_id: string;
  fingerprint: string;
  author: string;
  body: string;
  created_at: string;
}

export function ensureFindingFingerprint(f: Finding | ExtendedFinding): string {
  if ("fingerprint" in f && typeof f.fingerprint === "string" && f.fingerprint.length > 0) {
    return f.fingerprint;
  }
  return computeFindingFingerprint(f.artifact_hash, f.category, f.title, "rule_id" in f ? f.rule_id : undefined);
}

/**
 * Ingest findings from a completed scan into triage_items (deduplicated across scans by fingerprint).
 */
export function syncFindingsToTriage(
  db: DatabaseSync,
  tenantId: string,
  scanId: string,
  findings: Array<Finding | ExtendedFinding>,
  actor = "system",
) {
  const now = new Date().toISOString();
  const upsert = db.prepare(`
    INSERT INTO triage_items (fingerprint, tenant_id, scan_id, finding_id, title, severity, category, status, assignee, updated_by, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'new', NULL, ?, ?)
    ON CONFLICT(tenant_id, fingerprint) DO UPDATE SET
      scan_id = excluded.scan_id,
      finding_id = excluded.finding_id,
      updated_at = excluded.updated_at
  `);

  for (const f of findings) {
    const fp = ensureFindingFingerprint(f);
    upsert.run(fp, tenantId, scanId, f.id, escapeLogControlChars(f.title), f.severity, f.category, actor, now);
  }
}

export function getActiveSuppression(
  db: DatabaseSync,
  tenantId: string,
  fingerprint: string,
  nowMs = Date.now(),
): SuppressionRecord | null {
  const rows = db
    .prepare(
      "SELECT * FROM suppressions WHERE tenant_id = ? AND fingerprint = ? AND revoked_at IS NULL ORDER BY created_at DESC",
    )
    .all(tenantId, fingerprint) as Array<{
    suppression_id: string;
    tenant_id: string;
    fingerprint: string;
    reason: string;
    created_by: string;
    created_at: string;
    expires_at: string;
    revoked_at: string | null;
  }>;

  for (const r of rows) {
    const expMs = Date.parse(r.expires_at);
    if (!Number.isNaN(expMs) && expMs > nowMs) {
      return { ...r, active: true };
    }
  }
  return null;
}

export function listTriageItems(db: DatabaseSync, tenantId: string, statusFilter?: string): TriageItem[] {
  const rows = (
    statusFilter && VALID_TRIAGE_STATUSES.has(statusFilter as TriageStatus)
      ? db
          .prepare("SELECT * FROM triage_items WHERE tenant_id = ? AND status = ? ORDER BY updated_at DESC LIMIT 200")
          .all(tenantId, statusFilter)
      : db
          .prepare("SELECT * FROM triage_items WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT 200")
          .all(tenantId)
  ) as Array<{
    fingerprint: string;
    tenant_id: string;
    scan_id: string;
    finding_id: string;
    title: string;
    severity: string;
    category: string;
    status: TriageStatus;
    assignee: string | null;
    updated_by: string;
    updated_at: string;
  }>;

  const commentCountStmt = db.prepare(
    "SELECT COUNT(*) AS cnt FROM triage_comments WHERE tenant_id = ? AND fingerprint = ?",
  );

  return rows.map((r) => ({
    ...r,
    active_suppression: getActiveSuppression(db, tenantId, r.fingerprint),
    comments_count: (commentCountStmt.get(tenantId, r.fingerprint) as { cnt: number }).cnt,
  }));
}

export function updateTriageItem(
  db: DatabaseSync,
  tenantId: string,
  fingerprint: string,
  patch: { status?: TriageStatus; assignee?: string | null },
  actor: string,
): TriageItem | null {
  const existing = db
    .prepare("SELECT * FROM triage_items WHERE tenant_id = ? AND fingerprint = ?")
    .get(tenantId, fingerprint) as
    | {
        fingerprint: string;
        tenant_id: string;
        scan_id: string;
        finding_id: string;
        title: string;
        severity: string;
        category: string;
        status: TriageStatus;
        assignee: string | null;
        updated_by: string;
        updated_at: string;
      }
    | undefined;
  if (!existing) return null;

  const nextStatus = patch.status ?? existing.status;
  if (!VALID_TRIAGE_STATUSES.has(nextStatus)) {
    throw new Error(`Invalid triage status '${nextStatus}'`);
  }
  const nextAssignee =
    patch.assignee !== undefined
      ? patch.assignee
        ? escapeLogControlChars(patch.assignee.trim())
        : null
      : existing.assignee;
  const now = new Date().toISOString();

  db.prepare(
    "UPDATE triage_items SET status = ?, assignee = ?, updated_by = ?, updated_at = ? WHERE tenant_id = ? AND fingerprint = ?",
  ).run(nextStatus, nextAssignee, actor, now, tenantId, fingerprint);

  return listTriageItems(db, tenantId).find((item) => item.fingerprint === fingerprint) || null;
}

export function createSuppression(
  db: DatabaseSync,
  tenantId: string,
  input: { fingerprint: string; reason: string; expires_at: string },
  actor: string,
): SuppressionRecord {
  const reason = scrubSecrets(escapeLogControlChars(input.reason.trim()));
  if (reason.length < 8) {
    throw new Error("Suppression requires a clear justification reason (>= 8 characters).");
  }
  const expMs = Date.parse(input.expires_at);
  if (Number.isNaN(expMs) || expMs <= Date.now()) {
    throw new Error("Suppression requires a valid future ISO-8601 expires_at timestamp.");
  }
  const id = `SUP-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO suppressions (suppression_id, tenant_id, fingerprint, reason, created_by, created_at, expires_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
  ).run(id, tenantId, input.fingerprint, reason, actor, now, new Date(expMs).toISOString());

  return {
    suppression_id: id,
    tenant_id: tenantId,
    fingerprint: input.fingerprint,
    reason,
    created_by: actor,
    created_at: now,
    expires_at: new Date(expMs).toISOString(),
    revoked_at: null,
    active: true,
  };
}

export function addTriageComment(
  db: DatabaseSync,
  tenantId: string,
  fingerprint: string,
  author: string,
  body: string,
): TriageComment {
  const cleanBody = scrubSecrets(escapeLogControlChars(body.trim()));
  if (!cleanBody) throw new Error("Comment body cannot be empty.");
  const id = `CMT-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
  const now = new Date().toISOString();
  db.prepare(
    "INSERT INTO triage_comments (comment_id, tenant_id, fingerprint, author, body, created_at) VALUES (?, ?, ?, ?, ?, ?)",
  ).run(id, tenantId, fingerprint, author, cleanBody, now);
  return {
    comment_id: id,
    tenant_id: tenantId,
    fingerprint,
    author,
    body: cleanBody,
    created_at: now,
  };
}

export function listTriageComments(db: DatabaseSync, tenantId: string, fingerprint: string): TriageComment[] {
  return db
    .prepare("SELECT * FROM triage_comments WHERE tenant_id = ? AND fingerprint = ? ORDER BY created_at ASC")
    .all(tenantId, fingerprint) as unknown as TriageComment[];
}

export interface ScanRegressionReport {
  base_scan_id: string;
  target_scan_id: string;
  regressed: boolean;
  summary: {
    new_count: number;
    resolved_count: number;
    persisting_count: number;
  };
  new_findings: Array<{ fingerprint: string; severity: string; title: string; category: string }>;
  resolved_findings: Array<{ fingerprint: string; severity: string; title: string; category: string }>;
  persisting_findings: Array<{ fingerprint: string; severity: string; title: string; category: string }>;
}

/**
 * Compare two scans by finding semantic key (rule/category + normalized title) so regressions are caught
 * even when model weights change SHA-256 across releases.
 */
export function compareScanFindings(
  baseScanId: string,
  baseFindings: Array<Finding | ExtendedFinding>,
  targetScanId: string,
  targetFindings: Array<Finding | ExtendedFinding>,
): ScanRegressionReport {
  const semanticKey = (f: Finding | ExtendedFinding) =>
    `${"rule_id" in f && f.rule_id ? f.rule_id : f.category}::${f.title.toLowerCase().trim()}`;

  const baseMap = new Map<string, Finding | ExtendedFinding>();
  for (const f of baseFindings) baseMap.set(semanticKey(f), f);

  const targetMap = new Map<string, Finding | ExtendedFinding>();
  for (const f of targetFindings) targetMap.set(semanticKey(f), f);

  const new_findings: ScanRegressionReport["new_findings"] = [];
  const persisting_findings: ScanRegressionReport["persisting_findings"] = [];
  const resolved_findings: ScanRegressionReport["resolved_findings"] = [];

  for (const [k, f] of targetMap.entries()) {
    const entry = {
      fingerprint: ensureFindingFingerprint(f),
      severity: f.severity,
      title: f.title,
      category: f.category,
    };
    if (!baseMap.has(k)) new_findings.push(entry);
    else persisting_findings.push(entry);
  }

  for (const [k, f] of baseMap.entries()) {
    if (!targetMap.has(k)) {
      resolved_findings.push({
        fingerprint: ensureFindingFingerprint(f),
        severity: f.severity,
        title: f.title,
        category: f.category,
      });
    }
  }

  return {
    base_scan_id: baseScanId,
    target_scan_id: targetScanId,
    regressed: new_findings.length > 0,
    summary: {
      new_count: new_findings.length,
      resolved_count: resolved_findings.length,
      persisting_count: persisting_findings.length,
    },
    new_findings,
    resolved_findings,
    persisting_findings,
  };
}
