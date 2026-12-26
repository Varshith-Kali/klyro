import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import {
  escapeLogControlChars,
  scrubSecrets,
  type CycloneDxAiSbom,
} from "./scanner.ts";
import { canonicalizeHostname, isMetadataAddress, isPrivateOrInternalAddress } from "./ssrf.ts";

export interface WebhookRecord {
  webhook_id: string;
  tenant_id: string;
  url: string;
  events: string[];
  enabled: boolean;
  created_at: string;
}

export interface WebhookDeliveryRecord {
  delivery_id: string;
  webhook_id: string;
  tenant_id: string;
  event_type: string;
  signature_hmac: string;
  status: "delivered" | "failed" | "skipped_ssrf";
  http_status: number | null;
  attempts: number;
  last_error: string | null;
  created_at: string;
}

export interface ScheduleRecord {
  schedule_id: string;
  tenant_id: string;
  name: string;
  target_ref: string;
  interval_minutes: number;
  last_sha256: string | null;
  last_rules_version: string | null;
  last_run_at: string | null;
  enabled: boolean;
  created_at: string;
}

export interface NotificationRecord {
  notification_id: string;
  tenant_id: string;
  severity: "info" | "warn" | "critical";
  kind: "drift" | "webhook_failure" | "job_failure" | "policy_fail" | "security";
  title: string;
  detail: string;
  read: boolean;
  created_at: string;
}

export function validateCycloneDx16(sbom: CycloneDxAiSbom): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (sbom.bomFormat !== "CycloneDX") errors.push("bomFormat must be 'CycloneDX'");
  if (sbom.specVersion !== "1.6") errors.push("specVersion must be '1.6'");
  if (!/^urn:uuid:[0-9a-f-]{36}$/i.test(sbom.serialNumber)) errors.push("serialNumber must be urn:uuid:<uuid>");
  if (!Array.isArray(sbom.components) || sbom.components.length === 0) errors.push("components must be non-empty");
  for (let i = 0; i < (sbom.components || []).length; i++) {
    const c = sbom.components[i];
    if (!c.name) errors.push(`components[${i}].name required`);
    if (!c.type) errors.push(`components[${i}].type required`);
    if (!Array.isArray(c.hashes) || c.hashes.length === 0) errors.push(`components[${i}].hashes required`);
  }
  return { valid: errors.length === 0, errors };
}

export function signWebhookPayload(secret: string, bodyJson: string, timestampSec: string): string {
  return `sha256=${crypto
    .createHmac("sha256", secret)
    .update(`${timestampSec}.${bodyJson}`)
    .digest("hex")}`;
}

export function verifyWebhookSignature(
  secret: string,
  bodyJson: string,
  timestampSec: string,
  headerSig: string,
): boolean {
  const expected = signWebhookPayload(secret, bodyJson, timestampSec);
  const a = Buffer.from(headerSig);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function createNotification(
  db: DatabaseSync,
  input: {
    tenant_id: string;
    severity: NotificationRecord["severity"];
    kind: NotificationRecord["kind"];
    title: string;
    detail: string;
  },
): NotificationRecord {
  const id = `NTF-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
  const now = new Date().toISOString();
  const title = scrubSecrets(escapeLogControlChars(input.title));
  const detail = scrubSecrets(escapeLogControlChars(input.detail));
  db.prepare(
    `INSERT INTO notifications (notification_id, tenant_id, severity, kind, title, detail, read, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
  ).run(id, input.tenant_id, input.severity, input.kind, title, detail, now);
  return {
    notification_id: id,
    tenant_id: input.tenant_id,
    severity: input.severity,
    kind: input.kind,
    title,
    detail,
    read: false,
    created_at: now,
  };
}

export function listNotifications(db: DatabaseSync, tenantId: string, limit = 50): NotificationRecord[] {
  const rows = db
    .prepare("SELECT * FROM notifications WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?")
    .all(tenantId, limit) as Array<{
    notification_id: string;
    tenant_id: string;
    severity: NotificationRecord["severity"];
    kind: NotificationRecord["kind"];
    title: string;
    detail: string;
    read: number;
    created_at: string;
  }>;
  return rows.map((r) => ({ ...r, read: Boolean(r.read) }));
}

export function markNotificationRead(db: DatabaseSync, tenantId: string, notificationId: string): boolean {
  const r = db
    .prepare("UPDATE notifications SET read = 1 WHERE tenant_id = ? AND notification_id = ?")
    .run(tenantId, notificationId);
  return Number(r.changes || 0) > 0;
}

export function registerWebhook(
  db: DatabaseSync,
  input: { tenant_id: string; url: string; events: string[]; secret?: string },
): { webhook: WebhookRecord; signing_secret: string } {
  const parsedUrl = new URL(input.url);
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error("Webhook URL must use http or https scheme.");
  }
  if (parsedUrl.username || parsedUrl.password) {
    throw new Error("Webhook URL must not contain embedded userinfo credentials.");
  }
  const host = canonicalizeHostname(parsedUrl.hostname);
  if (isMetadataAddress(host)) {
    throw new Error(`SSRF guard blocked metadata address '${host}' during webhook registration.`);
  }
  const id = `WHK-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
  const secret = input.secret?.trim() || `whsec_${crypto.randomBytes(24).toString("hex")}`;
  const now = new Date().toISOString();
  const events = input.events.length > 0 ? input.events : ["scan.completed", "policy.failed", "drift.detected"];

  db.prepare(
    "INSERT INTO webhooks (webhook_id, tenant_id, url, secret, events_json, enabled, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
  ).run(id, input.tenant_id, parsedUrl.toString(), secret, JSON.stringify(events), now);

  return {
    webhook: {
      webhook_id: id,
      tenant_id: input.tenant_id,
      url: parsedUrl.toString(),
      events,
      enabled: true,
      created_at: now,
    },
    signing_secret: secret,
  };
}

export function listWebhooks(db: DatabaseSync, tenantId: string): WebhookRecord[] {
  const rows = db
    .prepare("SELECT webhook_id, tenant_id, url, events_json, enabled, created_at FROM webhooks WHERE tenant_id = ? ORDER BY created_at DESC")
    .all(tenantId) as Array<{
    webhook_id: string;
    tenant_id: string;
    url: string;
    events_json: string;
    enabled: number;
    created_at: string;
  }>;
  return rows.map((r) => ({
    webhook_id: r.webhook_id,
    tenant_id: r.tenant_id,
    url: r.url,
    events: JSON.parse(r.events_json) as string[],
    enabled: Boolean(r.enabled),
    created_at: r.created_at,
  }));
}

export async function dispatchWebhooks(
  db: DatabaseSync,
  tenantId: string,
  eventType: string,
  payload: Record<string, unknown>,
  allowlistHosts: string[],
  maxRetries = 2,
): Promise<WebhookDeliveryRecord[]> {
  const hooks = db
    .prepare("SELECT * FROM webhooks WHERE tenant_id = ? AND enabled = 1")
    .all(tenantId) as Array<{
    webhook_id: string;
    tenant_id: string;
    url: string;
    secret: string;
    events_json: string;
  }>;

  const deliveries: WebhookDeliveryRecord[] = [];
  const bodyJson = JSON.stringify({ event: eventType, tenant_id: tenantId, timestamp: new Date().toISOString(), data: payload });

  for (const h of hooks) {
    const events = JSON.parse(h.events_json) as string[];
    if (!events.includes("*") && !events.includes(eventType)) continue;

    const tsSec = String(Math.floor(Date.now() / 1000));
    const sig = signWebhookPayload(h.secret, bodyJson, tsSec);
    const deliveryId = `DLV-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
    const createdAt = new Date().toISOString();

    let host = "";
    try {
      host = canonicalizeHostname(new URL(h.url).hostname);
    } catch {
      continue;
    }

    const normAllow = allowlistHosts.map((a) => canonicalizeHostname(a));
    // SSRF guard: block metadata/link-local always and private hosts unless explicitly in allowlist
    if (isMetadataAddress(host) || (isPrivateOrInternalAddress(host) && !normAllow.includes(host))) {
      const rec: WebhookDeliveryRecord = {
        delivery_id: deliveryId,
        webhook_id: h.webhook_id,
        tenant_id: tenantId,
        event_type: eventType,
        signature_hmac: sig,
        status: "skipped_ssrf",
        http_status: null,
        attempts: 0,
        last_error: `Blocked link-local/metadata host '${host}'`,
        created_at: createdAt,
      };
      db.prepare(
        `INSERT INTO webhook_deliveries (delivery_id, webhook_id, tenant_id, event_type, payload_json, signature_hmac, status, http_status, attempts, last_error, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(rec.delivery_id, rec.webhook_id, rec.tenant_id, rec.event_type, bodyJson, rec.signature_hmac, rec.status, rec.http_status, rec.attempts, rec.last_error, rec.created_at);
      deliveries.push(rec);
      continue;
    }

    let status: WebhookDeliveryRecord["status"] = "failed";
    let httpStatus: number | null = null;
    let lastError: string | null = null;
    let attempts = 0;

    for (let attempt = 1; attempt <= maxRetries; attempt++) {
      attempts = attempt;
      try {
        const resp = await fetch(h.url, {
          method: "POST",
          redirect: "error",
          signal: AbortSignal.timeout(4000),
          headers: {
            "Content-Type": "application/json",
            "X-Warden-Event": eventType,
            "X-Warden-Timestamp": tsSec,
            "X-Warden-Signature-256": sig,
          },
          body: bodyJson,
        });
        httpStatus = resp.status;
        // Delivery depends on the HTTP status. Discard the unneeded response body.
        if (resp.body) await resp.body.cancel().catch(() => undefined);
        if (resp.ok) {
          status = "delivered";
          lastError = null;
          break;
        }
        lastError = `HTTP ${resp.status}`;
      } catch (err) {
        lastError = err instanceof Error ? err.message : "Delivery network failure";
      }
    }

    const rec: WebhookDeliveryRecord = {
      delivery_id: deliveryId,
      webhook_id: h.webhook_id,
      tenant_id: tenantId,
      event_type: eventType,
      signature_hmac: sig,
      status,
      http_status: httpStatus,
      attempts,
      last_error: lastError ? scrubSecrets(escapeLogControlChars(lastError)) : null,
      created_at: createdAt,
    };
    db.prepare(
      `INSERT INTO webhook_deliveries (delivery_id, webhook_id, tenant_id, event_type, payload_json, signature_hmac, status, http_status, attempts, last_error, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(rec.delivery_id, rec.webhook_id, rec.tenant_id, rec.event_type, bodyJson, rec.signature_hmac, rec.status, rec.http_status, rec.attempts, rec.last_error, rec.created_at);
    deliveries.push(rec);

    if (status === "failed") {
      createNotification(db, {
        tenant_id: tenantId,
        severity: "warn",
        kind: "webhook_failure",
        title: `Webhook delivery failed (${eventType})`,
        detail: `Target ${h.url} failed after ${attempts} attempt(s): ${rec.last_error || "unknown error"}`,
      });
    }
  }

  return deliveries;
}

export function createSchedule(
  db: DatabaseSync,
  input: {
    tenant_id: string;
    name: string;
    target_ref: string;
    interval_minutes: number;
    baseline_sha256?: string | null;
    baseline_rules_version?: string | null;
  },
): ScheduleRecord {
  const id = `SCH-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
  const now = new Date().toISOString();
  const interval = Math.max(5, Math.min(43_200, Math.round(input.interval_minutes)));
  db.prepare(
    `INSERT INTO schedules (schedule_id, tenant_id, name, target_ref, interval_minutes, last_sha256, last_rules_version, last_run_at, enabled, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 1, ?)`,
  ).run(
    id,
    input.tenant_id,
    escapeLogControlChars(input.name.trim()),
    escapeLogControlChars(input.target_ref.trim()),
    interval,
    input.baseline_sha256 || null,
    input.baseline_rules_version || null,
    now,
  );
  return {
    schedule_id: id,
    tenant_id: input.tenant_id,
    name: escapeLogControlChars(input.name.trim()),
    target_ref: escapeLogControlChars(input.target_ref.trim()),
    interval_minutes: interval,
    last_sha256: input.baseline_sha256 || null,
    last_rules_version: input.baseline_rules_version || null,
    last_run_at: null,
    enabled: true,
    created_at: now,
  };
}

export function listSchedules(db: DatabaseSync, tenantId: string): ScheduleRecord[] {
  const rows = db
    .prepare("SELECT * FROM schedules WHERE tenant_id = ? ORDER BY created_at DESC")
    .all(tenantId) as Array<{
    schedule_id: string;
    tenant_id: string;
    name: string;
    target_ref: string;
    interval_minutes: number;
    last_sha256: string | null;
    last_rules_version: string | null;
    last_run_at: string | null;
    enabled: number;
    created_at: string;
  }>;
  return rows.map((r) => ({ ...r, enabled: Boolean(r.enabled) }));
}

export function evaluateScheduleDrift(
  db: DatabaseSync,
  tenantId: string,
  scheduleId: string,
  observedSha256: string,
  observedRulesVersion: string,
): { drifted: boolean; reasons: string[]; notification?: NotificationRecord } {
  const row = db
    .prepare("SELECT * FROM schedules WHERE tenant_id = ? AND schedule_id = ?")
    .get(tenantId, scheduleId) as
    | {
        schedule_id: string;
        name: string;
        target_ref: string;
        last_sha256: string | null;
        last_rules_version: string | null;
      }
    | undefined;
  if (!row) throw new Error("Schedule not found");

  const reasons: string[] = [];
  if (row.last_sha256 && row.last_sha256 !== observedSha256) {
    reasons.push(`Model hash drifted from ${row.last_sha256.slice(0, 12)} to ${observedSha256.slice(0, 12)}`);
  }
  if (row.last_rules_version && row.last_rules_version !== observedRulesVersion) {
    reasons.push(`Scanner rules version updated from ${row.last_rules_version} to ${observedRulesVersion}`);
  }

  const now = new Date().toISOString();
  db.prepare(
    "UPDATE schedules SET last_sha256 = ?, last_rules_version = ?, last_run_at = ? WHERE tenant_id = ? AND schedule_id = ?",
  ).run(observedSha256, observedRulesVersion, now, tenantId, scheduleId);

  let notification: NotificationRecord | undefined;
  if (reasons.length > 0) {
    notification = createNotification(db, {
      tenant_id: tenantId,
      severity: "warn",
      kind: "drift",
      title: `Model drift detected on '${row.name}'`,
      detail: `${row.target_ref}: ${reasons.join("; ")}`,
    });
  }

  return { drifted: reasons.length > 0, reasons, notification };
}
