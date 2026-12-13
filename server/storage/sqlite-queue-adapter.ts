import crypto from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { escapeLogControlChars, scrubSecrets } from "../scanner.ts";
import {
  computeExponentialBackoffWithJitter,
  computeLaneRank,
  type AsyncDlqRecord,
  type AsyncJobQueue,
  type AsyncJobRecord,
  type AsyncJobState,
  type EnqueueJobInput,
  type JobLane,
  type QueueAutoscalingSignals,
} from "./types.ts";

/**
 * SQLite implementation of the unified AsyncJobQueue interface (Workstream 3.2).
 *
 * Uses Node's built-in `node:sqlite` (DatabaseSync) in single-user mode so zero
 * C++ native addon compilation is required on Windows, while pinning Node
 * `>=22.15.0 <25` and exposing identical lease/priority/DLQ/bytes-in-flight
 * semantics to `PostgresJobQueue`.
 */

interface RawSqliteJobRow {
  job_id: string;
  tenant_id: string;
  kind: string;
  state: AsyncJobState;
  lane: JobLane;
  priority: number;
  estimated_bytes: number;
  idempotency_key: string | null;
  worker_id: string | null;
  lease_expires_at: number | null;
  heartbeat_at: number | null;
  payload_json: string;
  checkpoint_json: string | null;
  result_json: string | null;
  error_message: string | null;
  attempts: number;
  max_attempts: number;
  timeout_ms: number;
  next_run_at: number;
  created_at: string;
  updated_at: string;
  started_at: string | null;
  completed_at: string | null;
}

function hydrateRow(r: RawSqliteJobRow): AsyncJobRecord {
  return {
    job_id: r.job_id,
    tenant_id: r.tenant_id,
    kind: r.kind,
    state: r.state,
    lane: r.lane || "normal",
    priority: Number(r.priority || 200),
    estimated_bytes: Number(r.estimated_bytes || 0),
    idempotency_key: r.idempotency_key,
    worker_id: r.worker_id,
    lease_expires_at: r.lease_expires_at ?? null,
    heartbeat_at: r.heartbeat_at ?? null,
    payload: JSON.parse(r.payload_json) as Record<string, unknown>,
    checkpoint: r.checkpoint_json ? (JSON.parse(r.checkpoint_json) as Record<string, unknown>) : null,
    result: r.result_json ? JSON.parse(r.result_json) : null,
    error_message: r.error_message,
    attempts: r.attempts,
    max_attempts: r.max_attempts,
    timeout_ms: r.timeout_ms,
    next_run_at: r.next_run_at,
    created_at: r.created_at,
    updated_at: r.updated_at,
    started_at: r.started_at,
    completed_at: r.completed_at,
  };
}

function ensureEnterpriseQueueColumns(db: DatabaseSync) {
  const cols = new Set(
    (db.prepare("PRAGMA table_info(jobs)").all() as Array<{ name: string }>).map((c) => c.name),
  );
  if (!cols.has("lane")) db.exec("ALTER TABLE jobs ADD COLUMN lane TEXT NOT NULL DEFAULT 'normal'");
  if (!cols.has("priority")) db.exec("ALTER TABLE jobs ADD COLUMN priority INTEGER NOT NULL DEFAULT 200");
  if (!cols.has("estimated_bytes")) db.exec("ALTER TABLE jobs ADD COLUMN estimated_bytes INTEGER NOT NULL DEFAULT 0");
  if (!cols.has("worker_id")) db.exec("ALTER TABLE jobs ADD COLUMN worker_id TEXT");
  if (!cols.has("lease_expires_at")) db.exec("ALTER TABLE jobs ADD COLUMN lease_expires_at INTEGER");
  if (!cols.has("heartbeat_at")) db.exec("ALTER TABLE jobs ADD COLUMN heartbeat_at INTEGER");
}

export class SqliteEnterpriseQueue implements AsyncJobQueue {
  readonly backend = "sqlite" as const;
  private readonly db: DatabaseSync;
  private readonly defaultLeaseMs: number;
  private readonly maxBytesInFlight: number;
  private readonly maxConcurrentPerTenant: number;

  constructor(
    db: DatabaseSync,
    opts: { leaseMs?: number; maxBytesInFlight?: number; maxConcurrentPerTenant?: number } = {},
  ) {
    this.db = db;
    ensureEnterpriseQueueColumns(db);
    this.defaultLeaseMs = Math.max(500, opts.leaseMs ?? 30_000);
    this.maxBytesInFlight = Math.max(1024, opts.maxBytesInFlight ?? 512 * 1024 * 1024);
    this.maxConcurrentPerTenant = Math.max(1, opts.maxConcurrentPerTenant ?? 4);
  }

  async enqueue(input: EnqueueJobInput): Promise<{ job: AsyncJobRecord; deduplicated: boolean }> {
    const idem = input.idempotency_key?.trim() || null;
    if (idem) {
      const existing = this.db
        .prepare("SELECT * FROM jobs WHERE tenant_id = ? AND idempotency_key = ?")
        .get(input.tenant_id, idem) as RawSqliteJobRow | undefined;
      if (existing) return { job: hydrateRow(existing), deduplicated: true };
    }

    const now = new Date().toISOString();
    const jobId = `JOB-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
    const lane: JobLane = input.lane ?? ((input.estimated_bytes ?? 0) > 10 * 1024 * 1024 ? "bulk" : "normal");
    const priority = computeLaneRank(lane) + Math.max(-50, Math.min(50, input.priority ?? 0));
    const estBytes = Math.max(0, Math.floor(input.estimated_bytes ?? 0));
    const maxAttempts = Math.max(1, Math.min(10, input.max_attempts ?? 3));
    const timeoutMs = Math.max(100, Math.min(600_000, input.timeout_ms ?? 60_000));

    this.db
      .prepare(
        `INSERT INTO jobs (
           job_id, tenant_id, kind, state, lane, priority, estimated_bytes, idempotency_key,
           payload_json, attempts, max_attempts, timeout_ms, next_run_at, created_at, updated_at
         ) VALUES (?, ?, ?, 'queued', ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`,
      )
      .run(
        jobId,
        input.tenant_id,
        input.kind,
        lane,
        priority,
        estBytes,
        idem,
        JSON.stringify(input.payload),
        maxAttempts,
        timeoutMs,
        Date.now(),
        now,
        now,
      );

    return { job: (await this.getJob(jobId, input.tenant_id))!, deduplicated: false };
  }

  async claimNext(
    workerId: string,
    opts: { leaseMs?: number; maxConcurrentPerTenant?: number; maxBytesInFlight?: number } = {},
  ): Promise<AsyncJobRecord | null> {
    const nowMs = Date.now();
    const leaseMs = Math.max(250, opts.leaseMs ?? this.defaultLeaseMs);
    const maxPerTenant = Math.max(1, opts.maxConcurrentPerTenant ?? this.maxConcurrentPerTenant);
    const maxBytes = Math.max(1024, opts.maxBytesInFlight ?? this.maxBytesInFlight);

    this.db.exec("BEGIN IMMEDIATE");
    try {
      const runningRows = this.db
        .prepare("SELECT tenant_id, COUNT(*) AS cnt, COALESCE(SUM(estimated_bytes), 0) AS bytes_sum FROM jobs WHERE state IN ('running', 'cancelling') GROUP BY tenant_id")
        .all() as Array<{ tenant_id: string; cnt: number; bytes_sum: number }>;

      const runningByTenant = new Map(runningRows.map((r) => [r.tenant_id, r.cnt]));
      const bytesInFlight = runningRows.reduce((s, r) => s + Number(r.bytes_sum || 0), 0);
      const remainingBytes = Math.max(0, maxBytes - bytesInFlight);

      const candidates = this.db
        .prepare(
          `SELECT * FROM jobs WHERE state = 'queued' AND next_run_at <= ?
           ORDER BY priority DESC, next_run_at ASC, created_at ASC LIMIT 50`,
        )
        .all(nowMs) as unknown as RawSqliteJobRow[];

      const picked = candidates.find(
        (c) =>
          (runningByTenant.get(c.tenant_id) ?? 0) < maxPerTenant &&
          (c.estimated_bytes <= remainingBytes || bytesInFlight === 0),
      );

      if (!picked) {
        this.db.exec("COMMIT");
        return null;
      }

      const nowIso = new Date().toISOString();
      this.db
        .prepare(
          `UPDATE jobs
           SET state = 'running', attempts = attempts + 1, worker_id = ?, lease_expires_at = ?,
               heartbeat_at = ?, started_at = COALESCE(started_at, ?), updated_at = ?
           WHERE job_id = ?`,
        )
        .run(workerId, nowMs + leaseMs, nowMs, nowIso, nowIso, picked.job_id);
      const updated = this.db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(picked.job_id) as unknown as RawSqliteJobRow;
      this.db.exec("COMMIT");
      return hydrateRow(updated);
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  async heartbeat(jobId: string, workerId: string, leaseMs = this.defaultLeaseMs): Promise<boolean> {
    const nowMs = Date.now();
    const res = this.db
      .prepare("UPDATE jobs SET heartbeat_at = ?, lease_expires_at = ?, updated_at = ? WHERE job_id = ? AND worker_id = ? AND state = 'running'")
      .run(nowMs, nowMs + leaseMs, new Date().toISOString(), jobId, workerId);
    return Number(res.changes || 0) > 0;
  }

  async saveCheckpoint(jobId: string, checkpoint: Record<string, unknown>): Promise<void> {
    this.db
      .prepare("UPDATE jobs SET checkpoint_json = ?, updated_at = ? WHERE job_id = ?")
      .run(JSON.stringify(checkpoint), new Date().toISOString(), jobId);
  }

  async complete(jobId: string, workerId: string, result: unknown): Promise<AsyncJobRecord> {
    const cur = this.db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(jobId) as RawSqliteJobRow | undefined;
    if (!cur) throw new Error(`Job ${jobId} not found`);
    if (cur.worker_id && cur.worker_id !== workerId) throw new Error(`Job ${jobId} not owned by worker ${workerId}`);
    const nowIso = new Date().toISOString();
    const nextState: AsyncJobState = cur.state === "cancelling" ? "failed" : "done";
    this.db
      .prepare(
        `UPDATE jobs SET state = ?, result_json = ?, error_message = ?, worker_id = NULL, lease_expires_at = NULL,
         completed_at = ?, updated_at = ? WHERE job_id = ?`,
      )
      .run(
        nextState,
        JSON.stringify(result ?? null),
        nextState === "failed" ? "Job cancelled during execution" : null,
        nowIso,
        nowIso,
        jobId,
      );
    return hydrateRow(this.db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(jobId) as unknown as RawSqliteJobRow);
  }

  async failOrRetry(
    jobId: string,
    workerId: string,
    errorMessage: string,
    opts: { timedOut?: boolean; poison?: boolean } = {},
  ): Promise<AsyncJobRecord> {
    const safeErr = scrubSecrets(escapeLogControlChars(errorMessage));
    const cur = this.db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(jobId) as RawSqliteJobRow | undefined;
    if (!cur) throw new Error(`Job ${jobId} not found`);
    const nowIso = new Date().toISOString();

    if (opts.poison) {
      this.db
        .prepare("UPDATE jobs SET state = 'poisoned', error_message = ?, worker_id = NULL, lease_expires_at = NULL, completed_at = ?, updated_at = ? WHERE job_id = ?")
        .run(safeErr, nowIso, nowIso, jobId);
      const updated = hydrateRow(this.db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(jobId) as unknown as RawSqliteJobRow);
      this.insertDlq(updated, `POISON_QUARANTINE: ${safeErr}`);
      return updated;
    }

    if (opts.timedOut) {
      this.db
        .prepare("UPDATE jobs SET state = 'timed_out', error_message = ?, worker_id = NULL, lease_expires_at = NULL, completed_at = ?, updated_at = ? WHERE job_id = ?")
        .run(safeErr, nowIso, nowIso, jobId);
      const updated = hydrateRow(this.db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(jobId) as unknown as RawSqliteJobRow);
      this.insertDlq(updated, safeErr);
      return updated;
    }

    if (cur.state !== "cancelling" && cur.attempts < cur.max_attempts) {
      const backoff = computeExponentialBackoffWithJitter(cur.attempts);
      this.db
        .prepare(
          `UPDATE jobs SET state = 'queued', error_message = ?, worker_id = NULL, lease_expires_at = NULL,
           next_run_at = ?, updated_at = ? WHERE job_id = ? AND (worker_id = ? OR worker_id IS NULL)`,
        )
        .run(`Attempt ${cur.attempts}/${cur.max_attempts} failed: ${safeErr}`, Date.now() + backoff, nowIso, jobId, workerId);
      return hydrateRow(this.db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(jobId) as unknown as RawSqliteJobRow);
    }

    this.db
      .prepare("UPDATE jobs SET state = 'failed', error_message = ?, worker_id = NULL, lease_expires_at = NULL, completed_at = ?, updated_at = ? WHERE job_id = ?")
      .run(safeErr, nowIso, nowIso, jobId);
    const updated = hydrateRow(this.db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(jobId) as unknown as RawSqliteJobRow);
    this.insertDlq(updated, safeErr);
    return updated;
  }

  private insertDlq(job: AsyncJobRecord, reason: string) {
    const dlqId = `DLQ-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO job_dlq (dlq_id, job_id, tenant_id, kind, payload_json, reason, attempts, failed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(dlqId, job.job_id, job.tenant_id, job.kind, JSON.stringify(job.payload), reason, job.attempts, new Date().toISOString());
  }

  async requestCancel(jobId: string, tenantId: string): Promise<AsyncJobRecord | null> {
    const cur = await this.getJob(jobId, tenantId);
    if (!cur) return null;
    if (["done", "failed", "timed_out", "poisoned"].includes(cur.state)) return cur;
    const nowIso = new Date().toISOString();
    const nextState: AsyncJobState = cur.state === "queued" ? "failed" : "cancelling";
    this.db
      .prepare("UPDATE jobs SET state = ?, error_message = ?, completed_at = ?, updated_at = ? WHERE job_id = ? AND tenant_id = ?")
      .run(
        nextState,
        nextState === "failed" ? "Cancelled before execution" : "Cancellation requested by operator",
        nextState === "failed" ? nowIso : cur.completed_at,
        nowIso,
        jobId,
        tenantId,
      );
    return this.getJob(jobId, tenantId);
  }

  async reclaimExpiredLeases(nowMs = Date.now()): Promise<number> {
    const expired = this.db
      .prepare("SELECT * FROM jobs WHERE state = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?")
      .all(nowMs) as unknown as RawSqliteJobRow[];
    const nowIso = new Date().toISOString();
    for (const row of expired) {
      if (row.attempts < row.max_attempts) {
        this.db
          .prepare("UPDATE jobs SET state = 'queued', worker_id = NULL, lease_expires_at = NULL, next_run_at = ?, error_message = 'Worker lease expired; re-queued', updated_at = ? WHERE job_id = ?")
          .run(nowMs, nowIso, row.job_id);
      } else {
        this.db
          .prepare("UPDATE jobs SET state = 'failed', worker_id = NULL, lease_expires_at = NULL, error_message = 'Worker lease expired after max attempts', completed_at = ?, updated_at = ? WHERE job_id = ?")
          .run(nowIso, nowIso, row.job_id);
        this.insertDlq(hydrateRow(row), "Worker lease expired after max attempts");
      }
    }
    return expired.length;
  }

  async getJob(jobId: string, tenantId: string): Promise<AsyncJobRecord | null> {
    const row = this.db
      .prepare("SELECT * FROM jobs WHERE job_id = ? AND tenant_id = ?")
      .get(jobId, tenantId) as RawSqliteJobRow | undefined;
    return row ? hydrateRow(row) : null;
  }

  async listJobs(tenantId: string, limit = 50): Promise<AsyncJobRecord[]> {
    const rows = this.db
      .prepare("SELECT * FROM jobs WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?")
      .all(tenantId, limit) as unknown as RawSqliteJobRow[];
    return rows.map(hydrateRow);
  }

  async listDlq(tenantId: string, limit = 50): Promise<AsyncDlqRecord[]> {
    const rows = this.db
      .prepare("SELECT * FROM job_dlq WHERE tenant_id = ? ORDER BY failed_at DESC LIMIT ?")
      .all(tenantId, limit) as Array<{
      dlq_id: string;
      job_id: string;
      tenant_id: string;
      kind: string;
      payload_json: string;
      reason: string;
      attempts: number;
      failed_at: string;
    }>;
    return rows.map((r) => ({
      dlq_id: r.dlq_id,
      job_id: r.job_id,
      tenant_id: r.tenant_id,
      kind: r.kind,
      payload: JSON.parse(r.payload_json) as Record<string, unknown>,
      reason: r.reason,
      attempts: r.attempts,
      failed_at: r.failed_at,
    }));
  }

  async getAutoscalingSignals(configuredWorkers = 4): Promise<QueueAutoscalingSignals> {
    const rows = this.db
      .prepare("SELECT state, lane, COUNT(*) AS cnt, COALESCE(SUM(estimated_bytes), 0) AS bytes_sum FROM jobs GROUP BY state, lane")
      .all() as Array<{ state: string; lane: string; cnt: number; bytes_sum: number }>;
    const dlqRow = this.db.prepare("SELECT COUNT(*) AS cnt FROM job_dlq").get() as { cnt: number };
    const oldest = this.db.prepare("SELECT MIN(created_at) AS oldest FROM jobs WHERE state = 'queued'").get() as {
      oldest: string | null;
    };

    const queuedByLane: Record<JobLane, number> = { urgent: 0, normal: 0, bulk: 0 };
    let queuedTotal = 0;
    let runningTotal = 0;
    let poisonedTotal = 0;
    let bytesInFlight = 0;
    for (const r of rows) {
      if (r.state === "queued") {
        queuedTotal += r.cnt;
        if (r.lane === "urgent" || r.lane === "normal" || r.lane === "bulk") queuedByLane[r.lane] += r.cnt;
      } else if (r.state === "running" || r.state === "cancelling") {
        runningTotal += r.cnt;
        bytesInFlight += Number(r.bytes_sum || 0);
      } else if (r.state === "poisoned") {
        poisonedTotal += r.cnt;
      }
    }

    const oldestWaitMs = oldest.oldest ? Math.max(0, Date.now() - Date.parse(oldest.oldest)) : 0;
    return {
      backend: "sqlite",
      queued_total: queuedTotal,
      queued_by_lane: queuedByLane,
      running_total: runningTotal,
      dlq_total: dlqRow.cnt,
      poisoned_total: poisonedTotal,
      bytes_in_flight: bytesInFlight,
      max_bytes_in_flight: this.maxBytesInFlight,
      oldest_queued_wait_ms: oldestWaitMs,
      worker_utilization: Math.min(1, Math.round((runningTotal / Math.max(1, configuredWorkers)) * 1000) / 1000),
    };
  }

  async close(): Promise<void> {
    // Caller owns DatabaseSync lifecycle
  }
}
