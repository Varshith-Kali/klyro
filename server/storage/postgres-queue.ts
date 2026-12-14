import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Pool, type PoolConfig } from "pg";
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

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface PgMigrationResult {
  direction: "up" | "down";
  version: number;
  applied_at: string;
}

export async function runPostgresMigrations(pool: Pool, direction: "up" | "down" = "up"): Promise<PgMigrationResult> {
  const fileName = direction === "up" ? "postgres.sql" : "postgres_down.sql";
  const sqlPath = path.resolve(__dirname, "../../migrations", fileName);
  const sql = fs.readFileSync(sqlPath, "utf8");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(sql);
    if (direction === "up") {
      await client.query(
        `INSERT INTO schema_migrations (version, name) VALUES (4, 'enterprise_pg_queue_osv_v4')
         ON CONFLICT (version) DO NOTHING`,
      );
      await client.query(
        `INSERT INTO schema_migrations (version, name) VALUES (5, 'relational_evidence_store')
         ON CONFLICT (version) DO NOTHING`,
      );
    }
    await client.query("COMMIT");
    return { direction, version: 5, applied_at: new Date().toISOString() };
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
}

interface PgJobRow {
  job_id: string;
  tenant_id: string;
  kind: string;
  state: AsyncJobState;
  lane: JobLane;
  priority: number;
  estimated_bytes: string | number;
  idempotency_key: string | null;
  worker_id: string | null;
  lease_expires_at: string | number | null;
  heartbeat_at: string | number | null;
  payload_json: Record<string, unknown>;
  checkpoint_json: Record<string, unknown> | null;
  result_json: unknown | null;
  error_message: string | null;
  attempts: number;
  max_attempts: number;
  timeout_ms: number;
  next_run_at: string | number;
  created_at: Date | string;
  updated_at: Date | string;
  started_at: Date | string | null;
  completed_at: Date | string | null;
}

function hydratePgJob(row: PgJobRow): AsyncJobRecord {
  const toIso = (v: Date | string | null) => (v instanceof Date ? v.toISOString() : v ? String(v) : null);
  return {
    job_id: row.job_id,
    tenant_id: row.tenant_id,
    kind: row.kind,
    state: row.state,
    lane: row.lane || "normal",
    priority: Number(row.priority || 0),
    estimated_bytes: Number(row.estimated_bytes || 0),
    idempotency_key: row.idempotency_key,
    worker_id: row.worker_id,
    lease_expires_at: row.lease_expires_at !== null ? Number(row.lease_expires_at) : null,
    heartbeat_at: row.heartbeat_at !== null ? Number(row.heartbeat_at) : null,
    payload: row.payload_json || {},
    checkpoint: row.checkpoint_json || null,
    result: row.result_json ?? null,
    error_message: row.error_message,
    attempts: Number(row.attempts || 0),
    max_attempts: Number(row.max_attempts || 3),
    timeout_ms: Number(row.timeout_ms || 60_000),
    next_run_at: Number(row.next_run_at || 0),
    created_at: toIso(row.created_at) || new Date().toISOString(),
    updated_at: toIso(row.updated_at) || new Date().toISOString(),
    started_at: toIso(row.started_at),
    completed_at: toIso(row.completed_at),
  };
}

/**
 * Production PostgreSQL Durable Queue (Workstream 3.2)
 * Uses `SELECT ... FOR UPDATE SKIP LOCKED` inside an ACID transaction for
 * lock-free multi-worker claim, explicit leases & heartbeats, stale lease
 * reclamation, priority lanes, bytes-in-flight admission control, per-tenant
 * concurrency quotas, exponential backoff + jitter retries, DLQ, and poison-job
 * quarantine.
 */
export class PostgresJobQueue implements AsyncJobQueue {
  readonly backend = "postgres" as const;
  readonly pool: Pool;
  private readonly defaultLeaseMs: number;
  private readonly maxBytesInFlight: number;
  private readonly maxConcurrentPerTenant: number;

  constructor(
    poolOrConfig: Pool | PoolConfig | string,
    opts: { leaseMs?: number; maxBytesInFlight?: number; maxConcurrentPerTenant?: number } = {},
  ) {
    if (typeof poolOrConfig === "string") {
      this.pool = new Pool({ connectionString: poolOrConfig, max: 16 });
    } else if (poolOrConfig instanceof Pool) {
      this.pool = poolOrConfig;
    } else {
      this.pool = new Pool({ max: 16, ...poolOrConfig });
    }
    this.defaultLeaseMs = Math.max(500, opts.leaseMs ?? 30_000);
    this.maxBytesInFlight = Math.max(1024, opts.maxBytesInFlight ?? 512 * 1024 * 1024);
    this.maxConcurrentPerTenant = Math.max(1, opts.maxConcurrentPerTenant ?? 4);
  }

  async enqueue(input: EnqueueJobInput): Promise<{ job: AsyncJobRecord; deduplicated: boolean }> {
    const idem = input.idempotency_key?.trim() || null;
    if (idem) {
      const existing = await this.pool.query<PgJobRow>(
        "SELECT * FROM jobs WHERE tenant_id = $1 AND idempotency_key = $2 LIMIT 1",
        [input.tenant_id, idem],
      );
      if (existing.rows.length > 0) {
        return { job: hydratePgJob(existing.rows[0]), deduplicated: true };
      }
    }

    const jobId = `JOB-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
    const lane: JobLane = input.lane ?? ((input.estimated_bytes ?? 0) > 10 * 1024 * 1024 ? "bulk" : "normal");
    const priority = computeLaneRank(lane) + Math.max(-50, Math.min(50, input.priority ?? 0));
    const estBytes = Math.max(0, Math.floor(input.estimated_bytes ?? 0));
    const maxAttempts = Math.max(1, Math.min(10, input.max_attempts ?? 3));
    const timeoutMs = Math.max(100, Math.min(600_000, input.timeout_ms ?? 60_000));

    try {
      const res = await this.pool.query<PgJobRow>(
        `INSERT INTO jobs (
           job_id, tenant_id, kind, state, lane, priority, estimated_bytes,
           idempotency_key, payload_json, attempts, max_attempts, timeout_ms, next_run_at
         )
         VALUES ($1, $2, $3, 'queued', $4, $5, $6, $7, $8::jsonb, 0, $9, $10, $11)
         RETURNING *`,
        [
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
        ],
      );
      return { job: hydratePgJob(res.rows[0]), deduplicated: false };
    } catch (err) {
      // Handle concurrent idempotency race cleanly via unique index violation (23505)
      if (idem && (err as { code?: string }).code === "23505") {
        const existing = await this.pool.query<PgJobRow>(
          "SELECT * FROM jobs WHERE tenant_id = $1 AND idempotency_key = $2 LIMIT 1",
          [input.tenant_id, idem],
        );
        if (existing.rows.length > 0) {
          return { job: hydratePgJob(existing.rows[0]), deduplicated: true };
        }
      }
      throw err;
    }
  }

  async claimNext(
    workerId: string,
    opts: { leaseMs?: number; maxConcurrentPerTenant?: number; maxBytesInFlight?: number } = {},
  ): Promise<AsyncJobRecord | null> {
    const nowMs = Date.now();
    const leaseMs = Math.max(250, opts.leaseMs ?? this.defaultLeaseMs);
    const maxPerTenant = Math.max(1, opts.maxConcurrentPerTenant ?? this.maxConcurrentPerTenant);
    const maxBytes = Math.max(1024, opts.maxBytesInFlight ?? this.maxBytesInFlight);
    const leaseUntil = nowMs + leaseMs;

    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");

      // Bytes-in-flight admission control
      const inflightRes = await client.query<{ bytes_in_flight: string }>(
        "SELECT COALESCE(SUM(estimated_bytes), 0) AS bytes_in_flight FROM jobs WHERE state IN ('running', 'cancelling')",
      );
      const bytesInFlight = Number(inflightRes.rows[0]?.bytes_in_flight || 0);
      const remainingBytes = Math.max(0, maxBytes - bytesInFlight);

      // Select highest priority eligible job whose tenant is below quota using FOR UPDATE SKIP LOCKED
      const picked = await client.query<PgJobRow>(
        `WITH tenant_running AS (
           SELECT tenant_id, COUNT(*)::int AS active_cnt
           FROM jobs
           WHERE state IN ('running', 'cancelling')
           GROUP BY tenant_id
         )
         SELECT j.*
         FROM jobs j
         LEFT JOIN tenant_running tr ON tr.tenant_id = j.tenant_id
         WHERE j.state = 'queued'
           AND j.next_run_at <= $1
           AND COALESCE(tr.active_cnt, 0) < $2
           AND (j.estimated_bytes <= $3 OR $4 = 0)
         ORDER BY j.priority DESC, j.next_run_at ASC, j.created_at ASC
         FOR UPDATE OF j SKIP LOCKED
         LIMIT 1`,
        [nowMs, maxPerTenant, remainingBytes, bytesInFlight],
      );

      if (picked.rows.length === 0) {
        await client.query("COMMIT");
        return null;
      }

      const row = picked.rows[0];
      const updated = await client.query<PgJobRow>(
        `UPDATE jobs
         SET state = 'running',
             attempts = attempts + 1,
             worker_id = $1,
             lease_expires_at = $2,
             heartbeat_at = $3,
             started_at = COALESCE(started_at, NOW()),
             updated_at = NOW()
         WHERE job_id = $4
         RETURNING *`,
        [workerId, leaseUntil, nowMs, row.job_id],
      );
      await client.query("COMMIT");
      return hydratePgJob(updated.rows[0]);
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async heartbeat(jobId: string, workerId: string, leaseMs = this.defaultLeaseMs): Promise<boolean> {
    const nowMs = Date.now();
    const res = await this.pool.query(
      `UPDATE jobs
       SET heartbeat_at = $1, lease_expires_at = $2, updated_at = NOW()
       WHERE job_id = $3 AND worker_id = $4 AND state = 'running'`,
      [nowMs, nowMs + leaseMs, jobId, workerId],
    );
    return (res.rowCount ?? 0) > 0;
  }

  async saveCheckpoint(jobId: string, checkpoint: Record<string, unknown>): Promise<void> {
    await this.pool.query(
      "UPDATE jobs SET checkpoint_json = $1::jsonb, updated_at = NOW() WHERE job_id = $2",
      [JSON.stringify(checkpoint), jobId],
    );
  }

  async complete(jobId: string, workerId: string, result: unknown): Promise<AsyncJobRecord> {
    const res = await this.pool.query<PgJobRow>(
      `UPDATE jobs
       SET state = CASE WHEN state = 'cancelling' THEN 'failed' ELSE 'done' END,
           result_json = $1::jsonb,
           error_message = CASE WHEN state = 'cancelling' THEN 'Job cancelled during execution' ELSE NULL END,
           worker_id = NULL,
           lease_expires_at = NULL,
           completed_at = NOW(),
           updated_at = NOW()
       WHERE job_id = $2 AND (worker_id = $3 OR worker_id IS NULL)
       RETURNING *`,
      [JSON.stringify(result ?? null), jobId, workerId],
    );
    if (res.rows.length === 0) throw new Error(`Job ${jobId} not owned by worker ${workerId}`);
    return hydratePgJob(res.rows[0]);
  }

  async failOrRetry(
    jobId: string,
    workerId: string,
    errorMessage: string,
    opts: { timedOut?: boolean; poison?: boolean } = {},
  ): Promise<AsyncJobRecord> {
    const safeErr = scrubSecrets(escapeLogControlChars(errorMessage));
    const curRes = await this.pool.query<PgJobRow>("SELECT * FROM jobs WHERE job_id = $1", [jobId]);
    if (curRes.rows.length === 0) throw new Error(`Job ${jobId} not found`);
    const cur = hydratePgJob(curRes.rows[0]);

    if (opts.poison) {
      const res = await this.pool.query<PgJobRow>(
        `UPDATE jobs
         SET state = 'poisoned', error_message = $1, worker_id = NULL, lease_expires_at = NULL,
             completed_at = NOW(), updated_at = NOW()
         WHERE job_id = $2 RETURNING *`,
        [safeErr, jobId],
      );
      await this.insertDlq(hydratePgJob(res.rows[0]), `POISON_QUARANTINE: ${safeErr}`);
      return hydratePgJob(res.rows[0]);
    }

    if (opts.timedOut) {
      const res = await this.pool.query<PgJobRow>(
        `UPDATE jobs
         SET state = 'timed_out', error_message = $1, worker_id = NULL, lease_expires_at = NULL,
             completed_at = NOW(), updated_at = NOW()
         WHERE job_id = $2 RETURNING *`,
        [safeErr, jobId],
      );
      await this.insertDlq(hydratePgJob(res.rows[0]), safeErr);
      return hydratePgJob(res.rows[0]);
    }

    if (cur.state !== "cancelling" && cur.attempts < cur.max_attempts) {
      const backoffMs = computeExponentialBackoffWithJitter(cur.attempts);
      const res = await this.pool.query<PgJobRow>(
        `UPDATE jobs
         SET state = 'queued',
             error_message = $1,
             worker_id = NULL,
             lease_expires_at = NULL,
             next_run_at = $2,
             updated_at = NOW()
         WHERE job_id = $3 AND (worker_id = $4 OR worker_id IS NULL)
         RETURNING *`,
        [`Attempt ${cur.attempts}/${cur.max_attempts} failed: ${safeErr}`, Date.now() + backoffMs, jobId, workerId],
      );
      return hydratePgJob(res.rows[0]);
    }

    const res = await this.pool.query<PgJobRow>(
      `UPDATE jobs
       SET state = 'failed', error_message = $1, worker_id = NULL, lease_expires_at = NULL,
           completed_at = NOW(), updated_at = NOW()
       WHERE job_id = $2 RETURNING *`,
      [safeErr, jobId],
    );
    const finalJob = hydratePgJob(res.rows[0]);
    await this.insertDlq(finalJob, safeErr);
    return finalJob;
  }

  private async insertDlq(job: AsyncJobRecord, reason: string) {
    const dlqId = `DLQ-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
    await this.pool.query(
      `INSERT INTO job_dlq (dlq_id, job_id, tenant_id, kind, payload_json, reason, attempts)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7)`,
      [dlqId, job.job_id, job.tenant_id, job.kind, JSON.stringify(job.payload), reason, job.attempts],
    );
  }

  async requestCancel(jobId: string, tenantId: string): Promise<AsyncJobRecord | null> {
    const cur = await this.getJob(jobId, tenantId);
    if (!cur) return null;
    if (cur.state === "done" || cur.state === "failed" || cur.state === "timed_out" || cur.state === "poisoned") {
      return cur;
    }
    const nextState: AsyncJobState = cur.state === "queued" ? "failed" : "cancelling";
    const res = await this.pool.query<PgJobRow>(
      `UPDATE jobs
       SET state = $1,
           error_message = $2,
           completed_at = CASE WHEN $1 = 'failed' THEN NOW() ELSE completed_at END,
           updated_at = NOW()
       WHERE job_id = $3 AND tenant_id = $4
       RETURNING *`,
      [
        nextState,
        nextState === "failed" ? "Cancelled before execution" : "Cancellation requested by operator",
        jobId,
        tenantId,
      ],
    );
    return res.rows[0] ? hydratePgJob(res.rows[0]) : null;
  }

  async reclaimExpiredLeases(nowMs = Date.now()): Promise<number> {
    // Jobs whose worker crashed/vanished past lease_expires_at return to queued if attempts remain, else DLQ
    const expired = await this.pool.query<PgJobRow>(
      `SELECT * FROM jobs WHERE state = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= $1`,
      [nowMs],
    );
    let reclaimed = 0;
    for (const row of expired.rows) {
      const job = hydratePgJob(row);
      if (job.attempts < job.max_attempts) {
        await this.pool.query(
          `UPDATE jobs
           SET state = 'queued', worker_id = NULL, lease_expires_at = NULL,
               next_run_at = $1, error_message = 'Worker lease expired; re-queued for recovery',
               updated_at = NOW()
           WHERE job_id = $2 AND state = 'running'`,
          [nowMs, job.job_id],
        );
      } else {
        const failed = await this.pool.query<PgJobRow>(
          `UPDATE jobs
           SET state = 'failed', worker_id = NULL, lease_expires_at = NULL,
               error_message = 'Worker lease expired after max attempts', completed_at = NOW(), updated_at = NOW()
           WHERE job_id = $1 AND state = 'running' RETURNING *`,
          [job.job_id],
        );
        if (failed.rows[0]) {
          await this.insertDlq(hydratePgJob(failed.rows[0]), "Worker lease expired after max attempts");
        }
      }
      reclaimed++;
    }
    return reclaimed;
  }

  async getJob(jobId: string, tenantId: string): Promise<AsyncJobRecord | null> {
    const res = await this.pool.query<PgJobRow>(
      "SELECT * FROM jobs WHERE job_id = $1 AND tenant_id = $2 LIMIT 1",
      [jobId, tenantId],
    );
    return res.rows[0] ? hydratePgJob(res.rows[0]) : null;
  }

  async listJobs(tenantId: string, limit = 50): Promise<AsyncJobRecord[]> {
    const res = await this.pool.query<PgJobRow>(
      "SELECT * FROM jobs WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2",
      [tenantId, limit],
    );
    return res.rows.map(hydratePgJob);
  }

  async listDlq(tenantId: string, limit = 50): Promise<AsyncDlqRecord[]> {
    const res = await this.pool.query<{
      dlq_id: string;
      job_id: string;
      tenant_id: string;
      kind: string;
      payload_json: Record<string, unknown>;
      reason: string;
      attempts: number;
      failed_at: Date | string;
    }>("SELECT * FROM job_dlq WHERE tenant_id = $1 ORDER BY failed_at DESC LIMIT $2", [tenantId, limit]);
    return res.rows.map((r) => ({
      dlq_id: r.dlq_id,
      job_id: r.job_id,
      tenant_id: r.tenant_id,
      kind: r.kind,
      payload: r.payload_json || {},
      reason: r.reason,
      attempts: Number(r.attempts),
      failed_at: r.failed_at instanceof Date ? r.failed_at.toISOString() : String(r.failed_at),
    }));
  }

  async getAutoscalingSignals(configuredWorkers = 4): Promise<QueueAutoscalingSignals> {
    const counts = await this.pool.query<{ state: string; lane: string; cnt: string; bytes_sum: string }>(
      "SELECT state, lane, COUNT(*)::text AS cnt, COALESCE(SUM(estimated_bytes), 0)::text AS bytes_sum FROM jobs GROUP BY state, lane",
    );
    const dlqRes = await this.pool.query<{ cnt: string }>("SELECT COUNT(*)::text AS cnt FROM job_dlq");
    const oldestRes = await this.pool.query<{ oldest_ms: string | null }>(
      "SELECT EXTRACT(EPOCH FROM (NOW() - MIN(created_at))) * 1000 AS oldest_ms FROM jobs WHERE state = 'queued'",
    );

    const queuedByLane: Record<JobLane, number> = { urgent: 0, normal: 0, bulk: 0 };
    let queuedTotal = 0;
    let runningTotal = 0;
    let poisonedTotal = 0;
    let bytesInFlight = 0;

    for (const r of counts.rows) {
      const c = Number(r.cnt);
      if (r.state === "queued") {
        queuedTotal += c;
        if (r.lane === "urgent" || r.lane === "normal" || r.lane === "bulk") queuedByLane[r.lane] += c;
      } else if (r.state === "running" || r.state === "cancelling") {
        runningTotal += c;
        bytesInFlight += Number(r.bytes_sum);
      } else if (r.state === "poisoned") {
        poisonedTotal += c;
      }
    }

    return {
      backend: "postgres",
      queued_total: queuedTotal,
      queued_by_lane: queuedByLane,
      running_total: runningTotal,
      dlq_total: Number(dlqRes.rows[0]?.cnt || 0),
      poisoned_total: poisonedTotal,
      bytes_in_flight: bytesInFlight,
      max_bytes_in_flight: this.maxBytesInFlight,
      oldest_queued_wait_ms: Math.max(0, Math.round(Number(oldestRes.rows[0]?.oldest_ms || 0))),
      worker_utilization: Math.min(1, Math.round((runningTotal / Math.max(1, configuredWorkers)) * 1000) / 1000),
    };
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
