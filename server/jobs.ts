import crypto from "node:crypto";
import {setTimeout as delay} from "node:timers/promises";
import type { DatabaseSync } from "node:sqlite";
import { escapeLogControlChars, scrubSecrets } from "./scanner.ts";

export type JobState = "queued" | "running" | "cancelling" | "done" | "failed" | "timed_out";

export const TERMINAL_JOB_STATES: ReadonlySet<JobState> = new Set(["done", "failed", "timed_out"]);
const shutdownInterruption = new Error("Job interrupted by service shutdown");

const ALLOWED_TRANSITIONS: Record<JobState, ReadonlySet<JobState>> = {
  queued: new Set(["running", "cancelling", "failed"]),
  running: new Set(["done", "failed", "timed_out", "cancelling", "queued"]), // queued allowed only for retry backoff
  cancelling: new Set(["failed", "timed_out", "done"]),
  done: new Set([]),
  failed: new Set([]),
  timed_out: new Set([]),
};

export function canTransitionJobState(from: JobState, to: JobState): boolean {
  return ALLOWED_TRANSITIONS[from]?.has(to) ?? false;
}

export function computeBackoffMs(attempt: number, baseMs = 500, maxMs = 30_000, jitterRatio = 0.25): number {
  const exp = Math.min(maxMs, baseMs * Math.pow(2, Math.max(0, attempt - 1)));
  const jitter = exp * jitterRatio * (Math.random() * 2 - 1);
  return Math.max(50, Math.round(exp + jitter));
}

export interface JobRecord {
  job_id: string;
  tenant_id: string;
  kind: string;
  state: JobState;
  idempotency_key: string | null;
  payload: Record<string, unknown>;
  checkpoint: Record<string, unknown> | null;
  result: unknown | null;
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

export interface DlqRecord {
  dlq_id: string;
  job_id: string;
  tenant_id: string;
  kind: string;
  payload: Record<string, unknown>;
  reason: string;
  attempts: number;
  failed_at: string;
}

interface RawJobRow {
  job_id: string;
  tenant_id: string;
  kind: string;
  state: JobState;
  idempotency_key: string | null;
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

function hydrateJob(row: RawJobRow): JobRecord {
  return {
    job_id: row.job_id,
    tenant_id: row.tenant_id,
    kind: row.kind,
    state: row.state,
    idempotency_key: row.idempotency_key,
    payload: JSON.parse(row.payload_json) as Record<string, unknown>,
    checkpoint: row.checkpoint_json ? (JSON.parse(row.checkpoint_json) as Record<string, unknown>) : null,
    result: row.result_json ? JSON.parse(row.result_json) : null,
    error_message: row.error_message,
    attempts: row.attempts,
    max_attempts: row.max_attempts,
    timeout_ms: row.timeout_ms,
    next_run_at: row.next_run_at,
    created_at: row.created_at,
    updated_at: row.updated_at,
    started_at: row.started_at,
    completed_at: row.completed_at,
  };
}

export type JobHandler = (
  job: JobRecord,
  ctx: {
    saveCheckpoint: (cp: Record<string, unknown>) => void;
    isCancelling: () => boolean;
    signal: AbortSignal;
  },
) => Promise<unknown>;

export class DurableJobQueue {
  private readonly db: DatabaseSync;
  private readonly maxConcurrentPerTenant: number;
  private readonly maxGlobalConcurrency: number;
  private readonly handlers = new Map<string, JobHandler>();
  private readonly activeControllers = new Map<string, AbortController>();
  private lastServedTenantIndex = 0;
  private shuttingDown = false;

  constructor(
    db: DatabaseSync,
    opts: { maxConcurrentPerTenant?: number; maxGlobalConcurrency?: number } = {},
  ) {
    this.db = db;
    this.maxConcurrentPerTenant = Math.max(1, opts.maxConcurrentPerTenant ?? 2);
    this.maxGlobalConcurrency = Math.max(1, opts.maxGlobalConcurrency ?? 6);
  }

  registerHandler(kind: string, handler: JobHandler) {
    this.handlers.set(kind, handler);
  }

  enqueue(input: {
    tenant_id: string;
    kind: string;
    payload: Record<string, unknown>;
    idempotency_key?: string | null;
    max_attempts?: number;
    timeout_ms?: number;
  }): { job: JobRecord; deduplicated: boolean } {
    const idem = input.idempotency_key?.trim() || null;
    if (idem) {
      const existing = this.db
        .prepare("SELECT * FROM jobs WHERE tenant_id = ? AND idempotency_key = ?")
        .get(input.tenant_id, idem) as RawJobRow | undefined;
      if (existing) {
        return { job: hydrateJob(existing), deduplicated: true };
      }
    }

    const now = new Date().toISOString();
    const jobId = `JOB-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
    const maxAttempts = Math.max(1, Math.min(10, input.max_attempts ?? 3));
    const timeoutMs = Math.max(100, Math.min(input.kind==="hub_assessment"?3600_000:600_000, input.timeout_ms ?? 60_000));

    this.db
      .prepare(
        `INSERT INTO jobs (job_id, tenant_id, kind, state, idempotency_key, payload_json, attempts, max_attempts, timeout_ms, next_run_at, created_at, updated_at)
         VALUES (?, ?, ?, 'queued', ?, ?, 0, ?, ?, ?, ?, ?)`,
      )
      .run(
        jobId,
        input.tenant_id,
        input.kind,
        idem,
        JSON.stringify(input.payload),
        maxAttempts,
        timeoutMs,
        Date.now(),
        now,
        now,
      );

    return { job: this.getJob(jobId, input.tenant_id)!, deduplicated: false };
  }

  getJob(jobId: string, tenantId: string): JobRecord | null {
    const row = this.db
      .prepare("SELECT * FROM jobs WHERE job_id = ? AND tenant_id = ?")
      .get(jobId, tenantId) as RawJobRow | undefined;
    return row ? hydrateJob(row) : null;
  }

  listJobs(tenantId: string, limit = 50): JobRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM jobs WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?")
      .all(tenantId, limit) as unknown as RawJobRow[];
    return rows.map(hydrateJob);
  }

  listDlq(tenantId: string, limit = 50): DlqRecord[] {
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

  transitionState(
    jobId: string,
    nextState: JobState,
    patch: {
      error_message?: string | null;
      result?: unknown;
      next_run_at?: number;
      increment_attempts?: boolean;
      refund_attempt?: boolean;
    } = {},
  ): JobRecord {
    const row = this.db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(jobId) as RawJobRow | undefined;
    if (!row) throw new Error(`Job ${jobId} not found`);
    if (!canTransitionJobState(row.state, nextState)) {
      throw new Error(`Invalid job state transition: ${row.state} -> ${nextState}`);
    }
    const now = new Date().toISOString();
    const attempts = Math.max(0, row.attempts + Number(Boolean(patch.increment_attempts)) - Number(Boolean(patch.refund_attempt)));
    const startedAt = nextState === "running" ? row.started_at || now : row.started_at;
    const completedAt = TERMINAL_JOB_STATES.has(nextState) ? now : row.completed_at;
    const resultJson = patch.result !== undefined ? JSON.stringify(patch.result) : row.result_json;
    const errMsg =
      patch.error_message !== undefined
        ? patch.error_message
          ? scrubSecrets(escapeLogControlChars(patch.error_message))
          : null
        : row.error_message;
    const nextRunAt = patch.next_run_at ?? row.next_run_at;

    this.db
      .prepare(
        `UPDATE jobs SET state = ?, attempts = ?, error_message = ?, result_json = ?, next_run_at = ?, updated_at = ?, started_at = ?, completed_at = ?
         WHERE job_id = ?`,
      )
      .run(nextState, attempts, errMsg, resultJson, nextRunAt, now, startedAt, completedAt, jobId);

    return hydrateJob(this.db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(jobId) as unknown as RawJobRow);
  }

  saveCheckpoint(jobId: string, checkpoint: Record<string, unknown>) {
    this.db
      .prepare("UPDATE jobs SET checkpoint_json = ?, updated_at = ? WHERE job_id = ?")
      .run(JSON.stringify(checkpoint), new Date().toISOString(), jobId);
  }

  requestCancel(jobId: string, tenantId: string): JobRecord | null {
    const job = this.getJob(jobId, tenantId);
    if (!job) return null;
    if (TERMINAL_JOB_STATES.has(job.state) || job.state === "cancelling") return job;
    const updated = this.transitionState(jobId, "cancelling", { error_message: "Cancellation requested by operator" });
    const controller = this.activeControllers.get(jobId);
    if (controller) {
      controller.abort();
    } else if (job.state === "queued") {
      // Immediately finalize queued job into failed/cancelled
      return this.transitionState(jobId, "failed", { error_message: "Cancelled before execution" });
    }
    return updated;
  }

  /**
   * Fair round-robin dequeue across tenants respecting per-tenant and global concurrency limits.
   */
  dequeueNext(nowMs = Date.now(),kind?:string): JobRecord | null {
    if (this.shuttingDown) return null;
    const runningCounts = this.db
      .prepare("SELECT tenant_id, COUNT(*) AS cnt FROM jobs WHERE state IN ('running', 'cancelling') GROUP BY tenant_id")
      .all() as Array<{ tenant_id: string; cnt: number }>;

    const totalRunning = runningCounts.reduce((acc, r) => acc + r.cnt, 0);
    if (totalRunning >= this.maxGlobalConcurrency) return null;

    const runningByTenant = new Map(runningCounts.map((r) => [r.tenant_id, r.cnt]));
    const readyTenants = (
      this.db
        .prepare("SELECT DISTINCT tenant_id FROM jobs WHERE state = 'queued' AND next_run_at <= ? AND (? IS NULL OR kind = ?) ORDER BY tenant_id ASC")
        .all(nowMs,kind??null,kind??null) as Array<{ tenant_id: string }>
    )
      .map((r) => r.tenant_id)
      .filter((t) => (runningByTenant.get(t) ?? 0) < this.maxConcurrentPerTenant);

    if (readyTenants.length === 0) return null;

    const pickedTenant = readyTenants[this.lastServedTenantIndex % readyTenants.length];
    this.lastServedTenantIndex = (this.lastServedTenantIndex + 1) % readyTenants.length;

    const row = this.db
      .prepare(
        "SELECT * FROM jobs WHERE tenant_id = ? AND state = 'queued' AND next_run_at <= ? AND (? IS NULL OR kind = ?) ORDER BY next_run_at ASC, created_at ASC LIMIT 1",
      )
      .get(pickedTenant, nowMs,kind??null,kind??null) as RawJobRow | undefined;
    if (!row) return null;

    return this.transitionState(row.job_id, "running", { increment_attempts: true });
  }

  private moveToDlq(job: JobRecord, reason: string) {
    const dlqId = `DLQ-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO job_dlq (dlq_id, job_id, tenant_id, kind, payload_json, reason, attempts, failed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        dlqId,
        job.job_id,
        job.tenant_id,
        job.kind,
        JSON.stringify(job.payload),
        scrubSecrets(escapeLogControlChars(reason)),
        job.attempts,
        new Date().toISOString(),
      );
  }

  async processNext(nowMs = Date.now(),kind?:string): Promise<JobRecord | null> {
    const job = this.dequeueNext(nowMs,kind);
    if (!job) return null;

    const handler = this.handlers.get(job.kind);
    if (!handler) {
      const failed = this.transitionState(job.job_id, "failed", {
        error_message: `No handler registered for job kind '${job.kind}'`,
      });
      this.moveToDlq(failed, `No handler registered for kind '${job.kind}'`);
      return failed;
    }

    const controller = new AbortController();
    this.activeControllers.set(job.job_id, controller);
    let timedOut = false;
    const timer = setTimeout(() => {
      if (controller.signal.aborted) return;
      timedOut = true;
      controller.abort();
    }, job.timeout_ms);

    try {
      const result = await handler(job, {
        saveCheckpoint: (cp) => this.saveCheckpoint(job.job_id, cp),
        isCancelling: () => {
          const cur = this.getJob(job.job_id, job.tenant_id);
          return cur?.state === "cancelling" || controller.signal.aborted;
        },
        signal: controller.signal,
      });

      controller.signal.throwIfAborted();
      const current = this.getJob(job.job_id, job.tenant_id);
      if (current?.state === "cancelling") {
        return this.transitionState(job.job_id, "failed", { error_message: "Job cancelled during execution" });
      }
      return this.transitionState(job.job_id, "done", { result, error_message: null });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (controller.signal.reason === shutdownInterruption) {
        const current = this.getJob(job.job_id, job.tenant_id);
        if (current?.state === "cancelling") return this.transitionState(job.job_id, "failed", { error_message: "Cancelled" });
        return this.transitionState(job.job_id, "queued", {
          error_message: shutdownInterruption.message,
          next_run_at: Date.now(),
          refund_attempt: true,
        });
      }
      if (timedOut) {
        const timed = this.transitionState(job.job_id, "timed_out", {
          error_message: `Job exceeded timeout (${job.timeout_ms} ms)`,
        });
        this.moveToDlq(timed, `Timed out after ${job.timeout_ms} ms`);
        return timed;
      }
      const cur = this.getJob(job.job_id, job.tenant_id);
      if (cur?.state === "cancelling") {
        return this.transitionState(job.job_id, "failed", { error_message: "Cancelled" });
      }
      if (job.attempts < job.max_attempts) {
        const backoff = computeBackoffMs(job.attempts);
        return this.transitionState(job.job_id, "queued", {
          error_message: `Attempt ${job.attempts}/${job.max_attempts} failed: ${msg}`,
          next_run_at: Date.now() + backoff,
        });
      }
      const failed = this.transitionState(job.job_id, "failed", { error_message: msg });
      this.moveToDlq(failed, msg);
      return failed;
    } finally {
      clearTimeout(timer);
      this.activeControllers.delete(job.job_id);
    }
  }

  /** Recover running work and finalize pending cancellations after a restart. */
  recoverStalledJobs(): number {
    const now = new Date().toISOString();
    const res = this.db
      .prepare(
        `UPDATE jobs SET
          next_run_at = CASE WHEN state = 'running' THEN ? ELSE next_run_at END,
          completed_at = CASE WHEN state = 'cancelling' THEN ? ELSE completed_at END,
          error_message = CASE WHEN state = 'cancelling' THEN 'Cancelled before service restart' ELSE error_message END,
          state = CASE WHEN state = 'running' THEN 'queued' ELSE 'failed' END,
          updated_at = ? WHERE state IN ('running', 'cancelling')`,
      )
      .run(Date.now(), now, now);
    return Number(res.changes || 0);
  }

  async shutdown(drainTimeoutMs = 5000): Promise<{ drained: boolean; active_remaining: number }> {
    this.shuttingDown = true;
    const deadline = Date.now() + drainTimeoutMs;
    while (this.activeControllers.size > 0 && Date.now() < deadline) {
      await delay(25);
    }
    for (const [, ctrl] of this.activeControllers) {
      ctrl.abort(shutdownInterruption);
    }
    // Handlers may still be flushing checkpoints or closing transport streams.
    // The application owns the database and closes it only after this settles.
    while (this.activeControllers.size > 0) await delay(25);
    return { drained: true, active_remaining: 0 };
  }

  getQueueDepth(tenantId?: string): Record<JobState, number> & { dlq: number } {
    const counts: Record<JobState, number> & { dlq: number } = {
      queued: 0,
      running: 0,
      cancelling: 0,
      done: 0,
      failed: 0,
      timed_out: 0,
      dlq: 0,
    };
    const rows = (
      tenantId
        ? this.db.prepare("SELECT state, COUNT(*) AS cnt FROM jobs WHERE tenant_id = ? GROUP BY state").all(tenantId)
        : this.db.prepare("SELECT state, COUNT(*) AS cnt FROM jobs GROUP BY state").all()
    ) as Array<{ state: JobState; cnt: number }>;
    for (const r of rows) {
      if (r.state in counts) counts[r.state] = r.cnt;
    }
    const dlqRow = (
      tenantId
        ? this.db.prepare("SELECT COUNT(*) AS cnt FROM job_dlq WHERE tenant_id = ?").get(tenantId)
        : this.db.prepare("SELECT COUNT(*) AS cnt FROM job_dlq").get()
    ) as { cnt: number };
    counts.dlq = dlqRow.cnt;
    return counts;
  }
}
