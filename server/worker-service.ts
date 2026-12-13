import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import type { AsyncJobQueue, AsyncJobRecord } from "./storage/types.ts";

/**
 * Standalone Enterprise Worker Pool Service (Workstream 3.1, 3.3, 3.4)
 *
 * Runs N independent worker loops against either PostgresJobQueue or
 * SqliteEnterpriseQueue, featuring:
 *  - Per-registry token-bucket rate limiter
 *  - Periodic lease heartbeats & automatic expired-lease reclamation
 *  - Poison-job quarantine (non-retryable schema/validation errors go straight to poisoned/DLQ)
 *  - End-to-end AbortSignal propagation on timeout or operator cancellation
 *  - Graceful drain on shutdown
 */

export class RegistryRateLimiter {
  private readonly tokens = new Map<string, { count: number; resetAt: number }>();
  private readonly maxPerWindow: number;
  private readonly windowMs: number;

  constructor(maxPerWindow = 60, windowMs = 1000) {
    this.maxPerWindow = maxPerWindow;
    this.windowMs = windowMs;
  }

  async acquire(registryKey: string, signal?: AbortSignal): Promise<void> {
    while (true) {
      if (signal?.aborted) throw new Error("Cancelled while waiting on registry rate limiter");
      const now = Date.now();
      let bucket = this.tokens.get(registryKey);
      if (!bucket || now >= bucket.resetAt) {
        bucket = { count: 0, resetAt: now + this.windowMs };
        this.tokens.set(registryKey, bucket);
      }
      if (bucket.count < this.maxPerWindow) {
        bucket.count++;
        return;
      }
      const waitMs = Math.max(5, Math.min(250, bucket.resetAt - now));
      await new Promise((r) => setTimeout(r, waitMs));
    }
  }
}

export class PoisonJobError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PoisonJobError";
  }
}

export type EnterpriseJobHandler = (
  job: AsyncJobRecord,
  ctx: {
    workerId: string;
    signal: AbortSignal;
    saveCheckpoint: (cp: Record<string, unknown>) => Promise<void>;
    rateLimiter: RegistryRateLimiter;
  },
) => Promise<unknown>;

export interface WorkerMetricsSnapshot {
  worker_count: number;
  active_workers: number;
  jobs_completed: number;
  jobs_failed: number;
  jobs_timed_out: number;
  jobs_poisoned: number;
  avg_queue_wait_ms: number;
  avg_run_ms: number;
  throughput_jobs_per_sec: number;
  eta_seconds_for_queued: number | null;
}

export class EnterpriseWorkerService {
  private readonly queue: AsyncJobQueue;
  private readonly workerCount: number;
  private readonly leaseMs: number;
  private readonly pollIntervalMs: number;
  private readonly handlers = new Map<string, EnterpriseJobHandler>();
  private readonly rateLimiter: RegistryRateLimiter;
  private readonly activeControllers = new Map<string, AbortController>();
  private running = false;
  private loops: Promise<void>[] = [];
  private reclaimTimer: NodeJS.Timeout | null = null;
  private startedAtMs = Date.now();
  private completed = 0;
  private failed = 0;
  private timedOut = 0;
  private poisoned = 0;
  private totalQueueWaitMs = 0;
  private totalRunMs = 0;

  constructor(
    queue: AsyncJobQueue,
    opts: {
      workerCount?: number;
      leaseMs?: number;
      pollIntervalMs?: number;
      registryRateLimitPerSec?: number;
    } = {},
  ) {
    this.queue = queue;
    this.workerCount = Math.max(1, opts.workerCount ?? Number(process.env.KLYRO_WORKERS || 4));
    this.leaseMs = Math.max(500, opts.leaseMs ?? 15_000);
    this.pollIntervalMs = Math.max(5, opts.pollIntervalMs ?? 20);
    this.rateLimiter = new RegistryRateLimiter(opts.registryRateLimitPerSec ?? 200, 1000);
  }

  registerHandler(kind: string, handler: EnterpriseJobHandler) {
    this.handlers.set(kind, handler);
  }

  start() {
    if (this.running) return;
    this.running = true;
    this.startedAtMs = Date.now();
    this.reclaimTimer = setInterval(() => {
      void this.queue.reclaimExpiredLeases().catch(() => {});
    }, Math.max(250, Math.floor(this.leaseMs / 3)));
    this.reclaimTimer.unref();

    for (let i = 0; i < this.workerCount; i++) {
      const workerId = `wrk-${i + 1}-${crypto.randomBytes(3).toString("hex")}`;
      this.loops.push(this.runWorkerLoop(workerId));
    }
  }

  private async runWorkerLoop(workerId: string): Promise<void> {
    while (this.running) {
      let job: AsyncJobRecord | null = null;
      try {
        job = await this.queue.claimNext(workerId, { leaseMs: this.leaseMs });
      } catch {
        // Transient DB drop: back off briefly and retry loop cleanly
        await new Promise((r) => setTimeout(r, Math.min(250, this.pollIntervalMs * 4)));
        continue;
      }

      if (!job) {
        await new Promise((r) => setTimeout(r, this.pollIntervalMs));
        continue;
      }

      await this.executeClaimedJob(workerId, job);
    }
  }

  private async executeClaimedJob(workerId: string, job: AsyncJobRecord): Promise<void> {
    const queueWaitMs = Math.max(0, Date.now() - Date.parse(job.created_at));
    this.totalQueueWaitMs += queueWaitMs;
    const t0 = performance.now();

    const handler = this.handlers.get(job.kind);
    if (!handler) {
      this.poisoned++;
      await this.queue.failOrRetry(job.job_id, workerId, `No handler registered for kind '${job.kind}'`, { poison: true });
      return;
    }

    const ctrl = new AbortController();
    this.activeControllers.set(job.job_id, ctrl);
    let didTimeout = false;

    const timeoutTimer = setTimeout(() => {
      didTimeout = true;
      ctrl.abort();
    }, job.timeout_ms);

    const hbTimer = setInterval(() => {
      void this.queue.heartbeat(job.job_id, workerId, this.leaseMs).catch(() => {});
      void this.queue.getJob(job.job_id, job.tenant_id).then((fresh) => {
        if (fresh?.state === "cancelling") ctrl.abort();
      }).catch(() => {});
    }, Math.max(100, Math.floor(this.leaseMs / 3)));

    try {
      const result = await handler(job, {
        workerId,
        signal: ctrl.signal,
        saveCheckpoint: (cp) => this.queue.saveCheckpoint(job.job_id, cp),
        rateLimiter: this.rateLimiter,
      });
      await this.queue.complete(job.job_id, workerId, result);
      this.completed++;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (err instanceof PoisonJobError) {
        this.poisoned++;
        await this.queue.failOrRetry(job.job_id, workerId, msg, { poison: true });
      } else if (didTimeout) {
        this.timedOut++;
        await this.queue.failOrRetry(job.job_id, workerId, `Timed out after ${job.timeout_ms} ms`, { timedOut: true });
      } else {
        this.failed++;
        await this.queue.failOrRetry(job.job_id, workerId, msg);
      }
    } finally {
      clearTimeout(timeoutTimer);
      clearInterval(hbTimer);
      this.activeControllers.delete(job.job_id);
      this.totalRunMs += performance.now() - t0;
    }
  }

  async drain(timeoutMs = 10_000): Promise<{ drained: boolean; remaining: number }> {
    this.running = false;
    if (this.reclaimTimer) {
      clearInterval(this.reclaimTimer);
      this.reclaimTimer = null;
    }
    const deadline = Date.now() + timeoutMs;
    await Promise.race([
      Promise.allSettled(this.loops),
      new Promise<void>((resolve) => setTimeout(resolve, Math.max(10, deadline - Date.now()))),
    ]);
    for (const [, c] of this.activeControllers) c.abort();
    this.loops = [];
    return { drained: this.activeControllers.size === 0, remaining: this.activeControllers.size };
  }

  getMetrics(queuedCount = 0): WorkerMetricsSnapshot {
    const processed = this.completed + this.failed + this.timedOut + this.poisoned;
    const elapsedSec = Math.max(0.001, (Date.now() - this.startedAtMs) / 1000);
    const throughput = Math.round((processed / elapsedSec) * 100) / 100;
    const eta = queuedCount > 0 && throughput > 0 ? Math.round((queuedCount / throughput) * 10) / 10 : null;
    return {
      worker_count: this.workerCount,
      active_workers: this.activeControllers.size,
      jobs_completed: this.completed,
      jobs_failed: this.failed,
      jobs_timed_out: this.timedOut,
      jobs_poisoned: this.poisoned,
      avg_queue_wait_ms: processed > 0 ? Math.round((this.totalQueueWaitMs / processed) * 100) / 100 : 0,
      avg_run_ms: processed > 0 ? Math.round((this.totalRunMs / processed) * 100) / 100 : 0,
      throughput_jobs_per_sec: throughput,
      eta_seconds_for_queued: eta,
    };
  }
}
