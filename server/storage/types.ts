export type QueueBackendKind = "sqlite" | "postgres";

export type JobLane = "urgent" | "normal" | "bulk";

export type AsyncJobState = "queued" | "running" | "cancelling" | "done" | "failed" | "timed_out" | "poisoned";

export interface EnqueueJobInput {
  tenant_id: string;
  kind: string;
  payload: Record<string, unknown>;
  idempotency_key?: string | null;
  lane?: JobLane;
  priority?: number; // higher runs earlier within lane
  estimated_bytes?: number;
  max_attempts?: number;
  timeout_ms?: number;
}

export interface AsyncJobRecord {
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

export interface AsyncDlqRecord {
  dlq_id: string;
  job_id: string;
  tenant_id: string;
  kind: string;
  payload: Record<string, unknown>;
  reason: string;
  attempts: number;
  failed_at: string;
}

export interface QueueAutoscalingSignals {
  backend: QueueBackendKind;
  queued_total: number;
  queued_by_lane: Record<JobLane, number>;
  running_total: number;
  dlq_total: number;
  poisoned_total: number;
  bytes_in_flight: number;
  max_bytes_in_flight: number;
  oldest_queued_wait_ms: number;
  worker_utilization: number;
}

export interface AsyncJobQueue {
  readonly backend: QueueBackendKind;
  enqueue(input: EnqueueJobInput): Promise<{ job: AsyncJobRecord; deduplicated: boolean }>;
  claimNext(workerId: string, opts?: { leaseMs?: number; maxConcurrentPerTenant?: number; maxBytesInFlight?: number }): Promise<AsyncJobRecord | null>;
  heartbeat(jobId: string, workerId: string, leaseMs?: number): Promise<boolean>;
  saveCheckpoint(jobId: string, checkpoint: Record<string, unknown>): Promise<void>;
  complete(jobId: string, workerId: string, result: unknown): Promise<AsyncJobRecord>;
  failOrRetry(jobId: string, workerId: string, errorMessage: string, opts?: { timedOut?: boolean; poison?: boolean }): Promise<AsyncJobRecord>;
  requestCancel(jobId: string, tenantId: string): Promise<AsyncJobRecord | null>;
  reclaimExpiredLeases(nowMs?: number): Promise<number>;
  getJob(jobId: string, tenantId: string): Promise<AsyncJobRecord | null>;
  listJobs(tenantId: string, limit?: number): Promise<AsyncJobRecord[]>;
  listDlq(tenantId: string, limit?: number): Promise<AsyncDlqRecord[]>;
  getAutoscalingSignals(configuredWorkers?: number): Promise<QueueAutoscalingSignals>;
  close(): Promise<void>;
}

export function computeLaneRank(lane: JobLane): number {
  if (lane === "urgent") return 300;
  if (lane === "normal") return 200;
  return 100;
}

export function computeExponentialBackoffWithJitter(attempt: number, baseMs = 200, maxMs = 30_000): number {
  const exp = Math.min(maxMs, baseMs * Math.pow(2, Math.max(0, attempt - 1)));
  const jitter = Math.floor(Math.random() * Math.max(20, Math.round(exp * 0.25)));
  return Math.max(25, exp + jitter);
}
