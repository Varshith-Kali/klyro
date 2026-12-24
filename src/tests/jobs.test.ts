import { describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { initDatabase } from "../../server/db.ts";
import {
  canTransitionJobState,
  computeBackoffMs,
  DurableJobQueue,
  TERMINAL_JOB_STATES,
  type JobState,
} from "../../server/jobs.ts";

function makeTempDb(name: string) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `warden-jobs-${name}-`));
  const dbPath = path.join(dir, "jobs.sqlite");
  const db = initDatabase(dbPath);
  return {
    db,
    dbPath,
    cleanup: () => {
      try {
        db.close();
      } catch {
        // ignore
      }
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
    },
  };
}

describe("B2: Durable SQLite Job Queue & State Machine Property Tests", () => {
  it("filters a background worker by kind without consuming unrelated queued work",async()=>{
    const fixture=makeTempDb("kind-isolation"),queue=new DurableJobQueue(fixture.db);
    try{
      queue.registerHandler("hub_assessment",async()=>({generated_control:true}));
      const unrelated=queue.enqueue({tenant_id:"tenant-a",kind:"unrelated",payload:{}}).job;
      const hub=queue.enqueue({tenant_id:"tenant-b",kind:"hub_assessment",payload:{}}).job;
      const processed=await queue.processNext(Date.now(),"hub_assessment");
      expect(processed?.job_id).toBe(hub.job_id);expect(processed?.state).toBe("done");
      expect(queue.getJob(unrelated.job_id,"tenant-a")?.state).toBe("queued");
    }finally{await queue.shutdown();fixture.cleanup();}
  });
  const ALL_STATES: JobState[] = ["queued", "running", "cancelling", "done", "failed", "timed_out"];

  it("enforces exhaustive valid and invalid state transition matrix (no escape from terminal states)", () => {
    for (const term of TERMINAL_JOB_STATES) {
      for (const target of ALL_STATES) {
        expect(canTransitionJobState(term, target)).toBe(false);
      }
    }
    expect(canTransitionJobState("queued", "running")).toBe(true);
    expect(canTransitionJobState("queued", "cancelling")).toBe(true);
    expect(canTransitionJobState("queued", "done")).toBe(false);
    expect(canTransitionJobState("running", "done")).toBe(true);
    expect(canTransitionJobState("running", "queued")).toBe(true);
    expect(canTransitionJobState("running", "timed_out")).toBe(true);
    expect(canTransitionJobState("cancelling", "failed")).toBe(true);
    expect(canTransitionJobState("cancelling", "queued")).toBe(false);
  });

  it("property-tests 200 randomized transition sequences against DurableJobQueue invariants", () => {
    const { db, cleanup } = makeTempDb("prop");
    try {
      const q = new DurableJobQueue(db);
      let seed = 421337;
      const rand = () => {
        seed = (seed * 1664525 + 1013904223) >>> 0;
        return seed / 0x100000000;
      };

      for (let trial = 0; trial < 40; trial++) {
        const { job } = q.enqueue({
          tenant_id: "tenant-prop",
          kind: "noop",
          payload: { trial },
        });
        let curState: JobState = job.state;
        for (let step = 0; step < 5; step++) {
          const next = ALL_STATES[Math.floor(rand() * ALL_STATES.length)];
          const allowed = canTransitionJobState(curState, next);
          if (allowed) {
            const updated = q.transitionState(job.job_id, next);
            expect(updated.state).toBe(next);
            curState = next;
          } else {
            expect(() => q.transitionState(job.job_id, next)).toThrow(/Invalid job state transition/);
          }
        }
      }
    } finally {
      cleanup();
    }
  });

  it("deduplicates jobs by (tenant_id, idempotency_key) while isolating different tenants", () => {
    const { db, cleanup } = makeTempDb("idem");
    try {
      const q = new DurableJobQueue(db);
      const first = q.enqueue({
        tenant_id: "t-a",
        kind: "scan",
        payload: { target: "m1" },
        idempotency_key: "key-123",
      });
      const dup = q.enqueue({
        tenant_id: "t-a",
        kind: "scan",
        payload: { target: "m1" },
        idempotency_key: "key-123",
      });
      const otherTenant = q.enqueue({
        tenant_id: "t-b",
        kind: "scan",
        payload: { target: "m1" },
        idempotency_key: "key-123",
      });

      expect(first.deduplicated).toBe(false);
      expect(dup.deduplicated).toBe(true);
      expect(dup.job.job_id).toBe(first.job.job_id);
      expect(otherTenant.deduplicated).toBe(false);
      expect(otherTenant.job.job_id).not.toBe(first.job.job_id);
    } finally {
      cleanup();
    }
  });

  it("computes bounded exponential backoff with jitter", () => {
    for (let attempt = 1; attempt <= 6; attempt++) {
      const ms = computeBackoffMs(attempt, 500, 30_000, 0.25);
      // With +/-25% jitter around [500, 30000], bounds are [375, 37500]
      expect(ms).toBeGreaterThanOrEqual(375);
      expect(ms).toBeLessThanOrEqual(37_500);
    }
  });

  it("retries failed jobs with backoff and moves permanently failing jobs to DLQ", async () => {
    const { db, cleanup } = makeTempDb("dlq");
    try {
      const q = new DurableJobQueue(db);
      q.registerHandler("flaky", async () => {
        throw new Error("simulated transient failure");
      });

      const { job } = q.enqueue({
        tenant_id: "t1",
        kind: "flaky",
        payload: { n: 1 },
        max_attempts: 2,
      });

      const after1 = await q.processNext(Date.now());
      expect(after1?.state).toBe("queued");
      expect(after1?.attempts).toBe(1);
      expect(q.listDlq("t1").length).toBe(0);

      // Fast-forward clock past backoff window for attempt 2
      const after2 = await q.processNext(Date.now() + 60_000);
      expect(after2?.state).toBe("failed");
      expect(after2?.attempts).toBe(2);

      const dlq = q.listDlq("t1");
      expect(dlq.length).toBe(1);
      expect(dlq[0].job_id).toBe(job.job_id);
      expect(dlq[0].reason).toContain("simulated transient failure");
    } finally {
      cleanup();
    }
  });

  it("marks slow jobs timed_out and routes them to DLQ", async () => {
    const { db, cleanup } = makeTempDb("timeout");
    try {
      const q = new DurableJobQueue(db);
      q.registerHandler("hang", async (_job, ctx) => {
        await new Promise<void>(resolve => {
          const t = setTimeout(resolve, 5000);
          ctx.signal.addEventListener("abort", () => {
            clearTimeout(t);
            resolve();
          });
        });
        return {late:true};
      });

      const { job } = q.enqueue({
        tenant_id: "t1",
        kind: "hang",
        payload: {},
        timeout_ms: 120,
      });

      const res = await q.processNext();
      expect(res?.job_id).toBe(job.job_id);
      expect(res?.state).toBe("timed_out");
      expect(res?.result).toBeNull();
      expect(q.listDlq("t1").length).toBe(1);
    } finally {
      cleanup();
    }
  });

  it("enforces fair round-robin dequeue and per-tenant concurrency limits", () => {
    const { db, cleanup } = makeTempDb("fair");
    try {
      const q = new DurableJobQueue(db, { maxConcurrentPerTenant: 1, maxGlobalConcurrency: 4 });
      q.enqueue({ tenant_id: "tenant-a", kind: "k", payload: { i: 1 } });
      q.enqueue({ tenant_id: "tenant-a", kind: "k", payload: { i: 2 } });
      q.enqueue({ tenant_id: "tenant-b", kind: "k", payload: { i: 1 } });

      const j1 = q.dequeueNext();
      const j2 = q.dequeueNext();
      const j3 = q.dequeueNext();

      expect(j1).not.toBeNull();
      expect(j2).not.toBeNull();
      expect(new Set([j1!.tenant_id, j2!.tenant_id])).toEqual(new Set(["tenant-a", "tenant-b"]));
      // Both tenants are now at maxConcurrentPerTenant=1 so tenant-a's 2nd job waits
      expect(j3).toBeNull();
    } finally {
      cleanup();
    }
  });

  it("persists checkpoints, recovers stalled running jobs on restart, and drains gracefully on shutdown", async () => {
    const { db, dbPath, cleanup } = makeTempDb("recover");
    let reopened:ReturnType<typeof initDatabase>|undefined;
    try {
      const q = new DurableJobQueue(db);
      const input={tenant_id:"t1",kind:"work",payload:{},idempotency_key:"recovery-control"};
      const { job } = q.enqueue(input);
      const running = q.dequeueNext();
      expect(running?.state).toBe("running");

      q.saveCheckpoint(job.job_id, { stage: "verdict", offset: 4096 });
      const loaded = q.getJob(job.job_id, "t1");
      expect(loaded?.checkpoint).toEqual({ stage: "verdict", offset: 4096 });

      db.close();
      reopened=initDatabase(dbPath);
      const recoveredQueue=new DurableJobQueue(reopened);
      expect(recoveredQueue.recoverStalledJobs()).toBe(1);
      expect(recoveredQueue.recoverStalledJobs()).toBe(0);
      expect(recoveredQueue.getJob(job.job_id,"t1")).toMatchObject({state:"queued",checkpoint:{stage:"verdict",offset:4096}});
      expect(recoveredQueue.enqueue(input)).toMatchObject({deduplicated:true,job:{job_id:job.job_id}});

      const shut = await recoveredQueue.shutdown(500);
      expect(shut.drained).toBe(true);
      expect(recoveredQueue.dequeueNext()).toBeNull();
    } finally {
      reopened?.close();
      cleanup();
    }
  });

  it("finalizes orphaned cancellations and releases queue capacity on restart",()=>{
    const {db,cleanup}=makeTempDb("recover-cancel");
    try{
      const queue=new DurableJobQueue(db,{maxGlobalConcurrency:1});
      const {job}=queue.enqueue({tenant_id:"tenant-a",kind:"work",payload:{}});
      queue.dequeueNext();
      expect(queue.requestCancel(job.job_id,"tenant-a")?.state).toBe("cancelling");
      expect(queue.requestCancel(job.job_id,"tenant-a")?.state).toBe("cancelling");
      const next=queue.enqueue({tenant_id:"tenant-a",kind:"work",payload:{}}).job;
      expect(queue.dequeueNext()).toBeNull();
      expect(queue.recoverStalledJobs()).toBe(1);
      expect(queue.getJob(job.job_id,"tenant-a")).toMatchObject({state:"failed",completed_at:expect.any(String)});
      expect(queue.dequeueNext()?.job_id).toBe(next.job_id);
    }finally{cleanup();}
  });

  it("waits for an interrupted handler to finish and preserves its retry budget",async()=>{
    const {db,cleanup}=makeTempDb("shutdown-interruption");
    try{
      const queue=new DurableJobQueue(db);
      queue.registerHandler("work",async(_job,ctx)=>{
        await new Promise<void>(resolve=>ctx.signal.addEventListener("abort",()=>resolve(),{once:true}));
        await new Promise(resolve=>setTimeout(resolve,35));
        ctx.saveCheckpoint({stage:"cleanup_finished"});
        return {late:true};
      });
      queue.enqueue({tenant_id:"tenant-a",kind:"work",payload:{},max_attempts:1});
      const active=queue.processNext();
      expect(await queue.shutdown(0)).toMatchObject({drained:true,active_remaining:0});
      expect(await active).toMatchObject({state:"queued",attempts:0,result:null,checkpoint:{stage:"cleanup_finished"}});
    }finally{cleanup();}
  });
});
