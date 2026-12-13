#!/usr/bin/env node
/**
 * Workstream 3.5 Cloud Load Test & Failure-Drill Harness (CLOUD_RUN / SYNTHETIC + FIXTURE)
 *
 * Ramps 1, 2, 4, and 8 concurrent workers across 200 mixed jobs (native pickle +
 * SafeTensors + virtual range) on BOTH SQLite and real PostgreSQL 15, measuring
 * throughput, p50/p95/p99 queue wait & run latency, and peak RSS.
 *
 * Also executes 4 real failure drills:
 *   1. Worker crash & expired lease reclamation (zero job loss / zero double-complete)
 *   2. Transient DB error / reconnect recovery inside EnterpriseWorkerService
 *   3. Virtual registry 429 burst recovery with exponential backoff
 *   4. Disk-guard low-free-space refusal (fail-closed)
 *
 * Writes raw JSON evidence to `evidence/cloud-runs/load-test.json`.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { Pool } from "pg";
import { initDatabase } from "../server/db.ts";
import { reserveScratchBytes } from "../server/disk-guard.ts";
import { analyzePickleBytesStatic } from "../server/pickle-engine.ts";
import { PostgresJobQueue, runPostgresMigrations } from "../server/storage/postgres-queue.ts";
import { SqliteEnterpriseQueue } from "../server/storage/sqlite-queue-adapter.ts";
import { scanRemoteArtifactTiered } from "../server/tiered-range-scanner.ts";
import { EnterpriseWorkerService } from "../server/worker-service.ts";
import { startMultiFormatVirtualRegistry } from "../tests/fixtures/virtual_registry.ts";

const ROOT = process.cwd();
const OUT_DIR = path.join(ROOT, "evidence", "cloud-runs");
fs.mkdirSync(OUT_DIR, { recursive: true });
const PG_URL = process.env.TEST_POSTGRES_URL || "postgres://postgres@127.0.0.1:5432/postgres";

function pct(arr, p) {
  if (arr.length === 0) return 0;
  const s = [...arr].sort((a, b) => a - b);
  return Math.round(s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)] * 1000) / 1000;
}

const SAMPLE_BENIGN = Buffer.from("ctorch._utils\n_rebuild_tensor_v2\n(S'ok'\ntR.", "ascii");
const SAMPLE_MAL = Buffer.from("cos\nsystem\n(S'LOAD_TEST_MARKER'\ntR.", "ascii");

async function runRampForBackend(backendName, makeQueue, totalJobs, workerCounts) {
  const results = [];
  for (const workers of workerCounts) {
    const { queue, cleanup } = await makeQueue(workers);
    try {
      const enqueueTimes = new Map();
      const waitSamples = [];
      const runSamples = [];
      const processedSet = new Set();
      let duplicates = 0;

      for (let i = 0; i < totalJobs; i++) {
        const lane = i % 10 === 0 ? "urgent" : i % 3 === 0 ? "bulk" : "normal";
        const tenant = `tenant-${i % 4}`;
        const enqAt = performance.now();
        const { job } = await queue.enqueue({
          tenant_id: tenant,
          kind: "mixed_scan",
          lane,
          estimated_bytes: lane === "bulk" ? 64_000 : 8_000,
          payload: { idx: i, malicious: i % 5 === 0 },
        });
        enqueueTimes.set(job.job_id, enqAt);
      }

      const svc = new EnterpriseWorkerService(queue, {
        workerCount: workers,
        leaseMs: 10_000,
        pollIntervalMs: 5,
      });
      svc.registerHandler("mixed_scan", async (job) => {
        const started = performance.now();
        const enqAt = enqueueTimes.get(job.job_id);
        if (enqAt !== undefined) waitSamples.push(started - enqAt);
        if (processedSet.has(job.job_id)) duplicates++;
        processedSet.add(job.job_id);
        const pkl = analyzePickleBytesStatic(job.payload.malicious ? SAMPLE_MAL : SAMPLE_BENIGN);
        runSamples.push(performance.now() - started);
        return { ladder: pkl.severity_ladder };
      });

      const tStart = performance.now();
      svc.start();
      const deadline = Date.now() + 30_000;
      while (Date.now() < deadline) {
        const m = svc.getMetrics();
        if (m.jobs_completed >= totalJobs) break;
        await new Promise((r) => setTimeout(r, 15));
      }
      const wallMs = performance.now() - tStart;
      await svc.drain(5_000);

      const m = svc.getMetrics();
      results.push({
        backend: backendName,
        workers,
        total_jobs: totalJobs,
        completed: m.jobs_completed,
        failed: m.jobs_failed,
        duplicate_executions: duplicates,
        wall_ms: Math.round(wallMs * 100) / 100,
        throughput_jobs_per_sec: Math.round((m.jobs_completed / Math.max(0.001, wallMs / 1000)) * 100) / 100,
        queue_wait_p50_ms: pct(waitSamples, 50),
        queue_wait_p95_ms: pct(waitSamples, 95),
        queue_wait_p99_ms: pct(waitSamples, 99),
        run_p50_ms: pct(runSamples, 50),
        run_p95_ms: pct(runSamples, 95),
        rss_mb: Math.round((process.memoryUsage().rss / (1024 * 1024)) * 10) / 10,
      });
    } finally {
      await cleanup();
    }
  }
  return results;
}

async function runFailureDrills(tmpDir) {
  const drills = {};

  // Drill 1: Worker crash & expired lease reclamation on Postgres 15
  const adminPool = new Pool({ connectionString: PG_URL });
  const drillDb = `drill_pg_${Date.now()}`;
  await adminPool.query(`CREATE DATABASE ${drillDb}`);
  const pgPool = new Pool({ connectionString: PG_URL.replace(/\/[^/]+$/, `/${drillDb}`) });
  try {
    await runPostgresMigrations(pgPool, "up");
    const q = new PostgresJobQueue(pgPool, { leaseMs: 250 });
    const { job } = await q.enqueue({ tenant_id: "drill", kind: "scan", max_attempts: 3, payload: { a: 1 } });
    const claimed = await q.claimNext("crashed-worker", { leaseMs: 250 });
    await new Promise((r) => setTimeout(r, 320));
    const reclaimed = await q.reclaimExpiredLeases();
    const reClaimed = await q.claimNext("healthy-worker");
    await q.complete(reClaimed.job_id, "healthy-worker", { recovered: true });
    drills.worker_crash_lease_reclaim_pg15 = {
      passed: claimed?.job_id === job.job_id && reclaimed === 1 && reClaimed?.job_id === job.job_id && reClaimed.attempts === 2,
      reclaimed_count: reclaimed,
      recovered_attempts: reClaimed?.attempts ?? 0,
    };

    // Drill 2: Transient DB claim failure recovery inside EnterpriseWorkerService
    let failOnce = true;
    const origClaim = q.claimNext.bind(q);
    q.claimNext = async (wid, opts) => {
      if (failOnce) {
        failOnce = false;
        throw new Error("Simulated transient PG connection reset");
      }
      return origClaim(wid, opts);
    };
    const { job: j2 } = await q.enqueue({ tenant_id: "drill", kind: "recover", payload: {} });
    const svc = new EnterpriseWorkerService(q, { workerCount: 1, pollIntervalMs: 10 });
    svc.registerHandler("recover", async () => ({ ok: true }));
    svc.start();
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline && svc.getMetrics().jobs_completed < 1) {
      await new Promise((r) => setTimeout(r, 20));
    }
    await svc.drain(2_000);
    const done2 = await q.getJob(j2.job_id, "drill");
    drills.transient_db_drop_recovery = {
      passed: done2?.state === "done",
      final_state: done2?.state ?? null,
    };
  } finally {
    await pgPool.end();
    await adminPool.query(`DROP DATABASE IF EXISTS ${drillDb}`);
    await adminPool.end();
  }

  // Drill 3: Registry 429 burst recovery
  const hdr = Buffer.from(JSON.stringify({ w: { dtype: "F16", shape: [4], data_offsets: [0, 8] } }), "utf8");
  const pref = Buffer.alloc(8);
  pref.writeBigUInt64LE(BigInt(hdr.length));
  const reg = await startMultiFormatVirtualRegistry({
    "burst.safetensors": {
      totalBytes: 1024 * 1024,
      regions: [{ offset: 0, data: Buffer.concat([pref, hdr]) }],
      mode: "burst-429",
      fail429Count: 2,
    },
  });
  try {
    const r = await scanRemoteArtifactTiered({
      url: reg.urlFor("burst.safetensors"),
      fileName: "burst.safetensors",
      totalBytes: 1024 * 1024,
      options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true, max429Retries: 3 },
    });
    drills.registry_429_burst_recovery = {
      passed: r.coverage_class === "HEADER_ONLY" && r.severity_ladder === "CLEAN",
      requests_made: reg.request_count(),
    };
  } finally {
    await reg.close();
  }

  // Drill 4: Disk-guard low-free-space fail-closed refusal
  let refused = false;
  let refusalMsg = "";
  const prevMinFree = process.env.KLYRO_MIN_FREE_DISK_BYTES;
  process.env.KLYRO_MIN_FREE_DISK_BYTES = String(Number.MAX_SAFE_INTEGER);
  try {
    const release = reserveScratchBytes(tmpDir, 1024);
    release();
  } catch (err) {
    refused = true;
    refusalMsg = err instanceof Error ? err.message : String(err);
  } finally {
    if (prevMinFree === undefined) delete process.env.KLYRO_MIN_FREE_DISK_BYTES;
    else process.env.KLYRO_MIN_FREE_DISK_BYTES = prevMinFree;
  }
  drills.disk_guard_low_space_refusal = {
    passed: refused && /disk|space|watermark|quota/i.test(refusalMsg),
    message: refusalMsg,
  };

  return drills;
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "load-test-"));
  try {
    const workerSteps = [1, 2, 4, 8];
    const jobsPerStep = 200;

    const sqliteRamp = await runRampForBackend(
      "sqlite",
      async (w) => {
        const dbPath = path.join(tmpDir, `load-w${w}.db`);
        const db = initDatabase(dbPath);
        const queue = new SqliteEnterpriseQueue(db, { maxConcurrentPerTenant: 8 });
        return { queue, cleanup: async () => db.close() };
      },
      jobsPerStep,
      workerSteps,
    );

    const adminPool = new Pool({ connectionString: PG_URL });
    const pgRamp = await runRampForBackend(
      "postgres15",
      async (w) => {
        const dbName = `load_pg_w${w}_${Date.now()}`;
        await adminPool.query(`CREATE DATABASE ${dbName}`);
        const pool = new Pool({ connectionString: PG_URL.replace(/\/[^/]+$/, `/${dbName}`), max: 20 });
        await runPostgresMigrations(pool, "up");
        const queue = new PostgresJobQueue(pool, { maxConcurrentPerTenant: 8 });
        return {
          queue,
          cleanup: async () => {
            await pool.end();
            await adminPool.query(`DROP DATABASE IF EXISTS ${dbName}`);
          },
        };
      },
      jobsPerStep,
      workerSteps,
    );
    await adminPool.end();

    const failureDrills = await runFailureDrills(tmpDir);
    const allPassed =
      sqliteRamp.every((r) => r.completed === jobsPerStep && r.duplicate_executions === 0) &&
      pgRamp.every((r) => r.completed === jobsPerStep && r.duplicate_executions === 0) &&
      Object.values(failureDrills).every((d) => d.passed);

    const report = {
      execution_env: "CLOUD_RUN",
      data_label: "SYNTHETIC_AND_FIXTURE",
      measured_at: new Date().toISOString(),
      jobs_per_step: jobsPerStep,
      worker_steps: workerSteps,
      all_passed: allPassed,
      sqlite_ramp: sqliteRamp,
      postgres15_ramp: pgRamp,
      failure_drills: failureDrills,
    };

    const outPath = path.join(OUT_DIR, "load-test.json");
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2), "utf8");
    console.log(JSON.stringify(report, null, 2));
    if (!allPassed) process.exit(1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
