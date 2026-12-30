#!/usr/bin/env node
/**
 * Cloud Load Test, Mixed-Workload Scan Benchmark & Failure-Drill Harness (CLOUD_RUN / SYNTHETIC + FIXTURE)
 *
 * Strictly separates TWO distinct benchmarks (never conflates queue overhead with scan throughput):
 *   1. `QUEUE_OVERHEAD`: 1/2/4/8 workers x 200 tiny (42-byte) synthetic pickle jobs on SQLite and PostgreSQL 15.
 *      Measures pure queue dispatch/lease/completion overhead.
 *   2. `MIXED_WORKLOAD`: 1/2/4 workers x 48 real-work jobs combining full native SafeTensors/ZIP fingerprinting +
 *      static scanning, HTTP Range virtual-registry scans (140 GB virtual SafeTensors), and CycloneDX 1.6 ML-BOM generation.
 *
 * Also executes 4 real failure drills:
 *   1. Worker crash & expired lease reclamation (PostgreSQL 15)
 *   2. Transient DB error recovery inside EnterpriseWorkerService
 *   3. Virtual registry 429 burst recovery with exponential backoff
 *   4. Disk-guard low-free-space fail-closed refusal
 *
 * Writes raw JSON evidence to `evidence/cloud-runs/load-test.json`.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { getEvidenceOutputDirectory, getRunLocation } from "./evidence-location.mjs";
import { performance } from "node:perf_hooks";
import { Pool } from "pg";
import { generateProjectMlBom, validateCycloneDx16Schema } from "../server/aibom-analyzer.ts";
import { initDatabase } from "../server/db.ts";
import { reserveScratchBytes } from "../server/disk-guard.ts";
import { analyzePickleBytesStatic } from "../server/pickle-engine.ts";
import { fingerprintBuffer, staticInspectBytes } from "../server/scanner.ts";
import { PostgresJobQueue, runPostgresMigrations } from "../server/storage/postgres-queue.ts";
import { SqliteEnterpriseQueue } from "../server/storage/sqlite-queue-adapter.ts";
import { scanRemoteArtifactTiered } from "../server/tiered-range-scanner.ts";
import { EnterpriseWorkerService } from "../server/worker-service.ts";
import { startMultiFormatVirtualRegistry } from "../tests/fixtures/virtual_registry.ts";

const ROOT = process.cwd();
const OUT_DIR = getEvidenceOutputDirectory(ROOT);
const PG_URL = process.env.TEST_POSTGRES_URL || "postgres://postgres@127.0.0.1:5432/postgres";

function pct(arr, p) {
  if (arr.length === 0) return 0;
  const s = [...arr].sort((a, b) => a - b);
  return Math.round(s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)] * 1000) / 1000;
}

const SAMPLE_BENIGN = Buffer.from("ctorch._utils\n_rebuild_tensor_v2\n(S'ok'\ntR.", "ascii");
const SAMPLE_MAL = Buffer.from("cos\nsystem\n(S'LOAD_TEST_MARKER'\ntR.", "ascii");

function makeSafeTensorsFixture(payloadBytes = 256 * 1024) {
  const hdr = Buffer.from(
    JSON.stringify({
      __metadata__: { format: "pt" },
      "layer.0.weight": { dtype: "F16", shape: [payloadBytes / 2], data_offsets: [0, payloadBytes] },
    }),
    "utf8",
  );
  const pref = Buffer.alloc(8);
  pref.writeBigUInt64LE(BigInt(hdr.length));
  return Buffer.concat([pref, hdr, Buffer.alloc(payloadBytes, 0x11)]);
}

// The header must describe the whole virtual file, including after a retry.
function virtualHeader(totalBytes) {
  const payloadBytes = totalBytes - 128;
  const header = JSON.stringify({ w: { dtype: "F16", shape: [payloadBytes / 2], data_offsets: [0, payloadBytes] } });
  if (header.length > 120 || payloadBytes <= 0 || payloadBytes % 2) throw Error("Invalid virtual tensor size");
  const prefix = Buffer.alloc(8);
  prefix.writeBigUInt64LE(120n);
  return Buffer.concat([prefix, Buffer.from(header.padEnd(120))]);
}

function validHeaderScan(result, size) {
  return result.coverage_class === "HEADER_ONLY" && result.severity_ladder === "CLEAN" &&
    result.bytes_inspected === 128 && result.bytes_skipped === size - 128 && result.findings.length === 0;
}

async function runRampForBackend(backendName, benchmarkType, makeQueue, totalJobs, workerCounts, handlerFactory) {
  const results = [];
  for (const workers of workerCounts) {
    const { queue, cleanup } = await makeQueue(workers);
    try {
      const enqueueTimes = new Map();
      const waitSamples = [];
      const runSamples = [];
      const processedSet = new Set();
      let duplicates = 0;
      let invalidResults = 0;

      for (let i = 0; i < totalJobs; i++) {
        const lane = i % 10 === 0 ? "urgent" : i % 3 === 0 ? "bulk" : "normal";
        const tenant = `tenant-${i % 4}`;
        const enqAt = performance.now();
        const { job } = await queue.enqueue({
          tenant_id: tenant,
          kind: benchmarkType,
          lane,
          estimated_bytes: lane === "bulk" ? 256_000 : 8_000,
          payload: { idx: i, malicious: i % 5 === 0 },
        });
        enqueueTimes.set(job.job_id, enqAt);
      }

      const svc = new EnterpriseWorkerService(queue, {
        workerCount: workers,
        leaseMs: 15_000,
        pollIntervalMs: 5,
      });
      const executeWork = handlerFactory();
      svc.registerHandler(benchmarkType, async (job) => {
        const started = performance.now();
        const enqAt = enqueueTimes.get(job.job_id);
        if (enqAt !== undefined) waitSamples.push(started - enqAt);
        if (processedSet.has(job.job_id)) duplicates++;
        processedSet.add(job.job_id);
        const res = await executeWork(job);
        if (res.valid === false) invalidResults++;
        runSamples.push(performance.now() - started);
        return res;
      });

      const tStart = performance.now();
      svc.start();
      const deadline = Date.now() + 45_000;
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
        benchmark_type: benchmarkType,
        workers,
        total_jobs: totalJobs,
        completed: m.jobs_completed,
        failed: m.jobs_failed,
        invalid_results: invalidResults,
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

async function runFailureDrills(tmpDir, postgresProbe) {
  const drills = {};
  if (!postgresProbe.available) {
    const reason = `NOT_RUN: PostgreSQL unavailable (${postgresProbe.reason})`;
    drills.worker_crash_lease_reclaim_pg15 = { status: "NOT_RUN", reason };
    drills.transient_db_drop_recovery_pg15 = { status: "NOT_RUN", reason };
  } else {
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
  }

  const reg = await startMultiFormatVirtualRegistry({
    "burst.safetensors": {
      totalBytes: 1024 * 1024,
      regions: [{ offset: 0, data: virtualHeader(1024 * 1024) }],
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
      passed: validHeaderScan(r, 1024 * 1024) && reg.request_count() === 4 && r.range_requests === reg.request_count(),
      findings: r.findings.map(f => f.code),
      inspected: r.bytes_inspected,
      requests_made: reg.request_count(),
    };
  } finally {
    await reg.close();
  }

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
  const st256k = makeSafeTensorsFixture(256 * 1024);
  const sbomDir = path.join(tmpDir, "sbom-fixture");
  fs.mkdirSync(sbomDir, { recursive: true });
  fs.copyFileSync(path.join(ROOT, "package.json"), path.join(sbomDir, "package.json"));

  const mixedReg = await startMultiFormatVirtualRegistry({
    "virtual-140gb.safetensors": {
      totalBytes: 140_000_000_000,
      regions: [{ offset: 0, data: virtualHeader(140_000_000_000) }],
    },
  });

  try {
    const workerSteps = [1, 2, 4, 8];
    const jobsPerStep = 200;

    // 1. QUEUE_OVERHEAD benchmark (clearly labeled — measures queue dispatch/lease/completion overhead)
    const queueOverheadHandler = () => async (job) => {
      const pkl = analyzePickleBytesStatic(job.payload.malicious ? SAMPLE_MAL : SAMPLE_BENIGN);
      return { ladder: pkl.severity_ladder };
    };

    const sqliteRamp = await runRampForBackend(
      "sqlite",
      "QUEUE_OVERHEAD",
      async (w) => {
        const dbPath = path.join(tmpDir, `load-w${w}.db`);
        const db = initDatabase(dbPath);
        const queue = new SqliteEnterpriseQueue(db, { maxConcurrentPerTenant: 8 });
        return { queue, cleanup: async () => db.close() };
      },
      jobsPerStep,
      workerSteps,
      queueOverheadHandler,
    );

    const adminPool = new Pool({ connectionString: PG_URL, connectionTimeoutMillis: 3000 });
    let postgresProbe = { available: true, reason: "" };
    try { await adminPool.query("SELECT 1"); }
    catch (err) {
      postgresProbe = { available: false, reason: `${err?.code || "connection error"}: ${err instanceof Error ? err.message : String(err)}` };
    }
    const pgRamp = postgresProbe.available ? await runRampForBackend(
      "postgres15",
      "QUEUE_OVERHEAD",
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
      queueOverheadHandler,
    ) : [];

    // 2. MIXED_WORKLOAD benchmark (256 KiB SafeTensors native scan + 140 GB virtual-registry range scan + CycloneDX ML-BOM)
    const mixedJobsPerStep = 48;
    const mixedSteps = [1, 2, 4];
    const mixedHandler = () => async (job) => {
      const mod = Number(job.payload.idx) % 3;
      if (mod === 0) {
        const fp = fingerprintBuffer(`model-${job.payload.idx}.safetensors`, st256k);
        const findings = staticInspectBytes(fp, st256k);
        return { kind: "native_256k_safetensors", sha256: fp.sha256, findings: findings.length, valid: findings.length === 0 };
      }
      if (mod === 1) {
        const ranged = await scanRemoteArtifactTiered({
          url: mixedReg.urlFor("virtual-140gb.safetensors"),
          fileName: "virtual-140gb.safetensors",
          totalBytes: 140_000_000_000,
          options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true },
        });
        return { kind: "virtual_140gb_range_scan", coverage: ranged.coverage_class, inspected: ranged.bytes_inspected, valid: validHeaderScan(ranged, 140_000_000_000) };
      }
      const bom = generateProjectMlBom(sbomDir);
      return { kind: "cyclonedx_ml_bom", components: bom.components.length, valid: bom.components.length > 0 && validateCycloneDx16Schema(bom).valid };
    };

    const mixedWorkloadRamp = await runRampForBackend(
      postgresProbe.available ? "postgres15" : "sqlite",
      "MIXED_WORKLOAD",
      async (w) => {
        if (!postgresProbe.available) {
          const dbPath = path.join(tmpDir, `mixed-sqlite-w${w}.db`);
          const db = initDatabase(dbPath);
          return { queue: new SqliteEnterpriseQueue(db, { maxConcurrentPerTenant: 8 }), cleanup: async () => db.close() };
        }
        const dbName = `mixed_pg_w${w}_${Date.now()}`;
        await adminPool.query(`CREATE DATABASE ${dbName}`);
        const pool = new Pool({ connectionString: PG_URL.replace(/\/[^/]+$/, `/${dbName}`), max: 20 });
        await runPostgresMigrations(pool, "up");
        return { queue: new PostgresJobQueue(pool, { maxConcurrentPerTenant: 8 }), cleanup: async () => {
          await pool.end();
          await adminPool.query(`DROP DATABASE IF EXISTS ${dbName}`);
        } };
      },
      mixedJobsPerStep,
      mixedSteps,
      mixedHandler,
    );

    await adminPool.end();

    const failureDrills = await runFailureDrills(tmpDir, postgresProbe);
    const allPassed =
      [...sqliteRamp, ...pgRamp, ...mixedWorkloadRamp].every(r => r.failed === 0 && r.invalid_results === 0) &&
      sqliteRamp.every((r) => r.completed === jobsPerStep && r.duplicate_executions === 0) &&
      (!postgresProbe.available || pgRamp.every((r) => r.completed === jobsPerStep && r.duplicate_executions === 0)) &&
      mixedWorkloadRamp.every((r) => r.completed === mixedJobsPerStep && r.duplicate_executions === 0) &&
      Object.values(failureDrills).every((d) => d.status === "NOT_RUN" || d.passed);

    const report = {
      execution_env: getRunLocation(),
      data_label: "SYNTHETIC_AND_FIXTURE",
      measured_at: new Date().toISOString(),
      benchmark_definitions: {
        QUEUE_OVERHEAD:
          "200 jobs per step executing in-memory 42-byte synthetic pickle VM analysis; measures pure queue dispatch/lease/completion overhead, NOT real model scan throughput.",
        MIXED_WORKLOAD:
          "48 jobs per step evenly split across (a) full SHA-256 + static inspection of 256 KiB SafeTensors fixtures, (b) HTTP Range header scan of a 140 GB virtual SafeTensors registry artifact, and (c) native CycloneDX 1.6 ML-BOM generation.",
      },
      jobs_per_step: jobsPerStep,
      worker_steps: workerSteps,
      mixed_jobs_per_step: mixedJobsPerStep,
      mixed_worker_steps: mixedSteps,
      all_passed: allPassed,
      postgres: postgresProbe,
      sqlite_ramp: sqliteRamp,
      postgres15_ramp: pgRamp,
      mixed_workload_ramp: mixedWorkloadRamp,
      failure_drills: failureDrills,
    };

    const outPath = path.join(OUT_DIR, "load-test.json");
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2), "utf8");
    console.log(JSON.stringify(report, null, 2));
    if (!allPassed) process.exitCode = 1;
  } finally {
    await mixedReg.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
