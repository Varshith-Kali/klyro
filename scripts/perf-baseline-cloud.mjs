#!/usr/bin/env node
/**
 * Workstream 1.1 Cloud Performance Profiler (CLOUD_RUN / FIXTURE + SYNTHETIC)
 *
 * Measures per-stage latency across N=30 iterations (cold vs warm, cache-off vs cache-on):
 *   - Pickle VM parse & scan (native static engine)
 *   - Full native model scan (parse + scan + serialization)
 *   - Composite cache lookup & write (cache-off vs cache-on)
 *   - SQLite job enqueue/claim/complete roundtrip
 *   - PostgreSQL 15 job enqueue/claim/complete roundtrip
 *   - Native CycloneDX 1.6 ML-BOM generation (cache-off, network disabled)
 *   - Persistent Python worker IPC roundtrip (cold spawn vs warm ping)
 *
 * Writes raw JSON evidence to `evidence/cloud-runs/perf-baseline.json`.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { getEvidenceOutputDirectory, getRunLocation } from "./evidence-location.mjs";
import { performance } from "node:perf_hooks";
import { Pool } from "pg";
import { generateProjectMlBom } from "../server/aibom-analyzer.ts";
import { LocalFilesystemObjectStore, SharedResultCache } from "../server/cache/object-cache.ts";
import { initDatabase } from "../server/db.ts";
import { analyzePickleBytesStatic } from "../server/pickle-engine.ts";
import { fingerprintBuffer, staticInspectBytes } from "../server/scanner.ts";
import { PostgresJobQueue, runPostgresMigrations } from "../server/storage/postgres-queue.ts";
import { SqliteEnterpriseQueue } from "../server/storage/sqlite-queue-adapter.ts";
import { PersistentToolWorkerPool, resolveVenvPython } from "../server/workers/tool-worker-pool.ts";

const N = 30;
const ROOT = process.cwd();
const OUT_DIR = getEvidenceOutputDirectory(ROOT);

function stats(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const pct = (p) => {
    if (sorted.length === 0) return 0;
    const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
    return Math.round(sorted[idx] * 1000) / 1000;
  };
  const mean = sorted.reduce((a, b) => a + b, 0) / Math.max(1, sorted.length);
  return {
    n: sorted.length,
    min_ms: Math.round((sorted[0] ?? 0) * 1000) / 1000,
    mean_ms: Math.round(mean * 1000) / 1000,
    p50_ms: pct(50),
    p95_ms: pct(95),
    p99_ms: pct(99),
    max_ms: Math.round((sorted[sorted.length - 1] ?? 0) * 1000) / 1000,
  };
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "perf-cloud-"));
  try {
    // Prepare deterministic SYNTHETIC pickle & SafeTensors fixtures
    const benignPickle = Buffer.from(
      "ctorch._utils\n_rebuild_tensor_v2\n(S'storage_fixture'\ntR.",
      "ascii",
    );
    const maliciousPickle = Buffer.from(
      "cos\nsystem\n(S'HARMLESS_PERF_MARKER'\ntR.",
      "ascii",
    );
    const stHeader = Buffer.from(
      JSON.stringify({
        __metadata__: { format: "pt" },
        "weight.0": { dtype: "F16", shape: [64, 64], data_offsets: [0, 8192] },
      }),
      "utf8",
    );
    const stPrefix = Buffer.alloc(8);
    stPrefix.writeBigUInt64LE(BigInt(stHeader.length));
    const safeTensorsFixture = Buffer.concat([stPrefix, stHeader, Buffer.alloc(8192, 0)]);

    // 1. Pickle VM parse & scan (cold first run + N=30 warm)
    const tPklCold = performance.now();
    analyzePickleBytesStatic(maliciousPickle);
    const pickleColdMs = Math.round((performance.now() - tPklCold) * 1000) / 1000;

    const pickleWarmSamples = [];
    for (let i = 0; i < N; i++) {
      const t0 = performance.now();
      analyzePickleBytesStatic(i % 2 === 0 ? benignPickle : maliciousPickle);
      pickleWarmSamples.push(performance.now() - t0);
    }

    // 2. Native fingerprintBuffer + staticInspectBytes (cache-off) + JSON serialization
    const scanColdStart = performance.now();
    const coldFp = fingerprintBuffer("model.safetensors", safeTensorsFixture);
    staticInspectBytes(coldFp, safeTensorsFixture);
    const nativeScanColdMs = Math.round((performance.now() - scanColdStart) * 1000) / 1000;

    const scanParseSamples = [];
    const serializeSamples = [];
    for (let i = 0; i < N; i++) {
      const t0 = performance.now();
      const fp = fingerprintBuffer(`model-${i}.safetensors`, safeTensorsFixture);
      const res = staticInspectBytes(fp, safeTensorsFixture);
      const t1 = performance.now();
      JSON.stringify({ fp, res });
      const t2 = performance.now();
      scanParseSamples.push(t1 - t0);
      serializeSamples.push(t2 - t1);
    }

    // 3. Shared composite cache (cache-off write vs cache-on read, N=30)
    const cache = new SharedResultCache(new LocalFilesystemObjectStore(path.join(tmpDir, "cache")));
    const sha = crypto.createHash("sha256").update(safeTensorsFixture).digest("hex");
    const cacheWriteSamples = [];
    const cacheHitSamples = [];
    for (let i = 0; i < N; i++) {
      const parts = {
        contentSha256: sha,
        toolName: "native-scanner",
        toolVersion: "1.0.0",
        args: { iter: i },
        rulesVersion: "v2",
      };
      const tw = performance.now();
      await cache.setJson(parts, { verdict: "CLEAN", iter: i });
      cacheWriteSamples.push(performance.now() - tw);

      const tr = performance.now();
      const hit = await cache.getJson(parts);
      cacheHitSamples.push(performance.now() - tr);
      if (!hit.hit) throw new Error("Expected cache hit during perf profiling");
    }

    // 4. Persistent Python worker IPC (cold spawn vs N=30 warm health pings)
    const pool = new PersistentToolWorkerPool({
      rootDir: ROOT,
      pythonExecutable: resolveVenvPython(ROOT, "modelscan"),
      maxJobsPerWorker: 500,
    });
    const workerWarmSamples = [];
    let workerColdSpawnMs = 0;
    try {
      const tc = performance.now();
      await pool.ping("modelaudit_picklescan", 5_000);
      workerColdSpawnMs = Math.round((performance.now() - tc) * 1000) / 1000;
      for (let i = 0; i < N; i++) {
        const tw = performance.now();
        await pool.ping("modelaudit_picklescan", 5_000);
        workerWarmSamples.push(performance.now() - tw);
      }
    } finally {
      await pool.shutdownAll();
    }

    // 5. SQLite queue enqueue -> claim -> complete (N=30)
    const sqDb = initDatabase(path.join(tmpDir, "perf.db"));
    const sqQueue = new SqliteEnterpriseQueue(sqDb);
    const sqliteQueueSamples = [];
    for (let i = 0; i < N; i++) {
      const t0 = performance.now();
      await sqQueue.enqueue({ tenant_id: "perf", kind: "scan", payload: { i } });
      const job = await sqQueue.claimNext("perf-w1");
      await sqQueue.complete(job.job_id, "perf-w1", { ok: true });
      sqliteQueueSamples.push(performance.now() - t0);
    }
    sqDb.close();

    // 6. Real PostgreSQL 15 queue enqueue -> claim -> complete (N=30)
    const pgUrl = process.env.TEST_POSTGRES_URL || "postgres://postgres@127.0.0.1:5432/postgres";
    const pgResult = { status: "NOT_RUN", reason: "PostgreSQL endpoint was not available", samples: [] };
    const adminPool = new Pool({ connectionString: pgUrl, connectionTimeoutMillis: 3000 });
    let pgPool;
    let dbName;
    try {
      await adminPool.query("SELECT 1");
      dbName = `perf_pg_${Date.now()}`;
      await adminPool.query(`CREATE DATABASE ${dbName}`);
      pgPool = new Pool({ connectionString: pgUrl.replace(/\/[^/]+$/, `/${dbName}`), connectionTimeoutMillis: 3000 });
      await runPostgresMigrations(pgPool, "up");
      const pgQueue = new PostgresJobQueue(pgPool);
      for (let i = 0; i < N; i++) {
        const t0 = performance.now();
        await pgQueue.enqueue({ tenant_id: "perf", kind: "scan", payload: { i } });
        const job = await pgQueue.claimNext("perf-w1");
        await pgQueue.complete(job.job_id, "perf-w1", { ok: true });
        pgResult.samples.push(performance.now() - t0);
      }
      pgResult.status = "PASS";
      pgResult.reason = undefined;
    } catch (err) {
      const code = typeof err === "object" && err !== null && "code" in err ? String(err.code) : "";
      if (!["ECONNREFUSED", "ETIMEDOUT", "ENOTFOUND", "28P01", "3D000"].includes(code)) throw err;
      pgResult.reason = `PostgreSQL NOT_RUN (${code || "connection/setup error"}): ${err instanceof Error ? err.message : String(err)}`;
    } finally {
      if (pgPool) await pgPool.end();
      if (dbName) await adminPool.query(`DROP DATABASE IF EXISTS ${dbName}`).catch(() => undefined);
      await adminPool.end();
    }

    // 7. Native SBOM generation (this repo's manifest fixture, N=30)
    const sbomFixtureDir = path.join(tmpDir, "sbom-proj");
    fs.mkdirSync(sbomFixtureDir, { recursive: true });
    fs.copyFileSync(path.join(ROOT, "package.json"), path.join(sbomFixtureDir, "package.json"));
    if (fs.existsSync(path.join(ROOT, "package-lock.json"))) {
      fs.copyFileSync(path.join(ROOT, "package-lock.json"), path.join(sbomFixtureDir, "package-lock.json"));
    }
    const sbomColdStart = performance.now();
    generateProjectMlBom(sbomFixtureDir);
    const sbomColdMs = Math.round((performance.now() - sbomColdStart) * 1000) / 1000;
    const sbomWarmSamples = [];
    for (let i = 0; i < N; i++) {
      const t0 = performance.now();
      generateProjectMlBom(sbomFixtureDir);
      sbomWarmSamples.push(performance.now() - t0);
    }

    const report = {
      execution_env: getRunLocation(),
      data_label: "FIXTURE_AND_SYNTHETIC",
      measured_at: new Date().toISOString(),
      node_version: process.version,
      platform: `${process.platform}/${process.arch}`,
      iterations_per_stage: N,
      stages: {
        pickle_vm_parse_scan: {
          cold_ms: pickleColdMs,
          warm_cache_off: stats(pickleWarmSamples),
        },
        native_safetensors_scan: {
          cold_ms: nativeScanColdMs,
          warm_cache_off: stats(scanParseSamples),
          serialization_warm: stats(serializeSamples),
        },
        shared_composite_cache: {
          cache_write_ms: stats(cacheWriteSamples),
          cache_on_hit_ms: stats(cacheHitSamples),
        },
        persistent_python_worker_ipc: {
          cold_spawn_and_first_ping_ms: workerColdSpawnMs,
          warm_ipc_ping_ms: stats(workerWarmSamples),
        },
        sqlite_queue_roundtrip: stats(sqliteQueueSamples),
        postgres15_queue_roundtrip: pgResult.status === "PASS"
          ? { status: pgResult.status, ...stats(pgResult.samples) }
          : { status: pgResult.status, reason: pgResult.reason },
        native_sbom_generation: {
          cold_ms: sbomColdMs,
          warm_cache_off: stats(sbomWarmSamples),
        },
      },
      tool_coverage_note:
        "This profiler times native stages, cache, worker IPC, SQLite, and native SBOM generation. External model scanners and generators are measured separately by doctor and scripts/scan-real-model-fixtures.mjs; their timings are not included here.",
    };

    const outPath = path.join(OUT_DIR, "perf-baseline.json");
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2), "utf8");
    console.log(JSON.stringify(report, null, 2));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
