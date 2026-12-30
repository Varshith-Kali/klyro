import "../scripts/require-node.mjs";
import "./load-environment.ts";
import path from "node:path";
import { Pool } from "pg";
import { resolveEnv } from "./brand-config.ts";
import { initDatabase } from "./db.ts";
import { buildInertCorpus, fingerprintBuffer } from "./scanner.ts";
import { PostgresJobQueue, runPostgresMigrations } from "./storage/postgres-queue.ts";
import { SqliteEnterpriseQueue } from "./storage/sqlite-queue-adapter.ts";
import type { AsyncJobQueue } from "./storage/types.ts";
import { inspectByTaxonomy } from "./taxonomy.ts";
import { EnterpriseWorkerService } from "./worker-service.ts";

/**
 * Standalone horizontal worker process entrypoint (`npm run worker`).
 * Connects to PostgreSQL when DATABASE_URL is set, otherwise SQLite.
 * Supports graceful SIGINT/SIGTERM drain and live heartbeat/lease renewal.
 */
async function main() {
  const databaseUrl = process.env.DATABASE_URL?.trim();
  const concurrency = Math.max(1, Math.min(32, Number(process.env.WORKER_CONCURRENCY || 4)));
  const workerId = process.env.WORKER_ID || `worker-${process.pid}`;

  let queue: AsyncJobQueue;
  let pgPool: Pool | null = null;
  let sqliteDb: ReturnType<typeof initDatabase> | null = null;

  if (databaseUrl) {
    pgPool = new Pool({ connectionString: databaseUrl, max: Math.max(8, concurrency * 2) });
    await runPostgresMigrations(pgPool, "up");
    queue = new PostgresJobQueue(pgPool, {
      maxConcurrentPerTenant: Number(process.env.WORKER_MAX_PER_TENANT || 4),
      maxBytesInFlight: Number(process.env.WORKER_MAX_BYTES_IN_FLIGHT || 512 * 1024 * 1024),
    });
  } else {
    const dbPath = resolveEnv("KLYRO_DB_PATH", "WARDEN_DB_PATH", "/tmp/klyro-enterprise.db").value;
    sqliteDb = initDatabase(dbPath);
    queue = new SqliteEnterpriseQueue(sqliteDb, {
      maxConcurrentPerTenant: Number(process.env.WORKER_MAX_PER_TENANT || 4),
      maxBytesInFlight: Number(process.env.WORKER_MAX_BYTES_IN_FLIGHT || 512 * 1024 * 1024),
    });
  }

  const service = new EnterpriseWorkerService(queue, {
    workerCount: concurrency,
    pollIntervalMs: Number(process.env.WORKER_POLL_MS || 200),
    leaseMs: Number(process.env.WORKER_LEASE_MS || 30_000),
  });

  service.registerHandler("scan_fixture", async (job, ctx) => {
    const fixtureName = String(job.payload.fixture_name || "");
    const fixture = buildInertCorpus(4096).find((f) => f.name === fixtureName);
    if (!fixture) throw new Error(`Unknown fixture '${fixtureName}'`);
    await ctx.saveCheckpoint({ stage: "inspecting", fixture: fixtureName });
    if (ctx.signal.aborted) throw new Error("Cancelled");
    const fp = fingerprintBuffer(fixture.name, fixture.bytes, false, `worker:${workerId}`);
    const tax = inspectByTaxonomy(fixture.name, fixture.bytes);
    await ctx.saveCheckpoint({ stage: "completed", sha256: fp.sha256 });
    return {
      file_name: fixture.name,
      sha256: fp.sha256,
      findings_count: tax.findings.length,
      support_tier: tax.support_tier,
    };
  });

  service.start();
  console.log(
    JSON.stringify({
      event: "worker_started",
      worker_id: workerId,
      backend: databaseUrl ? "postgres" : "sqlite",
      concurrency,
    }),
  );

  const shutdown = async (signal: string) => {
    console.log(JSON.stringify({ event: "worker_draining", worker_id: workerId, signal }));
    await service.drain(15_000);
    if (pgPool) await pgPool.end();
    if (sqliteDb) sqliteDb.close();
    process.exit(0);
  };

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

main().catch((err) => {
  console.error("Worker service failed:", err);
  process.exit(1);
});
