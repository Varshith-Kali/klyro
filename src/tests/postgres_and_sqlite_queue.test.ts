import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { Pool } from "pg";
import { afterAll, describe, expect, it } from "vitest";
import { initDatabase } from "../../server/db.ts";
import { PostgresJobQueue, runPostgresMigrations } from "../../server/storage/postgres-queue.ts";
import { EvidenceStore } from "../../server/storage/evidence-store.ts";
import { PostgresEvidenceStore } from "../../server/storage/postgres-evidence-store.ts";
import { SigningKeyring } from "../../server/security.ts";
import { SqliteEnterpriseQueue } from "../../server/storage/sqlite-queue-adapter.ts";
import type { AsyncJobQueue } from "../../server/storage/types.ts";
import { EnterpriseWorkerService, PoisonJobError } from "../../server/worker-service.ts";
import { POSTGRES_READY, POSTGRES_TEST_URL } from "../../tests/helpers/postgres-ready.ts";

const PG_URL = POSTGRES_TEST_URL;
const tmpDirs: string[] = [];

afterAll(() => {
  for (const d of tmpDirs) fs.rmSync(d, { recursive: true, force: true });
});

async function runQueueParitySuite(createQueue: () => Promise<{ queue: AsyncJobQueue; cleanup: () => Promise<void> }>) {
  const { queue, cleanup } = await createQueue();
  try {
    // 1. Priority lanes: urgent > normal > bulk
    await queue.enqueue({ tenant_id: "t1", kind: "scan", lane: "bulk", payload: { n: "bulk" } });
    await queue.enqueue({ tenant_id: "t1", kind: "scan", lane: "normal", payload: { n: "normal" } });
    await queue.enqueue({ tenant_id: "t1", kind: "scan", lane: "urgent", payload: { n: "urgent" } });

    const c1 = await queue.claimNext("w1");
    const c2 = await queue.claimNext("w2");
    const c3 = await queue.claimNext("w3");
    expect(c1?.lane).toBe("urgent");
    expect(c2?.lane).toBe("normal");
    expect(c3?.lane).toBe("bulk");
    await queue.complete(c1!.job_id, "w1", { ok: 1 });
    await queue.complete(c2!.job_id, "w2", { ok: 2 });
    await queue.complete(c3!.job_id, "w3", { ok: 3 });

    // 2. Idempotency deduplication
    const first = await queue.enqueue({
      tenant_id: "t1",
      kind: "scan",
      idempotency_key: "idem-key-1",
      payload: { target: "a" },
    });
    const dup = await queue.enqueue({
      tenant_id: "t1",
      kind: "scan",
      idempotency_key: "idem-key-1",
      payload: { target: "a" },
    });
    expect(first.deduplicated).toBe(false);
    expect(dup.deduplicated).toBe(true);
    expect(dup.job.job_id).toBe(first.job.job_id);
    const claimedIdem = await queue.claimNext("w1");
    await queue.complete(claimedIdem!.job_id, "w1", { done: true });

    // 3. Bytes-in-flight admission control & per-tenant fairness quota
    const big1 = await queue.enqueue({
      tenant_id: "t-fair-1",
      kind: "scan",
      estimated_bytes: 800_000,
      payload: { idx: 1 },
    });
    await queue.enqueue({
      tenant_id: "t-fair-1",
      kind: "scan",
      estimated_bytes: 800_000,
      payload: { idx: 2 },
    });
    const smallT2 = await queue.enqueue({
      tenant_id: "t-fair-2",
      kind: "scan",
      estimated_bytes: 100_000,
      payload: { idx: 3 },
    });

    const b1 = await queue.claimNext("w1", { maxBytesInFlight: 1_000_000, maxConcurrentPerTenant: 1 });
    expect(b1?.job_id).toBe(big1.job.job_id);
    // Second 800 KB job exceeds remaining 200 KB budget and tenant-1 concurrency=1, so tenant-2 small job is picked
    const b2 = await queue.claimNext("w2", { maxBytesInFlight: 1_000_000, maxConcurrentPerTenant: 1 });
    expect(b2?.job_id).toBe(smallT2.job.job_id);
    // Remaining budget is 100 KB so big2 cannot start until b1 completes
    const b3 = await queue.claimNext("w3", { maxBytesInFlight: 1_000_000, maxConcurrentPerTenant: 1 });
    expect(b3).toBeNull();
    await queue.complete(b1!.job_id, "w1", { ok: true });
    await queue.complete(b2!.job_id, "w2", { ok: true });
    const b4 = await queue.claimNext("w3", { maxBytesInFlight: 1_000_000, maxConcurrentPerTenant: 1 });
    expect(b4).not.toBeNull();
    await queue.complete(b4!.job_id, "w3", { ok: true });

    // 4. Lease heartbeat & expired lease reclamation (worker crash drill)
    await queue.enqueue({ tenant_id: "t1", kind: "scan", max_attempts: 3, payload: { crash: true } });
    const crashed = await queue.claimNext("dead-worker", { leaseMs: 250 });
    expect(crashed).not.toBeNull();
    expect(await queue.heartbeat(crashed!.job_id, "dead-worker", 250)).toBe(true);
    await new Promise((r) => setTimeout(r, 320));
    const reclaimed = await queue.reclaimExpiredLeases();
    expect(reclaimed).toBeGreaterThanOrEqual(1);
    const recovered = await queue.claimNext("live-worker");
    expect(recovered?.job_id).toBe(crashed!.job_id);
    expect(recovered?.attempts).toBe(2);
    await queue.complete(recovered!.job_id, "live-worker", { recovered: true });

    // 5. Poison-job quarantine goes straight to DLQ without retry exhaustion
    const poison = await queue.enqueue({ tenant_id: "t1", kind: "poison_kind", max_attempts: 5, payload: { bad: 1 } });
    const pClaim = await queue.claimNext("w1");
    expect(pClaim?.job_id).toBe(poison.job.job_id);
    const pRes = await queue.failOrRetry(pClaim!.job_id, "w1", "Corrupt header magic", { poison: true });
    expect(pRes.state).toBe("poisoned");
    const dlq = await queue.listDlq("t1");
    expect(dlq.some((d) => d.job_id === poison.job.job_id)).toBe(true);

    // 6. Concurrent multi-worker claim via EnterpriseWorkerService (zero double-processing)
    const processedIds = new Map<string, number>();
    const totalBatch = 24;
    for (let i = 0; i < totalBatch; i++) {
      await queue.enqueue({ tenant_id: `tenant-${i % 3}`, kind: "fast_echo", payload: { i } });
    }
    await queue.enqueue({ tenant_id: "tenant-0", kind: "poison_handler", payload: { bad: true } });

    const service = new EnterpriseWorkerService(queue, { workerCount: 4, leaseMs: 5_000, pollIntervalMs: 10 });
    service.registerHandler("fast_echo", async (job) => {
      processedIds.set(job.job_id, (processedIds.get(job.job_id) ?? 0) + 1);
      await new Promise((r) => setTimeout(r, 5));
      return { echoed: job.payload.i };
    });
    service.registerHandler("poison_handler", async () => {
      throw new PoisonJobError("Unparseable poison input");
    });

    service.start();
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      const m = service.getMetrics();
      if (m.jobs_completed >= totalBatch && m.jobs_poisoned >= 1) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    const drain = await service.drain(3_000);
    expect(drain.drained).toBe(true);
    expect(processedIds.size).toBe(totalBatch);
    for (const [, count] of processedIds) {
      expect(count).toBe(1); // Zero double processing
    }

    const signals = await queue.getAutoscalingSignals();
    expect(signals.backend).toBe(queue.backend);
    expect(signals.dlq_total).toBeGreaterThanOrEqual(2);
  } finally {
    await cleanup();
  }
}

describe("Workstream 3 — Enterprise Queue Parity on SQLite and Real PostgreSQL 15 (CLOUD_RUN)", () => {
  it("passes full enterprise queue, worker, lease-reclaim, DLQ & backup/restore suite on SQLite", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sqlite-q-"));
    tmpDirs.push(dir);
    const dbPath = path.join(dir, "app.db");
    const db = initDatabase(dbPath);

    await runQueueParitySuite(async () => ({
      queue: new SqliteEnterpriseQueue(db, { leaseMs: 5_000 }),
      cleanup: async () => {
        // Backup & restore verification before closing
        const backupPath = path.join(dir, "backup.db");
        db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
        fs.copyFileSync(dbPath, backupPath);
        const restored = initDatabase(backupPath);
        const count = (restored.prepare("SELECT COUNT(*) AS c FROM jobs").get() as { c: number }).c;
        expect(count).toBeGreaterThan(20);
        restored.close();
        db.close();
      },
    }));
  });

  it.skipIf(!POSTGRES_READY)("passes migrations up/down/up and full FOR UPDATE SKIP LOCKED parity suite on real PostgreSQL 15", async () => {
    const adminPool = new Pool({ connectionString: PG_URL });
    const dbName = `platform_test_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    await adminPool.query(`CREATE DATABASE ${dbName}`);

    const testUrl = PG_URL.replace(/\/[^/]+$/, `/${dbName}`);
    const testPool = new Pool({ connectionString: testUrl, max: 16 });

    try {
      // Verify forward, rollback, and re-apply migrations cleanly
      const up1 = await runPostgresMigrations(testPool, "up");
      expect(up1.direction).toBe("up");
      const tablesBefore = await testPool.query(
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename",
      );
      expect(tablesBefore.rows.map((r) => r.tablename)).toContain("jobs");
      expect(tablesBefore.rows.map((r) => r.tablename)).toContain("osv_cache");
      expect(tablesBefore.rows.map((r) => r.tablename)).toContain("evidence_records");
      expect(tablesBefore.rows.map((r) => r.tablename)).toContain("evidence_coverage_gaps");

      // Compare the relational evidence queries against SQLite using identical records.
      const pairDir = fs.mkdtempSync(path.join(os.tmpdir(), "evidence-parity-"));
      tmpDirs.push(pairDir);
      const sqlite = initDatabase(path.join(pairDir, "evidence.sqlite"));
      const sqliteStore = new EvidenceStore(sqlite, new SigningKeyring(sqlite));
      const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
      const signer = {
        sign(message: string) {
          return { key_id: "pg-evidence-test", signature_hex: crypto.sign(null, Buffer.from(message), privateKey).toString("hex"),
            verifying_key_hex: (publicKey.export({ format: "der", type: "spki" }) as Buffer).toString("hex") };
        },
        verify(message: string, signatureHex: string, keyId?: string) {
          return { valid: keyId === "pg-evidence-test" && crypto.verify(null, Buffer.from(message), publicKey, Buffer.from(signatureHex, "hex")), key_id: keyId || null };
        },
      };
      const pgStore = new PostgresEvidenceStore(testPool, signer);
      const sample = (scanId: string, fingerprints: string[]) => ({
        scan_id: scanId, tenant_id: "parity-tenant", timestamp: "2026-01-01T00:00:00.000Z",
        artifact: { file_name: "model.bin", sha256: "b".repeat(64), format: "pickle", size_bytes: 64 },
        consensus: { merged_verdict: "review", per_tool: [{ tool: "native", tool_version: "1", outcome: "review", duration_ms: 4, command_hash: "abc" }] },
        findings: fingerprints.map((fingerprint) => ({ id: fingerprint, fingerprint, severity: "medium", category: "pickle", title: fingerprint, tool: "native", evidence: ["static"] })),
        sbom: { components: [{ type: "machine-learning-model", name: "model", version: "1", purl: "pkg:generic/model@1", licenses: [{ id: "MIT" }] }], vulnerabilities: [] },
        policy_result: { policy_name: "test", policy_version: "1", verdict: "WARN", reasons: [] },
      });
      const base = sample("parity-scan-a", ["shared"]);
      const target = sample("parity-scan-b", ["shared", "new"]);
      const gap = { coverage_class: "HEADER_ONLY", bytes_inspected: 16, bytes_skipped: 48, support_tier: "TIER_2", gaps: [{ gap_id: "g1", analyzer: "tf", reason: "unsupported", support_tier: "TIER_2", remediation: "review" }] };
      sqliteStore.ingestScan(base, gap);
      sqliteStore.ingestScan(target);
      await pgStore.ingestScan(base, gap);
      await pgStore.ingestScan(target);
      const sqliteArtifact = sqlite.prepare("SELECT disposition,coverage_class,bytes_inspected,skip_reason,artifact_json FROM evidence_artifacts WHERE scan_id=?").get(base.scan_id) as Record<string, unknown>;
      const pgArtifact = (await testPool.query("SELECT disposition,coverage_class,bytes_inspected,skip_reason,artifact_json FROM evidence_artifacts WHERE scan_id=$1", [base.scan_id])).rows[0];
      expect(pgArtifact.disposition).toBe(sqliteArtifact.disposition);
      expect(Number(pgArtifact.bytes_inspected)).toBe(sqliteArtifact.bytes_inspected);
      expect(pgArtifact.skip_reason).toBe(sqliteArtifact.skip_reason);
      expect(pgArtifact.artifact_json).toEqual(JSON.parse(String(sqliteArtifact.artifact_json)));
      const normalized = (rows: Array<Record<string, unknown>>) => rows.map((row) => ({ fingerprint: row.fingerprint, severity: row.severity, title: row.title }));
      expect(normalized(await pgStore.listFindings("parity-tenant", "parity-scan-b"))).toEqual(normalized(sqliteStore.listFindings("parity-tenant", "parity-scan-b")));
      expect((await pgStore.listCoverageGaps("parity-tenant")).map((r) => r.gap_id)).toEqual(sqliteStore.listCoverageGaps("parity-tenant").map((r) => r.gap_id));
      expect((await pgStore.diffScans("parity-tenant", "parity-scan-a", "parity-scan-b")).map((r) => r.change)).toEqual(sqliteStore.diffScans("parity-tenant", "parity-scan-a", "parity-scan-b").map((r) => r.change));
      expect((await pgStore.verifyChain("parity-tenant")).valid).toBe(true);
      expect((await testPool.query("SELECT COUNT(*)::int AS n FROM evidence_records WHERE tenant_id='parity-tenant'")).rows[0].n).toBe(2);
      const concurrent = sample("parity-concurrent", ["shared"]);
      const concurrentResults = await Promise.all([pgStore.ingestScan(concurrent), pgStore.ingestScan(concurrent)]);
      expect(concurrentResults[0].record_id).toBe(concurrentResults[1].record_id);
      expect(await pgStore.verifyChain("parity-tenant")).toEqual({ valid: true, records: 3 });
      sqlite.close();

      const down1 = await runPostgresMigrations(testPool, "down");
      expect(down1.direction).toBe("down");
      const tablesAfterDown = await testPool.query(
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public'",
      );
      expect(tablesAfterDown.rows).toHaveLength(0);

      const up2 = await runPostgresMigrations(testPool, "up");
      expect(up2.direction).toBe("up");

      await runQueueParitySuite(async () => ({
        queue: new PostgresJobQueue(testPool, { leaseMs: 5_000 }),
        cleanup: async () => {},
      }));
    } finally {
      await testPool.end();
      await adminPool.query(
        `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
        [dbName],
      );
      await adminPool.query(`DROP DATABASE IF EXISTS ${dbName}`);
      await adminPool.end();
    }
  });
});
