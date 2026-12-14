import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  computeCompositeResultCacheKey,
  LocalFilesystemObjectStore,
  SharedResultCache,
} from "../../server/cache/object-cache.ts";
import { executeScanDag } from "../../server/dag/scan-dag.ts";
import { discoverSafeBatchFiles, runIsolatedBatch } from "../../server/workers/batch-guard.ts";
import {
  auditBomAgainstLockfile,
  buildCdxgenArgs,
  extractLockfileGroundTruth,
} from "../../server/workers/cdxgen-runner.ts";
import { PersistentToolWorkerPool } from "../../server/workers/tool-worker-pool.ts";
import {
  encodeFrame,
  FrameDecoder,
  validateWorkerResponse,
  type WorkerResponse,
} from "../../server/workers/tool-worker-protocol.ts";

const ROOT = process.cwd();
const PYTHON = process.platform === "win32" ? "python" : "python3";
const tmpDirs: string[] = [];
function makeTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterAll(() => {
  for (const d of tmpDirs) {
    fs.rmSync(d, { recursive: true, force: true });
  }
});

describe("Workstream 1 — Persistent Tool Workers, Batch Guard, Cache & DAG (CLOUD_RUN)", () => {
  it("encodes and decodes framed length-prefixed JSON IPC and rejects schema violations", () => {
    const validRes: WorkerResponse = {
      id: "req-1",
      ok: true,
      status: "clean",
      tool: "modelaudit_picklescan",
      findings: [],
      rss_bytes: 123456,
      jobs_handled: 1,
    };
    const encoded = encodeFrame(validRes);
    const decoder = new FrameDecoder();
    // Feed in fragmented chunks plus a stray non-numeric noise line before the frame
    const noisy = Buffer.concat([Buffer.from("DeprecationWarning: noisy import\n", "utf8"), encoded]);
    const half = Math.floor(noisy.length / 2);
    expect(decoder.push(noisy.subarray(0, half))).toEqual([]);
    const decoded = decoder.push(noisy.subarray(half));
    expect(decoded).toHaveLength(1);
    expect(decoded[0].id).toBe("req-1");
    expect(decoded[0].status).toBe("clean");

    const invalid = validateWorkerResponse({ id: "", ok: "yes", status: "bogus" });
    expect(invalid.valid).toBe(false);
    expect(invalid.errors.length).toBeGreaterThanOrEqual(3);
  });

  it("runs real Python persistent worker: health ping, honest tool_unavailable, job recycling, crash recovery, and timeout isolation", async () => {
    const pool = new PersistentToolWorkerPool({
      rootDir: ROOT,
      pythonExecutable: PYTHON,
      maxJobsPerWorker: 2,
      defaultTimeoutMs: 5_000,
      maxConcurrencyPerTool: 2,
    });

    try {
      const h1 = await pool.ping("modelaudit_picklescan", 5_000);
      expect(h1.tool).toBe("modelaudit_picklescan");
      // In cloud without installed scanner packages, worker must honestly report tool_unavailable with real ImportError
      expect(["ok", "tool_unavailable"]).toContain(h1.status);
      expect(typeof h1.rss_bytes).toBe("number");

      const r1 = await pool.scanBytes("modelaudit_picklescan", "sample.pkl", Buffer.from([0x80, 0x04, 0x2e]));
      expect(["clean", "suspicious", "malicious", "tool_unavailable"]).toContain(r1.status);
      if (r1.status === "tool_unavailable") {
        expect(r1.error_message || "").toMatch(/No module named|unavailable|import/i);
      }

      const r2 = await pool.scanBytes("modelaudit_picklescan", "sample2.pkl", Buffer.from([0x80, 0x04, 0x2e]));
      expect(["clean", "suspicious", "malicious", "tool_unavailable"]).toContain(r2.status);

      // maxJobsPerWorker=2 must trigger a clean recycle after the 2nd job
      const snapAfter2 = pool.getAllHealth().find((s) => s.tool === "modelaudit_picklescan")!;
      expect(snapAfter2.recycles).toBeGreaterThanOrEqual(1);

      // Next request respawns transparently
      const r3 = await pool.scanBytes("modelaudit_picklescan", "sample3.pkl", Buffer.from([0x80, 0x04, 0x2e]));
      expect(["clean", "suspicious", "malicious", "tool_unavailable"]).toContain(r3.status);
    } finally {
      await pool.shutdownAll();
    }

    // Timeout & process-tree kill isolation test using a temporary slow python script
    const slowDir = makeTmp("worker-slow-");
    const slowScript = path.join(slowDir, "hang_worker.py");
    fs.writeFileSync(
      slowScript,
      "import sys, time\nfor line in sys.stdin:\n    time.sleep(30)\n",
      "utf8",
    );
    const slowPool = new PersistentToolWorkerPool({
      rootDir: ROOT,
      pythonExecutable: PYTHON,
      workerScriptPath: slowScript,
      defaultTimeoutMs: 250,
    });
    try {
      const t0 = Date.now();
      const timedOut = await slowPool.scanBytes("fickling", "hang.pkl", Buffer.from("abc"), { timeoutMs: 200 });
      const elapsed = Date.now() - t0;
      expect(timedOut.ok).toBe(false);
      expect(timedOut.error_code).toBe("WORKER_TIMEOUT");
      expect(elapsed).toBeLessThan(3_000);
    } finally {
      await slowPool.shutdownAll();
    }
  });

  it("deduplicates 50 hard links, skips symlinks, and isolates per-item timeouts without hanging the batch", async () => {
    const dir = makeTmp("batch-50-hardlinks-");
    const baseFile = path.join(dir, "model_00.bin");
    fs.writeFileSync(baseFile, Buffer.from("BENIGN_TENSOR_FIXTURE_DATA"));
    for (let i = 1; i < 50; i++) {
      fs.linkSync(baseFile, path.join(dir, `model_${String(i).padStart(2, "0")}.bin`));
    }
    const separateSlowFile = path.join(dir, "slow_item.bin");
    fs.writeFileSync(separateSlowFile, Buffer.from("SLOW_FIXTURE_ITEM"));
    // Create a symlink loop to verify lstatSync refuses to follow it
    const linkPath = path.join(dir, "loop_link");
    fs.symlinkSync(dir, linkPath);

    const discovered = discoverSafeBatchFiles(dir);
    expect(discovered.files).toHaveLength(51);
    expect(discovered.skippedSymlinks).toContain(linkPath);

    let scannedCalls = 0;
    const summary = await runIsolatedBatch(
      discovered.files,
      discovered.skippedSymlinks,
      async (item, signal) => {
        scannedCalls++;
        if (path.basename(item.path) === "slow_item.bin") {
          await new Promise<void>((resolve, reject) => {
            const t = setTimeout(resolve, 10_000);
            signal.addEventListener("abort", () => {
              clearTimeout(t);
              reject(new Error("aborted"));
            });
          });
        }
        return { scanned: path.basename(item.path) };
      },
      { concurrency: 4, perItemTimeoutMs: 120 },
    );

    // 50 hard links collapsed to 1 scan + 1 slow item = 2 unique inodes scanned
    expect(scannedCalls).toBe(2);
    expect(summary.unique_inodes_scanned).toBe(2);
    expect(summary.deduplicated_aliases).toBe(49);
    expect(summary.skipped_symlinks).toBe(1);
    expect(summary.succeeded).toBe(50);
    expect(summary.timed_out).toBe(1);
    expect(summary.total_duration_ms).toBeLessThan(2_000);
  });

  it("enforces composite cache key invalidation and achieves <50ms warm cache hits", async () => {
    const cacheDir = makeTmp("obj-cache-");
    const store = new LocalFilesystemObjectStore(cacheDir);
    const cache = new SharedResultCache(store);

    const baseParts = {
      contentSha256: crypto.createHash("sha256").update("artifact-bytes").digest("hex"),
      toolName: "modelaudit_picklescan",
      toolVersion: "0.2.2",
      args: { strict: true, mode: "full" },
      rulesVersion: "v2",
    };

    // Canonical arg order must produce identical keys
    const k1 = computeCompositeResultCacheKey(baseParts);
    const k2 = computeCompositeResultCacheKey({ ...baseParts, args: { mode: "full", strict: true } });
    expect(k1).toBe(k2);

    // Changing toolVersion, args, or rulesVersion must invalidate key
    expect(computeCompositeResultCacheKey({ ...baseParts, toolVersion: "0.2.3" })).not.toBe(k1);
    expect(computeCompositeResultCacheKey({ ...baseParts, rulesVersion: "v3" })).not.toBe(k1);
    expect(computeCompositeResultCacheKey({ ...baseParts, args: { strict: false, mode: "full" } })).not.toBe(k1);

    const miss = await cache.getJson<{ verdict: string }>(baseParts);
    expect(miss.hit).toBe(false);

    await cache.setJson(baseParts, { verdict: "CLEAN" });
    const t0 = performance.now();
    const hit = await cache.getJson<{ verdict: string }>(baseParts);
    const hitMs = performance.now() - t0;
    expect(hit.hit).toBe(true);
    expect(hit.value?.verdict).toBe("CLEAN");
    expect(hitMs).toBeLessThan(50);
  });

  it("schedules scan DAG: cache short-circuit, parallel tools, off-critical-path SBOM unless policy requires it", async () => {
    const cache = new SharedResultCache(new LocalFilesystemObjectStore(makeTmp("dag-cache-")));
    let nativeRuns = 0;
    let extRuns = 0;
    let sbomRuns = 0;

    const sha = crypto.createHash("sha256").update("dag-fixture").digest("hex");

    // 1. policyRequiresSbom=false -> SBOM runs off critical path
    const res1 = await executeScanDag({
      contentSha256: sha,
      rulesVersion: "rules-1",
      args: { format: "safetensors" },
      cache,
      policyRequiresSbom: false,
      runNative: async () => {
        nativeRuns++;
        return { verdict: "CLEAN" };
      },
      externalTools: [
        {
          toolName: "modelaudit",
          toolVersion: "0.2.2",
          applicable: true,
          run: async () => {
            extRuns++;
            await new Promise((r) => setTimeout(r, 20));
            return { findings: 0 };
          },
        },
        {
          toolName: "fickling",
          toolVersion: "0.1.7",
          applicable: false,
          run: async () => {
            extRuns++;
            return { findings: 0 };
          },
        },
      ],
      runSbom: async () => {
        sbomRuns++;
        await new Promise((r) => setTimeout(r, 150));
        return { components: 12 };
      },
    });

    expect(res1.cache_hit).toBe(false);
    expect(res1.sbom_result).toBeNull();
    expect(res1.sbom_pending).not.toBeNull();
    expect(res1.total_critical_path_ms).toBeLessThan(120);
    expect(res1.tool_results.find((t) => t.toolName === "fickling")?.skipped).toBe(true);
    expect(nativeRuns).toBe(1);
    expect(extRuns).toBe(1);
    const awaitedSbom = await res1.sbom_pending;
    expect(awaitedSbom?.components).toBe(12);
    expect(sbomRuns).toBe(1);

    // 2. Repeat unchanged scan hits cache without re-running native or external tools
    const res2 = await executeScanDag({
      contentSha256: sha,
      rulesVersion: "rules-1",
      args: { format: "safetensors" },
      cache,
      policyRequiresSbom: false,
      runNative: async () => {
        nativeRuns++;
        return { verdict: "CLEAN" };
      },
      externalTools: [
        {
          toolName: "modelaudit",
          toolVersion: "0.2.2",
          applicable: true,
          run: async () => {
            extRuns++;
            return { findings: 0 };
          },
        },
        {
          toolName: "fickling",
          toolVersion: "0.1.7",
          applicable: false,
          run: async () => {
            extRuns++;
            return { findings: 0 };
          },
        },
      ],
      runSbom: async () => {
        sbomRuns++;
        return { components: 12 };
      },
    });
    expect(res2.cache_hit).toBe(true);
    expect(nativeRuns).toBe(1);
    expect(extRuns).toBe(1);
    expect(res2.total_critical_path_ms).toBeLessThan(50);

    // 3. policyRequiresSbom=true invalidates cache key and waits for SBOM on critical path
    const res3 = await executeScanDag({
      contentSha256: sha,
      rulesVersion: "rules-1",
      args: { format: "safetensors" },
      cache,
      policyRequiresSbom: true,
      runNative: async () => {
        nativeRuns++;
        return { verdict: "CLEAN" };
      },
      externalTools: [],
      runSbom: async () => {
        sbomRuns++;
        return { components: 12 };
      },
    });
    expect(res3.cache_hit).toBe(false);
    expect(res3.sbom_result?.components).toBe(12);
    expect(res3.sbom_pending).toBeNull();
  });

  it("builds verified cdxgen flags and audits BOM completeness against real lockfile ground truth", () => {
    const profile = buildCdxgenArgs("/repo", "/tmp/bom.json", {
      profile: "fast_manifest",
      projectType: "js",
      failOnError: true,
    });
    expect(profile.args).toContain("--no-install-deps");
    expect(profile.args).toContain("--no-recurse");
    expect(profile.args).toContain("--fail-on-error");
    expect(profile.args).toContain("-t");
    expect(profile.args).toContain("js");

    const dir = makeTmp("cdxgen-lock-");
    fs.writeFileSync(
      path.join(dir, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": { name: "fixture-app", version: "1.0.0" },
          "node_modules/express": { version: "4.21.2" },
          "node_modules/a/node_modules/lodash": { version: "4.17.21" },
          "node_modules/fsevents": { version: "2.3.3", optional: true },
        },
      }),
      "utf8",
    );
    fs.writeFileSync(path.join(dir, "requirements.txt"), "requests==2.32.3\n", "utf8");

    const truth = extractLockfileGroundTruth(dir);
    expect(truth).toHaveLength(4);

    // Simulate a BOM missing the nested alias and optional entry
    const audit = auditBomAgainstLockfile(truth, [
      { type: "library", name: "express", version: "4.21.2", purl: "pkg:npm/express@4.21.2" },
      { type: "library", name: "requests", version: "2.32.3", purl: "pkg:pypi/requests@2.32.3" },
    ]);
    expect(audit.expected_count).toBe(4);
    expect(audit.matched_count).toBe(2);
    expect(audit.missing_tuples).toHaveLength(2);
    expect(audit.root_cause_breakdown.nested_or_alias_missing).toBe(1);
    expect(audit.root_cause_breakdown.optional_missing).toBe(1);
    const scoped = { ecosystem: "npm" as const, name: "@ai-sdk/gateway", version: "3.0.252", source: "package-lock.json", is_nested_or_alias: false, is_optional: false, is_dev: false };
    expect(auditBomAgainstLockfile([scoped], [
      { type: "library", group: "@ai-sdk", name: "gateway", version: "3.0.252" },
    ]).missing_tuples).toEqual([]);
    expect(auditBomAgainstLockfile([scoped], [
      { type: "library", name: "gateway", version: "3.0.252", purl: "pkg:npm/%40ai-sdk/gateway@3.0.252" },
    ]).missing_tuples).toEqual([]);
    expect(auditBomAgainstLockfile([{ ...scoped, ecosystem: "pypi", name: "typing_extensions", version: "4.15.0" }], [
      { type: "library", name: "typing-extensions", version: "4.15.0", purl: "pkg:pypi/typing-extensions@4.15.0" },
    ]).missing_tuples).toEqual([]);
  });
});
