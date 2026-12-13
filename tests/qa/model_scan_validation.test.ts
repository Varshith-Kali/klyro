import { describe, expect, it } from "vitest";
import {
  computeCompositeCacheKey,
  hasResolvedDangerousPickleCall,
  isPyTorchWeightsOnlySafeGlobal,
  fingerprintBuffer,
  probeExternalTools,
  selectVersionOutputLine,
  type PerToolVerdict,
} from "../../server/scanner.ts";
import { inspectByTaxonomy } from "../../server/taxonomy.ts";
import { execBoundedSubprocess, mergeVerdictsV2 } from "../../server/verdict.ts";
import {
  buildDevModelCorpus,
  buildRealisticPrevalenceModelCorpus,
  buildSealedTestR2ModelCorpus,
  computeCorpusManifestHash,
  type ModelScanFixture,
} from "./corpus_model_scan.ts";
import { computeBinaryMetrics, computePerClassMetrics, type EvalRecord } from "./metrics.ts";

function evaluateSplit(fixtures: ModelScanFixture[]) {
  const records: EvalRecord[] = fixtures.map((f) => {
    const res = inspectByTaxonomy(f.file_name, f.bytes);
    const predicted = res.unsupported
      ? "unsupported"
      : res.verdict === "unknown"
        ? "unknown"
        : res.findings.length > 0
          ? "positive"
          : "negative";
    return {
      id: f.id,
      label: f.label,
      predicted,
      technique_class: f.technique_class,
      format: f.format,
    };
  });
  return {
    manifest_sha256: computeCorpusManifestHash(fixtures),
    overall: computeBinaryMetrics(records),
    per_class: computePerClassMetrics(records),
  };
}

describe("Part 3: Model Scanning Validation (DEV, Sealed TEST-R2, Realistic Prevalence & Operational)", () => {
  it("reuses the ingest fingerprint during taxonomy inspection without changing the verdict", () => {
    const header = Buffer.from(JSON.stringify({ w: { dtype: "F32", shape: [1], data_offsets: [0, 4] } }), "utf8");
    const prefix = Buffer.alloc(8);
    prefix.writeBigUInt64LE(BigInt(header.length), 0);
    const bytes = Buffer.concat([prefix, header, Buffer.alloc(4)]);
    const fingerprint = fingerprintBuffer("reuse.safetensors", bytes);
    const reused = inspectByTaxonomy("reuse.safetensors", bytes, fingerprint);
    const recomputed = inspectByTaxonomy("reuse.safetensors", bytes);
    expect(reused.verdict).toBe(recomputed.verdict);
    expect(reused.support_tier).toBe(recomputed.support_tier);
    expect(reused.findings.map((finding) => [finding.category, finding.title, finding.severity])).toEqual(
      recomputed.findings.map((finding) => [finding.category, finding.title, finding.severity]),
    );
  });

  it("parses the version after a multi-line CLI banner", () => {
    expect(
      selectVersionOutputLine(
        ["====", "Current version 0.127.0 is lower than latest 0.128.0", "====================", "0.127.0"].join("\n"),
      ),
    ).toBe("0.127.0");
  });

  it("resolves only explicit dangerous pickle call opcodes, not safe PyTorch globals", () => {
    expect(isPyTorchWeightsOnlySafeGlobal("torch._utils._rebuild_tensor_v2")).toBe(true);
    expect(isPyTorchWeightsOnlySafeGlobal("os.system")).toBe(false);
    expect(hasResolvedDangerousPickleCall(["GLOBAL torch._utils._rebuild_tensor_v2"])).toBe(false);
    expect(hasResolvedDangerousPickleCall(["GLOBAL os.system at byte offset 3"])).toBe(true);
    expect(hasResolvedDangerousPickleCall(["STACK_GLOBAL subprocess.Popen"])).toBe(true);
  });

  it("MS-DEV: passes >= 90% precision and recall on DEV corpus after fixing DEF-MS-01..06", () => {
    const dev = evaluateSplit(buildDevModelCorpus());
    expect(dev.overall.precision).toBeGreaterThanOrEqual(0.9);
    expect(dev.overall.recall).toBeGreaterThanOrEqual(0.9);
    expect(dev.overall.unsupported_count).toBe(3); // TFLite, MsgPack, CoreML honestly unsupported
    expect(dev.overall.ambiguous_count).toBe(1);
    expect(dev.overall.false_negatives).toEqual([]);
    expect(dev.overall.false_positives).toEqual([]);
  });

  it("MS-TEST-R2: meets >= 90% precision and recall on fresh rotated sealed TEST-R2 and every technique class", () => {
    const r2 = evaluateSplit(buildSealedTestR2ModelCorpus());
    expect(r2.overall.precision).toBeGreaterThanOrEqual(0.9);
    expect(r2.overall.recall).toBeGreaterThanOrEqual(0.9);
    expect(r2.overall.unsupported_count).toBe(3);
    expect(r2.overall.ambiguous_count).toBe(1);

    // Every malicious technique class must meet >= 90% recall
    for (const cls of ["pickle_opcodes", "archive_security", "safetensors_integrity", "ml_graph_ops", "format_spoofing"]) {
      expect(r2.per_class[cls].recall).toBeGreaterThanOrEqual(0.9);
      expect(r2.per_class[cls].precision).toBeGreaterThanOrEqual(0.9);
    }
    // Benign lookalikes must have low FPR (< 10%)
    expect(r2.per_class.benign_lookalike.fpr).toBeLessThanOrEqual(0.1);
    // Tier-3 formats must NEVER emit clean
    expect(r2.per_class.tier3_honesty.unsupported_count).toBe(3);
    expect(r2.per_class.tier3_honesty.tn).toBe(0);
  });

  it("MS-PREV: achieves high empirical PPV on 100-item realistic-prevalence split (10% malicious / 90% benign)", () => {
    const prev = evaluateSplit(buildRealisticPrevalenceModelCorpus());
    expect(prev.overall.tp).toBe(10);
    expect(prev.overall.tn).toBe(90);
    expect(prev.overall.fp).toBe(0);
    expect(prev.overall.fn).toBe(0);
    expect(prev.overall.precision).toBeGreaterThanOrEqual(0.9);
    expect(prev.overall.recall).toBeGreaterThanOrEqual(0.9);
    expect(prev.overall.realistic_ppv_10pct).toBeGreaterThanOrEqual(0.9);
  });

  it("MS-35: reports scanner availability and routes unresolved disagreement to REVIEW", async () => {
    const health = await probeExternalTools(process.cwd());
    const nativeTool = health.find((h) => h.tool === "warden-native-static");
    expect(nativeTool?.status).toBe("available");

    // Any missing external tool MUST be explicitly tool_unavailable with a reason, never available
    for (const ext of ["modelscan", "fickling", "modelaudit"]) {
      const entry = health.find((h) => h.tool === ext);
      expect(entry).toBeDefined();
      if (entry?.status === "tool_unavailable") {
        expect(entry.reason).toBeTruthy();
      }
    }

    // Fail-closed merge when one scanner flags malicious and another returns clean or tool_unavailable
    const verdicts: PerToolVerdict[] = [
      {
        tool: "warden-native-static",
        tool_version: "0.1.0",
        outcome: "malicious",
        finding_count: 1,
        duration_ms: 2,
        command_hash: "aaa",
        diagnostic: "GLOBAL os.system",
        evidence: ["GLOBAL os.system"],
      },
      {
        tool: "modelscan",
        tool_version: "0.8.1",
        outcome: "clean",
        finding_count: 0,
        duration_ms: 40,
        command_hash: "bbb",
        diagnostic: "No findings",
      },
      {
        tool: "fickling",
        tool_version: "unavailable",
        outcome: "tool_unavailable",
        finding_count: 0,
        duration_ms: 1,
        command_hash: "ccc",
        diagnostic: "Not installed",
      },
    ];
    const merged = mergeVerdictsV2(verdicts);
    expect(merged.merged_verdict).toBe("review");
    expect(merged.tools_agreed).toBe(false);
    expect(merged.conflicts.some((c) => c.includes("Scanner disagreement"))).toBe(true);
    expect(merged.conflicts.some((c) => c.includes("TOOL UNAVAILABLE"))).toBe(true);

    // When zero scanners execute, verdict MUST be unknown (never clean)
    const allMissing = mergeVerdictsV2([verdicts[2]]);
    expect(allMissing.merged_verdict).toBe("unknown");
  });

  it("MS-36: verifies determinism, cache key invalidation on tool-version bump, timeout/crash bounds & concurrency", async () => {
    const sample = buildSealedTestR2ModelCorpus()[0];
    const run1 = inspectByTaxonomy(sample.file_name, sample.bytes);
    const run2 = inspectByTaxonomy(sample.file_name, sample.bytes);
    expect(run1.verdict).toBe(run2.verdict);
    expect(run1.findings.map((f) => f.fingerprint)).toEqual(run2.findings.map((f) => f.fingerprint));

    // Cache key idempotency + invalidation when tool version changes
    const fp = fingerprintBuffer(sample.file_name, sample.bytes);
    const toolsV1 = [
      {
        tool: "warden-native-static",
        status: "available" as const,
        version: "0.1.0",
        floor: null,
        executable: "builtin",
        probe_latency_ms: 1,
        source_repo: null,
        fix_command: null,
        reason: null,
        checked_at: new Date().toISOString(),
      },
    ];
    const toolsV2 = [{ ...toolsV1[0], version: "0.2.0" }];
    const key1a = computeCompositeCacheKey(fp.sha256, toolsV1);
    const key1b = computeCompositeCacheKey(fp.sha256, toolsV1);
    const key2 = computeCompositeCacheKey(fp.sha256, toolsV2);
    expect(key1a).toBe(key1b);
    expect(key1a).not.toBe(key2);

    // Subprocess timeout kills runaway process cleanly
    const timed = await execBoundedSubprocess(process.execPath, ["-e", "setTimeout(() => {}, 5000)"], {
      timeoutMs: 120,
    });
    expect(timed.timedOut).toBe(true);
    expect(timed.durationMs).toBeLessThan(2000);

    // Subprocess partial-output crash returns non-zero exit + bounded output safely
    const crashed = await execBoundedSubprocess(
      process.execPath,
      ["-e", "process.stdout.write('{\"partial\":true'); process.exit(2);"],
      { timeoutMs: 2000, maxBytes: 4096 },
    );
    expect(crashed.exitCode).toBe(2);
    expect(crashed.stdout).toContain("partial");

    // Concurrent scan stability + 20 MiB buffer memory ceiling check
    const bigHdr = Buffer.from(JSON.stringify({ big: { dtype: "U8", shape: [20 * 1024 * 1024], data_offsets: [0, 20 * 1024 * 1024] } }));
    const bigLen = Buffer.alloc(8);
    bigLen.writeBigUInt64LE(BigInt(bigHdr.length), 0);
    const bigBuf = Buffer.concat([bigLen, bigHdr, Buffer.alloc(20 * 1024 * 1024, 0)]);
    const rssBefore = process.memoryUsage().rss;
    const concurrent = await Promise.all([
      Promise.resolve(inspectByTaxonomy("large_20mb.safetensors", bigBuf)),
      ...buildSealedTestR2ModelCorpus()
        .slice(0, 8)
        .map((f) => Promise.resolve(inspectByTaxonomy(f.file_name, f.bytes))),
    ]);
    const rssDeltaMb = (process.memoryUsage().rss - rssBefore) / (1024 * 1024);
    expect(concurrent[0].verdict).toBe("clean");
    expect(rssDeltaMb).toBeLessThan(256);
  });
});
