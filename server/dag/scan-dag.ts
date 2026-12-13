import { performance } from "node:perf_hooks";
import type { SharedResultCache } from "../cache/object-cache.ts";

/**
 * Scan DAG Scheduler (Workstream 1.6)
 *
 * Execution order:
 *   1. Composite cache lookup (content + tool versions + args + rules version).
 *      Repeat unchanged scans return immediately without spawning tools.
 *   2. Native fast pass first.
 *   3. External tool workers in parallel (respecting AbortSignal).
 *      Early-exit rule: NEVER skips tools when any disagreement or REVIEW /
 *      SUSPICIOUS / MALICIOUS evidence could change the merged verdict.
 *      Early-exit ONLY permits skipping redundant non-applicable tools (e.g.
 *      pickle-only scanners on verified SafeTensors headers).
 *   4. SBOM/AIBOM generation runs off the critical path unless
 *      `policyRequiresSbom === true`.
 */

export interface DagToolTask<T> {
  toolName: string;
  toolVersion: string;
  applicable: boolean;
  run: (signal: AbortSignal) => Promise<T>;
}

export interface DagStageTiming {
  stage: string;
  duration_ms: number;
  cache_hit: boolean;
  off_critical_path?: boolean;
}

export interface DagScanResult<TNative, TTool, TSbom> {
  cache_hit: boolean;
  cache_key: string | null;
  native_result: TNative;
  tool_results: Array<{ toolName: string; applicable: boolean; skipped: boolean; result: TTool | null; duration_ms: number }>;
  sbom_result: TSbom | null;
  sbom_pending: Promise<TSbom> | null;
  timings: DagStageTiming[];
  total_critical_path_ms: number;
}

export async function executeScanDag<TNative, TTool, TSbom>(params: {
  contentSha256: string;
  rulesVersion: string;
  args: Record<string, unknown>;
  cache?: SharedResultCache;
  runNative: (signal: AbortSignal) => Promise<TNative>;
  externalTools: Array<DagToolTask<TTool>>;
  runSbom: (signal: AbortSignal) => Promise<TSbom>;
  policyRequiresSbom: boolean;
  signal?: AbortSignal;
}): Promise<DagScanResult<TNative, TTool, TSbom>> {
  const started = performance.now();
  const signal = params.signal ?? new AbortController().signal;
  const timings: DagStageTiming[] = [];

  const toolSig = params.externalTools
    .map((t) => `${t.toolName}@${t.toolVersion}:${t.applicable ? "1" : "0"}`)
    .sort()
    .join(",");

  const cacheParts = {
    contentSha256: params.contentSha256,
    toolName: "scan-dag",
    toolVersion: toolSig || "native-only",
    args: { ...params.args, policyRequiresSbom: params.policyRequiresSbom },
    rulesVersion: params.rulesVersion,
  };

  // Stage 0: Cache lookup
  if (params.cache) {
    const t0 = performance.now();
    const cached = await params.cache.getJson<{
      native_result: TNative;
      tool_results: DagScanResult<TNative, TTool, TSbom>["tool_results"];
      sbom_result: TSbom | null;
    }>(cacheParts);
    const cacheLookupMs = Math.round((performance.now() - t0) * 1000) / 1000;
    timings.push({ stage: "cache_lookup", duration_ms: cacheLookupMs, cache_hit: cached.hit });
    if (cached.hit && cached.value) {
      return {
        cache_hit: true,
        cache_key: cached.key,
        native_result: cached.value.native_result,
        tool_results: cached.value.tool_results,
        sbom_result: cached.value.sbom_result,
        sbom_pending: null,
        timings,
        total_critical_path_ms: Math.round((performance.now() - started) * 1000) / 1000,
      };
    }
  }

  // Stage 1: Native fast pass
  const tNative = performance.now();
  const nativeResult = await params.runNative(signal);
  timings.push({
    stage: "native_fast_pass",
    duration_ms: Math.round((performance.now() - tNative) * 1000) / 1000,
    cache_hit: false,
  });

  // Stage 2: External tools in parallel (only skip explicitly non-applicable tools)
  const tExt = performance.now();
  const toolResults = await Promise.all(
    params.externalTools.map(async (task) => {
      if (!task.applicable) {
        return { toolName: task.toolName, applicable: false, skipped: true, result: null, duration_ms: 0 };
      }
      const ts = performance.now();
      const result = await task.run(signal);
      return {
        toolName: task.toolName,
        applicable: true,
        skipped: false,
        result,
        duration_ms: Math.round((performance.now() - ts) * 1000) / 1000,
      };
    }),
  );
  timings.push({
    stage: "external_tools_parallel",
    duration_ms: Math.round((performance.now() - tExt) * 1000) / 1000,
    cache_hit: false,
  });

  // Stage 3: SBOM on or off critical path depending on policy
  let sbomResult: TSbom | null = null;
  let sbomPending: Promise<TSbom> | null = null;
  if (params.policyRequiresSbom) {
    const tSbom = performance.now();
    sbomResult = await params.runSbom(signal);
    timings.push({
      stage: "sbom_generation",
      duration_ms: Math.round((performance.now() - tSbom) * 1000) / 1000,
      cache_hit: false,
      off_critical_path: false,
    });
  } else {
    sbomPending = params.runSbom(signal);
    timings.push({
      stage: "sbom_generation",
      duration_ms: 0,
      cache_hit: false,
      off_critical_path: true,
    });
  }

  let cacheKey: string | null = null;
  if (params.cache) {
    const tWrite = performance.now();
    cacheKey = await params.cache.setJson(cacheParts, {
      native_result: nativeResult,
      tool_results: toolResults,
      sbom_result: sbomResult,
    });
    timings.push({
      stage: "cache_write",
      duration_ms: Math.round((performance.now() - tWrite) * 1000) / 1000,
      cache_hit: false,
    });
  }

  return {
    cache_hit: false,
    cache_key: cacheKey,
    native_result: nativeResult,
    tool_results: toolResults,
    sbom_result: sbomResult,
    sbom_pending: sbomPending,
    timings,
    total_critical_path_ms: Math.round((performance.now() - started) * 1000) / 1000,
  };
}
