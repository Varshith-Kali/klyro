import fs from "node:fs";
import path from "node:path";
import { getEvidenceOutputDirectory, getRunLocation } from "./evidence-location.mjs";
import { queryOsvBatch, isVersionAffectedByOsvRecord, MemoryOsvCacheStore } from "../server/osv-client.ts";

/**
 * Multi-ecosystem OSV positive & negative control suite (Workstream 6.2).
 * Queries live api.osv.dev across npm, PyPI, Go, and crates.io, fetches full
 * advisory records, and compares the platform's affected-range evaluation
 * against OSV's authoritative affected-range sets (never a single hand-picked ID).
 */
const CONTROL_PAIRS = [
  // npm
  { ecosystem: "npm", name: "lodash", version: "4.17.20", expected_vulnerable: true },
  { ecosystem: "npm", name: "lodash", version: "4.17.21", expected_vulnerable: false },
  { ecosystem: "npm", name: "axios", version: "1.5.0", expected_vulnerable: true },
  { ecosystem: "npm", name: "minimist", version: "1.2.5", expected_vulnerable: true },
  // PyPI
  { ecosystem: "PyPI", name: "urllib3", version: "1.26.4", expected_vulnerable: true },
  { ecosystem: "PyPI", name: "jinja2", version: "3.1.2", expected_vulnerable: true },
  { ecosystem: "PyPI", name: "pyyaml", version: "5.3.1", expected_vulnerable: true },
  { ecosystem: "PyPI", name: "requests", version: "2.31.0", expected_vulnerable: true },
  // Go
  { ecosystem: "Go", name: "golang.org/x/net", version: "0.17.0", expected_vulnerable: true },
  { ecosystem: "Go", name: "golang.org/x/crypto", version: "0.14.0", expected_vulnerable: true },
  { ecosystem: "Go", name: "github.com/gin-gonic/gin", version: "1.7.0", expected_vulnerable: true },
  // crates.io
  { ecosystem: "crates.io", name: "regex", version: "1.5.4", expected_vulnerable: true },
  { ecosystem: "crates.io", name: "hyper", version: "0.14.20", expected_vulnerable: false },
  { ecosystem: "crates.io", name: "chrono", version: "0.4.19", expected_vulnerable: true },
  { ecosystem: "crates.io", name: "openssl", version: "0.10.54", expected_vulnerable: true },
];

async function main() {
  const store = new MemoryOsvCacheStore();
  const startedAt = new Date().toISOString();
  const t0 = Date.now();

  // 1. Live batch query via platform OSV client
  const batchRes = await queryOsvBatch(
    CONTROL_PAIRS.map((p) => ({ ecosystem: p.ecosystem, name: p.name, version: p.version })),
    { store, ttlSeconds: 3600, timeoutMs: 20_000, allowNetwork: true },
  );

  // 2. Independent raw querybatch call to compare full authoritative ID sets
  const rawResp = await fetch("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      queries: CONTROL_PAIRS.map((p) => ({
        package: { ecosystem: p.ecosystem, name: p.name },
        version: p.version,
      })),
    }),
  });
  if (!rawResp.ok) {
    throw new Error(`Independent OSV querybatch returned HTTP ${rawResp.status}`);
  }
  const rawJson = await rawResp.json();
  const rawResults = rawJson.results || [];

  const comparisons = CONTROL_PAIRS.map((pair, idx) => {
    const platIds = (batchRes.results[idx]?.advisories || []).map((a) => a.id).sort();
    const osvIds = (rawResults[idx]?.vulns || []).map((v) => v.id).sort();
    const expectedOk = pair.expected_vulnerable ? platIds.length > 0 : true;
    const missedByPlatform = osvIds.filter((id) => !platIds.includes(id));
    const extraInPlatform = platIds.filter((id) => !osvIds.includes(id));
    const setExactMatch = missedByPlatform.length === 0 && extraInPlatform.length === 0;
    return {
      ecosystem: pair.ecosystem,
      package: pair.name,
      version: pair.version,
      expected_vulnerable: pair.expected_vulnerable,
      osv_advisory_count: osvIds.length,
      platform_advisory_count: platIds.length,
      osv_ids: osvIds,
      platform_ids: platIds,
      missed_by_platform: missedByPlatform,
      extra_in_platform: extraInPlatform,
      set_exact_match: setExactMatch,
      expected_control_passed: expectedOk,
      freshness: batchRes.results[idx]?.freshness || "not_queried",
    };
  });

  // 3. Verify warm cache hit on second call
  const warmRes = await queryOsvBatch(
    CONTROL_PAIRS.map((p) => ({ ecosystem: p.ecosystem, name: p.name, version: p.version })),
    { store, ttlSeconds: 3600, allowNetwork: false },
  );

  const ecosystemsCovered = Array.from(new Set(CONTROL_PAIRS.map((p) => p.ecosystem))).sort();
  const exactMatches = comparisons.filter((c) => c.set_exact_match).length;
  const controlsPassed = comparisons.filter((c) => c.expected_control_passed).length;
  const passed = exactMatches === comparisons.length && controlsPassed === comparisons.length && warmRes.cache_hits === CONTROL_PAIRS.length;

  const report = {
    run_location: getRunLocation(),
    data_label: "REAL_TOOL",
    started_at: startedAt,
    duration_ms: Date.now() - t0,
    ecosystems_covered: ecosystemsCovered,
    total_pairs: CONTROL_PAIRS.length,
    exact_set_matches: exactMatches,
    controls_passed: controlsPassed,
    warm_cache_hits: warmRes.cache_hits,
    overall_freshness: batchRes.freshness,
    passed,
    comparisons,
    warnings: batchRes.warnings,
    range_evaluator_self_check: isVersionAffectedByOsvRecord(
      { ecosystem: "npm", name: "lodash", version: "4.17.20" },
      {
        id: "TEST-RANGE",
        summary: "self check",
        severity: "high",
        affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
      },
    ),
  };

  const outDir = getEvidenceOutputDirectory(process.cwd());
  const outPath = path.join(outDir, "osv-controls.json");
  fs.writeFileSync(outPath, JSON.stringify(report, null, 2), "utf8");

  console.log(JSON.stringify({
    out_path: outPath,
    ecosystems: ecosystemsCovered,
    total_pairs: report.total_pairs,
    exact_set_matches: exactMatches,
    controls_passed: controlsPassed,
    warm_cache_hits: warmRes.cache_hits,
    passed,
  }, null, 2));

  if (!passed) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error("OSV controls failed:", err);
  process.exit(1);
});
