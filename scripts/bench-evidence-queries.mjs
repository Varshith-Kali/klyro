import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { initDatabase } from "../server/db.ts";
import { SigningKeyring } from "../server/security.ts";
import { EvidenceStore } from "../server/storage/evidence-store.ts";

const args = process.argv.slice(2);
const at = args.indexOf("--database");
if (at < 0 || !args[at + 1]) throw new Error("Usage: bench-evidence-queries.mjs --database <migrated sqlite file>");
const dbPath = path.resolve(args[at + 1]);
if (!fs.existsSync(dbPath)) throw new Error(`Database not found: ${dbPath}`);
const evidenceDir = path.resolve(process.env.EVIDENCE_RUN_DIR || "evidence/runs/current/evidence-benchmark");
if (!evidenceDir.startsWith(`${path.resolve("evidence/runs")}${path.sep}`)) throw new Error("Benchmark output must stay under evidence/runs/.");
fs.mkdirSync(evidenceDir, { recursive: true });
const db = initDatabase(dbPath);
try {
  const store = new EvidenceStore(db, new SigningKeyring(db));
  const scans = db.prepare("SELECT tenant_id,scan_id FROM evidence_scans ORDER BY scanned_at,scan_id").all();
  if (scans.length < 2) throw new Error(`At least two real migrated scans are required; found ${scans.length}.`);
  const tenant = scans[0].tenant_id;
  const tenantScans = scans.filter((row) => row.tenant_id === tenant);
  if (tenantScans.length < 2) throw new Error("Two scans in the same tenant are required for real diff measurements.");
  const component = db.prepare("SELECT component_id FROM evidence_components WHERE tenant_id=? LIMIT 1").get(tenant);
  const cases = {
    findings_list: () => store.listFindings(tenant),
    two_scan_diff: () => store.diffScans(tenant, tenantScans[0].scan_id, tenantScans[1].scan_id),
    coverage_gaps: () => store.listCoverageGaps(tenant),
    recursive_relationships: () => component ? store.everythingTouching(tenant, component.component_id, 16) : store.everythingTouching(tenant, tenantScans[0].scan_id, 16),
  };
  const measurements = {};
  for (const [name, query] of Object.entries(cases)) {
    const perf = [];
    const hr = [];
    let resultCount = 0;
    for (let i = 0; i < 30; i++) {
      const perfStart = performance.now();
      const hrStart = process.hrtime.bigint();
      const result = query();
      const hrElapsed = Number(process.hrtime.bigint() - hrStart) / 1e6;
      const perfElapsed = performance.now() - perfStart;
      perf.push(Number(perfElapsed.toFixed(4)));
      hr.push(Number(hrElapsed.toFixed(4)));
      resultCount = Array.isArray(result) ? result.length : 1;
    }
    const sorted = [...perf].sort((a,b)=>a-b);
    measurements[name] = {
      sample_count: 30,
      result_count: resultCount,
      perf_hooks_ms: perf,
      hrtime_ms: hr,
      p50_ms: sorted[14], p95_ms: sorted[28], p99_ms: sorted[29], max_ms: sorted[29],
      timers_agree_within_2ms_all_samples: perf.every((v,i)=>Math.abs(v-hr[i])<=2),
    };
  }
  const report = {
    evidence_class: "REAL_TOOL",
    data_class: "MIGRATED_REAL_DEVELOPMENT_DATABASE",
    started_at_utc: new Date().toISOString(),
    host: { platform: process.platform, arch: process.arch, node: process.version, sqlite: process.versions.sqlite },
    database_counts: store.overview(tenant),
    tenant,
    scan_ids: tenantScans.map((row)=>row.scan_id),
    independent_timing_methods: ["node:perf_hooks performance.now", "process.hrtime.bigint"],
    methodology: "30 sequential, individually timed parameterized SQL store queries per case; no generated records; timings include synchronous adapter and query overhead.",
    measurements,
  };
  const output = path.join(evidenceDir, "evidence-query-benchmark.json");
  fs.writeFileSync(output, `${JSON.stringify(report,null,2)}\n`, {flag:"wx"});
  console.log(JSON.stringify({ ...report, database: "[redacted]", output: path.relative(process.cwd(),output) },null,2));
} finally { db.close(); }
