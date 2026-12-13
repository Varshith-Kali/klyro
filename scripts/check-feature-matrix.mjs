#!/usr/bin/env node
import fs from "node:fs";

const strict = process.argv.includes("--strict");
const doc = JSON.parse(fs.readFileSync("features.json", "utf8"));
const benchmarkDoc = JSON.parse(fs.readFileSync("benchmark-records.json", "utf8"));
const validStatuses = new Set(["TESTED_AND_BENCHMARKED", "TESTED_NOT_BENCHMARKED", "BENCHMARK_ONLY", "UNTESTED", "NOT_APPLICABLE"]);
const errors = [];
const benchmarkIds = new Set();
for (const b of benchmarkDoc.records || []) {
  const required = ["benchmark_id", "feature_id", "unit_of_work", "input_description_and_size", "label", "mode", "n", "p50_ms", "p95_ms", "p99_ms", "external_confirmation_reference"];
  for (const key of required) if (b[key] === undefined || b[key] === null || b[key] === "") errors.push(`benchmark record missing ${key}: ${b.benchmark_id || "<missing-id>"}`);
  if (!Number.isInteger(b.n) || b.n < 30) errors.push(`benchmark ${b.benchmark_id || "<missing-id>"}: n must be >= 30`);
  if (!new Set(["REAL_MODEL", "REAL_TOOL", "SYNTHETIC", "FIXTURE", "GENERATED"]).has(b.label)) errors.push(`benchmark ${b.benchmark_id || "<missing-id>"}: invalid label`);
  if (!new Set(["COLD", "WARM_WORKER", "CACHED"]).has(b.mode)) errors.push(`benchmark ${b.benchmark_id || "<missing-id>"}: invalid mode`);
  if (benchmarkIds.has(b.benchmark_id)) errors.push(`duplicate benchmark_id ${b.benchmark_id}`);
  benchmarkIds.add(b.benchmark_id);
}
for (const f of doc.features || []) {
  if (!f.feature_id || !f.owner_module || !validStatuses.has(f.status)) errors.push(`${f.feature_id || "<missing>"}: invalid required metadata/status`);
  if (f.status === "NOT_APPLICABLE" && !f.not_applicable_reason) errors.push(`${f.feature_id}: NOT_APPLICABLE requires a reason`);
  for (const id of f.benchmark_ids || []) if (!benchmarkIds.has(id)) errors.push(`${f.feature_id}: unknown benchmark reference ${id}`);
  if (strict && f.status !== "NOT_APPLICABLE" && (!f.test_ids?.length || !f.benchmark_ids?.length)) {
    errors.push(`${f.feature_id}: strict coverage requires at least one linked test and one benchmark`);
  }
}
const seen = new Set();
for (const f of doc.features || []) {
  if (seen.has(f.feature_id)) errors.push(`duplicate feature_id ${f.feature_id}`);
  seen.add(f.feature_id);
}
console.log(JSON.stringify({ status: errors.length ? "FAIL" : "PASS", strict, feature_count: seen.size, errors }, null, 2));
if (errors.length) process.exit(1);
