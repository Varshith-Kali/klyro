import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const catalog = JSON.parse(fs.readFileSync(path.join(root, "capabilities.json"), "utf8"));
const errors = [];
const inventoryOnly=process.argv.includes("--inventory");
const ids = new Set();
for (const item of catalog.capabilities ?? []) {
  if (!item.capability_id || ids.has(item.capability_id)) errors.push(`missing or duplicate capability_id: ${item.capability_id}`);
  ids.add(item.capability_id);
  if (!item.owner || !item.name || !Array.isArray(item.tests) || !Array.isArray(item.benchmark_ids) || !item.status) {
    errors.push(`${item.capability_id}: missing owner/name/tests/benchmark_ids/status`);
  }
  for (const test of item.tests ?? []) {
    if (!fs.existsSync(path.join(root, test))) errors.push(`${item.capability_id}: missing test/evidence path ${test}`);
  }
}
if (!inventoryOnly && catalog.coverage_status !== "RUNTIME_INSTRUMENTED") {
  errors.push(`coverage_status=${catalog.coverage_status}; runtime route/handler evidence is not instrumented`);
}
console.log(JSON.stringify({
  status: errors.length ? "FAIL" : "PASS",
  capability_count: ids.size,
  coverage_status: catalog.coverage_status,
  scope: inventoryOnly ? "SOURCE_INVENTORY_ONLY_NOT_RELEASE_QUALIFICATION" : "RELEASE_QUALIFICATION",
  errors,
}, null, 2));
process.exitCode = errors.length ? 1 : 0;
