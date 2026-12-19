import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const catalog = JSON.parse(fs.readFileSync(path.join(root, "capabilities.json"), "utf8"));
const errors = [];
const inventoryOnly=process.argv.includes("--inventory");
const ids = new Set();
const blockingCapabilities=[];
for (const item of catalog.capabilities ?? []) {
  if (!item.capability_id || ids.has(item.capability_id)) errors.push(`missing or duplicate capability_id: ${item.capability_id}`);
  ids.add(item.capability_id);
  if (!item.owner || !item.name || !Array.isArray(item.tests) || !Array.isArray(item.benchmark_ids) || !item.status) {
    errors.push(`${item.capability_id}: missing owner/name/tests/benchmark_ids/status`);
  }
  for (const test of item.tests ?? []) {
    if (!fs.existsSync(path.join(root, test))) errors.push(`${item.capability_id}: missing test/evidence path ${test}`);
  }
  if(!inventoryOnly){
    const reasons=[];
    if(item.status!=="VERIFIED")reasons.push(`status=${item.status}`);
    const proof=item.runtime_evidence;
    if(!proof||!proof.path||!proof.sha256||!proof.run_id)reasons.push("missing run-bound runtime evidence");
    else {
      const proofPath=path.resolve(root,proof.path);
      if(!proofPath.startsWith(root+path.sep)||!fs.existsSync(proofPath)||fs.lstatSync(proofPath).isSymbolicLink())reasons.push("runtime evidence missing or outside repository");
      else if(!/^[a-f\d]{64}$/.test(proof.sha256)||crypto.createHash('sha256').update(fs.readFileSync(proofPath)).digest('hex')!==proof.sha256)reasons.push("runtime evidence hash mismatch");
      else {
        try {
          const data=JSON.parse(fs.readFileSync(proofPath,'utf8'));
          if(data.run_id!==proof.run_id||data.capability_id!==item.capability_id||data.status!=="PASS"||data.scope!=="RUNTIME_CAPABILITY"||!Array.isArray(data.observations)||!data.observations.length)reasons.push("runtime evidence identity, outcome or observations incomplete");
        } catch { reasons.push("runtime evidence is not valid JSON"); }
      }
    }
    if(reasons.length)blockingCapabilities.push({capability_id:item.capability_id,name:item.name,reasons});
  }
}
if(blockingCapabilities.length)errors.push(`${blockingCapabilities.length} capabilities lack qualified run-bound evidence`);
if (!inventoryOnly && catalog.coverage_status !== "RUNTIME_INSTRUMENTED") {
  errors.push(`coverage_status=${catalog.coverage_status}; runtime route/handler evidence is not instrumented`);
}
console.log(JSON.stringify({
  status: errors.length ? "FAIL" : "PASS",
  capability_count: ids.size,
  coverage_status: catalog.coverage_status,
  scope: inventoryOnly ? "SOURCE_INVENTORY_ONLY_NOT_RELEASE_QUALIFICATION" : "RELEASE_QUALIFICATION",
  blocking_capabilities:blockingCapabilities,
  errors,
}, null, 2));
process.exitCode = errors.length ? 1 : 0;
