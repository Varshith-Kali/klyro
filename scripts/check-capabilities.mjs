import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const catalog = JSON.parse(fs.readFileSync(path.join(root, "capabilities.json"), "utf8"));
const errors = [];
const inventoryOnly=process.argv.includes("--inventory");
const extended = process.argv.includes('--exercise-extended');
const runtime = !inventoryOnly && (extended || process.argv.includes('--exercise'))
  ? (await import('./runtime-capability-evidence.mjs')).exerciseRuntimeCapabilities(root, { extended })
  : { evidence: null, proofs: {} };
const ids = new Set();
const blockingCapabilities=[];
const observedCapabilities=[];
const realRoot=fs.realpathSync(root);
const inside=(directory,file)=>{
  const relative=path.relative(directory,file);
  return relative!==""&&relative!==".."&&!relative.startsWith(`..${path.sep}`)&&!path.isAbsolute(relative);
};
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
    const observed=runtime.proofs[item.capability_id];
    if(!observed)reasons.push(...(runtime.blockers?.[item.capability_id]??[]));
    if(!observed&&item.status!=="VERIFIED")reasons.push(`status=${item.status}`);
    const proof=observed||item.runtime_evidence;
    if(!proof||typeof proof.path!=="string"||!proof.path||typeof proof.run_id!=="string"||!proof.run_id.trim()||typeof proof.sha256!=="string")reasons.push("missing run-bound runtime evidence");
    else {
      const proofPath=path.resolve(root,proof.path);
      let bytes;
      try {
        if(!inside(root,proofPath)||!inside(realRoot,fs.realpathSync(proofPath))||!fs.lstatSync(proofPath).isFile())throw new Error("Invalid proof path");
        bytes=fs.readFileSync(proofPath);
      } catch { reasons.push("runtime evidence missing, unreadable or outside repository"); }
      if(bytes){
        if(!/^[a-f\d]{64}$/.test(proof.sha256)||crypto.createHash('sha256').update(bytes).digest('hex')!==proof.sha256)reasons.push("runtime evidence hash mismatch");
        else try {
          const data=JSON.parse(bytes.toString("utf8"));
          if(data?.run_id!==proof.run_id||data.capability_id!==item.capability_id||data.status!=="PASS"||data.scope!=="RUNTIME_CAPABILITY"||!Array.isArray(data.observations)||!data.observations.some(observation=>typeof observation==="string"?observation.trim():observation&&typeof observation==="object"&&!Array.isArray(observation)&&Object.keys(observation).length))reasons.push("runtime evidence identity, outcome or observations incomplete");
        } catch { reasons.push("runtime evidence is not valid JSON"); }
      }
    }
    if(reasons.length)blockingCapabilities.push({capability_id:item.capability_id,name:item.name,reasons});
    else if(observed)observedCapabilities.push({capability_id:item.capability_id,...observed});
  }
}
if(blockingCapabilities.length)errors.push(`${blockingCapabilities.length} capabilities lack qualified run-bound evidence`);
const routeCoverage = runtime.routeCoverage;
const coverageStatus = extended
  ? (routeCoverage && routeCoverage.missing.length === 0 ? 'RUNTIME_INSTRUMENTED' : 'NOT_INSTRUMENTED')
  : catalog.coverage_status;
if (!inventoryOnly && coverageStatus !== "RUNTIME_INSTRUMENTED") {
  errors.push(routeCoverage ? `Required core API routes missing: ${routeCoverage.missing.join(', ')}` :
    `coverage_status=${coverageStatus}; runtime route/handler evidence was not collected`);
}
console.log(JSON.stringify({
  status: errors.length ? "FAIL" : "PASS",
  capability_count: ids.size,
  coverage_status: coverageStatus,
  ...(routeCoverage ? { route_coverage: routeCoverage } : {}),
  scope: inventoryOnly ? "SOURCE_INVENTORY_ONLY_NOT_RELEASE_QUALIFICATION" : "RELEASE_QUALIFICATION",
  runtime_evidence_directory:runtime.evidence,
  observed_capabilities:observedCapabilities,
  blocking_capabilities:blockingCapabilities,
  errors,
}, null, 2));
process.exitCode = errors.length ? 1 : 0;
