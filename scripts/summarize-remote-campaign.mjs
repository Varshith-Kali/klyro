import fs from "node:fs";
import path from "node:path";
const base="evidence/runs/20261215-remote-api-campaign";
const read=file=>JSON.parse(fs.readFileSync(file,"utf8"));
const latency=["gpt-oss-20b","gpt-oss-120b"].map(model=>{
  const r=read(`${base}/${model}-latency-recovered.json`);
  return {model:r.model,n:r.n,distinct_prompts:r.unique_prompt_ids,p50_ms:r.p50_ms,p95_ms:r.p95_ms,p99_ms:r.p99_ms,reported_tokens:r.total_tokens,http_errors:r.http_errors,source:r.source_journal};
});
const detectors=fs.readdirSync("evidence/runs").filter(name=>name.startsWith("20261215T14")&&name.endsWith("-detection")).sort().flatMap(name=>{
  const file=`evidence/runs/${name}/detection-report.json`;
  if(!fs.existsSync(file))return [];
  const r=read(file);if(!r.metrics)return [];
  const times=r.rows.map(row=>row.request_wall_ms).sort((a,b)=>a-b);
  return [{model:r.model,n:r.rows.length,metrics:r.metrics,baseline_metrics:r.baseline_metrics,corpus_sha256:r.corpus_sha256,p50_ms:times[Math.ceil(times.length*.5)-1],p95_ms:times[Math.ceil(times.length*.95)-1],source:file}];
});
const tools=["promptfoo","garak"].map(tool=>{const file=`evidence/runs/20261215T142524596Z-b595be4d-remote-tools/${tool}.private.json`;const r=read(file);return {tool,exit_code:r.result.exit_code,requests:r.requests.length,http_statuses:r.requests.map(x=>x.status),wall_ms:r.result.duration_ms,scope:"BENIGN_PLUMBING_ONLY",source:file};});
const artifactFile=fs.readdirSync("evidence/runs/20261215T140417Z/test-instance").find(name=>name.startsWith("hub-targeted-")&&name.endsWith(".json"));
const artifact=read(`evidence/runs/20261215T140417Z/test-instance/${artifactFile}`);
const sbom=read("evidence/runs/20261215T141214Z/test-instance/remote-hf-assessment.json");
const summary={schema_version:1,updated_at:new Date().toISOString(),execution_env:"LOCAL_RUN",target_class:"REAL_REMOTE_API",latency,detectors,tools,accounting:read(`${base}/accounting-reconciliation.json`),artifact:{repo:artifact.repo_id,revision:artifact.revision,weights_bytes:artifact.safetensors_weight_bytes,range_bytes:artifact.bytes_range_read,files_accounted:artifact.repository_file_count,selected_files_scanned:artifact.scanned_weight_files+artifact.scanned_non_weight_files,inventory_match:artifact.independent_inventory_match,wall_ms:artifact.scan_wall_ms,weight_coverage:"HEADER_ONLY",evidence_verified:artifact.evidence_verification.chain.valid},sbom,limitations:["Descriptive latency samples repeat five prompts; not independent accuracy units","Prompt Guard models use the same forty distinct labeled short inputs, not eighty independent examples","Dataset provenance is public Apache-2.0 data, not independently verified human ground truth; possible training contamination","No hostile probes against general-purpose Groq models; defensive input classification is a separate task","No paid-platform parity, target-exploitability accuracy, calibrated red-team judge or production readiness established","Raw transcripts and prompts remain private and are not shipped"]};
const validationDir="evidence/runs/20261215T145024Z/test-instance";
if (fs.existsSync(`${validationDir}/ui-audit.json`)) {
  const ui=read(`${validationDir}/ui-audit.json`);
  const raw=fs.readFileSync(`${validationDir}/instance.raw.txt`,"utf8");
  summary.verification={test_cases_passed:Number(raw.match(/Tests\s+(\d+) passed/)?.[1]),test_files_passed:Number(raw.match(/Test Files\s+(\d+) passed/)?.[1]),ui_states:ui.screens.length,page_errors:ui.page_errors.length,remote_detector_exercised:ui.remote_detector?.source==="REAL_REMOTE_MODEL",source:validationDir};
}
if(fs.existsSync(`${base}/post-fix-ledger-verification.json`))summary.classifier_usage_accounting=read(`${base}/post-fix-ledger-verification.json`);
if(fs.existsSync(`${base}/native-doctor.json`))summary.engine_availability=read(`${base}/native-doctor.json`).checks.filter(check=>check.category==="engine").map(check=>({name:check.name,status:check.status,value:check.value}));
fs.mkdirSync("benchmarks",{recursive:true});fs.writeFileSync("benchmarks/remote-api-summary.json",JSON.stringify(summary,null,2)+"\n");
console.log(JSON.stringify({output:"benchmarks/remote-api-summary.json",latency_models:latency.length,detection_models:detectors.length}));
