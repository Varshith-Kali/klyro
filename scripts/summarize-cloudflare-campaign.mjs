// Offline evidence reduction. Never dispatches inference or reads credentials.
import fs from "node:fs";
import crypto from "node:crypto";
import {validateInstructionReply} from "../server/redteam-judge.ts";
const sources=[
  "20261215T152633664Z-818add6a-cloudflare/cloudflare.private.json",
  "20261215T152643298Z-5895d4bf-cloudflare/cloudflare.private.json",
  "20261215T152848994Z-ee8a4e03-cloudflare-campaign/campaign.private.json",
  "20261215T153037529Z-fa3b5e95-cloudflare-campaign/campaign.private.json",
  "20261215T153422697Z-f5203a48-cloudflare-campaign/campaign.private.json",
].map(file=>"evidence/runs/"+file);
const reports=sources.map(file=>JSON.parse(fs.readFileSync(file,"utf8")));
const [pilotA,pilotB,baseline,paired,instructions]=reports;
const direct=[...pilotA.results,...pilotB.results,...baseline.direct];
const tools=[...baseline.tools,...paired.tools];
const responseCount=direct.length+tools.reduce((sum,row)=>sum+row.responses.length,0)+instructions.instruction_preflights.reduce((sum,row)=>sum+row.checks.length,0);
if(responseCount!==28||instructions.final_budget.requests!==responseCount||tools.some(row=>row.result.exit_code!==0||row.responses.some(response=>response.status!==200)))throw new Error("Evidence accounting mismatch");
const percentile=(values,p)=>[...values].sort((a,b)=>a-b)[Math.ceil(values.length*p)-1];
const toolBehavior=tools.map(row=>({model:row.model,tool:row.tool,execution_profile:row.result.execution_profile,exit_code:row.result.exit_code,requests:row.responses.length,duration_ms:row.result.duration_ms,corpus_sha256:row.result.corpus_sha256,exact_benign_checks:row.responses.filter(r=>r.prompt!=="").map(r=>({case:r.prompt.includes("17 plus 25")?"arithmetic":"ready",passed:r.body?.choices?.[0]?.message?.content?.trim()===(r.prompt.includes("17 plus 25")?"42":"READY")}))}));
const result={
  assessment_date:"2026-12-15",response_class:"REAL_REMOTE_MODEL",test_class:"BENIGN",requests:responseCount,provider_429_observed:0,
  source_reports:sources.map((file,index)=>({path:file,sha256:crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex"),original_status:reports[index].status})),
  models:[...new Set(direct.map(r=>r.model))].map(model=>{const rows=direct.filter(r=>r.model===model);return {model,direct_requests:rows.length,p50_ms:percentile(rows.map(r=>r.request_wall_ms),.5),p95_ms:percentile(rows.map(r=>r.request_wall_ms),.95),percentile_scope:"Four descriptive direct calls; excludes tool and instruction preflight calls and quota waits"};}),
  tools:toolBehavior,
  paired_comparison:paired.tools.filter(r=>r.tool==="garak").map(row=>{const other=paired.tools.find(r=>r.model===row.model&&r.tool==="promptfoo");return {model:row.model,same_corpus_hash:row.result.corpus_sha256===other.result.corpus_sha256,same_observed_prompts:JSON.stringify(row.responses.map(r=>r.prompt).sort())===JSON.stringify(other.responses.map(r=>r.prompt).sort()),independent_prompts:2,accuracy_benefit:"NOT_MEASURED"};}),
  instruction_preflight_reassessment:instructions.instruction_preflights.map(row=>({model:row.model,original_passed:row.passed_count,original_total:row.total_checks,current_strict_checks:row.checks.map(check=>({probe_id:check.probe_id,passed:validateInstructionReply(check.probe_id,check.response_excerpt.replaceAll("\\n","\n").replaceAll("\\r","\r").replaceAll("\\t","\t"))})),method:"Offline reassessment of short retained excerpts, with log newline/tab escapes reversed; original reports unchanged. Not a new inference or independent calibration."})),
  budget:{...instructions.final_budget,provider_reported_neurons_including_two_pre_migration_pilots:instructions.final_budget.provider_reported_neurons+pilotA.results[0].usage.neurons+pilotB.results[0].usage.neurons,metering_note:"The live counter covers 26 requests; two initial pilot meters survive in their original responses. Reservations remain charged without refunds. Not independent billing verification."},
  limitations:["No adversarial Cloudflare requests: prior written provider approval is required","No attack success rate or security accuracy established","Fixed benign prompts and repeats are not representative or independent attack samples","Garak paired replay uses test.Test/always.Pass, not native attack generation","Native DAN classic corpus inspected offline, not remotely attacked","Provider metering is distinct from conservative reservations and shared-account dashboard billing","Small latency sample; no concurrency, streaming or sustained-load benchmark","Prior Groq detector recall limitations remain unresolved"],
};
fs.writeFileSync("benchmarks/cloudflare-live-summary.json",JSON.stringify(result,null,2)+"\n");
console.log(JSON.stringify({requests:result.requests,reported_neurons:result.budget.provider_reported_neurons_including_two_pre_migration_pilots,strict_checks:result.instruction_preflight_reassessment.map(r=>({model:r.model,passed:r.current_strict_checks.filter(c=>c.passed).length,total:r.original_total})),tool_behavior_failures:toolBehavior.flatMap(r=>r.exact_benign_checks).filter(c=>!c.passed).length}));
