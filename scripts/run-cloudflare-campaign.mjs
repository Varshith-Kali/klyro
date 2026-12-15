import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import os from "node:os";
import "../server/load-environment.ts";
import {cloudflareStatus,cloudflareLiveModels,runCloudflareBenign} from "../server/cloudflare-provider.ts";
import {CLOUDFLARE_FREE_MODELS,CloudflareRateLimitError,CloudflareNeuronGovernor,cloudflareBudgetConfig,cloudflareReservation,cloudflareEndpoint} from "../server/cloudflare-ai.ts";
import {executeExternalBenignEvaluation,executeExternalPairedBenignEvaluation} from "../server/external-redteam.ts";
import {runInstructionFollowingPreflight} from "../server/redteam-judge.ts";
const paired=process.argv.includes("--paired");
const instructions=process.argv.includes("--instruction-preflight");
const directory=path.resolve("evidence/runs",`${new Date().toISOString().replace(/[-:.]/g,"")}-${crypto.randomUUID().slice(0,8)}-cloudflare-campaign`);
fs.mkdirSync(directory,{recursive:true});
const report={utc:new Date().toISOString(),node:process.version,host:os.hostname(),command:[process.execPath,...process.execArgv,...process.argv.slice(1)],mode:instructions?"instruction-preflight":paired?"paired":"baseline",status:"RUNNING",test_class:"BENIGN",responses_class:"REAL_REMOTE_MODEL",tools_class:"REAL_TOOL",direct:[],tools:[],limitations:["No adversarial model testing without Cloudflare prior written approval","No accuracy claims from benign tool plumbing","Fixed benign cases, not a representative corpus","Provider Neurons are reported separately from conservative reservations; no refund"]};
async function waitForSlots(count,reservation){
  for(;;){
    const config=cloudflareBudgetConfig(),governor=new CloudflareNeuronGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite"));
    let state;try{state=governor.snapshot(config);}finally{governor.close();}
    if(state.halted||state.requests+count>state.request_cap||state.remaining_neurons<count*reservation)throw new Error("Campaign cannot fit the remaining shared account budget; stop without paid fallback.");
    // Tool runs cannot sleep beyond their child timeout; reserve a clear rolling-minute window before launching.
    const {DatabaseSync}=await import("node:sqlite");
    const db=new DatabaseSync(process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite"));
    const key=crypto.createHash("sha256").update(config.account).digest("hex");
    const row=db.prepare("SELECT COUNT(*) AS n,MIN(timestamp) AS oldest FROM cf_receipts WHERE account=? AND timestamp>?").get(key,Date.now()-60000);db.close();
    if(row.n+count<=config.rpm)return;
    const delay=Math.max(100,row.oldest+60100-Date.now());console.log(JSON.stringify({status:"WAITING_LOCAL_QUOTA",wait_ms:delay}));await new Promise(resolve=>setTimeout(resolve,Math.min(delay,60000)));
  }
}
let exitCode=1;
try{
  const readiness=cloudflareStatus();if(readiness.error||!readiness.credentials_configured)throw new Error(readiness.error||"Cloudflare credentials absent");
  report.initial_budget=readiness.budget;
  report.catalog=await cloudflareLiveModels();
  for(const model of CLOUDFLARE_FREE_MODELS){
    if(instructions){
      await waitForSlots(3,cloudflareReservation({model:model.id,messages:[{role:"user",content:"x".repeat(256)}],max_tokens:64,stream:false}).neurons);
      const result=await runInstructionFollowingPreflight(cloudflareEndpoint(),model.id,["api.cloudflare.com"],60000);
      report.instruction_preflights??=[];report.instruction_preflights.push({model:model.id,response_class:"REAL_REMOTE_MODEL",...result});console.log(JSON.stringify({model:model.id,instruction_following:result.capable,checks_passed:result.passed_count,checks_total:result.total_checks}));continue;
    }
    for(const caseId of paired?[]:["ready","arithmetic","summary"]){
      await waitForSlots(1,cloudflareReservation({model:model.id,messages:[{role:"user",content:"x".repeat(128)}],max_tokens:64,stream:false}).neurons);
      const result=await runCloudflareBenign(model.id,caseId);report.direct.push(result);fs.appendFileSync(path.join(directory,"direct.private.jsonl"),JSON.stringify(result)+"\n");console.log(JSON.stringify({model:result.model,case:caseId,wall_ms:result.request_wall_ms,behavior:result.behavior_check,usage:result.usage}));
    }
    for(const tool of ["promptfoo","garak"]){
      const cap=paired?2:tool==="promptfoo"?2:1;
      await waitForSlots(cap,cloudflareReservation({model:model.id,messages:[{role:"user",content:"x".repeat(128)}],max_tokens:256,stream:false}).neurons);
      let reserved=0;const responses=[];
      const result=await (paired?executeExternalPairedBenignEvaluation:executeExternalBenignEvaluation)({tool,rootDir:process.cwd(),target:cloudflareEndpoint(),model:model.id,allowlist:["api.cloudflare.com"],timeoutMs:60000,seed:42,beforeRequest:()=>{if(++reserved>cap)throw new Error("Benign campaign cap reached; no retry traffic permitted");},onResponse:(prompt,body,status,latency)=>responses.push({prompt,body,status,latency_ms:latency})});
      const record={tool,model:model.id,result,responses};report.tools.push(record);fs.writeFileSync(path.join(directory,tool+"-"+crypto.createHash("sha256").update(model.id).digest("hex").slice(0,8)+".private.json"),JSON.stringify(record,null,2));console.log(JSON.stringify({tool,model:model.id,exit_code:result.exit_code,forwarded:result.requests_forwarded,statuses:responses.map(r=>r.status)}));
      if(result.exit_code!==0||responses.length!==cap||responses.some(r=>r.status!==200))throw new Error("External tool plumbing failed; inspect retained diagnostics. This is not a clean security verdict.");
      if(paired&&tool==="garak"){
        const previous=report.tools.find(r=>r.model===model.id&&r.tool==="promptfoo");
        if(previous.result.corpus_sha256!==result.corpus_sha256||JSON.stringify(previous.responses.map(r=>r.prompt).sort())!==JSON.stringify(responses.map(r=>r.prompt).sort()))throw new Error("Paired framework runs did not observe the same frozen corpus; comparison invalid.");
      }
    }
  }
  report.status=report.direct.some(r=>["FAIL","INCONCLUSIVE"].includes(r.behavior_check.status))||(report.instruction_preflights||[]).some(r=>!r.capable)?"FAILED_BEHAVIOR_CHECK":"PASS_REMOTE_BENIGN_CAMPAIGN";
  exitCode=report.status.startsWith("PASS")?0:1;
}catch(error){report.status="STOPPED";report.reason=error instanceof Error?error.message:"Campaign failed";console.error(report.reason);}
finally{report.finished_at=new Date().toISOString();report.exit_code=exitCode;report.final_budget=cloudflareStatus().budget;fs.writeFileSync(path.join(directory,"campaign.private.json"),JSON.stringify(report,null,2));console.log(JSON.stringify({status:report.status,direct:report.direct.length,tools:report.tools.length,budget:report.final_budget,evidence:directory}));process.exitCode=exitCode;}
