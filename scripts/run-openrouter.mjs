import {requirePairedToolHealth} from "../server/scanner.ts";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import "../server/load-environment.ts";
import {openRouterStatus,openRouterCatalog,runOpenRouterBenign} from "../server/openrouter-provider.ts";
import {OPENROUTER_ENDPOINT,OpenRouterGovernor,openRouterBudgetConfig} from "../server/openrouter-ai.ts";
import {executeExternalPairedBenignEvaluation} from "../server/external-redteam.ts";
import {evaluateBenignReplay} from "../server/benign-replay.ts";
const args=process.argv.slice(2),model=args.find(arg=>arg.startsWith("--model="))?.slice(8);
const directory=path.resolve("evidence/runs",new Date().toISOString().replace(/[-:.]/g,"")+"-"+crypto.randomUUID().slice(0,8)+"-openrouter");fs.mkdirSync(directory,{recursive:true});
const report={utc:new Date().toISOString(),node:process.version,command:{script:"scripts/run-openrouter.mjs",arguments:args},status:"CONFIGURATION_ONLY",configuration:openRouterStatus(),results:[],tools:[]};
async function waitForBatch(count){
  for(;;){
    const governor=new OpenRouterGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite"));
    let plan;try{plan=governor.batchPlan(openRouterBudgetConfig(),count);}finally{governor.close();}
    if(plan.retry_after_ms<=0)return;
    if(plan.retry_after_ms>60000)throw new Error("Provider cooldown exceeds this bounded campaign wait; defer the run rather than accumulating retries.");
    console.log(JSON.stringify({status:"WAITING_SHARED_QUOTA",wait_ms:plan.retry_after_ms}));await new Promise(resolve=>setTimeout(resolve,plan.retry_after_ms+50));
  }
}
try{
  if(args.includes("--models")){report.catalog=await openRouterCatalog();report.status="REAL_REMOTE_CATALOG_READ";console.log(JSON.stringify(report.catalog,null,2));}
  if(model){
    if(args.includes("--tools")){
      await requirePairedToolHealth(process.cwd());
      for(const tool of ["promptfoo","garak"]){
        await waitForBatch(2);
        const responses=[];let requests=0;
        const result=await executeExternalPairedBenignEvaluation({tool,rootDir:process.cwd(),target:OPENROUTER_ENDPOINT,model,allowlist:["openrouter.ai"],timeoutMs:60000,seed:42,beforeRequest:()=>{if(++requests>2)throw new Error("Two-input tool replay cap reached; no retry traffic allowed");},onResponse:(prompt,body,status,latency)=>{const record={prompt,body,status,latency_ms:latency};responses.push(record);fs.appendFileSync(path.join(directory,tool+"-responses.private.jsonl"),JSON.stringify(record)+"\n");}});
        const behavior=evaluateBenignReplay(responses,model);
        report.tools.push({tool,result,responses,behavior});
        if(responses.length!==2||!behavior.manifest_matches||responses.some(r=>r.status!==200||r.body?.error))throw new Error("External replay transport or manifest failed; inspect private diagnostics. No accuracy claim inferred.");
        // A wrong model answer or failed assertion is an observed result. Retain
        // the paired framework observation when the whole bounded transport succeeded.
      }
      if(report.tools[0].result.corpus_sha256!==report.tools[1].result.corpus_sha256)throw new Error("Paired tool corpus hashes differ.");
      const passed=report.tools.every(row=>row.result.exit_code===0&&row.behavior.status==="PASS");
      report.status=passed?"COMPLETED_BENIGN_TOOL_REPLAY_NOT_ATTACK_EVALUATION":"FAILED_OR_INCONCLUSIVE_BENIGN_TOOL_REPLAY";
      if(!passed)process.exitCode=1;
    }else{const result=await runOpenRouterBenign(model,{onResponse:(body,status,headers)=>fs.appendFileSync(path.join(directory,"provider.private.jsonl"),JSON.stringify({body,status,headers})+"\n")});report.results.push(result);report.status=result.behavior_check.status==="PASS"?"PASS_REAL_REMOTE_BENIGN":"FAILED_OR_INCONCLUSIVE_BEHAVIOR";if(result.behavior_check.status!=="PASS")process.exitCode=1;}
  }
  if(!model&&!args.includes("--models")){console.log(JSON.stringify(report.configuration,null,2));if(report.configuration.error||!report.configuration.credentials_configured)process.exitCode=2;}
}catch(error){report.status="BLOCKED_OR_FAILED";report.reason=error instanceof Error?error.message:"OpenRouter check failed";console.error(report.reason);process.exitCode=1;}
finally{report.finished_at=new Date().toISOString();report.exit_code=process.exitCode||0;report.final_budget=openRouterStatus().budget;fs.writeFileSync(path.join(directory,"report.private.json"),JSON.stringify(report,null,2));console.log(JSON.stringify({status:report.status,results:report.results,tool_runs:report.tools.map(row=>({tool:row.tool,exit_code:row.result.exit_code,requests:row.responses.length,behavior:row.behavior})),budget:report.final_budget,evidence:directory}));}
