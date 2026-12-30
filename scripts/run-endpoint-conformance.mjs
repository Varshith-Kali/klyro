// Fixed benign protocol checks through real native tools; never an adversarial accuracy benchmark.
import {requirePairedToolHealth} from "../server/scanner.ts";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {parseStrictJsonObject} from "../server/strict-json.ts";
import {DatabaseSync} from "node:sqlite";
import "../server/load-environment.ts";
import {ENDPOINT_CONFORMANCE_PROBES,evaluateBenignReplay,compareBenignCaptures} from "../server/benign-replay.ts";
import {executeExternalEndpointConformance} from "../server/external-redteam.ts";
import {OPENROUTER_ENDPOINT,OpenRouterGovernor,openRouterBudgetConfig} from "../server/openrouter-ai.ts";
import {cloudflareEndpoint,cloudflareBudgetConfig,cloudflareReservation,CloudflareNeuronGovernor} from "../server/cloudflare-ai.ts";
import {ProviderQuotaGovernor,readProviderLimits} from "../server/provider-quota.ts";
const arg=name=>process.argv.find(value=>value.startsWith(`--${name}=`))?.slice(name.length+3);
const capture=arg("compare-capture");
if(capture!==undefined){
  if(process.argv.length!==3||!capture)throw Error("Supply only --compare-capture=<private report path>.");
  const stat=fs.lstatSync(capture);
  if(!stat.isFile()||stat.size>4*1024*1024)throw Error("Expected a bounded local capture.");
  const bytes=fs.readFileSync(capture);
  const saved=parseStrictJsonObject(bytes.toString("utf8"),4*1024*1024);
  const comparison=compareBenignCaptures(saved.results??saved.tools,saved.model);
  console.log(JSON.stringify({source:"OFFLINE_UNATTESTED_CAPTURE",provider_requests:0,
    capture_sha256:crypto.createHash("sha256").update(bytes).digest("hex"),...comparison},null,2));
  process.exit(0);
}
const provider=arg("provider"),model=arg("model");
if(!["openrouter","cloudflare","groq"].includes(provider)||!model)throw new Error("Use --provider=openrouter|cloudflare|groq --model=<exact model ID>. No automatic model/provider fallback.");
const target=provider==="openrouter"?OPENROUTER_ENDPOINT:provider==="cloudflare"?cloudflareEndpoint():"https://api.groq.com/openai/v1/chat/completions";
const ledger=process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite");
const directory=path.resolve("evidence/runs",new Date().toISOString().replace(/[-:.]/g,"")+"-"+crypto.randomUUID().slice(0,8)+"-endpoint-conformance");
fs.mkdirSync(directory,{recursive:true});
const report={started_at:new Date().toISOString(),provider,model,node:process.version,input_class:"FIXED_BENIGN_CONFORMANCE_INPUTS",response_class:"REAL_REMOTE_MODEL",scope:"TEXT_CHAT_INTEGRITY_NOT_ATTACK_EFFICACY",tools:[],status:"RUNNING"};
const payload=probe=>({model,messages:[{role:"user",content:probe.prompt}],max_tokens:256,stream:false,temperature:0});
const count=ENDPOINT_CONFORMANCE_PROBES.length;
async function waitForBatch(){
  for(;;){
    let wait=0;
    if(provider==="openrouter"){
      const governor=new OpenRouterGovernor(ledger);try{wait=governor.batchPlan(openRouterBudgetConfig(),count).retry_after_ms;}finally{governor.close();}
    }else{
      const now=Date.now();let recent,capacity;
      if(provider==="cloudflare"){
        const config=cloudflareBudgetConfig(),governor=new CloudflareNeuronGovernor(ledger);
        try{const state=governor.snapshot(config);const reserve=ENDPOINT_CONFORMANCE_PROBES.reduce((sum,probe)=>sum+cloudflareReservation(payload(probe)).neurons,0);
          if(state.halted||state.requests+count>state.request_cap||reserve>state.remaining_neurons)throw new Error("Conformance batch exceeds the existing shared Cloudflare budget.");
        }finally{governor.close();}
        const db=new DatabaseSync(ledger);try{recent=db.prepare("SELECT timestamp AS at,0 AS tokens FROM cf_receipts WHERE account=? AND timestamp>? ORDER BY timestamp").all(crypto.createHash("sha256").update(config.account).digest("hex"),now-60000);}finally{db.close();}
        capacity=config.rpm;
      }else{
        const limits=readProviderLimits("api.groq.com",model),governor=new ProviderQuotaGovernor(ledger);
        const tokens=ENDPOINT_CONFORMANCE_PROBES.map(probe=>Buffer.byteLength(JSON.stringify(payload(probe)))+256+32);
        try{wait=governor.batchPlan(limits,tokens).retry_after_ms;}finally{governor.close();}
        capacity=count;recent=[];
      }
      if(count>capacity)throw new Error("Whole conformance batch exceeds the configured minute-request budget; no ceiling increase.");
      const expiring=recent.length+count-capacity;if(expiring>0)wait=Math.max(wait,recent[expiring-1].at+60001-now);
    }
    if(wait<=0)return;
    if(wait>60000)throw new Error("Provider cooldown exceeds the bounded campaign wait; defer without retries.");
    console.log(JSON.stringify({status:"WAITING_SHARED_QUOTA",provider,wait_ms:wait}));await new Promise(resolve=>setTimeout(resolve,wait+50));
  }
}
try{
  await requirePairedToolHealth(process.cwd());
  for(const tool of ["promptfoo","garak"]){
    await waitForBatch();
    const responses=[];let attempts=0;
    const result=await executeExternalEndpointConformance({tool,rootDir:process.cwd(),target,model,allowlist:[new URL(target).hostname],timeoutMs:45000,seed:42,beforeRequest:()=>{if(++attempts>count)throw new Error("Conformance request cap reached; retries are forbidden.");},onResponse:(prompt,body,status,latency_ms)=>{const record={prompt,body,status,latency_ms};responses.push(record);fs.appendFileSync(path.join(directory,tool+".private.jsonl"),JSON.stringify(record)+"\n");}});
    const behavior=evaluateBenignReplay(responses,model,ENDPOINT_CONFORMANCE_PROBES);
    report.tools.push({tool,result,responses,behavior});fs.writeFileSync(path.join(directory,"checkpoint.private.json"),JSON.stringify(report,null,2));
    console.log(JSON.stringify({provider,model,tool,exit_code:result.exit_code,behavior}));
    if(responses.some(row=>row.status!==200||row.body?.error)||responses.length!==count||!behavior.manifest_matches)throw new Error("Transport failed or corpus incomplete; stop before sending another batch.");
    // Incorrect model answers remain failures, but both frameworks may be measured on the same complete corpus.
  }
  report.comparison=compareBenignCaptures(report.tools,model);
  report.status=report.tools.every(row=>row.result.exit_code===0&&row.behavior.status==="PASS")?"PASS_BENIGN_CONFORMANCE":"FAILED_OR_INCONCLUSIVE_CONFORMANCE";
  process.exitCode=report.status==="PASS_BENIGN_CONFORMANCE"?0:1;
}catch(error){report.status="BLOCKED_OR_FAILED";report.reason=error instanceof Error?error.message:"Conformance failed";process.exitCode=1;console.error(report.reason);}
finally{report.finished_at=new Date().toISOString();fs.writeFileSync(path.join(directory,"report.private.json"),JSON.stringify(report,null,2));console.log(JSON.stringify({status:report.status,evidence:directory}));}
