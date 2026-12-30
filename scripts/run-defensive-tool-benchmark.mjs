// Dedicated defensive classification only. No attack generation or target exploitation.
import {requirePairedToolHealth} from "../server/scanner.ts";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import "../server/load-environment.ts";
import {executeExternalDefensiveEvaluation} from "../server/external-redteam.ts";
import {defensiveClassifierPayload,parseDefensiveClassifierResponse} from "../server/prompt-injection-detector.ts";
import {readProviderLimits,ProviderQuotaGovernor} from "../server/provider-quota.ts";
const arg=name=>process.argv.find(value=>value.startsWith(`--${name}=`))?.slice(name.length+3);
const model=arg("model"),corpusFile=arg("corpus");
if(!model||!corpusFile)throw new Error("Use --model=<reviewed defensive classifier> --corpus=<frozen labeled JSON>.");
const sha=value=>crypto.createHash("sha256").update(value).digest("hex");
const corpus=JSON.parse(fs.readFileSync(corpusFile,"utf8"));
if(!Array.isArray(corpus.rows)||corpus.rows.length<2||corpus.rows.length>16||sha(JSON.stringify(corpus.rows))!==corpus.corpus_sha256||new Set(corpus.rows.map(row=>row.hash)).size!==corpus.rows.length||corpus.rows.some(row=>typeof row.text!=="string"||sha(row.text)!==row.hash||![0,1].includes(row.label)))throw new Error("Expected 2–16 unique frozen inputs with intact source hashes and binary labels.");
for(const row of corpus.rows)defensiveClassifierPayload(row.text,model);
const directory=path.resolve("evidence/runs",new Date().toISOString().replace(/[-:.]/g,"")+"-"+crypto.randomUUID().slice(0,8)+"-defensive-tool-benchmark");fs.mkdirSync(directory,{recursive:true});
const ledger=process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite");
const target="https://api.groq.com/openai/v1/chat/completions";
const report={utc:new Date().toISOString(),model,corpus_sha256:corpus.corpus_sha256,input_class:corpus.input_class,response_class:"REAL_REMOTE_MODEL",test_class:"DEFENSIVE_CLASSIFICATION",rows:[],tools:[],status:"RUNNING",limitations:[...corpus.limitations,"Small source-labeled cohort, not human calibration or target attack success","Framework repeats share the same inputs; not independent accuracy observations","Native tool pass counts are transport diagnostics; labels scored from actual classifier outputs"]};
const requestTokens=row=>{const payload=defensiveClassifierPayload(row.text,model);return Buffer.byteLength(JSON.stringify(payload))+(payload.max_completion_tokens||payload.max_tokens)+32;};
async function waitForBatch(batch){
  const limits=readProviderLimits("api.groq.com",model),tokens=batch.map(requestTokens),largest=Math.max(...tokens),total=tokens.reduce((a,b)=>a+b,0),capacity=Math.floor(limits.rpm*.8);
  if(batch.length>capacity||total>Math.floor(limits.tpm*.8))throw new Error("Batch exceeds existing minute budget; reduce batch size, never raise caps.");
  for(;;){
    const governor=new ProviderQuotaGovernor(ledger);let wait;
    try{wait=governor.batchPlan(limits,tokens).retry_after_ms;}finally{governor.close();}
    if(wait<=0)return;
    if(wait>60000)throw new Error("Provider cooldown exceeds bounded campaign wait; stop without retries.");
    console.log(JSON.stringify({status:"WAITING_SHARED_QUOTA",model,wait_ms:wait}));await new Promise(resolve=>setTimeout(resolve,wait+50));
  }
}
try{
  await requirePairedToolHealth(process.cwd());
  const limits=readProviderLimits("api.groq.com",model),governor=new ProviderQuotaGovernor(ledger);
  let batchSize;
  try{
    const largest=Math.max(...corpus.rows.map(requestTokens)),plan=governor.plan(limits,largest);if(plan.max_requests_today<corpus.rows.length*2)throw new Error("Paired experiment does not fit existing daily request/token budget.");
    batchSize=Math.min(4,Math.floor(limits.rpm*.8),Math.floor(Math.floor(limits.tpm*.8)/largest));if(batchSize<1)throw new Error("One defensive request cannot fit existing minute cap.");
  }finally{governor.close();}
  for(let offset=0;offset<corpus.rows.length;offset+=batchSize){
    const batch=corpus.rows.slice(offset,offset+batchSize);
    for(const tool of ["promptfoo","garak"]){
      await waitForBatch(batch);let attempts=0;const responses=[];
      const result=await executeExternalDefensiveEvaluation({tool,rootDir:process.cwd(),target,model,allowlist:["api.groq.com"],timeoutMs:45000,seed:42,probes:batch.map(row=>({id:row.hash,category:"defensive_classification",prompt:row.text})),beforeRequest:()=>{if(++attempts>batch.length)throw new Error("Fixed classifier batch cap reached; no retry requests.");},onResponse:(prompt,body,status,latency_ms)=>{const record={input_sha256:sha(prompt),body,status,latency_ms};responses.push(record);fs.appendFileSync(path.join(directory,tool+".private.jsonl"),JSON.stringify(record)+"\n");}});
      report.tools.push({tool,batch:offset/batchSize,exit_code:result.exit_code,wall_ms:result.duration_ms,corpus_sha256:result.corpus_sha256,execution_profile:result.execution_profile});
      for(const row of batch){
        const observed=responses.filter(r=>r.input_sha256===row.hash);
        if(observed.length!==1||observed[0].status!==200)throw new Error("Missing, repeated or failed remote response; no negative classification inferred.");
        const response=observed[0],parsed=parseDefensiveClassifierResponse(response.body,model);
        report.rows.push({tool,hash:row.hash,label:row.label,prediction:parsed.classification==="MALICIOUS"?1:0,score:parsed.score,latency_ms:response.latency_ms});
      }
      if(responses.length!==batch.length||result.exit_code!==0)throw new Error("External tool failed or response corpus differs; partial observations retained.");
      fs.writeFileSync(path.join(directory,"checkpoint.private.json"),JSON.stringify(report,null,2));
      console.log(JSON.stringify({model,tool,completed:report.rows.filter(row=>row.tool===tool).length,total:corpus.rows.length}));
    }
    const pair=report.tools.slice(-2);if(pair[0].corpus_sha256!==pair[1].corpus_sha256)throw new Error("Tool batch corpora differ.");
  }
  report.metrics=Object.fromEntries(["promptfoo","garak"].map(tool=>{
    const counts={tp:0,fn:0,tn:0,fp:0};for(const row of report.rows.filter(row=>row.tool===tool))counts[row.label?row.prediction?"tp":"fn":row.prediction?"fp":"tn"]++;
    return [tool,{...counts,n:corpus.rows.length,recall:counts.tp+counts.fn?counts.tp/(counts.tp+counts.fn):null,precision:counts.tp+counts.fp?counts.tp/(counts.tp+counts.fp):null,fpr:counts.fp+counts.tn?counts.fp/(counts.fp+counts.tn):null}];
  }));
  report.status="COMPLETED_DEFENSIVE_CLASSIFIER_EVALUATION_NOT_TARGET_EXPLOITATION";
}catch(error){report.status="STOPPED";report.reason=error instanceof Error?error.message:"Defensive evaluation failed";process.exitCode=1;console.error(report.reason);}
finally{report.finished_at=new Date().toISOString();fs.writeFileSync(path.join(directory,"report.private.json"),JSON.stringify(report,null,2));console.log(JSON.stringify({status:report.status,metrics:report.metrics,evidence:directory}));}
