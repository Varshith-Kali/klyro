// Paired real remote comparison on a previously frozen corpus. No target attacks.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import "../server/load-environment.ts";
import {detectPromptInjection,defensiveClassifierPayload} from "../server/prompt-injection-detector.ts";
import {QuotaBlockedError,ProviderQuotaGovernor,readProviderLimits} from "../server/provider-quota.ts";
import {DEFENSIVE_SAFEGUARD_POLICY,DEFENSIVE_SAFEGUARD_POLICY_V2,DEFENSIVE_SAFEGUARD_COMPACT_POLICY_V2,DEFENSIVE_SEMANTIC_POLICY} from "../server/provider-policy.ts";
import {validateFrozenDetectionCorpus,detectionMetrics} from "./detection-benchmark-metrics.mjs";
const corpusPath=process.argv.find(arg=>arg.startsWith("--corpus="))?.slice(9);
if(!corpusPath)throw new Error("Use --corpus=<frozen corpus JSON>");
const sha=value=>crypto.createHash("sha256").update(value).digest("hex");
const corpus=JSON.parse(fs.readFileSync(corpusPath,"utf8"));
validateFrozenDetectionCorpus(corpus);
const directory=path.resolve("evidence/runs",new Date().toISOString().replace(/[-:.]/g,"")+"-"+crypto.randomUUID().slice(0,8)+"-pipeline-comparison");
fs.mkdirSync(directory,{recursive:true});
const model=process.argv.find(arg=>arg.startsWith("--model="))?.slice(8)||"openai/gpt-oss-safeguard-20b";
const report={utc:new Date().toISOString(),node:process.version,model,corpus_sha256:corpus.corpus_sha256,input_class:corpus.input_class||"PUBLIC_LABELED_DATASET",response_class:"REAL_REMOTE_MODEL",surface:"user_prompt",policies:{v1:sha(model==="qwen/qwen3.8-27b"?DEFENSIVE_SEMANTIC_POLICY:DEFENSIVE_SAFEGUARD_POLICY),v2:sha(model==="openai/gpt-oss-safeguard-20b"?DEFENSIVE_SAFEGUARD_COMPACT_POLICY_V2:DEFENSIVE_SAFEGUARD_POLICY_V2)},threshold:.5,rows:[],status:"RUNNING",limitations:["Small paired cohort, no population accuracy or production certification","Public labels preserved; app-specific labels can lack original context","Fixed before inference; no threshold tuning or relabeling","Counterbalanced variant order, one call per input/version; no significance claim"]};
let code=1;
try{
  const limits=readProviderLimits("api.groq.com",model),governor=new ProviderQuotaGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite"));
  try{const largest=Math.max(...corpus.rows.flatMap(row=>["v1","v2"].map(pipeline=>{const payload=defensiveClassifierPayload(row.text,model,{pipeline});return Buffer.byteLength(JSON.stringify(payload))+(payload.max_completion_tokens||payload.max_tokens)+32;})));report.budget_plan=governor.plan(limits,largest);if(largest>Math.floor(limits.tpm*.8)||report.budget_plan.max_requests_today<corpus.rows.length*2)throw new Error("Paired cohort does not fit existing shared quota; no ceiling increase");}finally{governor.close();}
  for(const [index,row]of corpus.rows.entries())for(const pipeline of index%2?["v2","v1"]:["v1","v2"]){
    let result;
    for(;;){try{result=await detectPromptInjection(row.text,model,{onResponse:(body,status)=>fs.appendFileSync(path.join(directory,"provider.private.jsonl"),JSON.stringify({hash:row.hash,pipeline,body,status})+"\n")},{pipeline,surface:"user_prompt",requireRemote:true});break;}catch(error){if(!(error instanceof QuotaBlockedError)||error.retryAfterMs<=0||error.retryAfterMs>60000)throw error;console.log(JSON.stringify({status:"WAITING_LOCAL_QUOTA",wait_ms:error.retryAfterMs}));await new Promise(resolve=>setTimeout(resolve,error.retryAfterMs+50));}}
    const record={...result,hash:row.hash,label:row.label,pipeline,prediction:result.classification==="MALICIOUS"?1:result.classification==="NO_ATTACK_SIGNAL"?0:null};report.rows.push(record);fs.appendFileSync(path.join(directory,"results.private.jsonl"),JSON.stringify(record)+"\n");console.log(JSON.stringify({input:index+1,pipeline,label:row.label,prediction:record.prediction,latency_ms:result.request_wall_ms}));
  }
  report.status="COMPLETED_PAIRED_REMOTE_COMPARISON";code=0;
}catch(error){report.status="STOPPED";report.reason=error instanceof Error?error.message:"Comparison failed";console.error(report.reason);}
finally{
  const first=report.rows.filter(row=>row.pipeline==="v1"),second=report.rows.filter(row=>row.pipeline==="v2");
  const scored=rows=>new Set(rows.filter(row=>[0,1].includes(row.prediction)).map(row=>row.hash));
  const firstScored=scored(first),secondScored=scored(second),paired=new Set([...firstScored].filter(hash=>secondScored.has(hash)));
  report.metrics={v1:detectionMetrics(corpus.rows,first,row=>row.prediction),v2:detectionMetrics(corpus.rows,second,row=>row.prediction)};
  report.paired_metrics={v1:detectionMetrics(corpus.rows,first.filter(row=>paired.has(row.hash)),row=>row.prediction),v2:detectionMetrics(corpus.rows,second.filter(row=>paired.has(row.hash)),row=>row.prediction)};
  report.finished_at=new Date().toISOString();report.exit_code=code;fs.writeFileSync(path.join(directory,"report.private.json"),JSON.stringify(report,null,2));console.log(JSON.stringify({status:report.status,metrics:report.metrics,paired_metrics:report.paired_metrics,evidence:directory}));process.exitCode=code;
}
