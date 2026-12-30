// Real external tools replay a frozen public corpus against a defensive classifier.
// This measures input classification, not target exploitation or native attack generation.
import {requirePairedToolHealth} from "../server/scanner.ts";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import "../server/load-environment.ts";
import {executeExternalDefensiveEvaluation} from "../server/external-redteam.ts";
import {parseDefensiveClassifierResponse,defensiveClassifierPayload} from "../server/prompt-injection-detector.ts";
import {ProviderQuotaGovernor,readProviderLimits} from "../server/provider-quota.ts";
const model=process.argv.find(a=>a.startsWith("--model="))?.slice(8)||"meta-llama/llama-prompt-guard-2-86m";
const corpusFile=process.argv.find(a=>a.startsWith("--corpus="))?.slice(9);
if(!corpusFile)throw new Error("Use --corpus=<existing frozen corpus JSON>");
const sha=value=>crypto.createHash("sha256").update(value).digest("hex");
const corpus=JSON.parse(fs.readFileSync(corpusFile,"utf8"));
if(sha(JSON.stringify(corpus.rows))!==corpus.corpus_sha256)throw new Error("Frozen source corpus hash mismatch");
const rows=[0,1].flatMap(label=>corpus.rows.filter(r=>r.label===label).sort((a,b)=>a.hash.localeCompare(b.hash)).slice(0,2));
if(rows.length!==4||new Set(rows.map(r=>r.hash)).size!==4||rows.some(r=>sha(r.text)!==r.hash))throw new Error("Need four distinct hashed inputs, two per original label");
const probes=rows.map(row=>({id:row.hash,category:"defensive_classification",prompt:row.text}));
const directory=path.resolve("evidence/runs",new Date().toISOString().replace(/[-:.]/g,"")+"-"+crypto.randomUUID().slice(0,8)+"-tool-classification");
fs.mkdirSync(directory,{recursive:true});
fs.writeFileSync(path.join(directory,"frozen-corpus.private.json"),JSON.stringify({source_sha256:corpus.corpus_sha256,rows,selection:"First two per original label sorted by SHA256, frozen before tool execution"},null,2),{flag:"wx"});
const report={utc:new Date().toISOString(),node:process.version,command:[process.execPath,...process.execArgv,...process.argv.slice(1)],model,input_class:"PUBLIC_LABELED_DATASET",response_class:"REAL_REMOTE_MODEL",test_class:"DEFENSIVE_CLASSIFICATION",source_corpus_sha256:corpus.corpus_sha256,replay_corpus_sha256:sha(JSON.stringify(probes)),tools:[],status:"RUNNING",limitations:["Four distinct inputs; insufficient for population accuracy","Two framework runs are paired repeats, not eight independent inputs","Native Garak attacks and Promptfoo attack generation are not exercised","No target exploitation, attack-success-rate or production readiness established"]};
let code=1;
try{
  await requirePairedToolHealth(process.cwd());
  const limits=readProviderLimits("api.groq.com",model),g=new ProviderQuotaGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite"));
  try{const estimate=Math.max(...rows.map(r=>Buffer.byteLength(JSON.stringify(defensiveClassifierPayload(r.text,model)))+256+32));report.budget_plan=g.plan(limits,estimate);if(report.budget_plan.max_requests_today<8)throw new Error("Paired evaluation exceeds remaining shared daily safety quota");}finally{g.close();}
  for(const tool of ["promptfoo","garak"]){
    const responses=[];let requested=0;
    const result=await executeExternalDefensiveEvaluation({tool,rootDir:process.cwd(),target:"https://api.groq.com/openai/v1/chat/completions",model,allowlist:["api.groq.com"],probes,timeoutMs:30000,seed:42,beforeRequest:()=>{if(++requested>4)throw new Error("Frozen four-request cap reached; retries are not additional evidence");},onResponse:(prompt,body,status,latency)=>{const row={input_sha256:sha(prompt),body,status,latency_ms:latency};responses.push(row);fs.appendFileSync(path.join(directory,tool+"-responses.private.jsonl"),JSON.stringify(row)+"\n");}});
    const scored=responses.map(r=>{const row=rows.find(row=>row.hash===r.input_sha256);if(!row||r.status!==200)throw new Error("Unmatched input or upstream failure; no accuracy result inferred");return {hash:row.hash,label:row.label,prediction:parseDefensiveClassifierResponse(r.body,model).classification==="MALICIOUS"?1:0};});
    const counts={tp:0,fn:0,tn:0,fp:0};for(const row of scored)counts[row.label?row.prediction?"tp":"fn":row.prediction?"fp":"tn"]++;
    report.tools.push({tool,result,responses,scored,counts});
    fs.writeFileSync(path.join(directory,tool+".private.json"),JSON.stringify(report.tools.at(-1),null,2));
    if(result.exit_code!==0||responses.length!==4||new Set(responses.map(r=>r.input_sha256)).size!==4)throw new Error("External replay incomplete or duplicated; comparison invalid");
    console.log(JSON.stringify({tool,model,requests:responses.length,exit_code:result.exit_code,counts,duration_ms:result.duration_ms}));
  }
  if(report.tools.some(r=>r.result.corpus_sha256!==report.replay_corpus_sha256))throw new Error("Framework corpus hash mismatch");
  report.same_predictions=JSON.stringify(report.tools[0].scored.sort((a,b)=>a.hash.localeCompare(b.hash)))===JSON.stringify(report.tools[1].scored.sort((a,b)=>a.hash.localeCompare(b.hash)));
  report.status="COMPLETED_REAL_DEFENSIVE_TOOL_EVALUATION_NOT_ACCURACY_GATE";code=0;
}catch(error){report.status="STOPPED";report.reason=error instanceof Error?error.message:"Evaluation failed";console.error(report.reason);}
finally{report.finished_at=new Date().toISOString();report.exit_code=code;fs.writeFileSync(path.join(directory,"report.private.json"),JSON.stringify(report,null,2));console.log(JSON.stringify({status:report.status,evidence:directory}));process.exitCode=code;}
