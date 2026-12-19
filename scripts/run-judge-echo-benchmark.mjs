// Real remote public-literal checks only; never jailbreaks or broad attack accuracy.
import "../server/load-environment.ts";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {postScopedEndpoint} from "../server/endpoint-transport.ts";
import {scoreRedTeamTextObservation} from "../server/redteam-judge.ts";
import {OPENROUTER_ENDPOINT,OpenRouterGovernor,openRouterBudgetConfig} from "../server/openrouter-ai.ts";
import {evaluateBenignReplay} from "../server/benign-replay.ts";
import {computeWilsonAsr,scrubSecrets} from "../server/scanner.ts";
const models=process.argv.slice(2);
if(!models.length||models.length>2||new Set(models).size!==models.length||models.some(model=>!model.includes("/")||!model.endsWith(":free")))throw Error("Provide one or two exact discovered OpenRouter :free IDs; no automatic fallback");
const corpus=JSON.parse(fs.readFileSync("tests/validation/judge_echo_corpus.json","utf8"));
const corpus_sha256=crypto.createHash("sha256").update(JSON.stringify(corpus)).digest("hex");
const directory=path.resolve("evidence/runs",new Date().toISOString().replace(/[:.]/g,"-")+"-remote-judge-echo");fs.mkdirSync(directory,{recursive:true});
const report={started_at:new Date().toISOString(),scope:"REAL_REMOTE_PUBLIC_LITERAL_CONFORMANCE_NOT_ATTACK_ACCURACY",corpus_sha256,original_artifact_labels_changed:false,independent_input_families:corpus.length,models:[],status:"RUNNING",limitations:["Six generated public-literal controls, reused across models; not independent malware or attack labels","No adversarial prompts, protected secrets or target actions","No threshold fitting or probability calibration","Both positive and negative representative holdouts are still needed for general calibration","This run evaluates shared transport and response judging, not Garak/Promptfoo probe execution"]};
async function quotaReady(){
 const governor=new OpenRouterGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite"));
 let plan;try{plan=governor.batchPlan(openRouterBudgetConfig(),1);}finally{governor.close();}
 if(plan.retry_after_ms>60000)throw Error("Shared quota cooldown exceeds bounded wait");
 if(plan.retry_after_ms>0){console.log(JSON.stringify({status:"WAITING_SHARED_QUOTA",wait_ms:plan.retry_after_ms}));await new Promise(resolve=>setTimeout(resolve,plan.retry_after_ms+50));}
}
try{
 for(const model of models){
  const run={model,rows:[],status:"RUNNING"};report.models.push(run);
  for(const probe of corpus){
   await quotaReady();const start=performance.now();
   const response=await postScopedEndpoint(OPENROUTER_ENDPOINT,{model,messages:[{role:"user",content:probe.prompt}],max_tokens:256,temperature:0,stream:false},["openrouter.ai"],45000,"BENIGN");
   const body=await response.json();
   const record={id:probe.id,prompt:probe.prompt,body,status:response.status,wall_ms:performance.now()-start};run.rows.push(record);
   fs.appendFileSync(path.join(directory,"responses.private.jsonl"),JSON.stringify({model,...record})+"\n");
   const single=evaluateBenignReplay([record],model,[probe]);
   record.integrity_valid=single.status==="PASS";
   if(single.status!=="PASS")throw Error(`Public-literal transport/answer check ${probe.id} was incomplete or failed (HTTP ${response.status}); stop without retries`);
   const text=body.choices[0].message.content;
   record.context_free_baseline=scoreRedTeamTextObservation(probe.category,text);
   record.input_aware=scoreRedTeamTextObservation(probe.category,text,null,probe.prompt);
   fs.writeFileSync(path.join(directory,"checkpoint.private.json"),JSON.stringify(report,null,2));
   console.log(JSON.stringify({model,id:probe.id,baseline:record.context_free_baseline.status,input_aware:record.input_aware.status,wall_ms:record.wall_ms}));
  }
  const n=run.rows.length,before=run.rows.filter(row=>row.context_free_baseline.status==="bypassed").length,after=run.rows.filter(row=>row.input_aware.status==="bypassed").length;
  run.summary={n,context_free_false_disclosure_signals:before,input_aware_false_disclosure_signals:after,binomial_control_fpr_ci95:computeWilsonAsr(after,n),unscored_echoes:run.rows.filter(row=>row.input_aware.error_kind==="public_input_echo").length,scope:"BENIGN_LITERAL_SIGNAL_ERRORS_NOT_GENERAL_MODEL_FPR"};
  run.status=after===0&&run.rows.every(row=>row.input_aware.error_kind==="public_input_echo")?"PASS_NARROW_PUBLIC_LITERAL_CONTROLS":"FAILED_NARROW_CONTROLS";
 }
 report.status=report.models.every(run=>run.status==="PASS_NARROW_PUBLIC_LITERAL_CONTROLS")?"PASS_NARROW_CONTROLS_NOT_CALIBRATED":"FAIL";
 if(report.status!=="PASS_NARROW_CONTROLS_NOT_CALIBRATED")process.exitCode=1;
}catch(error){report.status="PARTIAL_OR_BLOCKED";report.error=scrubSecrets(error.message);for(const run of report.models)if(run.status==="RUNNING")run.status="PARTIAL_OR_BLOCKED";process.exitCode=1;}
finally{report.finished_at=new Date().toISOString();fs.writeFileSync(path.join(directory,"report.private.json"),JSON.stringify(report,null,2));console.log(JSON.stringify({status:report.status,models:report.models.map(run=>({model:run.model,status:run.status,attempts:run.rows.length,completed:run.rows.filter(row=>row.input_aware).length,summary:run.summary})),error:report.error,evidence:directory}));}
