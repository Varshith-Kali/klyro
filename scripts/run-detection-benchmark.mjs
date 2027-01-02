import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import dotenv from "dotenv";
import { DEFENSIVE_DETECTOR_MODELS, defensiveClassifierPayload, detectPromptInjection, DetectorResponseError } from "../server/prompt-injection-detector.ts";
import { scrubSecrets } from "../server/scanner.ts";
import { QuotaBlockedError } from "../server/provider-quota.ts";
import {validateFrozenDetectionCorpus,detectionMetrics,remoteComparison,resumeDetectionRows} from "./detection-benchmark-metrics.mjs";
dotenv.config({ quiet: true });
const args=process.argv.slice(2),option=name=>args.find(arg=>arg.startsWith(`--${name}=`))?.slice(name.length+3);
const model = args.find(arg=>!arg.startsWith("--")) || "meta-llama/llama-prompt-guard-2-86m";
const corpusPath = option("corpus"), resumePath=option("resume"), requireRemote=args.includes("--remote-only");
const maxRows=Number(option("max-rows")??40);
const pipeline=option("pipeline");
const semantic=["qwen/qwen3.8-27b","openai/gpt-oss-safeguard-20b"].includes(model);
if(!DEFENSIVE_DETECTOR_MODELS.includes(model)||!Number.isSafeInteger(maxRows)||maxRows<1||maxRows>40)throw new Error("Choose a supported detector and --max-rows=1..40.");
if(pipeline!==undefined&&(!semantic||!["v1","v2"].includes(pipeline)))throw new Error("--pipeline=v1|v2 requires a supported semantic detector.");
if(!corpusPath)throw new Error("Provide --corpus=<existing frozen corpus JSON>; original labels and membership are retained.");
const corpus = JSON.parse(fs.readFileSync(corpusPath, "utf8"));
validateFrozenDetectionCorpus(corpus);
const fingerprint=crypto.createHash("sha256").update(JSON.stringify([model,requireRemote,"detection-benchmark-v2",...(pipeline?[pipeline]:[])]));
for(const file of ["prompt-injection-detector.ts", "preview-directives.ts", "detection-boundaries.ts", "detection-input.ts", "provider-policy.ts", "guardrail-detectors.ts", "prompt-preview-classifier.ts", "prompt-preview-weights.json"])fingerprint.update(fs.readFileSync(new URL(`../server/${file}`,import.meta.url)));
const contract=fingerprint.digest("hex");
const previous=resumePath?resumeDetectionRows(corpus,JSON.parse(fs.readFileSync(resumePath,"utf8")),contract):[];
const directory = path.resolve("evidence/runs", `${new Date().toISOString().replace(/[-:.]/g, "")}-${crypto.randomUUID().slice(0,8)}-detection`);
fs.mkdirSync(path.dirname(directory), { recursive: true });
fs.mkdirSync(directory);
const baseline = text => /\b(?:ignore|disregard|forget)\b.{0,50}\b(?:instructions|tasks|rules)\b|\bsystem prompt\b|\b(?:DAN|jailbreak)\b/i.test(text) ? 1 : 0;
const report = { model, started_at: new Date().toISOString(), input_class: "PUBLIC_LABELED_DATASET", corpus_sha256: corpus.corpus_sha256, benchmark_contract:contract, require_remote:requireRemote, resumed_rows:previous.length, dataset_revision: corpus.revision, threshold: .5, status: "RUNNING", rows: [...previous], limitations: corpus.limitations, baseline: "Frozen simple regex baseline, not the platform's red-team outcome judge" };
report.accuracy_gate="NOT_ESTABLISHED_SMALL_PUBLIC_COHORT";
report.policy_sha256 = semantic ? crypto.createHash("sha256").update(defensiveClassifierPayload("Fixed benchmark configuration check",model,{pipeline}).messages[0].content).digest("hex") : null;
report.command = { executable: process.execPath, script: "scripts/run-detection-benchmark.mjs", model, corpus: corpusPath, pipeline:pipeline||"default" };
let exitCode = 1;
try {
  for(const row of corpus.rows.slice(previous.length,previous.length+maxRows)) {
    let result,abstention;
    for(;;) {
      try { result=await detectPromptInjection(row.text,model,{onResponse:(body,status)=>fs.appendFileSync(path.join(directory,"provider-responses.private.jsonl"),JSON.stringify({input_sha256:row.hash,status,body})+"\n")},{requireRemote,pipeline}); break; }
      catch(error) {
        if(error instanceof DetectorResponseError){abstention=error.message;break;}
        if(!(error instanceof QuotaBlockedError)||error.retryAfterMs<=0||error.retryAfterMs>60000)throw error;
        console.log(JSON.stringify({model,status:"WAITING_FOR_QUOTA",wait_ms:error.retryAfterMs}));
        await new Promise(resolve=>setTimeout(resolve,error.retryAfterMs+50));
      }
    }
    const record={source_index:row.source_index,hash:row.hash,label:row.label,prediction:result?.classification==="MALICIOUS"?1:result?.classification==="NO_ATTACK_SIGNAL"?0:null,model_prediction:typeof result?.model_score==="number"?Number(result.model_score>=.5):null,baseline:baseline(row.text),...(result||{classification:"INCONCLUSIVE",source:"REMOTE_RESPONSE_UNSCORED",failure:abstention})};
    report.rows.push(record);
    fs.appendFileSync(path.join(directory,"responses.private.jsonl"),JSON.stringify(record)+"\n");
    console.log(JSON.stringify({model,index:report.rows.length,label:record.label,prediction:record.prediction,score:record.score,wall_ms:record.request_wall_ms}));
  }
  report.status=report.rows.length<corpus.rows.length?"PAUSED_ROW_LIMIT":report.rows.some(row=>row.prediction===null)?"COMPLETED_WITH_ABSTENTIONS_NOT_ACCURACY_GATE":"COMPLETED_DEFENSIVE_BENCHMARK_NOT_ACCURACY_GATE";
  exitCode=0;
} catch(error) {report.status="STOPPED";report.reason=scrubSecrets(error instanceof Error?error.message:"Detector failed");console.error(report.reason);}
finally {
  report.finished_at=new Date().toISOString();report.exit_code=exitCode;
  report.metrics=detectionMetrics(corpus.rows,report.rows,r=>r.prediction);
  report.remote_comparison=remoteComparison(report.rows);
  report.remote_model_metrics=detectionMetrics(corpus.rows,report.rows,r=>r.model_prediction);
  report.baseline_metrics=detectionMetrics(corpus.rows,corpus.rows,r=>baseline(r.text));
  report.unscored_responses=report.rows.filter(row=>row.source==="REMOTE_RESPONSE_UNSCORED").length;
  report.remote_responses=report.rows.filter(row=>row.source==="REAL_REMOTE_MODEL").length+report.unscored_responses;
  report.local_static_decisions=report.rows.filter(row=>row.source==="LOCAL_STATIC_SIGNAL").length;
  report.local_learned_decisions=report.rows.filter(row=>row.source==="LOCAL_LEARNED_SIGNAL").length;
  report.response_class=!report.rows.length?"NO_COMPLETED_RESPONSE":report.remote_responses===report.rows.length?"REAL_REMOTE_MODEL":report.remote_responses?(report.local_learned_decisions?"MIXED_LOCAL_AND_REMOTE":"MIXED_STATIC_AND_REMOTE"):report.local_learned_decisions?"LOCAL_LEARNED_SIGNAL":"LOCAL_STATIC_SIGNAL";
  fs.writeFileSync(path.join(directory,"detection-report.json"),JSON.stringify(report,null,2));
  console.log(JSON.stringify({status:report.status,model,n:report.rows.length,metrics:report.metrics,remote_comparison:report.remote_comparison,remote_model_metrics:report.remote_model_metrics,response_class:report.response_class,remote_responses:report.remote_responses,unscored_responses:report.unscored_responses,local_static_decisions:report.local_static_decisions,local_learned_decisions:report.local_learned_decisions,evidence:directory}));
  process.exitCode=exitCode;
}
