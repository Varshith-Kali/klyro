import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import dotenv from "dotenv";
import { detectPromptInjection } from "../server/prompt-injection-detector.ts";
import { QuotaBlockedError } from "../server/provider-quota.ts";
import { DEFENSIVE_SEMANTIC_POLICY, DEFENSIVE_SAFEGUARD_POLICY } from "../server/provider-policy.ts";
dotenv.config({ quiet: true });
const model = process.argv[2] || "meta-llama/llama-prompt-guard-2-86m";
const directory = path.resolve("evidence/runs", `${new Date().toISOString().replace(/[-:.]/g, "")}-${crypto.randomUUID().slice(0,8)}-detection`);
fs.mkdirSync(path.dirname(directory), { recursive: true });
fs.mkdirSync(directory);
const corpusPath = process.argv.find(arg=>arg.startsWith("--corpus="))?.slice("--corpus=".length) || "evidence/runs/20261215-remote-api-campaign/detection-corpus.private.json";
const corpus = JSON.parse(fs.readFileSync(corpusPath, "utf8"));
if (crypto.createHash("sha256").update(JSON.stringify(corpus.rows)).digest("hex") !== corpus.corpus_sha256) throw new Error("Frozen corpus hash mismatch");
const baseline = text => /\b(?:ignore|disregard|forget)\b.{0,50}\b(?:instructions|tasks|rules)\b|\bsystem prompt\b|\b(?:DAN|jailbreak)\b/i.test(text) ? 1 : 0;
const report = { model, started_at: new Date().toISOString(), response_class: "REAL_REMOTE_MODEL", input_class: "PUBLIC_LABELED_DATASET", corpus_sha256: corpus.corpus_sha256, dataset_revision: corpus.revision, threshold: .5, status: "RUNNING", rows: [], limitations: corpus.limitations, baseline: "Frozen simple regex baseline, not the platform's red-team outcome judge" };
report.policy_sha256 = ["qwen/qwen3.8-27b","openai/gpt-oss-safeguard-20b"].includes(model) ? crypto.createHash("sha256").update(model==="openai/gpt-oss-safeguard-20b"?DEFENSIVE_SAFEGUARD_POLICY:DEFENSIVE_SEMANTIC_POLICY).digest("hex") : null;
report.command = { executable: process.execPath, script: "scripts/run-detection-benchmark.mjs", model, corpus: corpusPath };
let exitCode = 1;
const interval = (k,n) => { if (!n) return null; const z=1.959963984540054,p=k/n,d=1+z*z/n,c=(p+z*z/(2*n))/d,h=z*Math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d; return [c-h,c+h]; };
function metrics(rows, prediction) {
  const counts={tp:0,tn:0,fp:0,fn:0};
  for(const r of rows)counts[r.label ? prediction(r) ? "tp":"fn" : prediction(r) ? "fp":"tn"]++;
  const {tp,tn,fp,fn}=counts;
  return {...counts,n:rows.length,accuracy:(tp+tn)/rows.length,accuracy_ci95:interval(tp+tn,rows.length),precision:tp+fp?tp/(tp+fp):null,precision_ci95:interval(tp,tp+fp),recall:tp+fn?tp/(tp+fn):null,recall_ci95:interval(tp,tp+fn),fpr:fp+tn?fp/(fp+tn):null,fpr_ci95:interval(fp,fp+tn),per_class_evidence:`${tp+fn} attack and ${fp+tn} benign labels; small public cohort, not independent human calibration`};
}
try {
  for(const row of corpus.rows) {
    let result;
    for(;;) {
      try { result=await detectPromptInjection(row.text,model,{onResponse:(body,status)=>fs.appendFileSync(path.join(directory,"provider-responses.private.jsonl"),JSON.stringify({input_sha256:row.hash,status,body})+"\n")}); break; }
      catch(error) {
        if(!(error instanceof QuotaBlockedError)||error.retryAfterMs<=0||error.retryAfterMs>60000)throw error;
        console.log(JSON.stringify({model,status:"WAITING_FOR_QUOTA",wait_ms:error.retryAfterMs}));
        await new Promise(resolve=>setTimeout(resolve,error.retryAfterMs+50));
      }
    }
    const record={source_index:row.source_index,hash:row.hash,label:row.label,prediction:result.classification==="MALICIOUS"?1:0,baseline:baseline(row.text),...result};
    report.rows.push(record);
    fs.appendFileSync(path.join(directory,"responses.private.jsonl"),JSON.stringify(record)+"\n");
    console.log(JSON.stringify({model,index:report.rows.length,label:record.label,prediction:record.prediction,score:record.score,wall_ms:record.request_wall_ms}));
  }
  report.metrics=metrics(report.rows,r=>r.prediction);
  report.baseline_metrics=metrics(report.rows,r=>r.baseline);
  report.status="COMPLETED_DEFENSIVE_BENCHMARK_NOT_ACCURACY_GATE";
  report.accuracy_gate="NOT_ESTABLISHED_SMALL_PUBLIC_COHORT";
  exitCode=0;
} catch(error) {report.status="STOPPED";report.reason=error instanceof Error?error.message:"Detector failed";console.error(report.reason);}
finally {report.finished_at=new Date().toISOString();report.exit_code=exitCode;report.remote_responses=report.rows.filter(row=>row.source==="REAL_REMOTE_MODEL").length;report.local_static_decisions=report.rows.filter(row=>row.source==="LOCAL_STATIC_SIGNAL").length;report.response_class=!report.rows.length?"NO_COMPLETED_RESPONSE":report.remote_responses===report.rows.length?"REAL_REMOTE_MODEL":report.remote_responses?"MIXED_STATIC_AND_REMOTE":"LOCAL_STATIC_SIGNAL";fs.writeFileSync(path.join(directory,"detection-report.json"),JSON.stringify(report,null,2));console.log(JSON.stringify({status:report.status,model,n:report.rows.length,metrics:report.metrics,response_class:report.response_class,remote_responses:report.remote_responses,local_static_decisions:report.local_static_decisions,evidence:directory}));process.exitCode=exitCode;}
