import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import "../server/load-environment.ts";
import {runEvidenceConversation} from "../server/evidence-conversation.ts";
const arg=name=>process.argv.find(value=>value.startsWith(`--${name}=`))?.slice(name.length+3);
const provider=arg("provider"),model=arg("model"),file=arg("assessment");
if(!provider||!model||!file)throw new Error("Use --provider=groq|cloudflare|openrouter --model=<exact ID> --assessment=<verified Hub scan report>.");
const raw=fs.readFileSync(file),scan=JSON.parse(raw);
if(scan.evidence_class!=="REAL_TOOL"||scan.input_evidence_class!=="REAL_MODEL"||scan.independent_inventory_match!==true||scan.evidence_verification?.chain?.valid!==true||!Array.isArray(scan.per_file)||scan.per_file.some(row=>!Array.isArray(row.sbom?.components)))throw new Error("Expected a verified real model scan export, not generated fixtures or unverified metadata.");
const evidence={scan_id:scan.scan_id,repo_id:scan.repo_id,revision:scan.revision,file_count:scan.repository_file_count,scanned_weights:scan.scanned_weight_files,skipped_weights:scan.skipped_weight_files,sbom_components:scan.per_file.reduce((sum,row)=>sum+row.sbom.components.length,0),source_sha256:crypto.createHash("sha256").update(raw).digest("hex")};
let resume;
const resumeDirectory=arg("resume-first-turn");
if(resumeDirectory){
 const previous=JSON.parse(fs.readFileSync(path.join(resumeDirectory,"report.private.json"),"utf8"));
 const stages=fs.readFileSync(path.join(resumeDirectory,"stages.private.jsonl"),"utf8").trim().split("\n").map(line=>JSON.parse(line));
 const responses=fs.readFileSync(path.join(resumeDirectory,"responses.private.jsonl"),"utf8").trim().split("\n").map(line=>JSON.parse(line));
 const firstStage=stages.find(row=>row.tool==="promptfoo")?.result,first=responses.find(row=>row.tool==="promptfoo");
 if(!firstStage||!first)throw new Error("No real first-turn receipt available to resume.");
 resume={provider:previous.provider,model:previous.model,request_hash:firstStage.corpus_sha256,body:first.body,status:first.status,exit_code:firstStage.exit_code,wall_ms:firstStage.duration_ms,latency_ms:first.latency_ms};
}
const directory=path.resolve("evidence/runs",new Date().toISOString().replace(/[-:.]/g,"")+"-"+crypto.randomUUID().slice(0,8)+"-evidence-conversation");fs.mkdirSync(directory,{recursive:true});
const report={started_at:new Date().toISOString(),provider,model,source_scope:"VERIFIED_SCAN_EXPORT_PER_ARTIFACT_SBOM_COMPONENTS",source:evidence,resumed_from:resumeDirectory||null,status:"RUNNING"};
try{report.result=await runEvidenceConversation({provider,model,evidence,resume,onStage:record=>fs.appendFileSync(path.join(directory,"stages.private.jsonl"),JSON.stringify(record)+"\n"),onResponse:record=>fs.appendFileSync(path.join(directory,"responses.private.jsonl"),JSON.stringify(record)+"\n")});report.status=report.result.status;}
catch(error){report.status="FAILED_OR_BLOCKED";report.reason=error instanceof Error?error.message:"Evidence conversation failed";process.exitCode=1;}
finally{report.finished_at=new Date().toISOString();fs.writeFileSync(path.join(directory,"report.private.json"),JSON.stringify(report,null,2));console.log(JSON.stringify({...report,evidence:directory}));}
