import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import dotenv from "dotenv";
import { executeExternalBenignEvaluation } from "../server/external-redteam.ts";
dotenv.config({ quiet: true });
const directory = path.resolve("evidence/runs",`${new Date().toISOString().replace(/[-:.]/g,"")}-${crypto.randomUUID().slice(0,8)}-remote-tools`);
fs.mkdirSync(directory,{recursive:true});
for(const tool of ["promptfoo","garak"]) {
  const requests=[];
  let reserved=0;
  const cap=tool==="promptfoo"?2:1;
  const result=await executeExternalBenignEvaluation({tool,rootDir:process.cwd(),target:"https://api.groq.com/openai/v1/chat/completions",model:tool==="promptfoo"?"openai/gpt-oss-20b":"openai/gpt-oss-120b",allowlist:["api.groq.com"],timeoutMs:60000,seed:42,beforeRequest:()=>{if(++reserved>cap)throw new Error("Benign run hard request cap reached");},onResponse:(prompt,body,status,latency)=>requests.push({prompt,body,status,latency_ms:latency})});
  fs.writeFileSync(path.join(directory,tool+".private.json"),JSON.stringify({evidence_class:"REAL_TOOL",response_class:"REAL_REMOTE_MODEL",test_class:"BENIGN",result,requests},null,2));
  console.log(JSON.stringify({tool,exit_code:result.exit_code,forwarded:result.requests_forwarded,requests_observed:requests.length,http_statuses:requests.map(r=>r.status),evidence:directory}));
  if(result.exit_code!==0||requests.length!==cap||requests.some(r=>r.status!==200))throw new Error("Real benign tool plumbing failed; inspect private tool transcript, never count this as accuracy evidence.");
}
