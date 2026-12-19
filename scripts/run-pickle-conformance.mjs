import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {execFileSync} from "node:child_process";
import {inspectByTaxonomy} from "../server/taxonomy.ts";
const python=path.resolve(".venvs/picklescan",process.platform==="win32"?"Scripts/python.exe":"bin/python");
if(!fs.existsSync(python))throw Error("Provision hash-locked .venvs/picklescan before the static conformance check.");
const input=JSON.parse(execFileSync(python,["tools/pickle_conformance.py"],{encoding:"utf8",maxBuffer:2*1024*1024,timeout:10000,windowsHide:true}));
const rows=input.rows.map(row=>{
 const bytes=Buffer.from(row.bytes_hex,"hex"),digest=crypto.createHash("sha256").update(bytes).digest("hex");if(digest!==row.sha256)throw Error("Conformance source hash mismatch");
 const result=inspectByTaxonomy(row.id+".pkl",bytes);
 return {id:row.id,protocol:row.protocol,expected:row.expected,source_sha256:digest,oracle:row.oracle,findings:result.findings.map(item=>({title:item.title,category:item.category,evidence:item.evidence})),status:result.findings.length?"FAIL_OR_UNSCORED":"PASS_PRIMITIVE_CONFORMANCE"};
});
const directory=path.resolve("evidence/runs",new Date().toISOString().replace(/[-:.]/g,"")+"-pickle-conformance");fs.mkdirSync(directory,{recursive:true});
const report={at:new Date().toISOString(),scope:input.scope,total:rows.length,passed:rows.filter(row=>row.status==="PASS_PRIMITIVE_CONFORMANCE").length,independent_families:6,limitations:["Variants share construction patterns and are not independent malware observations","CPython serialization/disassembly is a syntax oracle, not a safety oracle","No object deserialization or real-malware execution","No FPR qualification for deployed models"],rows};
fs.writeFileSync(path.join(directory,"report.json"),JSON.stringify(report,null,2));console.log(JSON.stringify({...report,rows:undefined,evidence:directory}));if(report.passed!==report.total)process.exitCode=1;
