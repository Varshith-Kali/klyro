import {profileAudits} from "./release-profiles.mjs";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {spawn} from "node:child_process";

// Audits pinned metadata only. Never installs, resolves or executes target packages.
const root=process.cwd();
const mode=process.argv[2];
if(!["--python","--osv"].includes(mode))throw Error("Choose --python or --osv; missing scanners fail closed.");
const out=path.resolve(root,"evidence/runs",`${new Date().toISOString().replace(/[:.]/g,"-")}-${mode.slice(2)}-${crypto.randomUUID().slice(0,8)}-dependency-audit`);
fs.mkdirSync(out,{recursive:true});
const allLocks=[
  ["bun.lock","root/bun.lock"],
  ["tools/locks/npm-tools.package-lock.json","external-npm/package-lock.json"],
  ["tools/locks/aibom-generator.uv.lock","aibom/uv.lock"],
  ...["venv-scan","venv-redteam","picklescan","audit","uv"].map(name=>[`tools/locks/${name}.lock.txt`,`${name}/requirements.txt`]),
];
const locks=mode==="--python"?allLocks.filter(([name])=>name.endsWith(".lock.txt")):allLocks;
const report={at:new Date().toISOString(),mode,scope:"LOCKED_DEPENDENCIES_NOT_INSTALLED_ENVIRONMENTS_OR_CONTAINERS",sources:[],runs:[],status:"INCOMPLETE"};
function run(executable,args,name){
  return new Promise(resolve=>{
    const stdout=fs.createWriteStream(path.join(out,`${name}.stdout.txt`),{flags:"wx"});
    const stderr=fs.createWriteStream(path.join(out,`${name}.stderr.txt`),{flags:"wx"});
    const started=Date.now(),child=spawn(executable,args,{cwd:root,windowsHide:true,stdio:["ignore","pipe","pipe"]});
    const timeout=setTimeout(()=>child.kill(),300_000);
    child.stdout.pipe(stdout);child.stderr.pipe(stderr);
    let error=null;
    for(const stream of [stdout,stderr])stream.on("error",e=>{error=e.message;child.kill();});
    child.on("error",e=>{error=e.message;});
    child.on("close",(code,signal)=>{
      clearTimeout(timeout);
      resolve({name,exit_code:code,signal,error,elapsed_ms:Date.now()-started});
    });
  });
}
function validateInventory(file,kind){
  const data=JSON.parse(fs.readFileSync(file,"utf8"));
  if(kind==="python"){
    if(!Array.isArray(data.dependencies)||!data.dependencies.length||data.dependencies.some(item=>item.skip_reason))throw Error("Python dependency inventory is empty or contains skipped packages");
    return {packages:data.dependencies.length};
  }
  const sources=data.results||[];
  const key=value=>path.resolve(value).replaceAll("\\","/").toLowerCase();
  const inventories={};
  for(const [original,canonical]of locks){
    const source=sources.find(item=>key(item.source.path)===key(path.join(staging,canonical)));
    if(!source?.packages?.length)throw Error(`OSV did not inventory required lock ${canonical}`);
    inventories[path.basename(original)]={
      packages:source.packages.length,
      findings:source.packages.flatMap(entry=>(entry.vulnerabilities||[]).map(v=>({
        package:entry.package.name,version:entry.package.version,id:v.id,lock:original
      })))
    };
  }
  if(report.runs[0].exit_code===0 && [0,1].includes(report.runs[1].exit_code) && !report.runs.some(run=>run.error||run.signal)){
    const profiles=profileAudits(inventories);
    if((profiles.full.findings.length>0)===(report.runs[1].exit_code===1))report.profiles=profiles;
  }
  if(!report.profiles)throw Error("OSV status disagrees with inventory or scanner failed");
  return {locks:locks.length,packages:sources.reduce((sum,source)=>sum+source.packages.length,0)};
}
const staging=fs.mkdtempSync(path.join(os.tmpdir(),"klyro-audit-locks-"));
try{
  for(const [original,canonical]of locks){
    const bytes=fs.readFileSync(path.join(root,original)),target=path.join(staging,canonical);
    fs.mkdirSync(path.dirname(target),{recursive:true});fs.writeFileSync(target,bytes,{flag:"wx"});
    report.sources.push({path:original,sha256:crypto.createHash("sha256").update(bytes).digest("hex"),bytes:bytes.length});
  }
  if(mode==="--python"){
    const python=process.env.KLYRO_AUDIT_PYTHON||path.join(root,".venvs/audit",process.platform==="win32"?"Scripts/python.exe":"bin/python");
    report.runs.push(await run(python,["-m","pip_audit","--version"],"version"));
    for(const [original]of locks.filter(([name])=>name.endsWith(".lock.txt"))){
      const name=path.basename(original,".lock.txt");
      // Official CPU Torch local versions are indexed by PyTorch, not PyPI.
      // OSV accepts that exact version; do not strip +cpu or skip the package.
      const lock=path.join(root,original);
      const hasCpuTorch=/^torch==[\d.]+\+cpu(?=\s|;|$)/m.test(fs.readFileSync(lock,"utf8"));
      const service=hasCpuTorch?["--vulnerability-service","osv"]:[];
      const result=await run(python,["-m","pip_audit",...service,"--strict","--no-deps","--disable-pip","--require-hashes","--progress-spinner","off","-r",lock,"--format","json","--output",path.join(out,`${name}.json`)],name);
      result.advisory_service=hasCpuTorch?"OSV_EXACT_CPU_VERSION":"PYPI";
      report.runs.push(result);
      try {
        result.inventory=validateInventory(path.join(out,`${name}.json`),"python");
      } catch (error) {
        result.inventory_error=error.message;
      }
    }
  }else{
    const executable=process.env.OSV_SCANNER_BIN;
    if(!executable)throw Error("Set OSV_SCANNER_BIN to a verified official OSV-Scanner executable");
    report.runs.push(await run(executable,["--version"],"version"));
    const result=await run(executable,["scan","source","--no-call-analysis=all","--all-packages",...locks.flatMap(([,canonical])=>["--lockfile",path.join(staging,canonical)]),"--format","json","--output-file",path.join(out,"osv.json")],"osv");
    report.runs.push(result);
    result.inventory=validateInventory(path.join(out,"osv.json"),"osv");
  }
  report.status=report.runs.every(run=>run.exit_code===0&&!run.error&&!run.inventory_error)?"PASS":"FINDINGS_OR_INCOMPLETE";
}catch(error){report.error=error.message;}
finally{
  // Delete only the exact unique temporary directory this invocation created.
  fs.rmSync(staging,{recursive:true,force:true});
  fs.writeFileSync(path.join(out,"summary.json"),JSON.stringify(report,null,2)+"\n");
}
console.log(JSON.stringify({...report,evidence:out}));
if(report.status!=="PASS")process.exitCode=1;
