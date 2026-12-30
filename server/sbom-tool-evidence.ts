import {toolRoot} from "./tool-installation.ts";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import {runBoundedProcess} from "./bounded-process.ts";
import {isPythonRequirementsAsset} from "./repository-file-kind.ts";
import {parseStrictJsonObject} from "./strict-json.ts";
import {scrubSecrets} from "./scanner.ts";

export interface SbomToolEvidence {
  tool:"cdxgen"|"owasp-aibom";
  status:"completed"|"partial"|"not_applicable"|"error";
  scope:string;
  version?:string;
  duration_ms:number;
  input_sha256?:string;
  output_sha256?:string;
  details?:Record<string,unknown>;
  diagnostic?:string;
}

type Artifact={path:string;content:string};
type DeclaredDependency={name:string;version:string;version_kind:string;ecosystem:string;sources:string[]};
type Snapshot={repo_id:string;revision:string;pipeline_tag:string|null;files:Array<{path:string;size_bytes:number|null}>;inventory_complete:boolean};
const MAX_INPUT=4*1024*1024,MAX_OUTPUT=2*1024*1024;
const digest=(value:Buffer|string)=>crypto.createHash("sha256").update(value).digest("hex");
const errorText=(error:unknown)=>error instanceof Error?error.message.slice(0,400):"Tool adapter failed";
const environment=(directory:string):NodeJS.ProcessEnv=>{
  const env:NodeJS.ProcessEnv={};
  for(const key of ["PATH","Path","SystemRoot","WINDIR","LANG"])if(process.env[key])env[key]=process.env[key];
  return {...env,HOME:directory,USERPROFILE:directory,TEMP:directory,TMP:directory,XDG_CONFIG_HOME:directory,HF_HOME:directory,HF_HUB_OFFLINE:"1",HF_HUB_DISABLE_IMPLICIT_TOKEN:"1",HF_HUB_DISABLE_TELEMETRY:"1",TRANSFORMERS_OFFLINE:"1",PYTHONUTF8:"1",PYTHONIOENCODING:"utf-8",CDXGEN_SECURE_MODE:"true",NPM_CONFIG_OFFLINE:"true",PIP_NO_INDEX:"1"};
};

async function runAdapter(tool:SbomToolEvidence["tool"],scope:string,input:unknown,execute:(directory:string,inputPath:string,outputPath:string)=>Promise<{code:number;failure:string|null;stderr?:string}>,interpret:(raw:Record<string,unknown>)=>Pick<SbomToolEvidence,"status"|"version"|"details"|"diagnostic">):Promise<SbomToolEvidence>{
  const started=performance.now(),base={tool,scope};
  const serialized=JSON.stringify(input);
  if(Buffer.byteLength(serialized)>MAX_INPUT)return {...base,status:"partial",duration_ms:0,diagnostic:"Input exceeds bounded metadata adapter size"};
  const parent=path.resolve(os.tmpdir());
  let directory:string|undefined;
  let evidence:SbomToolEvidence;
  try{
    directory=fs.mkdtempSync(path.join(parent,"klyro-sbom-"));
    const inputPath=path.join(directory,"input.json"),outputPath=path.join(directory,"output.json");
    fs.writeFileSync(inputPath,serialized,{flag:"wx",mode:0o600});
    const result=await execute(directory,inputPath,outputPath);
    if(result.failure||result.code!==0)throw Error(result.failure||`Tool exited with code ${result.code}: ${scrubSecrets(result.stderr?.trim().split(/\r?\n/).at(-1)||"No diagnostic").slice(0,300)}`);
    if(!fs.statSync(outputPath).isFile()||fs.statSync(outputPath).size>MAX_OUTPUT)throw Error("Tool output exceeds the bounded metadata report size");
    const bytes=fs.readFileSync(outputPath),raw=parseStrictJsonObject(bytes.toString("utf8"),MAX_OUTPUT);
    evidence={...base,...interpret(raw),duration_ms:performance.now()-started,input_sha256:digest(serialized),output_sha256:digest(bytes)};
  }catch(error){evidence={...base,status:"error",duration_ms:performance.now()-started,input_sha256:digest(serialized),diagnostic:errorText(error)};}
  try{if(directory&&path.dirname(directory)===parent&&path.basename(directory).startsWith("klyro-sbom-"))fs.rmSync(directory,{recursive:true,force:true,maxRetries:3,retryDelay:100});}
  catch{evidence.status="error";evidence.diagnostic="Temporary metadata workspace cleanup failed; operator review required";}
  return evidence;
}

export function beginRepositorySbomToolEvidence(rootDir:string,artifacts:Artifact[],declared:DeclaredDependency[],snapshot:Snapshot|null){
  const root=path.resolve(rootDir),venv=toolRoot(root),packageDirectory=path.join(venv,"npm-tools/node_modules/@cdxgen/cdxgen");
  const cdxScope="OFFLINE_CDXGEN_MANIFEST_COMPARISON";
  const manifests=artifacts.flatMap(artifact=>{
    const base=path.posix.basename(artifact.path).toLowerCase();
    const kind=isPythonRequirementsAsset(artifact.path)?"requirements":base==="package-lock.json"?"npm_lock":["uv.lock","poetry.lock"].includes(base)?"python_lock":null;
    return kind?[{source:artifact.path,kind,content:artifact.content}]:[];
  });
  const metadata=declared.filter(dep=>dep.ecosystem==="PyPI"&&dep.version_kind==="declared_metadata"&&/^[a-z\d-]+$/i.test(dep.name)&&/^[\d][\w.+-]*$/.test(dep.version));
  if(metadata.length)manifests.push({source:"publisher model configuration (normalized declaration)",kind:"requirements",content:metadata.map(dep=>`${dep.name}==${dep.version}`).join("\n")});
  // Keep one offline process and the same serialized byte, output and time
  // ceilings. Small manifests need not compete for eight slots.
  const maxManifests=64;
  const bounded:typeof manifests=[];
  const omitted:Array<{source:string;reason:string}>=[];
  let inputBytes=2; // JSON array delimiters
  for(const manifest of manifests){
    const entryBytes=Buffer.byteLength(JSON.stringify(manifest))+(bounded.length?1:0);
    if(bounded.length>=maxManifests||inputBytes+entryBytes>MAX_INPUT){
      omitted.push({source:manifest.source,reason:bounded.length>=maxManifests?"manifest count limit":"serialized input byte limit"});
      continue;
    }
    bounded.push(manifest);inputBytes+=entryBytes;
  }
  const cdxgen:Promise<SbomToolEvidence>=bounded.length?runAdapter("cdxgen",cdxScope,bounded,async(directory,inputPath,outputPath)=>runBoundedProcess(process.execPath,["--permission",`--allow-fs-read=${path.join(venv,"npm-tools")}`,`--allow-fs-read=${path.join(root,"tools/cdxgen_snapshot.mjs")}`,`--allow-fs-read=${path.join(root,"package.json")}`,`--allow-fs-read=${directory}`,`--allow-fs-write=${directory}`,path.join(root,"tools/cdxgen_snapshot.mjs"),packageDirectory,inputPath,outputPath],{env:environment(directory),cwd:directory,timeoutMs:35000,maxBytes:256*1024}),raw=>{
    if(raw.version!=="13.12.0"||!Array.isArray(raw.results)||raw.results.length!==bounded.length)throw Error("Unexpected cdxgen result manifest");
    const adapterResults=raw.results;
    const results=bounded.map((input,index)=>{
      const result=adapterResults[index] as {source:string;status:string;versions?:Array<{name:string;version:string}>;declaredVersions?:Array<{name:string;version:string}>;unresolvedSources?:number;diagnostic?:string};
      if(result.source!==input.source||!["completed","error"].includes(result.status)||result.status==="completed"&&!Array.isArray(result.versions))throw Error("Unexpected cdxgen result identity");
      const expected=input.kind==="python_lock"?(result.declaredVersions||[]):declared.filter(dep=>dep.version_kind!=="constraint"&&(input.source.endsWith("(normalized declaration)")?dep.version_kind==="declared_metadata":dep.sources.some(source=>source===input.source||source.startsWith(input.source+"#"))));
      const key=(entry:{name:string;version:string})=>JSON.stringify([entry.name,entry.version]);
      const expectedKeys=new Set(expected.map(key)),observed=new Set((result.versions||[]).map(key));
      const missing=[...expectedKeys].filter(k=>!observed.has(k)),additional=[...observed].filter(k=>!expectedKeys.has(k));
      const verified_dependencies=input.kind==="python_lock"?expected.filter(entry=>observed.has(key(entry))):[];
      return {source:input.source,scope:input.source.endsWith("(normalized declaration)")?"DERIVED_BUILD_METADATA_CONFORMANCE":"ORIGINAL_RETRIEVED_MANIFEST",status:result.status,expected_exact:expectedKeys.size,matched_exact:expectedKeys.size-missing.length,missing_exact:missing.length,additional_exact:additional.length,unresolved_sources:result.unresolvedSources||0,missing_sample:missing.slice(0,20),additional_sample:additional.slice(0,20),verified_dependencies,...(result.diagnostic?{diagnostic:scrubSecrets(result.diagnostic)}:{})};
    });
    return {status:omitted.length||results.some(result=>result.status!=="completed"||result.missing_exact||result.additional_exact||result.unresolved_sources)?"partial":"completed",version:String(raw.version),...(omitted.length?{diagnostic:`${omitted.length} supported manifest(s) exceeded the cdxgen count or input byte limit. See signed inventory evidence for paths and reasons.`}:{}),details:{manifests:results,omitted_manifest_count:omitted.length,omitted_manifests:omitted}};
  }):Promise.resolve({tool:"cdxgen",scope:cdxScope,status:omitted.length?"partial":"not_applicable",duration_ms:0,diagnostic:omitted.length?"All supported manifests exceed the adapter input budget":"No supported dependency manifest or versioned build metadata was retrieved",...(omitted.length?{details:{omitted_manifest_count:omitted.length,omitted_manifests:omitted}}:{})});
  const owaspScope="PINNED_RETRIEVED_METADATA_UPSTREAM_EXTRACTION";
  const owasp:Promise<SbomToolEvidence>=snapshot?runAdapter("owasp-aibom",owaspScope,{...snapshot,artifacts:Object.fromEntries(artifacts.filter(artifact=>["config.json","tokenizer_config.json","README.md"].includes(artifact.path)).map(artifact=>[artifact.path,artifact.content]))},async(directory,inputPath,outputPath)=>{
    const checkout=["aibom-generator","owasp-aibom-generator"].map(name=>path.join(venv,"src",name)).find(candidate=>fs.existsSync(path.join(candidate,"src/models/service.py")));
    if(!checkout)throw Error("Pinned OWASP AIBOM source checkout unavailable");
    const pinned=fs.readFileSync(path.join(root,"tools/locks/owasp-aibom.commit"),"utf8").trim();
    const check=await runBoundedProcess("git",["-C",checkout,"rev-parse","HEAD"],{env:environment(directory),cwd:directory,timeoutMs:5000,maxBytes:4096});
    if(check.code!==0||check.stdout.trim()!==pinned)throw Error("OWASP AIBOM checkout does not match pinned commit");
    const drift=await runBoundedProcess("git",["-C",checkout,"status","--porcelain","--untracked-files=all","--","src"],{env:environment(directory),cwd:directory,timeoutMs:5000,maxBytes:4096});
    if(drift.code!==0||drift.stdout.trim())throw Error("OWASP AIBOM source has local changes");
    const python=path.join(venv,"venv-aibom",process.platform==="win32"?"Scripts/python.exe":"bin/python");
    return runBoundedProcess(python,[path.join(root,"tools/owasp_snapshot_aibom.py"),checkout,inputPath,outputPath],{env:environment(directory),cwd:directory,timeoutMs:35000,maxBytes:256*1024});
  },raw=>{
    const bom=raw.bom as {bomFormat?:string;specVersion?:string;components?:Array<{type:string;name:string;version:string;purl?:string}>};
    const validation=raw.schema_validation as {valid?:boolean}|undefined;
    const model=bom?.components?.find(item=>item.type==="machine-learning-model");
    if(raw.version!=="1.0.2"||bom?.bomFormat!=="CycloneDX"||bom.specVersion!=="1.6"||!model||model.version!==snapshot.revision.slice(0,8)||model.name!==snapshot.repo_id.split("/").at(-1))throw Error("OWASP output lacks the expected pinned model identity");
    return {status:validation?.valid===true&&snapshot.inventory_complete?"completed":"partial",version:String(raw.version),details:{repo_id:snapshot.repo_id,revision:snapshot.revision,reported_model:model.name,reported_revision:model.version,schema_valid:validation?.valid===true,bom}};
  }):Promise.resolve({tool:"owasp-aibom",scope:owaspScope,status:"not_applicable",duration_ms:0,diagnostic:"Upstream metadata adapter requires a pinned Hugging Face model repository"});
  return {cdxgen,owasp};
}

export function collectRepositorySbomToolEvidence(rootDir:string,artifacts:Artifact[],declared:DeclaredDependency[],snapshot:Snapshot|null){
  const tasks=beginRepositorySbomToolEvidence(rootDir,artifacts,declared,snapshot);
  return Promise.all([tasks.cdxgen,tasks.owasp]);
}
