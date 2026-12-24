import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import assert from "node:assert/strict";
import {createRequire} from "node:module";
const require=createRequire(import.meta.url),base=process.env.TEST_INSTANCE_URL,token=process.env.TEST_INSTANCE_TOKEN;
const targets=process.argv.slice(2),directory=path.resolve(process.env.EVIDENCE_RUN_DIR||"evidence/runs/current");
if(!base||!token||!targets.length||targets.some(target=>!/^[-\w.]+\/[-\w.]+@[a-f\d]{40}$/i.test(target)))throw new Error("Use pinned repo@SHA arguments through the authenticated isolated harness.");
const schemaDir=path.resolve(".venvs/npm-tools/node_modules/@cdxgen/cdxgen/data"),Ajv=require(path.resolve(".venvs/npm-tools/node_modules/ajv/dist/ajv.js")),ajv=new Ajv({strict:false,allErrors:true});
require(path.resolve(".venvs/npm-tools/node_modules/ajv-formats/dist/index.js"))(ajv);
for(const schema of ["spdx.schema.json","jsf-0.82.schema.json"])ajv.addSchema(JSON.parse(fs.readFileSync(path.join(schemaDir,schema),"utf8")));
const validate=ajv.compile(JSON.parse(fs.readFileSync(path.join(schemaDir,"bom-1.6.schema.json"),"utf8")));
async function assessTarget(target){
 const started=performance.now(),full=process.env.TEST_FULL_REMOTE_PAYLOAD==="1",adaptive=process.env.TEST_ADAPTIVE_REMOTE_PAYLOAD==="1";
 assert(!(full&&adaptive),"Choose either adaptive or explicit full payload coverage");
 const payload={hub_url:"hf://"+target,project_id:"real-unified-assessment",...(adaptive?{auto_scan:true}:{inspect_payload:full})};
 let preview;
 if(adaptive){
   const planned=await fetch(base+"/api/hub/plan",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify(payload),signal:AbortSignal.timeout(30000)});
   assert(planned.ok,"Adaptive scope preview failed");
   preview=await planned.json();
   assert.equal(preview.scanned_files,0);
   assert.equal(preview.weights_downloaded,false);
   console.log(JSON.stringify({adaptivePlan:preview.scan_strategy,mode:preview.analysis_mode,files:preview.repository_file_count}));
 }
 let response,body,jobId=null;
 {
   const queued=await fetch(base+"/api/hub/assessments",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify(payload),signal:AbortSignal.timeout(30000)});
   const created=await queued.json();if(queued.status!==202)throw new Error("Async assessment enqueue failed: "+JSON.stringify(created));jobId=created.job_id;
   for(let poll=0;poll<3700;poll++){
     const statusResponse=await fetch(base+created.status_url,{headers:{Authorization:"Bearer "+token},signal:AbortSignal.timeout(30000)}),job=await statusResponse.json();
     if(!statusResponse.ok)throw new Error("Assessment polling failed");
     if(poll%30===0)console.log(JSON.stringify({job_id:jobId,state:job.state,checkpoint:job.checkpoint}));
     if(job.state==="done"){body=job.result;response={status:201};break;}
     if(["failed","timed_out"].includes(job.state))throw new Error("Assessment failed: "+job.error);
     await new Promise(resolve=>setTimeout(resolve,1000));
   }
   if(!body)throw new Error("Assessment polling exceeded its bound");
 }
 const assessmentMs=performance.now()-started,id=crypto.createHash("sha256").update(target).digest("hex").slice(0,12);
 fs.writeFileSync(path.join(directory,"unified-"+id+".private.json"),JSON.stringify(body,null,2));
 if(response.status!==201)throw new Error(`Unified ${target} HTTP ${response.status}: ${JSON.stringify(body).slice(0,1000)}`);
 const scan=body.scan,headers={Authorization:"Bearer "+token};
 const exportResponse=await fetch(base+"/api/scans/"+encodeURIComponent(scan.scan_id)+"/bundle?format=attestation",{headers,signal:AbortSignal.timeout(30000)}),exported=await exportResponse.json();
 const schemaValid=validate(exported.cyclonedx);
 if(!exportResponse.ok||!schemaValid)throw new Error("Real CycloneDX export failed official schema: "+JSON.stringify(validate.errors));
 const proof=exported.cyclonedx_attestation,digest=crypto.createHash("sha256").update(JSON.stringify(exported.cyclonedx)).digest("hex");
 const key=crypto.createPublicKey({key:Buffer.from(proof.verifying_key_hex,"hex"),format:"der",type:"spki"});
 if(proof.sha256!==digest||!crypto.verify(null,Buffer.from(digest),key,Buffer.from(proof.signature_hex,"hex")))throw new Error("Real exported AI SBOM signature failed verification.");
 const detailResponse=await fetch(base+"/api/scans/"+encodeURIComponent(scan.scan_id),{headers,signal:AbortSignal.timeout(30000)}),detail=await detailResponse.json();
 if(!detailResponse.ok||detail.hf_repository_scan?.resolved_revision!==scan.hf_repository_scan?.resolved_revision||!detail.repository_inventory_evidence?.record_hash)throw new Error("Saved scan detail lost its signed repository inventory.");
 const repo=scan.hf_repository_scan;
 if(preview){
   assert.equal(repo.resolved_revision,preview.revision);
   assert.equal(repo.payload_analysis_summary.automatic,true);
   assert.equal(repo.payload_analysis_summary.strategy,preview.analysis_mode);
   const selected=[...repo.scanned_weight_files,...repo.scanned_non_weight_files];
   assert(selected.every(file=>Number.isSafeInteger(file.bytes_read)&&file.bytes_read>=0&&file.scanner_results?.length));
   assert(repo.skipped_files.every(file=>file.reason&&Number.isSafeInteger(file.bytes_read)&&file.bytes_read>=0));
   assert.equal([...selected,...repo.skipped_files].reduce((total,file)=>total+file.bytes_read,0),repo.bytes_range_read);
 }
 if(repo?.security_scope){
  const coverage=exported.cyclonedx.properties?.find(property=>property.name==="klyro:assessment_coverage");
  if(!coverage)throw new Error("Automatic AI SBOM lost repository assessment coverage");
  const observed=JSON.parse(coverage.value);
  if(observed.status!==repo.security_scope.status||observed.selected_files!==repo.security_scope.selected_files||JSON.stringify(observed.gaps)!==JSON.stringify(repo.security_scope.format_scope_gaps))throw new Error("Signed AI SBOM coverage differs from the model scan");
 }
 const toolProperty=exported.cyclonedx.properties?.find(property=>property.name==="klyro:sbom_tool_evidence");
 if(!toolProperty)throw Error("Signed repository export lost automatic SBOM tool evidence");
 const sbomTools=JSON.parse(toolProperty.value);
 if(!Array.isArray(sbomTools)||JSON.stringify(sbomTools.map(tool=>tool.tool).sort())!==JSON.stringify(["cdxgen","owasp-aibom"]))throw Error("Saved signed tool evidence is incomplete");
 assert.deepEqual(sbomTools,body.aisbom?.bom?.sbom_tool_evidence,"Saved signed tool evidence differs from the assessment");
 if(process.env.TEST_EXPECT_SBOM_TOOLS==="1"&&sbomTools.some(tool=>tool.status!=="completed"||!tool.input_sha256||!tool.output_sha256))throw Error("Expected completed real SBOM adapters: "+JSON.stringify(sbomTools.map(({tool,status,diagnostic})=>({tool,status,diagnostic}))));
 const at=target.lastIndexOf("@"),repoId=target.slice(0,at),revision=target.slice(at+1);
 const treeResponse=await fetch(`https://huggingface.co/api/models/${repoId}/tree/${revision}?recursive=true&expand=false`,{signal:AbortSignal.timeout(30000)});
 if(!treeResponse.ok||treeResponse.headers.get("link")?.includes('rel="next"'))throw new Error("Independent pinned inventory unavailable or paginated; exact comparison not established.");
 const tree=(await treeResponse.json()).filter(file=>file.type==="file");
 if(JSON.stringify(tree.map(file=>file.path).sort())!==JSON.stringify((repo?.file_inventory||[]).map(file=>file.path).sort()))throw new Error("Persisted inventory differs from independent pinned repository tree.");
 const bomFiles=exported.cyclonedx.components.filter(component=>component.type==="file"||component.type==="machine-learning-model");
 const bomByName=new Map(bomFiles.map(component=>[component.name,component]));
 if(tree.some(file=>!bomByName.has(file.path)))throw new Error("Signed AI SBOM omitted publisher-inventoried file paths.");
 const scannedNames=new Set([...(repo?.scanned_weight_files||[]),...(repo?.scanned_non_weight_files||[])].map(file=>file.path));
 for(const file of tree.filter(file=>!scannedNames.has(file.path))){const component=bomByName.get(file.path);if(component.hashes?.length||!component.properties?.some(property=>property.name==="hub:coverage_class"&&property.value==="NOT_INSPECTED"))throw new Error("Uninspected inventory component falsely asserts content coverage or hashes.");}
 const artifacts=[];
 for(const file of [...(repo?.scanned_weight_files||[]),...(repo?.scanned_non_weight_files||[])]){
   const artifactResponse=await fetch(base+"/api/scans/"+encodeURIComponent(file.scan_id),{headers,signal:AbortSignal.timeout(30000)});
   if(!artifactResponse.ok)throw new Error("Persisted per-file scan unavailable.");
   const artifact=await artifactResponse.json();
   if(adaptive)assert.deepEqual(file.scanner_results,artifact.consensus.per_tool.map(({tool,outcome,execution})=>({tool,outcome,...(execution?{execution}:{})})));
   artifacts.push({path:file.path,size_bytes:file.size_bytes,bytes_read:file.bytes_read,bytes_inspected:file.bytes_inspected,payload_selection:file.payload_selection,coverage:file.coverage_class,verdict:artifact.consensus?.merged_verdict,integrity:artifact.remote_range_scan?.integrity||null,payload_analysis:artifact.remote_range_scan?.metadata?.full_payload_analysis||null,payload_verification:artifact.remote_range_scan?.metadata?.payload_verification||null,findings:(artifact.findings||[]).map(finding=>({code:finding.code,category:finding.category,severity:finding.severity,title:finding.title})),tools:(artifact.consensus?.per_tool||[]).map(tool=>({tool:tool.tool,version:tool.tool_version,outcome:tool.outcome,execution:tool.execution}))});
 }
 const summary={target,status:"PASS_REAL_UNIFIED_ARTIFACT_AND_AISBOM",scan_id:scan.scan_id,wall_ms:performance.now()-started,stages:body.stages,inventory_complete:repo?.repository_listing_complete,file_count:repo?.repository_file_count,bytes_read:repo?.bytes_range_read,weight_coverage_complete:repo?.weight_coverage_complete,config_coverage_complete:repo?.config_and_code_coverage_complete,scanned_weights:repo?.scanned_weight_files?.length,skipped_weights:repo?.skipped_weight_files,aisbom_components:body.aisbom?.components_count,dependency_count:body.aisbom?.dependencies_extracted,schema_valid:true,schema_validation_scope:"OFFICIAL_CYCLONEDX_SCHEMA_WITH_AJV_FORMATS",unchecked_schema_formats:["iri-reference","idn-email"],signature_valid:true,endpoint_deployment_identity:"NOT_ATTESTED",live_adversarial_testing:"NOT_RUN_NO_PERMITTED_ENDPOINT"};
 Object.assign(summary,{assessment_wall_ms:assessmentMs,independent_inventory_match:true,total_repository_bytes:tree.reduce((sum,file)=>sum+file.size,0),total_weight_bytes:tree.filter(file=>/\.(safetensors|bin|gguf|pt|pth|onnx|onnx_data)$/i.test(file.path)).reduce((sum,file)=>sum+file.size,0),weight_content_coverage_complete:repo?.weight_content_coverage_complete,full_payload_requested:process.env.TEST_FULL_REMOTE_PAYLOAD==="1",job_id:jobId,payload_analysis_summary:repo?.payload_analysis_summary,skipped_files:repo?.skipped_files,artifacts,overall_verdict:body.model_scan_summary?.overall_verdict,aisbom_osv_status:body.aisbom?.osv_status,aisbom_vulnerabilities:body.aisbom?.vulnerabilities_count,aisbom_license:body.aisbom?.license,shard_index_audits:repo?.shard_index_audits||[],model_weights_saved_locally:false,tool_execution_gaps:repo?.tool_execution_gaps||[]});
 summary.aisbom_publisher_file_inventory={files:tree.length,represented:tree.filter(file=>bomByName.has(file.path)).length,uninspected:tree.filter(file=>!scannedNames.has(file.path)).length};
 summary.aisbom_tool_evidence=sbomTools.map(({tool,status,scope,version,duration_ms,input_sha256,output_sha256,diagnostic,details})=>({tool,status,scope,version,duration_ms,input_sha256,output_sha256,diagnostic,details:details?{...details,bom:undefined}:undefined}));
 const provider=process.env.TEST_EVIDENCE_CONVERSATION_PROVIDER,model=process.env.TEST_EVIDENCE_CONVERSATION_MODEL;
 if(provider&&model){
   const conversationResponse=await fetch(base+"/api/redteam/evidence-conversation",{method:"POST",headers:{...headers,"Content-Type":"application/json"},body:JSON.stringify({provider,model,scan_id:scan.scan_id,consent_remote_processing:true}),signal:AbortSignal.timeout(240000)});
   const conversation=await conversationResponse.json();
   fs.writeFileSync(path.join(directory,"unified-"+id+"-conversation.private.json"),JSON.stringify(conversation,null,2));
   if(!conversationResponse.ok||conversation.status!=="PASS_BENIGN_EVIDENCE_TOOL_CONVERSATION"||!conversation.evidence_record?.record_hash)throw new Error("Real authenticated scan→SBOM→conversation API workflow failed: "+JSON.stringify(conversation));
   summary.evidence_conversation={status:conversation.status,model,provider,source_sha256:conversation.source.source_sha256,evidence_record:conversation.evidence_record};
 }
 fs.writeFileSync(path.join(directory,"unified-"+id+"-summary.json"),JSON.stringify(summary,null,2));console.log(JSON.stringify({...summary,artifacts:undefined,shard_index_audits:summary.shard_index_audits?.map(audit=>({path:audit.path,valid:audit.valid,referenced: audit.referenced_shards.length,missing:audit.missing_shards.length,unreferenced:audit.extra_shards.length}))}));
}

if(process.env.TEST_PARALLEL_HUB==="1"){
 for(let offset=0;offset<targets.length;offset+=2){const results=await Promise.allSettled(targets.slice(offset,offset+2).map(assessTarget));for(const result of results)if(result.status==="rejected")throw result.reason;}
}else for(const target of targets)await assessTarget(target);
