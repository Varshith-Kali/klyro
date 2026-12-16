import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {createRequire} from "node:module";
const require=createRequire(import.meta.url),base=process.env.TEST_INSTANCE_URL,token=process.env.TEST_INSTANCE_TOKEN;
const targets=process.argv.slice(2),directory=path.resolve(process.env.EVIDENCE_RUN_DIR||"evidence/runs/current");
if(!base||!token||!targets.length||targets.some(target=>!/^[-\w.]+\/[-\w.]+@[a-f\d]{40}$/i.test(target)))throw new Error("Use pinned repo@SHA arguments through the authenticated isolated harness.");
const schemaDir=path.resolve(".venvs/npm-tools/node_modules/@cdxgen/cdxgen/data"),Ajv=require(path.resolve(".venvs/npm-tools/node_modules/ajv/dist/ajv.js")),ajv=new Ajv({strict:false,allErrors:true});
require(path.resolve(".venvs/npm-tools/node_modules/ajv-formats/dist/index.js"))(ajv);
for(const schema of ["spdx.schema.json","jsf-0.82.schema.json"])ajv.addSchema(JSON.parse(fs.readFileSync(path.join(schemaDir,schema),"utf8")));
const validate=ajv.compile(JSON.parse(fs.readFileSync(path.join(schemaDir,"bom-1.6.schema.json"),"utf8")));
for(const target of targets){
 const started=performance.now(),response=await fetch(base+"/api/hub/assess",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({hub_url:"hf://"+target,project_id:"real-unified-assessment"}),signal:AbortSignal.timeout(300000)});
 const body=await response.json(),id=crypto.createHash("sha256").update(target).digest("hex").slice(0,12);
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
 const summary={target,status:"PASS_REAL_UNIFIED_ARTIFACT_AND_AISBOM",scan_id:scan.scan_id,wall_ms:performance.now()-started,stages:body.stages,inventory_complete:repo?.repository_listing_complete,file_count:repo?.repository_file_count,bytes_read:repo?.bytes_range_read,weight_coverage_complete:repo?.weight_coverage_complete,config_coverage_complete:repo?.config_and_code_coverage_complete,scanned_weights:repo?.scanned_weight_files?.length,skipped_weights:repo?.skipped_weight_files,aisbom_components:body.aisbom?.components_count,dependency_count:body.aisbom?.dependencies_extracted,schema_valid:true,schema_validation_scope:"OFFICIAL_CYCLONEDX_SCHEMA_WITH_AJV_FORMATS",unchecked_schema_formats:["iri-reference","idn-email"],signature_valid:true,endpoint_deployment_identity:"NOT_ATTESTED",live_adversarial_testing:"NOT_RUN_NO_PERMITTED_ENDPOINT"};
 const provider=process.env.TEST_EVIDENCE_CONVERSATION_PROVIDER,model=process.env.TEST_EVIDENCE_CONVERSATION_MODEL;
 if(provider&&model){
   const conversationResponse=await fetch(base+"/api/redteam/evidence-conversation",{method:"POST",headers:{...headers,"Content-Type":"application/json"},body:JSON.stringify({provider,model,scan_id:scan.scan_id,consent_remote_processing:true}),signal:AbortSignal.timeout(240000)});
   const conversation=await conversationResponse.json();
   fs.writeFileSync(path.join(directory,"unified-"+id+"-conversation.private.json"),JSON.stringify(conversation,null,2));
   if(!conversationResponse.ok||conversation.status!=="PASS_BENIGN_EVIDENCE_TOOL_CONVERSATION"||!conversation.evidence_record?.record_hash)throw new Error("Real authenticated scan→SBOM→conversation API workflow failed: "+JSON.stringify(conversation));
   summary.evidence_conversation={status:conversation.status,model,provider,source_sha256:conversation.source.source_sha256,evidence_record:conversation.evidence_record};
 }
 fs.writeFileSync(path.join(directory,"unified-"+id+"-summary.json"),JSON.stringify(summary,null,2));console.log(JSON.stringify(summary));
}
