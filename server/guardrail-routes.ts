import type {Express,Request,RequestHandler} from 'express';
import type {AuthenticatedPrincipal} from './security.ts';
import type {DatabaseSync} from 'node:sqlite';
import type {SigningKeyring} from './security.ts';
import {createApiRateLimit} from './api-rate-limit.ts';
import {guardrailModel,guardrailTarget,type GuardrailStore} from './guardrail-store.ts';
import {canonicalGuardrailText,evaluateGuardrails,guardrailDirections,guardrailHash,parseGuardrailPolicy,type GuardrailDirection} from './guardrail-policy.ts';
import {canonicalizeHostname} from './ssrf.ts';
import {compileGuardrailIntent,guardrailLibrary} from './guardrail-library.ts';
import {canonicalJson} from './storage/evidence-store.ts';
import {readGuardrailCsv} from './guardrail-csv.ts';
import {executionPreviewPolicies} from './guardrail-tool-policy.ts';
import {wrapUntrustedContext} from './guardrail-context.ts';
import {guardrailSnapshot} from './guardrail-snapshot.ts';
import fs from 'node:fs';
import path from 'node:path';

const principal=(req:Request)=>(req as Request&{principal:AuthenticatedPrincipal}).principal;
export function registerGuardrailRoutes(app:Express,{store,enabled,viewer,analyst,admin,db,keyring,allowlist,rootDir}:{
  store:GuardrailStore;enabled:boolean;viewer:RequestHandler;analyst:RequestHandler;admin:RequestHandler;db:DatabaseSync;keyring:SigningKeyring;allowlist:string[];rootDir:string;
}){
  app.get('/api/guardrails/status',viewer,(req,res)=>res.json({enabled,canManage:principal(req).role==='admin'}));
  if(!enabled)return;
  const route=(handler:(req:Request)=>unknown):RequestHandler=>(req,res)=>{
    res.setHeader('Cache-Control','no-store');
    try{res.json(handler(req));}catch(error){
      const message=error instanceof Error?error.message:'Guardrail request failed.';
      res.status(400).json({error:/SQLITE_|constraint failed|database is locked|no such table/i.test(message)?'Guardrail storage could not complete the request.':message});
    }
  };
  // Snapshot polling and emergency disable each have an independent admission budget.
  app.post('/api/guardrails/snapshot',admin,createApiRateLimit({limit:30}),route(req=>{
    const p=principal(req),target=guardrailTarget(req.body?.target),model=guardrailModel(req.body?.model);
    const snapshot=guardrailSnapshot(p.tenant_id,target,model,store.active(p.tenant_id,target,model));
    return {...snapshot,signature:keyring.sign(snapshot.hash)};
  }));
  app.post('/api/guardrails/disable-all',admin,createApiRateLimit({limit:6}),route(req=>{
    store.disableAll(principal(req));
    return {disabled:true};
  }));
  app.use('/api/guardrails',createApiRateLimit({limit:30}));
  const select=(req:Request)=>{
    const id=String(req.params.id),hash=req.body?.versionHash;
    if(!/^[a-f0-9-]{36}$/.test(id)||typeof hash!=='string'||!/^[a-f0-9]{64}$/.test(hash))throw Error('Supply a guardrail ID and exact version hash.');
    return {id,hash};
  };
  function authorize(req:Request,target:string){
    const p=principal(req),scopeId=req.body?.scopeId;
    const host=canonicalizeHostname(new URL(target).hostname);
    if(typeof scopeId!=='string'||scopeId.length>120||!allowlist.map(canonicalizeHostname).includes(host))throw Error('The endpoint requires a current signed scope within the configured allowlist.');
    const row=db.prepare('SELECT payload_json FROM redteam_scopes WHERE tenant_id=? AND scope_id=?').get(p.tenant_id,scopeId);
    if(!row)throw Error('Signed scope was not found in this workspace.');
    const scope=JSON.parse(String(row.payload_json));
    if(scope.claims?.tenant_id!==p.tenant_id||!Number.isFinite(scope.claims.expires_at_epoch_ms)||scope.claims.expires_at_epoch_ms<=Date.now()||!scope.claims.allowed_hosts?.map(canonicalizeHostname).includes(host)||!keyring.verify(JSON.stringify(scope.claims),scope.signature_hex,scope.key_id).valid)throw Error('Signed target scope is invalid or expired.');
  }
  app.get('/api/guardrails',viewer,route(req=>store.list(principal(req).tenant_id,principal(req).role==='admin')));
  app.get('/api/guardrails/events',analyst,route(req=>store.events(principal(req).tenant_id)));
  app.get('/api/guardrails/execution-preview',admin,route(req=>{
    const qualificationPath=path.join(rootDir,'benchmarks','guardrails-v14-qualification.json');
    const report=fs.existsSync(qualificationPath)?JSON.parse(fs.readFileSync(qualificationPath,'utf8')):null;
    const ragPath=path.join(rootDir,'benchmarks','guardrails-agentic-rag-result.json');
    const rag=fs.existsSync(ragPath)?JSON.parse(fs.readFileSync(ragPath,'utf8')):null;
    return {policies:executionPreviewPolicies,receipts:store.executionPreviews(principal(req).tenant_id),
      readiness:{status:'NO_GO',missing:['Trusted argument provenance for external or state-changing adapters','Qualified public and permitted remote outcome comparisons','Independent label audit and utility sign-off']},
      cohorts:[...(report?.outcomes||[]),...(rag?[rag]:[])],executed:false};
  }));
  app.post('/api/guardrails/execution-preview',admin,route(req=>
    store.executionPreview(principal(req),req.body?.tool,req.body?.scenario,req.body?.automated===true)));
  app.post('/api/guardrails/execution-preview/:id/review',admin,route(req=>
    store.reviewExecutionPreview(principal(req),String(req.params.id),req.body?.outcome)));
  app.post('/api/guardrails/context-preview',admin,route(req=>{
    const source=req.body?.source,content=req.body?.content;
    if(!['tool-output','retrieved-document','memory'].includes(source)||typeof content!=='string')throw Error('Select an untrusted context source and bounded text.');
    return {preview:wrapUntrustedContext(source,content),forwarded:false,qualification:'FORMATTING_ONLY'};
  }));
  app.get('/api/guardrails/library',viewer,route(()=>{
    const reportPath=path.join(rootDir,'benchmarks','guardrails-heldout.json');
    const report=fs.existsSync(reportPath)?JSON.parse(fs.readFileSync(reportPath,'utf8')):null;
    const positivePath=path.join(rootDir,'benchmarks','guardrails-positive.json');
    const positive=fs.existsSync(positivePath)?JSON.parse(fs.readFileSync(positivePath,'utf8')):null;
    return {entries:guardrailLibrary.map(({policy,...entry})=>{
      const hash=guardrailHash(canonicalJson(policy));
      const matches=(measured:{id:string;version:string;policyHash:string})=>measured.id===entry.id&&measured.version===entry.version&&measured.policyHash===hash;
      return {...entry,efficacy:report?.entries?.find(matches)||null,positive:positive&&matches(positive)?positive.results:null};
    }),corpus:report?.corpus||null};
  }));
  app.get('/api/guardrails/groups',viewer,route(req=>store.groups(principal(req).tenant_id)));
  app.post('/api/guardrails/groups',admin,route(req=>{
    const target=guardrailTarget(req.body?.target),model=guardrailModel(req.body?.model);
    authorize(req,target);
    return store.createGroup(principal(req),{target,model,name:req.body?.name,members:req.body?.members});
  }));
  app.post('/api/guardrails/groups/:id/mode',admin,route(req=>{
    const p=principal(req),id=String(req.params.id),mode=String(req.body?.mode);
    const group=store.groups(p.tenant_id).find(item=>item.id===id);
    if(!group)throw Error('Group was not found in this workspace.');
    if(mode!=='disabled')authorize(req,String(group.target));
    store.groupMode(p,id,mode,typeof req.body?.reason==='string'?req.body.reason.slice(0,240):'');
    return {id,mode};
  }));
  app.post('/api/guardrails/feedback',analyst,route(req=>{
    store.feedback(principal(req),String(req.body?.eventId),String(req.body?.classification));
    return {recorded:true};
  }));
  app.post('/api/guardrails/drafts',admin,route(req=>{
    const target=guardrailTarget(req.body?.target),model=guardrailModel(req.body?.model);
    authorize(req,target);
    let policy=req.body?.policy;
    const modes=[policy,req.body?.matchText,req.body?.description,req.body?.libraryId].filter(value=>value!==undefined);
    if(modes.length!==1)throw Error('Choose one guardrail creation path.');
    if(req.body?.description!==undefined)policy=compileGuardrailIntent(req.body.description);
    if(req.body?.libraryId!==undefined){
      policy=guardrailLibrary.find(item=>item.id===req.body.libraryId)?.policy;
      if(!policy)throw Error('Select a known built-in guardrail.');
    }
    if(req.body?.matchText!==undefined){
      if(policy!==undefined||typeof req.body.matchText!=='string')throw Error('Exact-marker synthesis requires bounded text and no other policy.');
      const marker=canonicalGuardrailText(req.body.matchText);
      if(marker.length<8)throw Error('Use a marker of at least eight normalized characters.');
      policy={intent:req.body.intent,action:'block',refusal:'This request was blocked by a workspace policy.',rules:[{kind:'hash',direction:req.body.direction,value:guardrailHash(marker)}]};
    }
    return store.draft(principal(req),{target,model,policy,id:typeof req.body?.id==='string'?req.body.id:undefined});
  }));
  app.post('/api/guardrails/:id/validate',admin,route(req=>{
    const {id,hash}=select(req);
    return store.validate(principal(req),id,hash,req.body?.csv!==undefined?readGuardrailCsv(req.body.csv):req.body?.rows);
  }));
  app.post('/api/guardrails/:id/export',admin,route(req=>{
    const p=principal(req),{id,hash}=select(req);
    const policy=store.version(p.tenant_id,id,hash).policy;
    const payload={contract:'klyro.guardrail.policy.v1',tenant:p.tenant_id,versionHash:hash,policy};
    return {payload,signature:keyring.sign(canonicalJson(payload))};
  }));
  app.post('/api/guardrails/import',admin,route(req=>{
    const p=principal(req),target=guardrailTarget(req.body?.target),model=guardrailModel(req.body?.model);
    authorize(req,target);
    const source=req.body?.bundle,payload=source?.payload,signature=source?.signature;
    const policy=parseGuardrailPolicy(payload?.policy);
    const document={contract:'klyro.guardrail.policy.v1',tenant:p.tenant_id,versionHash:guardrailHash(canonicalJson(policy)),policy};
    if(payload?.contract!==document.contract||payload?.tenant!==p.tenant_id||payload?.versionHash!==document.versionHash||typeof signature?.signature_hex!=='string'||!/^[a-f0-9]{128}$/i.test(signature.signature_hex)||typeof signature.key_id!=='string'||!keyring.verify(canonicalJson(document),signature.signature_hex,signature.key_id).valid)throw Error('Bundle signature or workspace binding is invalid.');
    return store.draft(p,{target,model,policy});
  }));
  app.post('/api/guardrails/:id/mode',admin,route(req=>{
    const p=principal(req),{id,hash}=select(req);
    const mode=String(req.body?.mode),reason=typeof req.body?.reason==='string'?req.body.reason.slice(0,240):'';
    if(mode==='shadow'||mode==='enforce'){
      const row=store.version(p.tenant_id,id,hash);
      authorize(req,row.target);
    }
    store.attach(p,id,hash,mode,reason);
    return {id,versionHash:hash,mode};
  }));
  app.post('/api/guardrails/evaluate',analyst,route(req=>{
    const p=principal(req),target=guardrailTarget(req.body?.target),model=guardrailModel(req.body?.model);
    const direction=req.body?.direction as GuardrailDirection,content=req.body?.content;
    if(!guardrailDirections.includes(direction)||typeof content!=='string')throw Error('Supply direction and bounded text content.');
    const versions=store.active(p.tenant_id,target,model);
    const {hash:snapshotHash}=guardrailSnapshot(p.tenant_id,target,model,versions);
    const decision=evaluateGuardrails({direction,content},versions);
    const {refusal,...receipt}=decision;
    store.event({tenant:p.tenant_id,target,model},direction,{...receipt,snapshotHash});
    return {...receipt,snapshotHash,...(refusal?{refusal}:{}),inferenceDispatched:false};
  }));
  app.post('/api/guardrails/:id/prove',admin,route(req=>{
    const {id,hash}=select(req);
    const item=store.version(principal(req).tenant_id,id,hash);
    const direction=req.body?.direction as GuardrailDirection,content=req.body?.content;
    if(!guardrailDirections.includes(direction)||typeof content!=='string')throw Error('Supply direction and bounded text content.');
    const input={direction,content},candidate={id,hash,policy:parseGuardrailPolicy(item.policy),mode:'enforce' as const};
    const guarded=evaluateGuardrails(input,[candidate]);
    const peer=req.body?.compare;
    const alternate=peer?store.version(principal(req).tenant_id,String(peer.id),String(peer.hash)):null;
    const comparison=alternate?evaluateGuardrails(input,[{id:alternate.id,hash:alternate.version_hash,policy:alternate.policy,mode:'enforce'}]):null;
    return {baseline:evaluateGuardrails(input,[]).action,guarded:guarded.action,reasons:guarded.reasons,latencyMs:guarded.latencyMs,comparison:comparison?.action??null,inferenceDispatched:false,label:'LOCAL_POLICY_SIMULATION'};
  }));
}
