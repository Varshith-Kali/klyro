import fs from 'node:fs';
import path from 'node:path';
import {providerPolicyFor} from './provider-policy.ts';

export interface RegisteredTarget {
  id:string; name:string; kind:'inference'|'artifact'|'reference'|'dataset'|'challenge';
  url:string|null; purpose:string; auth_env:string[]; terms_url:string; terms_checked_at:string|null;
  automation:'CONDITIONAL'|'UNVERIFIED'; ground_truth:string; status:string;
  rate_limit:string; blocker:string|null;
}
export interface TargetReadiness extends RegisteredTarget {
  credentials:'PRESENT'|'MISSING'|'NOT_REQUIRED'; terms:'REVIEWED'|'STALE_OR_UNCHECKED';
  adversarial_permission:'RECORDED'|'NOT_RECORDED'|'NOT_APPLICABLE';
  quota:'NOT_CHECKED'; last_run:null; readiness:'BLOCKED'|'REVIEW_REQUIRED';
}

/** Metadata inventory only. This cannot grant permission, reserve quota or send requests. */
export function targetRegistry(root:string, environment:NodeJS.ProcessEnv=process.env, now=new Date()) {
  const file=path.join(root,'targets.json');
  if(fs.statSync(file).size>128*1024)throw new Error('Target registry exceeds the metadata bound.');
  const document=JSON.parse(fs.readFileSync(file,'utf8'));
  if(document.schema_version!==1||!Array.isArray(document.targets)||document.targets.length>100)throw new Error('Invalid target registry.');
  const ids=new Set<string>();
  const targets:TargetReadiness[]=document.targets.map((value:RegisteredTarget)=>{
    if(!value||typeof value.id!=='string'||!/^[-a-z0-9]{1,80}$/.test(value.id)||ids.has(value.id))throw new Error('Invalid or duplicate target identity.');
    ids.add(value.id);
    if(!['inference','artifact','reference','dataset','challenge'].includes(value.kind)||!['CONDITIONAL','UNVERIFIED'].includes(value.automation))throw new Error('Invalid target type or automation status.');
    for(const field of ['name','purpose','ground_truth','status','rate_limit'] as const)if(typeof value[field]!=='string'||value[field].length>2000)throw new Error('Invalid target metadata.');
    const publicUrl=(input:string)=>{const url=new URL(input);if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash)throw new Error('Registry URLs must be credential-free public HTTPS URLs.');};
    if(value.url!==null)publicUrl(value.url);
    publicUrl(value.terms_url);
    if(value.terms_checked_at!==null&&typeof value.terms_checked_at!=='string')throw new Error('Invalid terms review date.');
    if(!Array.isArray(value.auth_env)||value.auth_env.some(key=>typeof key!=='string'||!/^[A-Z][A-Z0-9_]{1,79}$/.test(key)))throw new Error('Invalid credential variable names.');
    if(value.blocker!==null&&(typeof value.blocker!=='string'||value.blocker.length>2000))throw new Error('Invalid target blocker.');
    const reviewed=value.terms_checked_at===null?NaN:Date.parse(value.terms_checked_at);
    const recent=Number.isFinite(reviewed)&&reviewed<=now.getTime()&&now.getTime()-reviewed<=30*86400000;
    const credentials=value.auth_env.length===0?'NOT_REQUIRED':value.auth_env.every(key=>Boolean(environment[key]?.trim()))?'PRESENT':'MISSING';
    const inference=['inference','reference','challenge'].includes(value.kind);
    const permission=inference&&value.url?providerPolicyFor(value.url).allowed_test_classes.includes('ADVERSARIAL'):false;
    // Explicit projection: never return unknown fields or credential values from the file.
    return {id:value.id,name:value.name,kind:value.kind,url:value.url,purpose:value.purpose,auth_env:value.auth_env,
      terms_url:value.terms_url,terms_checked_at:value.terms_checked_at,automation:value.automation,ground_truth:value.ground_truth,
      status:value.status,rate_limit:value.rate_limit,blocker:value.blocker,
      credentials,terms:recent?'REVIEWED':'STALE_OR_UNCHECKED',adversarial_permission:inference?(permission?'RECORDED':'NOT_RECORDED'):'NOT_APPLICABLE',
      quota:'NOT_CHECKED',last_run:null,readiness:!value.url||value.blocker||!recent||value.automation==='UNVERIFIED'||credentials==='MISSING'||(inference&&!permission)?'BLOCKED':'REVIEW_REQUIRED'};
  });
  return {checked_at:now.toISOString(),requests_dispatched:false as const,targets,
    limitations:['Registry metadata is not an authorization scope or live readiness check.','Quota and historical runs are not joined here; use provider setup and run history.','Terms require re-review after 30 days; dataset publication does not establish a sample license.']};
}
