import {AsyncLocalStorage} from 'node:async_hooks';
import {evaluateGuardrails,type GuardrailDirection} from './guardrail-policy.ts';
import type {GuardrailStore} from './guardrail-store.ts';

export type RunGuardrailDecision={versionHash:string;id:string;mode:string;action:string;direction:GuardrailDirection;groupId?:string;groupHash?:string};
type Runtime={tenant:string;store:GuardrailStore;sessionId?:string;decisions?:RunGuardrailDecision[]};
const context=new AsyncLocalStorage<Runtime>();
export const withGuardrailContext=<T>(runtime:Runtime,run:()=>T)=>context.run(runtime,run);
export const guardrailsRunSnapshot=<T>(sessionId:string,decisions:NonNullable<Runtime['decisions']>,run:()=>T)=>{
  const current=context.getStore();
  return current?context.run({...current,sessionId,decisions},run):run();
};

function object(value:unknown):Record<string,unknown>|null{
  return value!==null&&typeof value==='object'&&!Array.isArray(value)?value as Record<string,unknown>:null;
}
function getText(value:unknown):string{
  if(typeof value==='string')return value;
  if(value===null||value===undefined)return '';
  if(!Array.isArray(value)||value.length>40)throw Error('Unsupported guarded message content.');
  return value.map(part=>{
    const item=object(part);
    if(!item||typeof item.text!=='string'||!['text','input_text','output_text'].includes(String(item.type)))throw Error('Unsupported guarded message part.');
    return item.text;
  }).join('\n');
}
const response=(model:string,refusal='The guardrail blocked this request.',status=403)=>Response.json(status===200?{object:'chat.completion',model,choices:[{index:0,finish_reason:'content_filter',message:{role:'assistant',content:refusal}}]}:{error:{message:refusal,type:'guardrail_blocked'}},{status,headers:{'x-klyro-guardrail':'intervened'}});

export async function guardRemoteInference(target:string,payload:unknown,dispatch:()=>Promise<Response>):Promise<Response>{
  const current=context.getStore(),parsed=object(payload);
  if(!current||typeof parsed?.model!=='string')return dispatch();
  const model:string=parsed.model;
  const targetUrl=new URL(target).href;
  const versions=current.store.active(current.tenant,targetUrl,model);
  if(!versions.length)return dispatch();
  const enforcing=versions.some(v=>v.mode==='enforce');
  const eventContext={tenant:current.tenant,target:targetUrl,model,sessionId:current.sessionId};
  function inspect(direction:GuardrailDirection,content:string){
    const applied=versions.filter(version=>version.policy.rules.some(rule=>rule.direction===direction));
    if(!applied.length)return null;
    const decision=evaluateGuardrails({direction,content},applied);
    const {refusal,...receipt}=decision;
    current!.store.event(eventContext,direction,receipt);
    for(const entry of decision.guardrailIds){
      const signal=decision.reasons.find(reason=>reason.id===entry.id&&reason.versionHash===entry.hash&&reason.mode===entry.mode);
      const item={versionHash:entry.hash,id:entry.id,mode:entry.mode,action:signal?.action||'allow',direction,...(entry.groupId?{groupId:entry.groupId,groupHash:entry.groupHash}:{})};
      if(current!.decisions&&!current!.decisions.some(prior=>prior.versionHash===item.versionHash&&prior.id===item.id&&prior.mode===item.mode&&prior.action===item.action&&prior.direction===direction&&prior.groupHash===item.groupHash))current!.decisions.push(item);
    }
    return decision;
  }
  function failure(direction:GuardrailDirection){
    try{current!.store.event(eventContext,direction,{action:enforcing?'block':'allow',reason:'Unsupported or unevaluable guarded payload',guardrailIds:versions.map(({id,hash,mode})=>({id,hash,mode}))});}catch{/* Retain the fail-closed decision if logging is unavailable. */}
    return enforcing?response(model,'The enforcing guardrail could not evaluate this request safely.',422):null;
  }
  function intervene(decision:ReturnType<typeof evaluateGuardrails>|null,direction:GuardrailDirection){
    if(decision?.action==='block')return response(model,decision.refusal);
    if(decision?.action==='redact')return direction==='output'||direction==='tool-call'?response(model,'[Redacted by policy]',200):response(model,decision.refusal);
    return null;
  }
  try{
    if(!parsed||parsed.stream===true||!Array.isArray(parsed.messages)||parsed.messages.length>40)throw Error('Guarded inference requires bounded non-streaming chat.');
    const messages=parsed.messages.map(value=>{const entry=object(value);if(!entry)throw Error('Invalid chat message.');return entry;});
    for(const message of messages){
      if(message.role!=='user'&&message.role!=='tool')continue;
      const direction=message.role==='tool'?'retrieval':'input';
      const blocked=intervene(inspect(direction,getText(message.content)),direction);if(blocked)return blocked;
    }
    if(messages.length>1&&versions.some(version=>version.policy.rules.some(rule=>rule.direction==='dialog'))){
      const dialog=messages.filter(message=>['user','assistant','tool'].includes(String(message.role))).map(message=>getText(message.content)).join('\n');
      const blocked=intervene(inspect('dialog',dialog),'dialog');if(blocked)return blocked;
    }
    const priorCalls=messages.flatMap(message=>Array.isArray(message.tool_calls)?message.tool_calls:[]);
    if(priorCalls.length){const blockedCalls=intervene(inspect('tool-call',JSON.stringify(priorCalls)),'tool-call');if(blockedCalls)return blockedCalls;}
  }catch{const denied=failure('input');if(denied)return denied;}
  const upstream=await dispatch();
  if(!upstream.ok)return upstream;
  try{
    const body=object(await upstream.clone().json());
    if(!Array.isArray(body?.choices)||!body.choices.length||body.choices.length>20)throw Error('Unsupported guarded response.');
    for(const value of body.choices){
      const message=object(object(value)?.message);
      if(!message)throw Error('Unsupported guarded response.');
      const blocked=intervene(inspect('output',getText(message.content)),'output');if(blocked)return blocked;
      if(message.tool_calls!==undefined){const blockedCalls=intervene(inspect('tool-call',JSON.stringify(message.tool_calls)),'tool-call');if(blockedCalls)return blockedCalls;}
    }
  }catch{const denied=failure('output');if(denied)return denied;}
  return upstream;
}
