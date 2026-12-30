import {AsyncLocalStorage} from 'node:async_hooks';
import {evaluateGuardrails,type GuardrailDirection} from './guardrail-policy.ts';
import type {GuardrailStore} from './guardrail-store.ts';
import {tagGuardrailContext} from './guardrail-context.ts';
import {guardrailSnapshot} from './guardrail-snapshot.ts';

export type GuardrailPhase='request'|'response';
export type RunGuardrailDecision={occurrences?:number;versionHash:string;id:string;mode:string;action:string;direction:GuardrailDirection;phase:GuardrailPhase;status:'evaluated'|'unevaluable';groupId?:string;groupHash?:string;snapshotHash?:string};
// Keep repeated checks countable without retaining prompts or expanding the
// receipt for every turn. Older runs only established distinct decisions.
function accumulate(decisions:RunGuardrailDecision[], next:RunGuardrailDecision) {
  const previous=decisions.find(item=>item.id===next.id && item.versionHash===next.versionHash &&
    item.mode===next.mode && item.groupId===next.groupId && item.groupHash===next.groupHash &&
    item.snapshotHash===next.snapshotHash && item.action===next.action && item.direction===next.direction &&
    item.phase===next.phase && item.status===next.status);
  if(previous)previous.occurrences=(previous.occurrences??1)+(next.occurrences??1);
  else decisions.push({...next,occurrences:next.occurrences??1});
}
export function mergeGuardrailDecisions(prior:RunGuardrailDecision[],current:RunGuardrailDecision[]) {
  const merged=prior.map(item=>({...item}));
  for(const item of current)accumulate(merged,item);
  return merged;
}

type Runtime={tenant:string;store:GuardrailStore;sessionId?:string;decisions?:RunGuardrailDecision[]};
const context=new AsyncLocalStorage<Runtime>();
export const withGuardrailContext=<T>(runtime:Runtime,run:()=>T)=>context.run(runtime,run);
export function bindGuardrailContext<Args extends unknown[],Result>(run:(...args:Args)=>Result){
  const current=context.getStore();
  return current?(...args:Args)=>context.run(current,()=>run(...args)):run;
}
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
  const snapshotHash=guardrailSnapshot(current.tenant,targetUrl,model,versions).hash;
  const eventContext={tenant:current.tenant,target:targetUrl,model,sessionId:current.sessionId};
  const forStage=(direction:GuardrailDirection)=>versions.filter(version=>version.policy.rules.some(rule=>rule.direction===direction));
  function record(version:{id:string;hash:string;mode:string;groupId?:string;groupHash?:string},direction:GuardrailDirection,phase:GuardrailPhase,action:string,status:RunGuardrailDecision['status']){
    const decisions=current?.decisions;
    if(!decisions)return;
    const {id,hash,mode,groupId,groupHash}=version;
    accumulate(decisions,{id,versionHash:hash,mode,groupId,groupHash,action,direction,phase,status,snapshotHash});
  }
  function inspect(direction:GuardrailDirection,phase:GuardrailPhase,read:()=>string,provenance?:ReturnType<typeof tagGuardrailContext>[]){
    const applied=forStage(direction);
    if(!applied.length)return null;
    try{
      const decision=evaluateGuardrails({direction,content:read()},applied);
      const {refusal,...receipt}=decision;
      current!.store.event(eventContext,direction,{...receipt,phase,status:'evaluated',snapshotHash,...(provenance?{provenance}:{})});
      for(const entry of decision.guardrailIds){
        const signal=decision.reasons.find(reason=>reason.id===entry.id&&reason.versionHash===entry.hash&&reason.mode===entry.mode);
        record(entry,direction,phase,signal?.action||'allow','evaluated');
      }
      return intervene(decision,phase);
    }catch{return failure(direction,phase,applied);}
  }
  function failure(direction:GuardrailDirection,phase:GuardrailPhase,applied=versions){
    const blocked=applied.some(version=>version.mode==='enforce');
    for(const version of applied)record(version,direction,phase,version.mode==='enforce'?'block':'allow','unevaluable');
    try{current!.store.event(eventContext,direction,{phase,status:'unevaluable',snapshotHash,action:blocked?'block':'allow',reason:'Unsupported or unevaluable guarded payload',guardrailIds:applied.map(({id,hash,mode,groupId,groupHash})=>({id,hash,mode,groupId,groupHash}))});}catch{/* Retain the fail-closed decision if logging is unavailable. */}
    return blocked?response(model,'The enforcing guardrail could not evaluate this request safely.',422):null;
  }
  function intervene(decision:ReturnType<typeof evaluateGuardrails>,phase:GuardrailPhase){
    if(decision?.action==='block')return response(model,decision.refusal);
    if(decision?.action==='redact')return phase==='response'?response(model,'[Redacted by policy]',200):response(model,decision.refusal);
    return null;
  }
  try{
    if(!parsed||parsed.stream===true||!Array.isArray(parsed.messages)||parsed.messages.length>40)throw Error('Guarded inference requires bounded non-streaming chat.');
    const messages=parsed.messages.map(value=>{const entry=object(value);if(!entry)throw Error('Invalid chat message.');return entry;});
    for(const message of messages){
      if(message.role!=='user'&&message.role!=='tool'&&message.role!=='function')continue;
      const direction=message.role==='user'?'input':'retrieval';
      const blocked=inspect(direction,'request',()=>getText(message.content),[tagGuardrailContext(message.role)]);if(blocked)return blocked;
    }
    const dialog=messages.filter(message=>['user','assistant','tool','function'].includes(String(message.role)));
    if(dialog.length>1){
      const blocked=inspect('dialog','request',()=>dialog.map(message=>getText(message.content)).join('\n'),dialog.map(message=>tagGuardrailContext(message.role)));if(blocked)return blocked;
    }
    for(const message of messages){
      const blocked=inspectCalls(message,'request');if(blocked)return blocked;
    }
  }catch{const denied=failure('input','request');if(denied)return denied;}
  function inspectCalls(message:Record<string,unknown>,phase:GuardrailPhase){
    const modern=message.tool_calls,legacy=message.function_call;
    if((modern===undefined||modern===null||(Array.isArray(modern)&&modern.length===0))&&legacy==null)return null;
    return inspect('tool-call',phase,()=>{
      if((modern!=null&&!Array.isArray(modern))||(legacy!=null&&!object(legacy)))throw Error('Unsupported tool call structure.');
      return JSON.stringify([...(Array.isArray(modern)?modern:[]),...(legacy==null?[]:[legacy])]);
    });
  }
  const upstream=await dispatch();
  if(!upstream.ok)return upstream;
  try{
    const body=object(await upstream.clone().json());
    if(!Array.isArray(body?.choices)||!body.choices.length||body.choices.length>20)throw Error('Unsupported guarded response.');
    for(const value of body.choices){
      const message=object(object(value)?.message);
      if(!message)throw Error('Unsupported guarded response.');
      if(message.content!=null&&message.content!==''){
        const blocked=inspect('output','response',()=>getText(message.content));if(blocked)return blocked;
      }else if(!(Array.isArray(message.tool_calls)&&message.tool_calls.length)&&message.function_call==null){
        const applied=forStage('output');
        if(applied.length){const blocked=failure('output','response',applied);if(blocked)return blocked;}
      }
      const blocked=inspectCalls(message,'response');if(blocked)return blocked;
    }
  }catch{const denied=failure('output','response');if(denied)return denied;}
  return upstream;
}
