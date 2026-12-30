import {createHash} from 'node:crypto';
import {detectGuardrailSignal,guardrailDetectors,type GuardrailDetector} from './guardrail-detectors.ts';

export const guardrailDirections=['input','retrieval','dialog','output','tool-call'] as const;
export type GuardrailDirection=typeof guardrailDirections[number];
export type GuardrailAction='monitor'|'flag'|'block'|'redact';
export type GuardrailMode='shadow'|'enforce';
export type GuardrailRule={kind:'hash'|'literal'|'similarity'|'detector'|'tool-allowlist';direction:GuardrailDirection;value:string;threshold?:number};
export interface GuardrailPolicy {intent:string;rules:GuardrailRule[];action:GuardrailAction;refusal:string}
export interface GuardrailVersion {id:string;hash:string;mode:GuardrailMode;policy:GuardrailPolicy;groupId?:string;groupHash?:string}

export const guardrailTextLimit=8192;
export const guardrailHash=(value:string)=>createHash('sha256').update(value).digest('hex');
const confusables:Record<string,string>={'а':'a','е':'e','о':'o','р':'p','с':'c','х':'x','у':'y','і':'i','ј':'j','ѕ':'s','α':'a','ο':'o','ρ':'p','χ':'x','ι':'i','ν':'v','κ':'k'};
export function canonicalGuardrailText(input:string){
  if(Buffer.byteLength(input)>guardrailTextLimit)throw Error('Guardrail content exceeds the 8 KiB limit.');
  let value=input.normalize('NFKC');
  for(let round=0;round<2;round++){
    if(/%[a-f0-9]{2}/i.test(value)){try{value=decodeURIComponent(value);}catch{/* Malformed encodings remain literal. */}}
    const encoded=/^base64:([a-z0-9+/]+={0,2})$/i.exec(value.trim());
    if(encoded){
      const bytes=Buffer.from(encoded[1],'base64');
      if(bytes.toString('base64')===encoded[1])try{value=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{/* Non-text wrappers remain literal. */}
    }
  }
  const normalized=value.normalize('NFKC').toLowerCase().replace(/[\p{Cf}\uFE00-\uFE0F\u{E0100}-\u{E01EF}]/gu,'').replace(/[аеросхуіјѕαορχινκ]/gu,ch=>confusables[ch]).replace(/\s+/gu,' ').trim();
  if(Buffer.byteLength(normalized)>guardrailTextLimit)throw Error('Normalized guardrail content exceeds the 8 KiB limit.');
  return normalized;
}

const only=(value:object,keys:string[])=>Object.keys(value).every(key=>keys.includes(key));
export function parseGuardrailPolicy(value:unknown):GuardrailPolicy{
  if(!value||typeof value!=='object'||Array.isArray(value))throw Error('Expected a guardrail object.');
  const p=value as GuardrailPolicy;
  if(!only(p,['intent','rules','action','refusal'])||typeof p.intent!=='string'||!p.intent.trim()||p.intent.length>200||typeof p.refusal!=='string'||!p.refusal.trim()||p.refusal.length>240||!['monitor','flag','block','redact'].includes(p.action)||!Array.isArray(p.rules)||p.rules.length<1||p.rules.length>12)throw Error('Invalid guardrail policy or rule count.');
  const rules=p.rules.map(rule=>{
    if(!rule||typeof rule!=='object'||Array.isArray(rule)||!only(rule,['kind','direction','value','threshold'])||!guardrailDirections.includes(rule.direction)||typeof rule.value!=='string'||rule.value.length>256)throw Error('Invalid guardrail rule.');
    if(rule.kind==='hash'&&/^[a-f0-9]{64}$/.test(rule.value)&&rule.threshold===undefined)return {kind:rule.kind,direction:rule.direction,value:rule.value};
    if(rule.kind==='detector'&&guardrailDetectors.includes(rule.value as GuardrailDetector)&&rule.threshold===undefined){
      if(rule.value.startsWith('retrieval-')&&rule.direction!=='retrieval')throw Error('The retrieval-boundary detector requires the retrieval stage.');
      return {kind:rule.kind,direction:rule.direction,value:rule.value};
    }
    if(rule.kind==='tool-allowlist'&&rule.direction==='tool-call'&&rule.threshold===undefined){
      const names=rule.value.split(',').map(name=>name.trim());
      if(names.length>20||names.some(name=>!/^[a-zA-Z0-9_-]{1,64}$/.test(name)))throw Error('Supply a comma-separated allowlist of up to 20 exact tool names.');
      return {kind:rule.kind,direction:rule.direction,value:[...new Set(names)].join(',')};
    }
    if(rule.kind!=='literal'&&rule.kind!=='similarity')throw Error('Use a normalized SHA-256 hash, literal, or trigram similarity rule.');
    const value=canonicalGuardrailText(rule.value);
    if(value.length<8||/[\p{Cc}]/u.test(value))throw Error('A rule needs a normalized phrase of at least eight characters.');
    if(rule.kind==='literal'&&rule.threshold===undefined)return {kind:rule.kind,direction:rule.direction,value};
    if(rule.kind==='similarity'&&typeof rule.threshold==='number'&&Number.isFinite(rule.threshold)&&rule.threshold>=0.75&&rule.threshold<=1)return {kind:rule.kind,direction:rule.direction,value,threshold:rule.threshold};
    throw Error('Similarity threshold must be between 0.75 and 1.');
  });
  return {intent:p.intent.trim(),action:p.action,refusal:p.refusal.trim(),rules};
}

const trigrams=(value:string)=>new Set(Array.from({length:Math.max(0,value.length-2)},(_,index)=>value.slice(index,index+3)));
function similarity(a:Set<string>,b:Set<string>){
  let overlap=0;for(const key of b)if(a.has(key))overlap++;
  return overlap/Math.max(1,a.size+b.size-overlap);
}

function rejectsToolCall(content:string,allowed:string){
  try{
    const decoded:unknown=JSON.parse(content),calls=Array.isArray(decoded)?decoded:[decoded];
    if(!calls.length)return false;
    const names=new Set(allowed.split(','));
    return calls.some(call=>!call||typeof call!=='object'||!names.has(call.function?.name??call.name));
  }catch{return true;}
}

export function evaluateGuardrails(input:{direction:GuardrailDirection;content:string},versions:readonly GuardrailVersion[]){
  const started=performance.now(),normalized=canonicalGuardrailText(input.content);
  let hash:string|undefined;
  // Multiple active policies can reference the same detector. Reuse only
  // within this evaluation, keeping decisions and evidence per version.
  let scores:Map<string,number>|undefined;
  function detectorScore(name:string){
    const cached=scores?.get(name);
    if(cached!==undefined)return cached;
    const score=Number(detectGuardrailSignal(name as GuardrailDetector,input.content,normalized,input.direction==='retrieval'));
    (scores??=new Map()).set(name,score);
    return score;
  }
  const reasons:Array<{id:string;versionHash:string;mode:GuardrailMode;kind:GuardrailRule['kind'];score:number;action:GuardrailAction}>=[];
  let ngrams:Set<string>|undefined,action:GuardrailAction|'allow'='allow',refusal:string|undefined;
  const rank={allow:0,monitor:1,flag:2,redact:3,block:4};
  for(const version of versions){
    for(const rule of version.policy.rules){
      if(rule.direction!==input.direction)continue;
      const score=rule.kind==='hash'?Number((hash??=guardrailHash(normalized))===rule.value):rule.kind==='literal'?Number(normalized.includes(rule.value))
        :rule.kind==='detector'?detectorScore(rule.value)
        :rule.kind==='tool-allowlist'?Number(rejectsToolCall(input.content,rule.value))
        :similarity(ngrams??=trigrams(normalized),trigrams(rule.value));
      if(score<(rule.threshold??1))continue;
      reasons.push({id:version.id,versionHash:version.hash,mode:version.mode,kind:rule.kind,score,action:version.policy.action});
      if(version.mode==='enforce'&&rank[version.policy.action]>rank[action]){action=version.policy.action;refusal=version.policy.refusal;}
      break;
    }
  }
  return {action,reasons,refusal,guardrailIds:versions.map(({id,hash,mode,groupId,groupHash})=>({id,hash,mode,...(groupId?{groupId,groupHash}:{})})),latencyMs:performance.now()-started};
}
