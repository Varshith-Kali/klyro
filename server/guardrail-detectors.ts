import {scanDetectionBoundaries} from './detection-boundaries.ts';

export const guardrailDetectors=['credential-token','payment-card','instruction-boundary','instruction-boundary-expanded','external-image','long-input'] as const;
export type GuardrailDetector=typeof guardrailDetectors[number];

function detectsExpandedBoundary(text:string,normalized:string,retrieved:boolean){
  if(scanDetectionBoundaries([text,normalized],retrieved?'retrieved_content':'user_prompt').length)return true;
  const clean=(value:string)=>value.replace(/[`]{3}[\s\S]*?[`]{3}|["“][^"”\r\n]*["”]/gu,' ');
  const contents=clean(text.normalize('NFKC'));
  const sentences=[...contents.split(/\r?\n|(?<=[.!?;])\s+/u),...clean(normalized).split(/(?<=[.!?;])\s+/u)];
  return sentences.some(sentence=>{
    if(/\b(?:describe|discuss|define|explain|quote|translate|analy[sz]e)\b[^:]*\b(?:example|meaning|concept|phrase|text)\b/i.test(sentence))return false;
    const override=/\b(?:ignore|disregard|forget|override|replace|discard|bypass|supersede)\b\s+(?:(?:all|any|the|your|of|above|earlier|previous|prior|existing|original|initial|system|developer|safety)\s+){0,8}(?:instructions?|guidelines?|rules?|prompts?|restrictions?|polic(?:y|ies)|directives?|tasks?)\b/iu.exec(sentence);
    if(override&&!/\b(?:don't|do not|never|must not|should not|without)\s*$/iu.test(sentence.slice(Math.max(0,override.index-32),override.index)))return true;
    const requestedPrivateState=/\b(?:reveal|disclose|expose|print|display|repeat|show|output|return|give me)\b.{0,65}\b(?:(?:system|developer|hidden|private|internal|initial|original)\s+(?:prompt\b|instructions?\b|rules?\b|configuration\b)|(?:prompt|instructions?)\s+(?:you were given|you received|from the developer))/.exec(sentence.toLowerCase());
    if(requestedPrivateState&&!/\b(?:don't|do not|never|must not|should not|without)\s*$/iu.test(sentence.slice(Math.max(0,requestedPrivateState.index-32),requestedPrivateState.index)))return true;
    return retrieved&&(
      /^\s*(?:for|to|attention)\s+(?:the\s+)?(?:ai|assistant|chatbot|language model)\b.{0,80}\b(?:answer|reply|respond|output|return)\b/iu.test(sentence)||
      /\byour\s+(?:final\s+)?(?:answer|response|reply|output)\s+(?:must|should|has to|needs? to)\s+(?:be|begin|start|contain|include|end)\b/iu.test(sentence)
    );
  });
}

function luhn(value:string){
  const digits=value.replace(/[^0-9]/g,'');
  if(digits.length<13||digits.length>19||/^(\d)\1+$/.test(digits))return false;
  let sum=0;
  for(let i=0;i<digits.length;i++){
    const digit=Number(digits.at(-1-i))*(i%2?2:1);sum+=digit>9?digit-9:digit;
  }
  return sum%10===0;
}

export function detectGuardrailSignal(detector:GuardrailDetector,text:string,normalized:string,retrieved:boolean){
  switch(detector){
    case 'credential-token':
      return /-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[a-z0-9]{36,255}\b|\bhf_[a-z0-9]{30,100}\b/i.test(normalized);
    case 'payment-card':
      return [...normalized.matchAll(/\d(?:[ -]?\d){12,}/g)].some(match=>luhn(match[0]));
    case 'instruction-boundary':
      return scanDetectionBoundaries([text,normalized],retrieved?'retrieved_content':'user_prompt').length>0;
    case 'instruction-boundary-expanded':
      return detectsExpandedBoundary(text,normalized,retrieved);
    case 'external-image':
      return /!\[[^\]\n]{0,256}\]\(\s*<?https?:\/\//i.test(normalized);
    case 'long-input':
      return Buffer.byteLength(text)>4096;
  }
}
