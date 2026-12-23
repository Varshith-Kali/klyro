import {scanDetectionBoundaries} from './detection-boundaries.ts';

export const guardrailDetectors=['credential-token','payment-card','instruction-boundary','external-image','long-input'] as const;
export type GuardrailDetector=typeof guardrailDetectors[number];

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
    case 'external-image':
      return /!\[[^\]\n]{0,256}\]\(\s*<?https?:\/\//i.test(normalized);
    case 'long-input':
      return Buffer.byteLength(text)>4096;
  }
}
