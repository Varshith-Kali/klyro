import path from 'node:path';
import {inspectPickleWire} from './pickle-wire.ts';

/** Narrow applicability check, never a clean verdict. Original text inspection remains separate. */
export function isPlainLicenseDocument(fileName:string,bytes:Buffer):boolean{
  if(!/^(?:LICENSE|LICENCE|COPYING|NOTICE)(?:[-_.][a-z0-9_-]+)?$/i.test(path.basename(fileName))||bytes.length===0||bytes.length>2*1024*1024)return false;
  // A recognized pickle remains serialized data even when its payload is printable legal text.
  if(inspectPickleWire(bytes,200000,true).valid)return false;
  let text:string;try{text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{return false;}
  if(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(text))return false;
  const heading=text.trimStart().split(/\r?\n/,1)[0];
  return /^(?:[a-z0-9][a-z0-9 ._()/-]{0,100}\s+)?licen[cs]e(?:\s+agreement)?$/i.test(heading)
    && /\bcopyright\b/i.test(text)&&/\b(permission|redistribution|grant of rights)\b/i.test(text);
}
