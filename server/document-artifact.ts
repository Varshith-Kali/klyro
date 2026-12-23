import path from 'node:path';
import {inspectPickleWire} from './pickle-wire.ts';
import {parseStrictJsonObject} from './strict-json.ts';

/** Recognize bounded v4 notebook documents and extract only executable cell text.
 * This is a static routing check, not nbformat certification or execution.
 */
export function notebookCode(fileName:string,bytes:Buffer):string[]|null{
  if(!/\.ipynb$/i.test(fileName)||!bytes.length||bytes.length>25*1024*1024)return null;
  try{
    const root=parseStrictJsonObject(new TextDecoder("utf-8",{fatal:true}).decode(bytes),25*1024*1024);
    const object=(value:unknown):value is Record<string,unknown>=>Boolean(value&&typeof value==="object"&&!Array.isArray(value));
    if(root.nbformat!==4||!Number.isSafeInteger(root.nbformat_minor)||Number(root.nbformat_minor)<0||!object(root.metadata)||!Array.isArray(root.cells)||Object.keys(root).some(key=>!["nbformat","nbformat_minor","metadata","cells"].includes(key)))return null;
    const code:string[]=[];
    for(const cell of root.cells){
      if(!object(cell)||!["code","markdown","raw"].includes(String(cell.cell_type))||!object(cell.metadata))return null;
      const source=cell.source;
      if(typeof source!=="string"&&(!Array.isArray(source)||source.some(line=>typeof line!=="string")))return null;
      if(cell.cell_type==="code"){
        if(!Array.isArray(cell.outputs)||!(cell.execution_count===null||Number.isSafeInteger(cell.execution_count))||Object.keys(cell).some(key=>!["cell_type","source","metadata","id","execution_count","outputs"].includes(key)))return null;
        code.push(Array.isArray(source)?source.join(""):source as string);
      }else if(Object.keys(cell).some(key=>!["cell_type","source","metadata","id","attachments"].includes(key)))return null;
    }
    return code;
  }catch{return null;}
}

/** Narrow applicability check, never a clean verdict. Original text inspection remains separate. */
export function isPlainLicenseDocument(fileName:string,bytes:Buffer):boolean{
  if(!/^(?:LICENSE|LICENCE|COPYING|NOTICE)(?:[-_.][a-z0-9_-]+)?$/i.test(path.basename(fileName))||bytes.length===0||bytes.length>2*1024*1024)return false;
  // A recognized pickle remains serialized data even when its payload is printable legal text.
  if(inspectPickleWire(bytes,200000,true).valid)return false;
  let text:string;try{text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{return false;}
  if(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(text))return false;
  const heading=text.trimStart().split(/\r?\n/,1)[0];
  return /^(?:[a-z0-9][a-z0-9 ._()/-]{0,100}\s+)?licen[cs]e(?:\s+agreement)?$/i.test(heading)
    && /\b(?:copyright|licensed under)\b/i.test(text)&&/\b(?:permissions?|redistribution|grant of rights|grant of copyright license)\b/i.test(text);
}
