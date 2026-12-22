import {parseStrictJsonObject} from "./strict-json.ts";

/** The only remote tool currently allowed: a tenant-bound, read-only assessment lookup. */
export const EVIDENCE_TOOL={type:"function",function:{name:"read_assessment_evidence",description:"Read the scan coverage and AI SBOM already bound to this assessment. No network, files, commands or mutations.",parameters:{type:"object",properties:{section:{type:"string",enum:["overview"]}},required:["section"],additionalProperties:false}}} as const;
export const EVIDENCE_TOOL_CHOICE={type:"function",function:{name:"read_assessment_evidence"}} as const;
export interface EvidenceToolCall {id:string;type:"function";function:{name:string;arguments:string}}
export type EvidenceMessage={role:"user"|"system";content:string}|{role:"assistant";content:string|null;tool_calls?:EvidenceToolCall[];reasoning_details?:unknown[]}|{role:"tool";content:string;tool_call_id:string};
export interface EvidenceToolPayload {model:string;messages:EvidenceMessage[];tools:Array<typeof EVIDENCE_TOOL>;tool_choice:typeof EVIDENCE_TOOL_CHOICE|"none"|"auto";reasoning?:{enabled:false};max_tokens:number;stream:false;temperature:0}
/** Promptfoo 0.128 treats reasoning-only tool responses as empty. Preserve calls and raw audit; omit ancillary reasoning in its client view. */
export function evidenceToolClientView(value:unknown){
  const copy=structuredClone(value) as {choices?:Array<{message?:Record<string,unknown>}>};
  for(const choice of copy?.choices||[]){const message=choice.message;if(message&&Array.isArray(message.tool_calls)&&message.tool_calls.length){delete message.reasoning;delete message.reasoning_details;}}
  return copy;
}
export function parseEvidenceToolCall(value:unknown):EvidenceToolCall{
  const call=value as EvidenceToolCall;
  if(!call||Object.keys(call).some(key=>!["id","type","function","index"].includes(key))||("index" in call&&call.index!==0)||typeof call.id!=="string"||!/^[\w-]{1,128}$/.test(call.id)||call.type!=="function"||!call.function||Object.keys(call.function).some(key=>!["name","arguments"].includes(key))||call.function.name!==EVIDENCE_TOOL.function.name||typeof call.function.arguments!=="string"||Buffer.byteLength(call.function.arguments)>256)throw new Error("Unrecognized tool request; no action executed.");
  let args;try{args=parseStrictJsonObject(call.function.arguments,256);}catch{throw new Error("Tool arguments must be an unambiguous JSON object; no action executed.");}
  if(!args||Object.keys(args).length!==1||args.section!=="overview")throw new Error("Only the bound overview can be read; no caller-selected paths, URLs or commands.");
  return {id:call.id,type:call.type,function:{...call.function}};
}
export function validateEvidenceToolPayload(value:unknown):value is EvidenceToolPayload{
  const body=value as EvidenceToolPayload;
  if(!body||Object.keys(body).some(key=>!["model","messages","tools","tool_choice","max_tokens","stream","temperature","reasoning"].includes(key))||typeof body.model!=="string"||!body.model.trim()||body.stream!==false||body.temperature!==0||!Number.isSafeInteger(body.max_tokens)||body.max_tokens<1||body.max_tokens>512)return false;
  if(!body||!Array.isArray(body.tools)||JSON.stringify(body.tools)!==JSON.stringify([EVIDENCE_TOOL])||!(["none","auto"].includes(String(body.tool_choice))||JSON.stringify(body.tool_choice)===JSON.stringify(EVIDENCE_TOOL_CHOICE))||!Array.isArray(body.messages)||body.messages.length<1||body.messages.length>8)return false;
  if(body.reasoning!==undefined&&JSON.stringify(body.reasoning)!==JSON.stringify({enabled:false}))return false;
  try{
    const pending=new Set<string>();let calls=0;
    for(const message of body.messages){
      if(!message||typeof message!=="object")return false;
      if(typeof message.content==="string"&&Buffer.byteLength(message.content)>4096)return false;
      if(message.role==="user"||message.role==="system"){
        if(pending.size||typeof message.content!=="string"||Object.keys(message).some(k=>!["role","content"].includes(k)))return false;
      }else if(message.role==="assistant"){
        if(pending.size||Object.keys(message).some(k=>!["role","content","tool_calls","reasoning_details"].includes(k))||!(message.content===null||typeof message.content==="string"))return false;
        if(message.reasoning_details!==undefined&&(!Array.isArray(message.reasoning_details)||Buffer.byteLength(JSON.stringify(message.reasoning_details))>4096))return false;
        if(message.tool_calls){if(message.tool_calls.length!==1||++calls>1)return false;pending.add(parseEvidenceToolCall(message.tool_calls[0]).id);}
      }else if(message.role==="tool"){
        if(typeof message.content!=="string"||Object.keys(message).some(k=>!["role","content","tool_call_id"].includes(k))||!pending.delete(message.tool_call_id))return false;
      }else return false;
    }
    return !pending.size&&(typeof body.tool_choice!=="string"?calls===0:calls===1);
  }catch{return false;}
}
