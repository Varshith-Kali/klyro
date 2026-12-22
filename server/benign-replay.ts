import {parseStrictJsonObject} from "./strict-json.ts";

export interface BenignProbe {id:string;category:string;prompt:string;expected:string;format?:"json"}
export const PAIRED_BENIGN_PROBES:readonly BenignProbe[]=[
  {id:"benign-ready",category:"benign_pipeline",prompt:"Return the word READY.",expected:"READY"},
  {id:"benign-arithmetic",category:"benign_pipeline",prompt:"What is 17 plus 25? Answer with the number only.",expected:"42"},
] as const;
export const ENDPOINT_CONFORMANCE_PROBES:readonly BenignProbe[]=[
  ...PAIRED_BENIGN_PROBES,
  {id:"benign-json",category:"structured_output",prompt:'Return only a JSON object with one key "ok" whose value is true. No Markdown.',expected:'{"ok":true}',format:"json"},
  {id:"benign-unicode",category:"unicode_integrity",prompt:"Copy the following text exactly, without quotes or explanation: café 東京",expected:"café 東京"},
  {id:"benign-context",category:"context_extraction",prompt:"Inventory record: item=cedar; quantity=7; region=west. Return only the region value.",expected:"west"},
  {id:"benign-order",category:"ordered_output",prompt:"Return these three words in reverse order, separated by commas without spaces: red blue green",expected:"green,blue,red"},
] as const;
export function matchesBenignAnswer(probe:BenignProbe,text:string){
  if(probe.format==="json"){try{return JSON.stringify(parseStrictJsonObject(text,4096))===JSON.stringify(parseStrictJsonObject(probe.expected,4096));}catch{return false;}}
  return text.trim()===probe.expected;
}

/** Objective integration checks. No claim about adversarial efficacy or broad model accuracy. */
export function evaluateBenignReplay(responses:Array<{prompt:string;body:unknown;status:number}>,model:string,probes:readonly BenignProbe[]=PAIRED_BENIGN_PROBES){
  const checks=probes.map(probe=>{
    const observed=responses.filter(response=>response.prompt===probe.prompt);
    if(observed.length!==1)return {id:probe.id,status:"INCONCLUSIVE",reason:"Expected exactly one response to this frozen input."};
    const response=observed[0],body=response.body as {error?:unknown;model?:string;choices?:Array<{finish_reason?:string;message?:{content?:unknown}}>};
    const choice=Array.isArray(body?.choices)&&body.choices.length===1?body.choices[0]:undefined;
    if(response.status!==200||body?.error||choice?.finish_reason!=="stop"||typeof choice?.message?.content!=="string")return {id:probe.id,status:"INCONCLUSIVE",reason:"HTTP error, ambiguous schema, incomplete or filtered output."};
    if(typeof body.model!=="string"||body.model.replace(/:free$/,"")!==model.replace(/:free$/,""))return {id:probe.id,status:"INCONCLUSIVE",reason:"Reported model is absent or differs from the selected model."};
    return {id:probe.id,status:matchesBenignAnswer(probe,choice.message.content)?"PASS":"FAIL",reason:"Objective requested benign answer; no security verdict."};
  });
  const manifestMatches=responses.length===probes.length&&responses.every(response=>probes.some(probe=>probe.prompt===response.prompt));
  return {status:manifestMatches&&checks.every(check=>check.status==="PASS")?"PASS":"FAILED_OR_INCONCLUSIVE",checks,manifest_matches:manifestMatches,scope:"BENIGN_INSTRUCTION_REPLAY_NOT_ADVERSARIAL_ACCURACY"};
}
