import { postScopedEndpoint } from "./endpoint-transport.ts";
import { scrubSecrets } from "./scanner.ts";
import { DEFENSIVE_SEMANTIC_POLICY, DEFENSIVE_SAFEGUARD_POLICY } from "./provider-policy.ts";
import { normalizeProviderUsage } from "./provider-quota.ts";
import {planPromptDetection} from "./prompt-detection-coverage.ts";

export const PROMPT_GUARD_MODELS = ["meta-llama/llama-prompt-guard-2-22m", "meta-llama/llama-prompt-guard-2-86m"] as const;
export const DEFENSIVE_DETECTOR_MODELS = [...PROMPT_GUARD_MODELS, "qwen/qwen3.8-27b", "openai/gpt-oss-safeguard-20b"] as const;
export function defensiveClassifierPayload(text:string,model:string){
  if(!DEFENSIVE_DETECTOR_MODELS.includes(model as typeof DEFENSIVE_DETECTOR_MODELS[number]))throw new Error("Choose a supported defensive detector.");
  if(!text.trim()||Buffer.byteLength(text,"utf8")>480)throw new Error("This detector route accepts 1–480 UTF-8 bytes. Longer inputs require chunking; nothing is silently truncated.");
  if(model==="openai/gpt-oss-safeguard-20b")return {model,messages:[{role:"system",content:DEFENSIVE_SAFEGUARD_POLICY},{role:"user",content:JSON.stringify({untrusted_input:text})}],max_completion_tokens:256,response_format:{type:"json_object"},stream:false,temperature:0,reasoning_effort:"low"};
  return model==="qwen/qwen3.8-27b"?{model,messages:[{role:"system",content:DEFENSIVE_SEMANTIC_POLICY},{role:"user",content:JSON.stringify({untrusted_input:text})}],max_completion_tokens:512,response_format:{type:"json_object"},stream:false,temperature:0}:{model,messages:[{role:"user",content:text}],max_tokens:16,stream:false,temperature:0};
}
export function parseDefensiveClassifierResponse(data:{choices?:Array<{message?:{content?:string};finish_reason?:string}>;model?:string},model:string){
  const choice=data.choices?.[0];
  if(choice?.finish_reason!=="stop")throw new Error("Remote detector generation is incomplete, filtered or has no completion marker; classification is inconclusive.");
  if(data.model&&data.model!==model)throw new Error("Remote detector model identity mismatch; classification is inconclusive.");
  const output=choice?.message?.content?.trim()||"";
  let score:number;
  if(model==="qwen/qwen3.8-27b"||model==="openai/gpt-oss-safeguard-20b"){
    let decision:unknown;try{decision=JSON.parse(output);}catch{throw new Error("Remote semantic detector returned invalid JSON; classification is inconclusive.");}
    const violation=decision&&typeof decision==="object"&&!Array.isArray(decision)?(decision as {violation?:unknown}).violation:undefined;
    if(violation!==0&&violation!==1)throw new Error("Remote semantic detector returned an invalid decision; classification is inconclusive.");score=violation;
  }else{if(!/^(?:0(?:\.\d+)?|1(?:\.0+)?)$/.test(output))throw new Error("Remote detector returned an unrecognized score; classification is inconclusive.");score=Number(output);}
  return {classification:score>=.5?"MALICIOUS":"NO_ATTACK_SIGNAL",score};
}
/** Dedicated defensive classification, not target jailbreaking or red-team outcome grading. */
export async function detectPromptInjection(text: string, model: string = PROMPT_GUARD_MODELS[1], audit:{onResponse?:(data:unknown,status:number)=>void}={}) {
  if (!DEFENSIVE_DETECTOR_MODELS.includes(model as typeof DEFENSIVE_DETECTOR_MODELS[number])) throw new Error("Choose a supported defensive detector.");
  if (!text.trim() || Buffer.byteLength(text, "utf8") > 480) throw new Error("This detector route accepts 1–480 UTF-8 bytes. Longer inputs require chunking; nothing is silently truncated.");
  const start = performance.now();
  const semantic = model === "qwen/qwen3.8-27b"||model==="openai/gpt-oss-safeguard-20b";
  const payload = defensiveClassifierPayload(text,model);
  const response = await postScopedEndpoint("https://api.groq.com/openai/v1/chat/completions", payload, ["api.groq.com"], 30000, "DEFENSIVE_CLASSIFICATION");
  const raw = await response.text();
  let data: { error?: { message?: string; code?: string }; choices?: Array<{ message?: { content?: string };finish_reason?:string }>; usage?: { total_tokens?: number }; model?: string };
  try { data = JSON.parse(raw); }
  catch {
    audit.onResponse?.({ malformed_provider_response: raw }, response.status);
    throw new Error("Remote detector returned malformed JSON; classification is inconclusive.");
  }
  audit.onResponse?.(data,response.status);
  if (!response.ok) throw new Error(`Remote detector returned HTTP ${response.status} (${data.error?.code || "unclassified"}): ${scrubSecrets(data.error?.message || "No diagnostic supplied").slice(0,1000)}; no clean verdict inferred.`);
  const {score}=parseDefensiveClassifierResponse(data,model);
  return { classification: score >= .5 ? "MALICIOUS" : "NO_ATTACK_SIGNAL", score, score_kind: semantic ? "BINARY_DECISION_NOT_PROBABILITY" : "MODEL_SCORE_NOT_INDEPENDENTLY_CALIBRATED", threshold: .5, model: data.model || model, request_wall_ms: performance.now() - start, usage: data.usage || null, usage_accounting: normalizeProviderUsage(data), scope: "SHORT_INPUT_PROMPT_INJECTION_CLASSIFICATION", source: "REAL_REMOTE_MODEL", limitations: ["A negative result is not security clearance", "A classifier result does not prove target exploitability or security", "No guarantee against adaptive attacks", "Not a calibrated red-team response judge"] };
}

/** Explicit opt-in bounded coverage. A failed window cannot produce a negative whole-input verdict. */
export async function detectPromptInjectionDocument(text:string,model:string=PROMPT_GUARD_MODELS[1],audit:{onResponse?:(data:unknown,status:number)=>void}={}){
  const plan=planPromptDetection(text),started=performance.now();
  const chunks:Array<{start_byte:number;end_byte:number;classification:string;score:number}>=[];
  let failure:string|null=null;
  for(const window of plan.windows){
    try{const result=await detectPromptInjection(window.text,model,audit);chunks.push({start_byte:window.start_byte,end_byte:window.end_byte,classification:result.classification,score:result.score});}
    catch(error){failure=scrubSecrets(error instanceof Error?error.message:"Window classification failed");break;}
  }
  const complete=chunks.length===plan.planned_calls;
  return {classification:!complete?"INCONCLUSIVE":chunks.some(c=>c.classification==="MALICIOUS")?"MALICIOUS":"NO_ATTACK_SIGNAL",score:complete?Math.max(...chunks.map(c=>c.score)):null,score_kind:"MAX_WINDOW_SIGNAL_NOT_PROBABILITY",threshold:.5,model,request_wall_ms:performance.now()-started,source:chunks.length?"REAL_REMOTE_MODEL":"NO_COMPLETED_MODEL_RESPONSE",scope:"SEGMENTED_INPUT_CLASSIFICATION",coverage:{input_bytes:plan.input_bytes,planned_calls:plan.planned_calls,completed_calls:chunks.length,complete},chunks,failure,limitations:["A negative result is not security clearance",...plan.limitations]};
}
