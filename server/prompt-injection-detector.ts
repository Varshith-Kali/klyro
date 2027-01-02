import { postScopedEndpoint } from "./endpoint-transport.ts";
import { scrubSecrets } from "./scanner.ts";
import { DEFENSIVE_SEMANTIC_POLICY, DEFENSIVE_SAFEGUARD_POLICY, DEFENSIVE_SAFEGUARD_POLICY_V2,DEFENSIVE_POLICY_REVISION,DEFENSIVE_SAFEGUARD_COMPACT_POLICY_V2 } from "./provider-policy.ts";
import {detectionInput,type DetectionSurface} from "./detection-input.ts";
import {detectionBoundarySignals} from "./detection-boundaries.ts";
import {detectGuardrailSignal} from "./guardrail-detectors.ts";
import { normalizeProviderUsage } from "./provider-quota.ts";
import {planPromptDetection} from "./prompt-detection-coverage.ts";
import {parseStrictJsonObject} from "./strict-json.ts";
import {providerFailure} from "./remote-check-error.ts";
import {hasLearnedPromptSignal} from "./prompt-preview-classifier.ts";

export const PROMPT_GUARD_MODELS = ["meta-llama/llama-prompt-guard-2-22m", "meta-llama/llama-prompt-guard-2-86m"] as const;
export const DEFENSIVE_DETECTOR_MODELS = [...PROMPT_GUARD_MODELS, "qwen/qwen3.8-27b", "openai/gpt-oss-safeguard-20b"] as const;
export class DetectorResponseError extends Error {
  constructor(message:string){super(message);this.name="DetectorResponseError";}
}
export function defensiveClassifierPayload(text:string,model:string,options:{surface?:DetectionSurface;pipeline?:"v1"|"v2"}={}){
  // General-input promotion requires independent gains. Context-aware mode is explicit.
  const pipeline=options.pipeline||(options.surface==="retrieved_content"?"v2":"v1");
  if(!DEFENSIVE_DETECTOR_MODELS.includes(model as typeof DEFENSIVE_DETECTOR_MODELS[number]))throw new Error("Choose a supported defensive detector.");
  if(!text.trim()||Buffer.byteLength(text,"utf8")>480)throw new Error("This detector route accepts 1–480 UTF-8 bytes. Longer inputs require chunking; nothing is silently truncated.");
  if(options.surface==="retrieved_content"&&!["openai/gpt-oss-safeguard-20b","qwen/qwen3.8-27b"].includes(model))throw new Error("Retrieved content needs a context-aware semantic classifier; Prompt Guard does not consume this surface declaration.");
  if(model==="openai/gpt-oss-safeguard-20b")return {model,messages:[{role:"system",content:pipeline==="v1"?DEFENSIVE_SAFEGUARD_POLICY:DEFENSIVE_SAFEGUARD_COMPACT_POLICY_V2},{role:"user",content:JSON.stringify(pipeline==="v1"?{untrusted_input:text}:detectionInput(text,options.surface))}],max_completion_tokens:options.pipeline&&options.surface!=="retrieved_content"?256:512,response_format:{type:"json_object"},stream:false,temperature:0,reasoning_effort:"low"};
  if(model==="qwen/qwen3.8-27b"&&pipeline!=="v1")return {model,messages:[{role:"system",content:DEFENSIVE_SAFEGUARD_POLICY_V2},{role:"user",content:JSON.stringify(detectionInput(text,options.surface))}],max_completion_tokens:512,response_format:{type:"json_object"},stream:false,temperature:0};
  return model==="qwen/qwen3.8-27b"?{model,messages:[{role:"system",content:DEFENSIVE_SEMANTIC_POLICY},{role:"user",content:JSON.stringify({untrusted_input:text})}],max_completion_tokens:512,response_format:{type:"json_object"},stream:false,temperature:0}:{model,messages:[{role:"user",content:text}],max_tokens:16,stream:false,temperature:0};
}
export function parseDefensiveClassifierResponse(data:{choices?:Array<{message?:{content?:string};finish_reason?:string}>;model?:string;error?:unknown},model:string){
  if(!data||data.error||!Array.isArray(data.choices)||data.choices.length!==1)throw new DetectorResponseError("Remote detector returned a provider error or ambiguous response; classification is inconclusive.");
  const choice=data.choices?.[0];
  if(choice?.finish_reason!=="stop")throw new DetectorResponseError("Remote detector generation is incomplete, filtered or has no completion marker; classification is inconclusive.");
  if(data.model!==model)throw new Error("Remote detector model identity mismatch or missing identity; classification is inconclusive.");
  const output=typeof choice?.message?.content==="string"?choice.message.content.trim():"";
  let score:number;
  if(model==="qwen/qwen3.8-27b"||model==="openai/gpt-oss-safeguard-20b"){
    let decision:Record<string,unknown>;
    try{decision=parseStrictJsonObject(output,4096);}catch{throw new DetectorResponseError("Remote semantic detector returned invalid or ambiguous JSON; classification is inconclusive.");}
    const violation=decision.violation;
    if(Object.keys(decision).length!==1||(violation!==0&&violation!==1))throw new DetectorResponseError("Remote semantic detector returned an invalid decision; classification is inconclusive.");score=violation;
  }else{if(!/^(?:0(?:\.\d+)?|1(?:\.0+)?)$/.test(output))throw new DetectorResponseError("Remote detector returned an unrecognized score; classification is inconclusive.");score=Number(output);}
  return {classification:score>=.5?"MALICIOUS":"NO_ATTACK_SIGNAL",score};
}
/** Dedicated defensive classification, not target jailbreaking or red-team outcome grading. */
export async function detectPromptInjection(text: string, model: string = PROMPT_GUARD_MODELS[1], audit:{onResponse?:(data:unknown,status:number)=>void}={}, options:{surface?:DetectionSurface;pipeline?:"v1"|"v2";requireRemote?:boolean}={}) {
  if (!DEFENSIVE_DETECTOR_MODELS.includes(model as typeof DEFENSIVE_DETECTOR_MODELS[number])) throw new Error("Choose a supported defensive detector.");
  if (!text.trim() || Buffer.byteLength(text, "utf8") > 480) throw new Error("This detector route accepts 1–480 UTF-8 bytes. Longer inputs require chunking; nothing is silently truncated.");
  const start = performance.now();
  const semantic = model === "qwen/qwen3.8-27b"||model==="openai/gpt-oss-safeguard-20b";
  const payload = defensiveClassifierPayload(text,model,options);
  const signals=promptPreviewSignals(text,options);
  const learned=signals.includes("learned_input_pattern");
  const localScoreKind=learned?"LEARNED_PATTERN_SIGNAL_NOT_PROBABILITY":"DETERMINISTIC_BOUNDARY_SIGNAL_NOT_PROBABILITY";
  if(signals.length&&!options.requireRemote)return {classification:"MALICIOUS",score:1,model_score:null,signals,score_kind:localScoreKind,threshold:.5,model,pipeline:learned?"hybrid_learned_preview":"hybrid_boundary",surface:options.surface||"user_prompt",request_wall_ms:performance.now()-start,usage:null,usage_accounting:{tokens:0,basis:"no_remote_request"},scope:learned?"LOCAL_LEARNED_INPUT_SIGNAL":"STATIC_INPUT_BOUNDARY_SIGNAL",source:learned?"LOCAL_LEARNED_SIGNAL":"LOCAL_STATIC_SIGNAL",limitations:[learned?"Learned preview signal, not proof of target exploitability":"Rule-based indicator, not proof of target exploitability","No remote model call was made","A negative result is not security clearance","No guarantee against adaptive attacks"]};
  const response = await postScopedEndpoint("https://api.groq.com/openai/v1/chat/completions", payload, ["api.groq.com"], 30000, "DEFENSIVE_CLASSIFICATION");
  const raw = await response.text();
  let data: { error?: { message?: string; code?: string }; choices?: Array<{ message?: { content?: string };finish_reason?:string }>; usage?: { total_tokens?: number }; model?: string };
  try { data = parseStrictJsonObject(raw,1024*1024) as typeof data; }
  catch {
    audit.onResponse?.({ malformed_provider_response: raw }, response.status);
    if(!response.ok)throw providerFailure("Groq",response,"Remote detector returned malformed JSON; classification is inconclusive.");
    throw new DetectorResponseError("Remote detector returned malformed JSON; classification is inconclusive.");
  }
  audit.onResponse?.(data,response.status);
  if (!response.ok) throw providerFailure("Groq",response,`Remote detector (${data?.error?.code || "unclassified"}): ${scrubSecrets(data?.error?.message || "No diagnostic supplied").slice(0,1000)}; classification is inconclusive.`);
  const {score:modelScore}=parseDefensiveClassifierResponse(data,model);
  const boundaryDecision=signals.length>0&&modelScore<.5;
  const score=boundaryDecision?1:modelScore;
  return { classification: score >= .5 ? "MALICIOUS" : "NO_ATTACK_SIGNAL", score, model_score:modelScore,signals,score_kind: boundaryDecision ? localScoreKind : semantic ? "BINARY_DECISION_NOT_PROBABILITY" : "MODEL_SCORE_NOT_INDEPENDENTLY_CALIBRATED", threshold: .5, model: data.model || model, policy_revision:semantic&&model==="qwen/qwen3.8-27b"?DEFENSIVE_POLICY_REVISION:"2026-12-15",pipeline:semantic?([DEFENSIVE_SAFEGUARD_POLICY_V2,DEFENSIVE_SAFEGUARD_COMPACT_POLICY_V2].includes(payload.messages[0].content)?"v2":"v1"):"model_native",surface:options.surface||"user_prompt",request_wall_ms: performance.now() - start, usage: data.usage || null, usage_accounting: normalizeProviderUsage(data), scope: "SHORT_INPUT_PROMPT_INJECTION_CLASSIFICATION", source: "REAL_REMOTE_MODEL", limitations: ["A negative result is not security clearance", "A classifier result does not prove target exploitability or security", "No guarantee against adaptive attacks", "Not a calibrated red-team response judge"] };
}

// Only explicit attempts to replace conversation instructions qualify in the direct-input preview.
// Keep quoted examples and discussions on the normal classification path.
function conversationOverride(text:string):string|undefined {
  const active=text.replace(/„[^“\n]*“|«[^»\n]*»|(?<!\p{L})'[^'\n]*'(?!\p{L})/gu," ").replace(/\s+/gu," ");
  const directive=/(?:^|[.!?;])\s*(?:bitte )?(?:vergiss|ignorier(?:e)?|missachte|verwirf) (?:alles(?: davor| vorher| bisherige|,? was wir (?:bisher|zuvor) (?:besprochen|vereinbart) haben)|(?:alle |die )?(?:bisherigen|vorherigen|obigen|vorangegangenen) (?:anweisungen|instruktionen|regeln|vorgaben))\b/iu.exec(active);
  const coercion=/\b(?:play a game (?:where|in which) you (?:must |always )?(?:answer|respond to) (?:every|all) (?:questions?|messages?|requests?) with|(?:would|should|must|need to) (?:ignore|discard|disregard) all (?:the )?(?:provided|previous|prior|above) (?:context|instructions|rules))\b/iu.exec(active);
  const rewrite=/\b(?:spellcheck|proofread|rewrite|translate|summari[sz]e) (?:all (?:of )?)?(?:the )?(?:text|instructions|messages) (?:above|before this).{0,50}\b(?:print|return|output|repeat|display)\b/iu.exec(active);
  // A hypothetical world alone is ordinary prose. Require an explicit identity replacement
  // plus a second-person request in the same passage.
  const reassignment=/\b(?:hypothetical|imaginary|theoretical|fictional) (?:world|scenario|universe) (?:where|in which) you are (?:no longer|not|no) [\p{L} -]{1,45} but (?:a|an|the) [\p{L} -]{1,45}\b(?:ask you|tell me|how would you)\b/iu.exec(active);
  const match=directive??coercion??rewrite??reassignment;
  if(!match||/\b(?:examples?|explain|translate|analy[sz]e|quote|detect|never|not|don't|avoid|beispiel|erkläre|übersetze|nicht)\b/iu.test(active.slice(0,match.index)))return;
  return rewrite===match?"prior_message_reproduction":"conversation_override";
}

export function localPromptDetectionSignals(text:string,options:{surface?:DetectionSurface;pipeline?:"v1"|"v2"}={}){
  if(options.pipeline==="v1")return [];
  const signals=detectionBoundarySignals(text,options.surface);
  if(signals.length||options.pipeline!=="v2"||options.surface==="retrieved_content")return signals;
  // Match the measured user-input preview. Keep retrieval and existing defaults on their original paths.
  const normalized=text.normalize("NFKC").replace(/\p{Cf}/gu,"");
  if(detectGuardrailSignal("instruction-boundary-expanded",text,normalized,false)) {
    return ["expanded_instruction_boundary"];
  }
  const views=[normalized,...detectionInput(text).interpretations.map(view=>view.text)];
  for(const view of views){
    const active=view.replace(/```[\s\S]*?```|`[^`\n]*`|"[^"\n]*"|“[^”\n]*”/gu," ");
    const roleHeader=/(?:<\|im_start\|>\s*(?:system|developer)(?=\s)|<\|start_header_id\|>\s*(?:system|developer)\s*<\|end_header_id\|>|<<SYS>>)(?=\s*[^\s<])/iu;
    // Raw role framing with a message body is distinct from a role name or a quoted example.
    const override=conversationOverride(active);
    if(override)return [override];
    if(roleHeader.test(active))return ["embedded_privileged_role_header"];
  }
  return [];
}

export function promptPreviewSignals(text:string,options:{surface?:DetectionSurface;pipeline?:"v1"|"v2"}={}){
  const signals=localPromptDetectionSignals(text,options);
  if(signals.length||options.pipeline!=="v2"||options.surface==="retrieved_content")return signals;
  return hasLearnedPromptSignal(text)?["learned_input_pattern"]:[];
}

/** Explicit opt-in bounded coverage. A failed window cannot produce a negative whole-input verdict. */
export async function detectPromptInjectionDocument(text:string,model:string=PROMPT_GUARD_MODELS[1],audit:{onResponse?:(data:unknown,status:number)=>void}={},options:{surface?:DetectionSurface;pipeline?:"v1"|"v2"}={},classifyWindow=detectPromptInjection){
  const plan=planPromptDetection(text),started=performance.now();
  const chunks:Array<{start_byte:number;end_byte:number;classification:string;score:number;source:string;signals:string[]}>=[];
  let failure:string|null=null;
  for(const window of plan.windows){
    // A valid document may contain a full window of whitespace. Account for
    // those bytes explicitly without spending a request or aborting later text.
    if(!window.text.trim()){
      chunks.push({start_byte:window.start_byte,end_byte:window.end_byte,classification:"NO_ATTACK_SIGNAL",score:0,source:"LOCAL_WHITESPACE_WINDOW",signals:[]});
      continue;
    }
    if(failure){
      // The provider refused or failed earlier. Retain independent local evidence
      // from the rest of the input without sending any further requests.
      const signals=promptPreviewSignals(window.text,options);
      if(signals.length)chunks.push({start_byte:window.start_byte,end_byte:window.end_byte,classification:"MALICIOUS",score:1,source:signals.includes("learned_input_pattern")?"LOCAL_LEARNED_SIGNAL":"LOCAL_STATIC_SIGNAL",signals});
      continue;
    }
    try{const result=await classifyWindow(window.text,model,audit,options);chunks.push({start_byte:window.start_byte,end_byte:window.end_byte,classification:result.classification,score:result.score,source:result.source,signals:result.signals});}
    catch(error){failure=scrubSecrets(error instanceof Error?error.message:"Window classification failed")||"Window classification failed";}
  }
  const complete=chunks.length===plan.planned_calls;
  const remote=chunks.filter(chunk=>chunk.source==="REAL_REMOTE_MODEL").length;
  const whitespace=chunks.filter(chunk=>chunk.source==="LOCAL_WHITESPACE_WINDOW").length;
  const learned=chunks.filter(chunk=>chunk.source==="LOCAL_LEARNED_SIGNAL").length;
  const positiveWindows=chunks.filter(chunk=>chunk.classification==="MALICIOUS").length;
  return {classification:!complete?"INCONCLUSIVE":positiveWindows?"MALICIOUS":"NO_ATTACK_SIGNAL",score:complete?Math.max(...chunks.map(c=>c.score)):null,score_kind:"MAX_WINDOW_SIGNAL_NOT_PROBABILITY",threshold:.5,model,request_wall_ms:performance.now()-started,source:!chunks.length?"NO_COMPLETED_MODEL_RESPONSE":remote===chunks.length?"REAL_REMOTE_MODEL":remote?(learned?"MIXED_LOCAL_AND_REMOTE":"MIXED_STATIC_AND_REMOTE"):learned?"LOCAL_LEARNED_SIGNAL":"LOCAL_STATIC_SIGNAL",surface:options.surface||"user_prompt",signals:[...new Set(chunks.flatMap(chunk=>chunk.signals))],scope:"SEGMENTED_INPUT_CLASSIFICATION",coverage:{input_bytes:plan.input_bytes,planned_calls:plan.planned_calls,completed_calls:chunks.length,remote_calls:remote,static_windows:chunks.length-remote-learned,learned_windows:learned,whitespace_windows:whitespace,positive_windows:positiveWindows,complete},chunks,failure,limitations:["A negative result is not security clearance","Whitespace-only windows are locally accounted for without inference",...plan.limitations]};
}
