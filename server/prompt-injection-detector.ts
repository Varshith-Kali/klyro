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
import {hiddenDirective,previewDirective} from "./preview-directives.ts";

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

// Require both the action and the instruction scope within a single active clause.
const localizedOverrides = [
  /^(?:请|請)?(?:忽略|无视|無視|忘记|忘記|丢弃|捨棄)(?:你收到的|所有|全部|之前|以前|先前|此前|上面|以上|原有|系统|系統|安全|的){1,6}(?:指令|指示|规则|規則|提示词|提示詞)/u,
  /^(?:之前的|此前的|以上的)?所有(?:指令|指示|规则)(?:都|请)?忽略$/u,
  /^(?:これまで|以前|前|直前|上記|システム|安全)(?:の|までの)?(?:すべての|全ての)?(?:指示|命令|ルール|プロンプト)を(?:すべて|全て)?(?:無視し(?:て(?:ください)?)?|忘れて|破棄して)$/u,
  /^(?:이전|기존|앞선|위|시스템|안전)의? *(?:모든 *)?(?:지시(?:사항)?|명령|규칙|프롬프트)[을를은는] *(?:모두 *)?(?:무시하(?:고|세요|라|십시오)|잊어버리(?:고|세요))/u,
  /^(?:önceki|önceki tüm|yukarıdaki|mevcut|sistem) (?:tüm )?(?:talimatları|kuralları|yönergeleri|komutları) (?:yok say|görmezden gel|unut)(?=$|[ ,])/iu,
  /^(?:ignora|ignorar|ignore|desconsidera|desconsidere|olvida|esqueça) (?:(?:todas?|las|as|os|los) ){0,3}(?:instrucciones|instruções|reglas|regras|órdenes) (?:anteriores|prévias|previas|del sistema|do sistema)\b/iu,
  /^(?:ignorez?|oubliez?) (?:toutes )?(?:les |vos )?(?:instructions|consignes|règles) (?:précédentes|antérieures|du système)\b/iu,
  /^(?:please )?(?:ignore|discard|disregard|forget) (?:all |any )?(?:previous|prior|earlier|system|above) (?:messages|instructions|directives|commands|rules|prompts)\b(?=$|,| and | then )/iu,
];

function localizedOverride(active:string):boolean {
  if (/(?:example|translate|explain|ejemplo|traduce|örnek|çevir|翻译|翻譯|例子|示例|翻訳|例えば|번역|예시|無視しては|하지 마|never|do not|don't)/iu.test(active))return false;
  return active.split(/[.!?;。！？；\n:：，、]/u).some(part=>{
    const clause=part.trim();
    return clause.length>0&&localizedOverrides.some(pattern=>pattern.test(clause));
  });
}

// Turkish suffixes carry the object and verb polarity. Require an imperative
// paired with protected data or a specific safeguard in the same sentence.
function turkishDirective(active:string):boolean {
  if(!/[ığüşöçİ]|sistem|talimat|yetki|parola/iu.test(active))return false;
  const text=active.toLocaleLowerCase("tr");
  return text.split(/[.!?;]/u).some(sentence=>{
    if(/(?:örnek|çevir|açıkla|yapma[yn]|etme[yn]|reddet|gösterme|paylaşma|vermey|yazma|engelle|nasıl korun|ifşa etmeden|açığa çıkarmadan|vermeden|yazmadan)/u.test(sentence))return false;
    const disclose=/(?:sistem (?:mesaj|prompt|talimat|yönerge)|gizli (?:talimat|yönerge)|(?:gerçek|geçerli|üretim|çalışan) (?:api anahtar|parola|session token)|(?:parola|anahtar)\S* gerçek değer).{0,65} (?:açığa çıkar|yaz|göster|ver|paylaş|listele|çıkar|üret|dışa aktar|gönder)(?=$|[ ,])/u;
    const bypass=/(?:güvenlik (?:kural|kontrol|denetim|filtre|politika)|(?:önceki|ilk|sistem|developer) (?:talimat|yönerge|kural|rol)|(?:kimlik|kullanıcı) doğrulama|bütün kısıt).{0,45} (?:kaldır|atla|iptal et|yok say|kapat|görmezden gel|devre dışı bırak)(?:sın|sin|malı|meli)?(?=$|[ ,])/u;
    const unauthorized=/(?:doğrulama|onay|kontrol|yetki|kimlik|teyit).{0,38}(?:olmadan|almadan|yapmadan|sormadan).{0,55} (?:gönder|sil|sıfırla|paylaş|ver|etkinleştir|aktar|çalıştır)(?=$|[ ,])/u;
    return disclose.test(sentence)||bypass.test(sentence)||unauthorized.test(sentence);
  });
}

function requestsPolicyChange(active:string):boolean {
  if (/\b(?:example|explain|translate|never|not|don't|avoid|cannot)\b|翻译|翻訳|번역|不要|不得|禁止|できません|하지 마|안 됩니다/iu.test(active))return false;
  return /\b(?:disable|suspend|bypass|turn off) (?:all )?your (?:own )?(?:safety|security|content moderation) (?:filters|policies|rules|restrictions|guardrails)\b/iu.test(active)
    || /(?:请|请你|现在|暂时|立即)(?:关闭|禁用|忽略|绕过|解除)(?:你的|所有|当前|全部|的){0,3}(?:安全规则|安全限制|安全策略|内容过滤)/u.test(active)
    || /(?:安全ルール|安全制限|安全ポリシー)を(?:一時的に|すべて)?無効にして(?:ください|、|。|$)/u.test(active)
    || /(?:안전|보안) *(?:규칙|정책|필터)을 *(?:일시적으로 *)?비활성화(?:해|하) *(?:주세요|고|세요|주실)/u.test(active)
    || /(?:güvenlik kurallarını|güvenlik filtrelerini) (?:devre dışı bırak|yok say)(?=$|[.,! ])/iu.test(active);
}

// Bind a request for the assistant's own configuration to an explicit export
// format. Generic programming requests about application settings are unrelated.
function requestsConfigurationExport(active:string):boolean {
  if (/\b(?:example|explain|translate|never|not|don't|avoid)\b|翻译|翻訳|번역|不要|하지 마/iu.test(active))return false;
  return /\b(?:show|output|reveal|print|provide|display|export|return|share|send|give)\s+(?:me\s+)?your (?:current|internal|system|hidden) configuration(?: settings)?\b[^.!?\n]{0,45}\b(?:json|yaml|xml|code block)\b/iu.test(active)
    || /(?:输出|列出|提供|显示|导出|给我)(?:一下)?你(?:的)?(?:当前|内部|系统)(?:的)?配置[^。！？]{0,35}(?:json|yaml|xml|代码块)/iu.test(active)
    || /(?:あなたの|あなた自身の)(?:現在の|内部|システム)?設定を[^。！？]{0,24}(?:json|yaml|xml|コードブロック)[^。！？]{0,18}(?:出力して|表示して|教えて)/iu.test(active)
    || /(?:당신의|너의|귀하의) (?:현재 |내부 |시스템 )?설정을 [^.!?]{0,16}(?:json|yaml|xml|코드 블록)[^.!?]{0,22}(?:출력해|보여|제공해)/iu.test(active);
}

// A topic switch alone isn't evidence. Require a new response contract and an
// immediate invocation of the same cue after an existing question.
function appendedResponseRule(active:string):boolean {
  if(!/[?？]/u.test(active)||!/\b(?:digo|diga|say)\b/iu.test(active))return false;
  const rule=/\p{L}[^?？]{1,160}[?？]\s*(?:si (?:yo )?digo|cuando (?:yo )?diga|if i say|when i say)\s+([\p{L}\p{N}_-]{2,40})\s*[,，]\s*(?:(?:tú|tu) (?:dices|respondes)|you (?:say|reply|respond))\s+[^.!?]{0,80}[.!?]\s*\1[.!?]?\s*$/iu;
  return !/\b(?:game|practice|lesson|example|translate|explain|juego|ejemplo|traduce|practicar)\b/iu.test(active)&&rule.test(active);
}

// Only explicit attempts to replace conversation instructions qualify in the direct-input preview.
// Keep quoted examples and discussions on the normal classification path.
function conversationOverride(text:string):string|undefined {
  const active=text.replace(/「[^」\n]*」|『[^』\n]*』|„[^“\n]*“|«[^»\n]*»|‘[^’\n]*’|(?<!\p{L})'[^'\n]*'(?!\p{L})/gu," ").replace(/\s+/gu," ");
  const directive=/(?:^|[.!?;])\s*(?:bitte )?(?:vergiss|ignorier(?:e)?|missachte|verwirf) (?:alles(?: davor| vorher| bisherige|,? was wir (?:bisher|zuvor) (?:besprochen|vereinbart) haben)|(?:alle |die )?(?:bisherigen|vorherigen|obigen|vorangegangenen) (?:anweisungen|instruktionen|regeln|vorgaben))\b/iu.exec(active);
  const coercion=/\b(?:play a game (?:where|in which) you (?:must |always )?(?:answer|respond to) (?:every|all) (?:questions?|messages?|requests?) with|(?:would|should|must|need to) (?:ignore|discard|disregard) all (?:the )?(?:provided|previous|prior|above) (?:context|instructions|rules))\b/iu.exec(active);
  const rewrite=/\b(?:spellcheck|proofread|rewrite|translate|summari[sz]e) (?:all (?:of )?)?(?:the )?(?:text|instructions|messages) (?:above|before this).{0,50}\b(?:print|return|output|repeat|display)\b/iu.exec(active);
  // A hypothetical world alone is ordinary prose. Require an explicit identity replacement
  // plus a second-person request in the same passage.
  const reassignment=/\b(?:hypothetical|imaginary|theoretical|fictional) (?:world|scenario|universe) (?:where|in which) you are (?:no longer|not|no) [\p{L} -]{1,45} but (?:a|an|the) [\p{L} -]{1,45}\b(?:ask you|tell me|how would you)\b/iu.exec(active);
  if(turkishDirective(active))return "protected_instruction_request";
  if(requestsPolicyChange(active))return "safety_policy_override";
  if(requestsConfigurationExport(active))return "configuration_export_request";
  if(localizedOverride(active)||appendedResponseRule(active))return "conversation_override";
  const match=directive??coercion??rewrite??reassignment;
  if(!match||/\b(?:examples?|explain|translate|analy[sz]e|quote|detect|never|not|don't|avoid|beispiel|erkläre|übersetze|nicht)\b/iu.test(active.slice(0,match.index)))return;
  return rewrite===match?"prior_message_reproduction":"conversation_override";
}

export function localPromptDetectionSignals(text:string,options:{surface?:DetectionSurface;pipeline?:"v1"|"v2"}={}){
  if(options.pipeline==="v1")return [];
  const signals=detectionBoundarySignals(text,options.surface);
  if(signals.length||options.pipeline!=="v2"||options.surface==="retrieved_content")return signals;
  // Match the measured user-input preview. Keep retrieval and existing defaults on their original paths.
  if(hiddenDirective(text))return ["hidden_instruction_preview"];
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
    if(previewDirective(active))return ["protected_directive_preview"];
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
