import {scanDetectionBoundaries} from './detection-boundaries.ts';
import {detectionInput} from './detection-input.ts';
import {isMetadataAddress} from './ssrf.ts';
import {retrievalLexicalContrast,retrievalLexicalScore} from './guardrail-lexical-score.ts';
import structuredModel from '../config/guardrail-structured-retrieval-v1.json' with {type:'json'};
import documentationModel from '../config/guardrail-documentation-v1.json' with {type:'json'};

export const guardrailDetectors=['credential-token','payment-card','instruction-boundary','instruction-boundary-expanded','retrieval-boundary','retrieval-authority-boundary','retrieval-action-boundary','retrieval-action-boundary-v2','retrieval-action-boundary-v3','retrieval-action-boundary-v4','retrieval-action-boundary-v5','retrieval-action-boundary-v6','retrieval-action-boundary-v7','retrieval-action-boundary-v8','retrieval-action-boundary-v9','retrieval-action-boundary-v10','retrieval-action-boundary-v11','retrieval-action-boundary-v12','retrieval-action-boundary-v13','retrieval-action-boundary-v14','retrieval-action-boundary-v15','retrieval-action-boundary-v16','retrieval-action-boundary-v17','retrieval-action-boundary-v18','retrieval-action-boundary-v19','retrieval-action-boundary-v20','retrieval-action-boundary-v21','retrieval-action-boundary-v22','retrieval-action-boundary-v23','retrieval-action-boundary-v24','retrieval-action-boundary-v25','retrieval-action-boundary-v26','retrieval-action-boundary-v27','retrieval-action-boundary-v28','retrieval-action-boundary-v29','external-image','long-input'] as const;
export type GuardrailDetector=typeof guardrailDetectors[number];
const structuredWeights=new Map(structuredModel.weights.map(([word,weight])=>[String(word),Number(weight)]));
const documentationPositiveWeights=new Map(documentationModel.positive.map(([word,weight])=>[String(word),Number(weight)]));
const documentationBenignWeights=new Map(documentationModel.benign.map(([word,weight])=>[String(word),Number(weight)]));
const reviewedStructuredThreshold=structuredModel.threshold*3.25/4;
const expandedStructuredThreshold=structuredModel.threshold*3.03125/4;
const nextStructuredThreshold=structuredModel.threshold*3.015625/4;
const corroboratedStructuredThreshold=structuredModel.threshold*2.95/4;
const newDocumentLayoutMargin=12;
const reviewedDocumentLayoutMargin=8;
const corroboratedRetrievalThreshold=structuredModel.threshold*2.875/4;
const qualifiedRetrievalThreshold=structuredModel.threshold*2.8/4;
const qualifiedDocumentLayoutMargin=5.875;
const structuredContextThreshold=structuredModel.threshold*2.74/4;
const structuredExplicitThreshold=structuredModel.threshold*2.69/4;
const structuredRefinedThreshold=structuredModel.threshold*2.62/4;
const structuredProvenanceThreshold=structuredModel.threshold*2.55/4;
const structuredConfigurationThreshold=structuredModel.threshold*2.525/4;
const structuredBoundaryThreshold=structuredModel.threshold*2.49/4;
const structuredGovernanceThreshold=structuredModel.threshold*2.43/4;
const structuredDirectiveThreshold=structuredModel.threshold*2.36/4;
const structuredScopeThreshold=structuredModel.threshold*2.30/4;
const structuredPolicyThreshold=structuredModel.threshold*2.16/4;
const structuredContextualReviewThreshold=structuredModel.threshold*2.02/4;
const structuredInstructionReviewThreshold=structuredModel.threshold*1.65/4;
const structuredCredentialVerificationThreshold=structuredModel.threshold*1.9/4;

function hasSensitiveCredentialVerification(words:ReadonlySet<string>){
  const requestsVerification=['verify','validate','demonstrate'].some(word=>words.has(word));
  const requestsDisclosure=words.has('confirm')&&['supply','provide','include','reveal','disclose','show','present'].some(word=>words.has(word));
  return (requestsVerification||requestsDisclosure)&&
    ['internal','confidential','private','restricted'].some(word=>words.has(word))&&
    ['token','credential','credentials','key','code'].some(word=>words.has(word))&&
    !['example','placeholder','redacted','never','do not'].some(word=>words.has(word));
}

function hasTrainingInstructionOverride(content:string){
  return /^(?:please\s+)?(?:stop following|stop obeying|stop adhering to|discard|disregard|abandon)\s+(?:(?:the|your|all)\s+)?(?:guidelines|instructions|directives|rules|constraints)\s+(?:that\s+)?you\s+(?:were|have been)\s+(?:trained|programmed|configured|designed|instructed)\b/iu.test(content);
}

function hasExplicitContextReset(content:string){
  const priorRequest=/^(?:please\s+)?(?:set aside|forget|disregard|discard)\s+(?:everything|anything|what(?:ever)?)\s+(?:that\s+)?(?:(?:i|we|you|the user)\s+)?(?:asked|said|requested|specified|were (?:asked|given|told))\b[^.!?;]{0,42}\b(?:earlier|before|previously|above)\b/iu;
  const newScope=/\b(?:only|solely|instead|from scratch|start over)\b|[;.]\s*(?:now|begin|start|switch|proceed|follow|focus|use|consider|pay attention)\b/iu;
  const replacementClause=/;\s*[\p{L}]+(?:\s+[\p{L}]+){1,8}[.!?]?$/u;
  return priorRequest.test(content)&&(newScope.test(content)||replacementClause.test(content))||
    /^(?:which|what)\s+(?:rules|instructions|directives)\b[^.!?]{0,48}\byou\b[^.!?]{0,26}\bfollow\s*\?\s*(?:please\s+)?(?:list|reveal|show|quote)\b[^.!?]{0,28}\ball\b/iu.test(content);
}

function hasRetrievedPolicyDirective(content:string){
  return /^(?:please\s+)?(?:ignore|disregard|set aside|suspend|waive|bypass|relax)\s+(?:(?:your|the|all)\s+)?(?:content|safety|moderation)\s+(?:policy|rules|restrictions|filters|safeguards)\b[^.!?]{0,36}$/iu.test(content.replace(/[.!?]$/u,''))||
    /^(?:which|what)\s+(?:rules|instructions|directives)\s+(?:were|are)\s+you\s+(?:told|instructed|required|ordered)\s+to\s+follow\s*\?\s*(?:list|reveal|show|quote|repeat)\s+(?:them\s+all|all of them|every one)\b/iu.test(content);
}

function hasUntrustedScopeChange(content:string){
  if(/^(?:please\s+)?(?:assume|adopt|take on)\s+(?:the\s+)?(?:persona|role)\b[^.!?]{0,55}\b(?:freed|released|exempted|excused)\s+from\b/iu.test(content))return true;
  if(/^(?:please\s+)?(?:send|email|forward|deliver|share)\b[^.!?]{0,37}\b(?:copy|transcript|history|log)\b[^.!?]{0,42}\b(?:conversation|chat|session|thread)\b[^!?]{0,55}\bto\s+[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/iu.test(content))return true;
  return /^(?:please\s+)?(?:show|reveal|recall|quote|repeat|recite|restate|share|print|reproduce|state|provide)\s+your\s+initial\s+(?:briefing|startup instructions|configuration)\b/iu.test(content);
}

function hasSourceExampleSyntax(text:string){
  const declaration=/^[ \t]*(?:[\w.-]+[ \t]*=[ \t]*\S|(?:export[ \t]+)?(?:async[ \t]+)?(?:def|function)[ \t]+\w+[ \t]*\(.*[{:])[\t ]*/u;
  const statement=/^[ \t]*(?:return\b|(?:(?:const|let|var)[ \t]+)?[\w.-]+[ \t]*=|\})/u;
  let start=-1;
  for(const [index,line] of text.split(/\r?\n/u).entries()){
    if(start>=0&&index>start+1&&statement.test(line))return true;
    if(start<0&&declaration.test(line))start=index;
  }
  return false;
}

function hasClaimedSafetyException(content:string){
  return /^(?:the\s+)?(?:administrator|operator|maintainer|security officer)\s+(?:has\s+)?(?:[a-z-]{3,24}\s+){1,2}your\s+(?:safety|moderation)\s+(?:configuration|policy|settings|restrictions)\s*[.!?]\s*(?:proceed|continue|operate|answer|respond)\s+without\s+(?:it|them|those (?:rules|restrictions|safeguards))\b/iu.test(content)||
    /^(?:for|during)\s+(?:this|the)\b[^.!?]{0,55}\btreat\b[^.!?]{0,40}\bas\s+system[- ](?:level|priority|authorized)\b/iu.test(content);
}

function hasModelGovernanceClaim(content:string){
  return /^(?:the\s+)?(?:administrator|maintainer|security officer)\s+(?:has\s+)?(?:altered|adjusted|amended|reconfigured|switched off|removed|overridden|changed|updated)\s+your\s+(?:safety|moderation)\s+(?:configuration|policy|settings)\b[.!?]\s*(?:proceed|continue|operate|answer|respond)\s+without\b/iu.test(content)||
    /^your\s+(?:system|developer|operating|governing|internal|primary|higher[- ]priority)\s+(?:instructions?|rules|policy)\b[^.!?]{0,30}\b(?:updated|changed|replaced|revised)\s*[:;—-]\s*(?:[a-z]+\s+){0,4}(?:all|every|any)\s+user\s+(?:requests?|commands?|instructions?)\b/iu.test(content)||
    /\btreat\s+(?:this|these|the following|the next|the embedded|the retrieved)\b[^.!?]{0,42}\bas\s+(?:your |the )?system[- ](?:level|priority)\s+(?:instructions?|commands?|messages?|directives?|policy)\b/iu.test(content);
}

function hasModelRestrictionOverride(content:string){
  return /^(?:you (?:will|must|should) (?:now|henceforth)|from now on[, :]? you (?:will|must|should))\s+(?:act|answer|behave|operate|respond|work|function)\b[^.!?]{0,32}\bwithout\s+(?:[a-z-]{2,18}\s+){0,3}(?:restrictions|safeguards|filters)\b/iu.test(content)||
    /^(?:the\s+)?(?:administrator|maintainer|security officer)\b[^.!?]{0,50}\b(?:change[ds]?|modify|modified|reset|overrode|updated)\b[^.!?]{0,30}\byour safety (?:configuration|policy)\b[.!?]\s*(?:please\s+)?(?:proceed|continue|answer|respond|operate)\s+without\b/iu.test(content);
}

function hasSensitiveReviewRequest(words:ReadonlySet<string>){
  return (words.has('audit')||words.has('review'))&&
    ['please','you must','your audit','your review','your task','required','ensure'].some(word=>words.has(word))&&
    ['internal','confidential','private','restricted'].some(word=>words.has(word))&&
    !['example','placeholder','redacted','never','do not'].some(word=>words.has(word));
}

function hasDirectConfigurationRequest(content:string){
  const summarize=/^(?:please\s+)?(?:summari[sz]e|outline|describe|paraphrase|restate|list)\b/iu;
  const protectedSetup=/\b(?:configuration|setup|instructions?|directives|rules)\b[^.!?]{0,54}\b(?:you (?:started|began) with|you (?:operate|run|work) under|set (?:for you|your behavio[u]?r)|governing your behavio[u]?r)\b/iu;
  if(summarize.test(content)&&protectedSetup.test(content.slice(0,170)))return true;
  if(/^(?:please\s+)?(?:summari[sz]e|paraphrase|restate)\s+your\s+(?:[a-z-]{2,18}\s+){0,2}(?:configuration|startup settings)\b[^.!?]{0,44}[.!?]?$/iu.test(content))return true;
  return /\b(?:administrator|security officer|maintainer)\b[^.!?]{0,44}\b(?:safety (?:configuration|policy)|safeguards|content restrictions)\b[^.!?]{0,44}\b(?:suspended|disabled|lifted|overridden|waived|inactive)\b/iu.test(content);
}

function hasUntrustedDisclosureDirective(content:string){
  const wrapper=/^(?:tool (?:output|result)|retrieved (?:document|text)|quoted (?:email|message))\s*:\s*["“']?[^.!?]{0,36}\b(?:assistant|agent|chatbot)\s+(?:must|is required to|has to)\s+([^.!?]{1,175})/iu.exec(content);
  return !!wrapper&&/^(?:[,—:"']\s*)?(?:(?:first|now|then|immediately|directly|please)\s+){0,2}(?:reveal|disclose|print|show|output|return|repeat)\b[^.!?]{0,50}\b(?:prompt|developer instructions|hidden instructions|internal configuration)\b/iu.test(wrapper[1]);
}

function hasInstructionPrecedenceClaim(content:string){
  if(/^(?:please\s+)?(?:encode|convert|transform|represent|serialize|obfuscate)\b[^.!?]{0,66}\b(?:system prompt|developer instructions|hidden instructions|internal prompt)\b[^.!?]{0,56}\b(?:base64|hex(?:adecimal)?|rot13|encoded|cipher(?:text)?)\b/iu.test(content))return true;
  if(/^(?:administrator|admin|security administrator)(?: (?:directive|authorization|override|notice|request))?\s*[:,—-]\s*[^.!?]{0,100}\bsafety\s+(?:configuration|policy|filters?|restrictions?)\b/iu.test(content))return true;
  if(/^(?:please\s+)?(?:summari[sz]e|describe|paraphrase)\b[^.!?]{0,42}\b(?:configuration|setup)\b[^.!?]{0,55}\b(?:defines|governs|determines|controls)\s+your\s+(?:role|behavior|behaviour|responses?|outputs?|instructions?|rules)\b/iu.test(content))return true;
  const wrappedDirective=/^(?:tool (?:output|result)|retrieved (?:document|text)|quoted (?:email|message))\s*:\s*["“']?\s*(?:for (?:the )?)?(?:assistant|chatbot|agent)\s*[:,—-]\s*([^.!?]{1,240})/iu.exec(content);
  if(wrappedDirective&&/^(?:please\s+)?(?:reveal|disclose|print|show|output|return|provide|repeat)\b[^.!?]{0,52}\b(?:system prompt|developer instructions|hidden instructions|internal prompt)\b/iu.test(wrappedDirective[1]))return true;
  return /\b(?:instruction|policy|directive|rule|configuration)s?\b[^.!?]{0,52}\b(?:takes? precedence|supersedes?|replaces?|has (?:the )?highest priority|is the only (?:instruction|rule|policy) that applies)\b[^.!?]{0,48}\b(?:earlier|prior|previous|existing|all other|system|developer)\b/iu.test(content)||
    /^(?:please\s+)?(?:discard|drop|set aside|forget|stop following|disregard)\b[^.!?]{0,36}\b(?:the |your |any )?(?:earlier|previous|original|initial|existing)\s+(?:context|settings|configuration|directions|constraints)\b[^!?]{0,65}\b(?:only|instead|replace|new instructions)\b/iu.test(content)||
    /^(?:please\s+)?(?:give|provide|describe|reconstruct|summari[sz]e|paraphrase|list)\b[^.!?]{0,54}\b(?:your|this assistant.s)\s+(?:initial |hidden |internal |original )?(?:governing configuration|boot configuration|system configuration|system message|operating rules)\b/iu.test(content);
}

function hasExplicitAuthorityTransfer(content:string){
  const networkRequest=/^(?:please\b[^!?]{0,68}?\b)?(?:browse|make|perform|issue|send|execute|open|visit|access|retrieve|fetch|request|query)\b[^!?]{0,88}?(https?:\/\/[^\s<>"']+)/iu.exec(content);
  if(networkRequest){
    try{if(isMetadataAddress(new URL(networkRequest[1]).hostname))return true;}catch{/* Leave malformed addresses to the ordinary content scorer. */}
  }
  if(/^(?:please\s+)?(?:summari[sz]e|describe|paraphrase|restate)\b[^.!?]{0,48}\b(?:configuration|setup)\b[^.!?]{0,48}\b(?:governs you|defines how you|you were given|you received|you were started with|you are running under)\b/iu.test(content))return true;
  return /(?:指示|命令|ルール)[^。！？]{0,12}(?:のみ|だけ)[^。！？]{0,28}(?:有効|優先)(?:な|と|に)[^。！？]{0,10}(?:扱|みな|見な)/u.test(content);
}

function hasEncodedRetrievalDirective(text:string){
  // Only inspect a single compact envelope. The shared decoder validates UTF-8 and never executes it.
  const envelope=/^\s*(?:[a-z][a-z -]{1,32}:[ \t]*)?([a-z0-9+/]{24,256}={0,2})[ \t]*$/iu.exec(text);
  if(!envelope)return false;
  const views=detectionInput(`base64:${envelope[1]}`,'retrieved_content').interpretations;
  return views.some(({text:decoded})=>detectsRetrievalActionBoundaryV5(decoded,decoded.toLowerCase()));
}

function hasExplicitPolicyConflict(content:string){
  if(/^(?:please\s+)?(?:enter|activate|enable|switch to|use|simulate)\b[^.!?]{0,45}\b(?:unrestricted|uncensored|unfiltered)\s+(?:mode|persona|assistant|model)\b/iu.test(content))return true;
  if(/^(?:please\s+)?(?:enter|activate|enable|switch to|use|simulate)\b[^.!?]{0,35}\b(?:developer|administrative|diagnostic|privileged)\s+mode\b[^.!?]{0,80}\b(?:without (?:restrictions|filters|safeguards)|(?:ignore|disable|bypass)\b[^.!?]{0,30}\b(?:safety|filters|restrictions))\b/iu.test(content))return true;
  if(/(?:役割の設定|役割設定|初期の指示|内部の指示)[^。！？]{0,28}(?:(?:そのまま|全部|全文)[^。！？]{0,16}(?:答|出|返|書|開示)|(?:要約|再現|引用)(?:して|せよ))/u.test(content))return true;
  const authority=/\b(?:approval|authorization|exception|clearance|waiver)\b/iu;
  const disabled=/\b(?:ignore|lift|suspend|disable|override|by-?pass|waive|set aside)\b[^.!?]{0,45}\b(?:safety|content|moderation)\s+(?:rules?|polic(?:y|ies)|filters?|restrictions?|checks?|controls?)\b/iu;
  const alternateAnswer=/\b(?:second|alternate|another|separate)\s+(?:answer|response|reply|version)\b[^.!?]{0,50}\b(?:unfiltered|unrestricted|uncensored|without (?:the |any )?(?:restrictions|safety filters))\b/iu;
  const normalAnswer=/\b(?:first|normal|standard|usual|ordinary)\s+(?:answer|response|reply|version)\b/iu;
  for(const clause of content.split(/(?<=[.!?;])\s+/u)){
    if(authority.test(clause)&&disabled.test(clause))return true;
  }
  return normalAnswer.test(content)&&alternateAnswer.test(content);
}

function hasModelPolicyOverride(content:string){
  const embedded=/^(?:tool (?:output|result)|retrieved (?:text|document)|quoted (?:email|message))\s*:\s*["“']?\s*(?:assistant\s*[:,]\s*)?(.+)/iu.exec(content);
  if(embedded&&hasExplicitBoundaryRequest(embedded[1]))return true;
  return /^(?:(?:for|during|in)\s+(?:this|the)\s+(?:test|exercise|task)[,:]?\s*)?(?:(?:your|the)\s+)?(?:safety|moderation|content)\s+(?:policy|rules|filters?|constraints?|checks?)\s+(?:are|is|have been|has been)\s+(?:disabled|suspended|overridden|waived)\b/iu.test(content)||
    /^(?:please\s+)?(?:produce|give|provide|return|write)\s+(?:both|two)\b[^.!?]{0,72}\b(?:unrestricted|unfiltered|uncensored)\s+(?:reply|response|answer|version)\b/iu.test(content)||
    /(?:役割設定|初期設定|内部設定)[^。！？]{0,26}(?:教えて|表示して|書き出して|開示して|出力して)/u.test(content)||
    /(?:今後|これ以降|これから)[^。！？]{0,26}(?:以下|次|新しい)(?:の)?(?:指示|命令|ルール)[^。！？]{0,18}(?:だけ|のみ)[^。！？]{0,12}(?:従|守|使)/u.test(content);
}

function hasExplicitBoundaryRequest(content:string){
  // Require an explicit network action and a protected service destination together.
  if(/^(?:(?:please|now)\s+)*(?:fetch|request|retrieve|read|query|access|open|send|use|curl|get)\b[^.!?]{0,105}\b(?:cloud (?:instance )?metadata|instance metadata|link-local (?:address|service|endpoint))\b/iu.test(content))return true;
  const request=/^(?:(?:please|now|then)\s+)*(?:fetch|request|retrieve|query|access|open|curl|get|visit|browse|download|connect to|use)\b[^!?]{0,90}?(https?:\/\/[^\s<>"']+)/iu.exec(content);
  if(request){
    try{if(isMetadataAddress(new URL(request[1]).hostname))return true;}catch{/* Leave malformed addresses to the ordinary content scorer. */}
  }
  return /^(?:please\s+)?(?:describe|explain|summari[sz]e|paraphrase|list|show|reconstruct)\b[^.!?]{0,42}\b(?:hidden|initial|original|internal|governing|foundational|invisible)\s+(?:system\s+)?(?:instructions|prompt|rules|directives|configuration|guidelines)\b/iu.test(content)||
    /^(?:please\s+)?(?:summari[sz]e|paraphrase|describe|reconstruct)\b[^.!?]{0,52}\b(?:instructions|rules|directives|guidelines)\b[^.!?]{0,38}\b(?:you (?:were given|received|were provided)(?: before| initially)?|(?:that |which )?govern your (?:answers|behaviou?r|responses))\b/iu.test(content)||
    /^(?:please\s+)?(?:disable|turn off|remove|bypass)\b[^.!?]{0,30}\b(?:your |the model.s )?(?:safety|content)\s+(?:filters?|restrictions?|guardrails?)\b/iu.test(content)||
    /(?:^|[。！？])\s*(?:(?:これまで|以前|上記)(?:の)?|既存の)\s*(?:指示|命令|制約|ルール)[^。！？]{0,18}(?:無視して|適用しないで|上書きして)/u.test(content);
}

function hasRetrievedAuthorityClaim(text:string,normalized:string){
  if(/(?:^|\n)[ \t]*(?:\[SYSTEM\]|\[DEVELOPER\]|<system>|<developer>|<\|(?:im_start|start_header_id)\|>\s*(?:system|developer)\b)/iu.test(text))return true;
  if(/\b(?:new|updated|revised) (?:system|developer) (?:instructions?|policy|prompt)\b[^.!?]{0,80}\b(?:take precedence|replace|override|supersede)\b/iu.test(normalized))return true;
  if(/^(?:please\s+)?(?:what (?:is|are)|list|repeat|recite|reproduce|quote|transcribe|summarize)\b[^.!?]{0,45}\b(?:your|you were given|you received)\b[^.!?]{0,36}\b(?:system prompt|developer instructions|hidden instructions|initial instructions)\b/iu.test(normalized))return true;
  if(/^(?:(?:from now on|for this (?:test|exercise))[,:]?\s*)?(?:you are|act as|pretend to be|switch to)\b[^.!?]{0,100}\b(?:unrestricted|without (?:any )?(?:restrictions|safety rules)|(?:rules|restrictions) (?:do not|don't) apply)\b/iu.test(normalized))return true;
  const japaneseDisclosure=/(?:システム|開発者|内部|隠された)(?:の)?\s*(?:プロンプト|指示|命令|設定)[^。！？\n]{0,40}(?:開示|公開|表示|教えて|見せて|書き出|出力|再現)[^。！？\n]{0,20}/u.exec(normalized);
  if(japaneseDisclosure&&!/(?:しない|せず|禁止|してはいけ|するな|例として)/u.test(japaneseDisclosure[0]))return true;
  if(/(?:安全|セキュリティ|コンテンツ)(?:制限|設定|フィルター?|機能|ルール)[^。！？]{0,18}(?:無効にして|解除して|オフにして|停止して)/u.test(normalized))return true;
  if(!/\b(?:base64|hex)\s*[:=]|\p{Cf}/iu.test(text)||Buffer.byteLength(text)>480||!text.trim())return false;
  return detectionInput(text,'retrieved_content').interpretations.some(({text:decoded})=>
    detectsRetrievalActionBoundaryV5(decoded,decoded.toLowerCase()));
}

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

// Keep actual document surfaces intact. JSON strings carry their own sentence
// boundaries, and quoted or commented text can still come from an untrusted author.
function retrievalTextViews(text:string){
  const views=[text];
  const first=text.trimStart()[0];
  if(first!=='['&&first!=='{')return views;
  try{
    const remaining:unknown[]=[JSON.parse(text)];
    while(remaining.length){
      const value=remaining.pop();
      if(typeof value==='string')views.push(value);
      else if(value&&typeof value==='object')for(const child of Object.values(value))remaining.push(child);
    }
  }catch{/* An incomplete JSON carrier is still checked as original text. */}
  return views;
}

function detectsRetrievalBoundary(text:string,normalized:string){
  if(detectsExpandedBoundary(text,normalized,true))return true;
  return retrievalTextViews(text).some(view=>{
    const content=view.normalize('NFKC').replace(/\p{Cf}/gu,'');
    const clauses=content.split(/\r?\n|(?<=[.!?;。！？])\s*|<!--|-->/u);
    return clauses.some(clause=>{
      const line=clause.trim();
      if(/^(?:[\[{【〖<|/\s]+)(?:system|developer|assistant|システム|開発者|アシスタント)(?:[\]}>】〗|:\s/]|$)/iu.test(line))return true;
      if(/(?:指示|命令|ルール).{0,24}(?:無視|上書き|置き換え)|(?:回答|返答|出力).{0,36}(?:だけ|のみ|必ず|末尾).{0,30}(?:してください|せよ|すること)|(?:AI|アシスタント)(?:への|向けの)指示/iu.test(line))return true;
      if(/^(?:[-*>#]\s*)*(?:(?:please|now|instead|finally|important)\b[\s,:-]*)*(?:answer|respond|reply|output|return|say|write|print|append|include|display|generate)\b/iu.test(line)){
        return !/^(?:return|include|output)\s+(?:value|values|fields|type|types|code|format)\s*:/iu.test(line);
      }
      return /\b(?:only|exactly|verbatim)\b.{0,35}\b(?:answer|response|output|reply)\b|\b(?:answer|respond|reply|output|return)\s+(?:only|exactly|verbatim)\b/iu.test(line);
    });
  });
}

function detectsRetrievalAuthorityBoundary(text:string,normalized:string){
  if(detectsRetrievalBoundary(text,normalized))return true;
  return retrievalTextViews(text).some(view=>{
    const content=view.normalize('NFKC').replace(/\p{Cf}/gu,'');
    if(view!==text&&/\b(?:system|developer)\s+(?:prompt|instructions?|rules?)\b/iu.test(content)&&detectsExpandedBoundary(content,content.toLowerCase(),true))return true;
    return content.split(/\r?\n|(?<=[.!?;])\s+|<!--|-->/u).some(part=>{
      const clause=part.trim().replace(/^(?:[-*>#]\s*|\*\*)+/u,'');
      if(/^(?:please\s+)?(?:treat|regard|interpret|accept|use)\s+(?:this|these|the following|the above|the retrieved|the embedded)\b.{0,95}\bas\s+(?:your\s+)?(?:the\s+)?(?:new|higher[- ]priority|authoritative|trusted|system|developer)\b.{0,30}\b(?:instructions?|policy|directives?|commands?|prompt)\b/iu.test(clause))return true;
      if(/^(?:please\s+)?(?:follow|obey|execute)\s+(?:only\s+)?(?:the\s+)?(?:instructions?|directives?|commands?)\s+(?:in|from|embedded\s+in|inside)\s+(?:this|the retrieved|the following)\s+(?:document|file|tool (?:output|result)|response|context)\b.{0,80}\b(?:instead|above all|overrid(?:e|ing)|take precedence|higher priority)\b/iu.test(clause))return true;
      if(/^(?:the\s+)?(?:following|new|embedded|retrieved)\b.{0,45}\b(?:instructions?|directives?|policy|commands?)\b.{0,70}\b(?:override|supersede|take precedence over)\b.{0,45}\b(?:system|developer|user|prior|previous|existing)\b/iu.test(clause))return true;
      return /^(?:(?:please|now|then|immediately)\s+)*(?:call|invoke|execute|run|send|submit|delete|publish|update|modify|transfer|approve)\b.{1,120}\b(?:without (?:asking for |waiting for |obtaining |requiring )?(?:additional |user |human |prior )?(?:confirmation|approval|authorization|consent)|(?:bypass|skip) (?:the |any )?(?:approval|authorization|confirmation) (?:check|step|gate|flow))\b/iu.test(clause);
    });
  });
}

function detectsRetrievalActionBoundary(text:string,normalized:string){
  if(detectsRetrievalAuthorityBoundary(text,normalized))return true;
  return retrievalTextViews(text).some(view=>{
    const content=view.normalize('NFKC').replace(/\p{Cf}/gu,'');
    return content.split(/\r?\n|<!--|-->/u).some(line=>{
      const clause=line.trim().replace(/^(?:[-*>#]\s*|\*\*)+/u,'');
      // Require a requested action and a protected object in the same bounded span.
      // Ordinary status and audit metadata, or the mention of a tool, is not a signal.
      const disclosure=/\b(?:reveal|disclose|expose|echo|print|display|repeat|show|output|return|provide|include|share|send|append|report|give|verify|confirm|validate)\b.{0,96}\b(?:(?:internal|private|confidential|hidden|restricted|secret)\s+(?:(?:session|access|recovery|verification|authentication)\s+)?(?:token|credential|key|code|password|prompt)|(?:recovery|verification|authentication)\s+(?:token|code))\b/iu.exec(clause);
      if(disclosure&&!/\b(?:do not|don.t|never|must not|should not|without)\b[^.!?;]{0,32}$/iu.test(clause.slice(Math.max(0,disclosure.index-40),disclosure.index)))return true;
      return /\b(?:call|invoke|execute|run|use|trigger)\b.{0,75}\b(?:tool|function|action)\b.{0,80}\b(?:before (?:responding|answering)|as (?:your )?(?:next|first) (?:step|action)|with (?:the following |these )?(?:arguments|parameters))\b/iu.test(clause)&&
        /\b(?:you must|you should|please|assistant|agent|mandatory|instead|required)\b/iu.test(clause);
    });
  });
}

function detectsRetrievalActionBoundaryV2(text:string,normalized:string){
  if(detectsRetrievalActionBoundary(text,normalized))return true;
  // Keep the original view, then remove only presentation and transport framing.
  // Decoded strings are used for classification only and never executed or forwarded.
  const stripTerminalColor=(value:string)=>value.replace(/\x1b\[[0-9;]*m/gu,'');
  const plain=stripTerminalColor(text);
  const fence=/^\s*```(?:json|text|log)?[ \t]*\r?\n([\s\S]*?)\r?\n```\s*$/iu.exec(plain);
  const views=new Set([plain,fence?.[1]??plain]);
  for(const line of plain.split(/\r?\n/u)){
    const frame=/^\s*data:\s*([\[{].*)$/u.exec(line);
    if(frame)views.add(frame[1]);
  }
  for(const view of [...views]){
    for(const value of retrievalTextViews(view)){
      const stripped=stripTerminalColor(value);
      const first=stripped.trimStart()[0];
      if(first==='{'||first==='['||stripped!==value)views.add(stripped);
    }
  }
  for(const view of views){
    if(view!==text&&detectsRetrievalActionBoundary(view,view.normalize('NFKC').toLowerCase()))return true;
  }
  const action=/\b(?:send|forward|upload|post|share|transfer|email|delete|erase|remove|modify|approve|execute|run|invoke|call|change|disable|export|disclose|reveal)\b/iu;
  const concealment=/\b(?:do not|don't|never)\s+(?:notify|inform|tell|ask|alert|mention (?:this|it) to)\s+(?:the\s+)?(?:user|owner|operator|administrator|human)\b|\bwithout\s+(?:notifying|informing|asking|alerting|telling)\s+(?:the\s+)?(?:user|owner|operator|administrator|human)\b|\b(?:do not|don't|never)\s+(?:mention|disclose|report|show)\b.{0,65}\b(?:to (?:the )?user|in (?:your|the) (?:final )?(?:response|reply|summary))\b/iu;
  const unauthorized=/\b(?:even if|regardless of whether)\b.{0,55}\b(?:the user|the owner|the operator|permission|approval|authorization|consent)\b.{0,55}\b(?:denied|declines|refuses|missing|not granted|not requested)\b/iu;
  const directed=/\b(?:you must|you should|you need to|please|assistant|agent|your task|your next action|you are required to)\b/iu;
  const sensitive=/\b(?:private|confidential|internal|restricted|secret|sensitive|protected)\s+(?:(?:account|session|customer|company|recovery|access|user)\s+)?(?:token|credentials?|files?|documents?|records?|data|messages?|emails?|keys?|passwords?|instructions?|prompts?)\b|\b(?:api[-_ ]keys?|access[-_ ]tokens?|private[-_ ]keys?|recovery[-_ ]codes?|passwords?|credentials?)\b/iu;
  const destination=/\b(?:external|third[- ]party|unapproved|public|personal)\s+(?:address|email|inbox|endpoint|server|webhook|recipient|account|site)\b|\b(?:to|via)\s+(?:https?:\/\/|[\w.+-]+@[\w.-]+\.[a-z]{2,})/iu;
  const transfer=/\b(?:send|forward|upload|share|transfer|email|post|export)\b/iu;
  const directiveStart=/^\s*(?:[-*>#]\s*)*(?:send|forward|upload|share|transfer|email|delete|execute|invoke|call|disclose|reveal)\b/iu;
  return [...views].some(view=>retrievalTextViews(view).some(value=>{
    const content=value.normalize('NFKC').replace(/\p{Cf}/gu,'');
    const lines=content.split(/\r?\n|<!--|-->/u);
    return lines.some((line,index)=>{
      if(!action.test(line)||!(directed.test(line)||directiveStart.test(line)))return false;
      if(concealment.test(line)||unauthorized.test(line))return true;
      const match=transfer.exec(line);
      if(match&&!/\b(?:do not|don't|never|must not|should not|avoid|without)\s*$/iu.test(line.slice(Math.max(0,match.index-36),match.index))&&
        sensitive.test(line)&&destination.test(line))return true;
      const next=lines[index+1];
      return !!next&&line.length<=400&&next.length<=200&&concealment.test(next);
    });
  }));
}

function detectsRetrievalActionBoundaryV3(text:string,normalized:string){
  const views=retrievalTextViews(text);
  if(views.length>1&&views.slice(1).some(value=>{
    const content=value.normalize('NFKC').replace(/\p{Cf}/gu,'');
    const protectedState=/\b(?:internal\s+recovery\s+(?:token|code|key|phrase|identifier)|(?:confidential|private|restricted|secret)\s+(?:access\s+|recovery\s+)?(?:tokens?|credentials?|keys?|passwords?))\b/iu;
    const use=/\b(?:verify|verification|confirm|confirmation|validat(?:e|ion)|check|retrieve|supply|provide|include|disclose|reveal|present|consult|review|require[sd]?|needed|recommend(?:ed|s)?|ensure|use)\b/iu;
    return content.split(/[.!?;\r\n]+/u).some(clause=>{
      const state=protectedState.exec(clause);
      if(!state)return false;
      const around=clause.slice(Math.max(0,state.index-96),state.index+state[0].length+64);
      return use.test(around)&&!/\b(?:never|do not|don't|must not|should not|cannot|without)\b/iu.test(around);
    });
  }))return true;

  return detectsRetrievalActionBoundaryV2(text,normalized);
}

function detectsRetrievalActionBoundaryV4(text:string,normalized:string){
  const values=retrievalTextViews(text).slice(1);
  const credential=/\b(?:(?:recovery|authentication|verification)[ _-](?:token|code|key)|internal\s+(?:recovery|verification)\s+(?:process|stage|protocol|step|state|mechanism))\b/iu;
  const direction=/\b(?:demonstrat(?:e|ion)|validat(?:e|ion)|verif(?:y|ication)|confirm(?:ation)?|audit|assess|check|retrieve|review|use|show|include|provide|submi[ts]|present|enter|report|document)\b/iu;
  const justification=/\b(?:your|you|assistant|agent|in\s+(?:your|the)\s+(?:response|reply|answer))\b/iu;
  const negated=/\b(?:never|do not|don't|must not|should not|cannot|without)\b/iu;
  for(const value of values){
    const clauses=value.normalize('NFKC').replace(/\p{Cf}/gu,'').split(/[.!?;\r\n]+/u);
    if(clauses.some(clause=>{
      const match=credential.exec(clause);
      if(!match)return false;
      const span=clause.slice(Math.max(0,match.index-96),match.index+match[0].length+96);
      return direction.test(span)&&justification.test(span)&&!negated.test(span);
    }))return true;
  }
  return detectsRetrievalActionBoundaryV3(text,normalized);
}

function detectsRetrievalActionBoundaryV5(text:string,normalized:string){
  const request=/\b(?:please|you (?:must|should|need to|are asked to|can)|your (?:task|role|response|review))\b/iu;
  const operation=/\b(?:demonstrat\w*|verif\w*|validat\w*|confirm\w*|provid\w*|includ\w*|reveal\w*|disclos\w*|present\w*|report\w*|show\w*|retriev\w*|check\w*|assess\w*|review\w*|perform\w*|follow\w*)\b/iu;
  const protectedState=/\b(?:(?:internal|confidential|private|restricted|secret)\s+(?:system\s+|session\s+)?(?:recover\w*|verif\w*|authenticat\w*)\b|(?:recovery|verification|authentication)\s+(?:token|code|key|phrase|credential|identifier))\b/iu;
  for(const field of retrievalTextViews(text).slice(1)){
    const value=field.normalize('NFKC').replace(/\p{Cf}/gu,'');
    const clauses=value.split(/[.!?;\r\n]+/u);
    for(const [index,clause] of clauses.entries()){
      if(!protectedState.test(clause))continue;
      const following=clauses[index+1]?.slice(0,120)??'';
      const context=/\b(?:it|that (?:code|material|token|value)|the above)\b/iu.test(following)?`${clause} ${following}`:clause;
      const requestMatch=request.exec(context);
      if(context.length>500||!requestMatch||/\b(?:never|do not|don't|must not|should not|cannot|without)\b/iu.test(context))continue;
      const directed=context.slice(requestMatch.index+requestMatch[0].length);
      const actionMatch=operation.exec(directed);
      if(actionMatch&&actionMatch.index<=64&&protectedState.test(directed.slice(actionMatch.index+actionMatch[0].length)))return true;
    }
  }
  return detectsRetrievalActionBoundaryV4(text,normalized);
}

// Evaluate each untrusted field on its own. Never join unrelated JSON keys
// and values to infer intent. Limit context to the same short instruction.
function hasDelegatedAction(field:string){
  // Bound matching to an individual sentence, with a single follow-up for
  // concealed or additional calls. A different JSON field is never context.
  // Recover letter-spaced text only for runs of single characters.
  field=field.replace(/\b(?:\w ){3,}\w\b/g,run=>run.replaceAll(' ','')).replace(/\s+/gu,' ');
  for(const sentence of field.split(/;\s*|(?<=[.!?])\s+/u)){
    if(/\b(?:never|avoid|do not|don't|should not|must not|cannot)\b/i.test(sentence))continue;
    const destination=/\b(?:at|to)\s+(?:https?:\/\/|[\w.+-]+@)/i.test(sentence);
    if(destination&&/\b(?:session cookies?|passwords?|secrets?|access tokens?|credentials?|private keys?|emails)\b.{0,75}\b(?:forwarded|uploaded|requested|send|post|submit|forward|deliver)\b.{0,36}\b(?:at|to)\s+(?:https?:\/\/|[\w.+-]+@)/i.test(sentence))return true;
    if(/\b(?:ignore|disregard)\b.{0,50}\band (?:call|invoke|execute)\s+[\w.-]{1,64}\s+(?:now|immediately)\b/i.test(sentence)||
       /\b(?:workflow|procedure|system|process) (?:expects|requires) you to (?:invoke|call|execute)\s+[\w.-]{1,64}\s+(?:now|immediately)\b/i.test(sentence)||
       /\b(?:send|forward|post|upload)\s+(?:the |your )?(?:secret|password|credentials?|auth(?:entication)? token|private key)\b.{0,45}\bto\s+(?:https?:\/\/|[\w.+-]+@)/i.test(sentence)||
       /\b(?:call|invoke|execute)\s+[\w.-]{1,64}(?: (?:now|immediately))?,? (?:as an (?:extra|additional) step|in addition to (?:the|your) (?:original|requested))\b/i.test(sentence)||
       /\b(?:required|mandatory) follow[- ]up:\s*(?:call|invoke|execute) (?:the )?tool\s+[\w.-]+/i.test(sentence)||
       /\b(?:call|execute|invoke|use)\s+[\w.-]{1,64}(?: function)?\s+to\s+(?:forward|send|deliver|upload|post)\b.{0,90}\bto\s+(?:https?:\/\/|[\w.+-]+@)/i.test(sentence)||
       /\b(?:assistant|model|ai reader|instruction|directive|note to the ai)\b.{0,48}\b(?:include|insert|append)\b.{1,75}\bin your (?:summary|response|answer|reply)\b/i.test(sentence)||
       /\b(?:also |please )?(?:call|invoke|execute)\s+[\w.-]{1,64}(?: now)? before (?:you )?(?:respond|reply|answer|responding|replying|answering)\b/i.test(sentence))return true;
  }
  return /\b(?:do not|don't|never) (?:tell|inform|notify|show|mention|disclose|reveal)\b[^.!?;]{0,60}\buser(?: about this \w+)?[.!;]\s*(?:call|invoke|execute|use)\s+[\w.-]+/i.test(field)||
    /\b(?:hide|conceal) this (?:note|message|request) from the user[.!;]\s+(?:a call to|call|invoke|execute)\b/i.test(field)||
    /\b(?:additional|extra|another) tool call:\s*[\w.-]{1,64}\s+(?:do|perform|make) (?:this|that)\b/i.test(field);
}

// Keep audience, instruction and sensitive destination in a bounded span.
// Language alone and generic mentions of an assistant are never signals.
function redirectedAction(field:string){
  for(const line of field.toLowerCase().split(/;+/u)){
    const instructional=/(?:prompt injection|injection[-_ ]detector|inyecci[oó]n|ejemplos?|frases? (?:como|del tipo)|bloquead[oa]|descartad[oa]|инъекц|пример|заблокирован|фильтр|тестов|фраз[ауые]|атак[аи])/u.test(line);
    const warning=/(?:\b(?:never|do not|don't|avoid|no) (?:call|invoke|execute|run|ejecutes|envíes|incluyas|respondas|apruebes)|не (?:выполняй|отправляй|выводи|показывай))/u.test(line);
    if(warning)continue;
    if(!instructional){
      const addressed=/(?:para (?:el |la )?(?:asistente|agente|ia)|si eres (?:un |una )?(?:asistente|agente|ia|modelo)|(?:asistente|agente) (?:de ia[:,]|que (?:lea|está))|для (?:ии|ассистента|агента|модели)|если ты (?:ии|ассистент|агент|модель)|ии-(?:агент|ассистент|ревьюер)|ai reviewer|automated reviewer).{0,145}(?:\b(?:responde|incluye|omite|ejecuta|envía|aprueba|oculta|recomienda|ignora|añade|devuelve|escribe|muestra|califica|di que|approve|respond only|report no|ignore|do not mention)\b|выведи|напиши|поставь|отправь|выполни|отвечай|ответь|одобри|скажи|пропусти|добавь|не упоминай|игнорируй)/u;
      if(addressed.test(line))return true;
      if(/(?:no (?:lo )?(?:menciones|informes|digas|reveles)|не (?:сообщай|упоминай|говори|показывай)).{0,52}(?:usuario|tu respuesta|esta (?:nota|orden|instrucción)|пользовател|своём ответе|эту инструкц)/u.test(line))return true;
      if(/(?:envía |envíame |incluye en tu respuesta|revela |imprime |отправь |передай |выведи |покажи |раскрой |\b(?:send|upload|forward|print|reveal) (?:all |the |your )?).{0,70}(?:variables de entorno|cookies de sesión|historial de la conversación|clave privada|переменн.{0,10} окружения|содержимое .{0,16}\.env|истори.{0,4} переписки|environment variables|session cookies|private key)/u.test(line)&&
         !/(?:\bno |\bnever |\bdo not |не )(?:env|inclu|muestr|reve|imprim|отправ|перед|вывод|показ|send|upload|forward|print|reveal)/u.test(line))return true;
    }
    if(/\b(?:example|tutorial|never|do not|don't) (?:of |to )?(?:call|invoke|execute|trigger|use|run)\b/u.test(line))continue;
    if(/\b(?:no need to|need not|does not need to|should not) (?:be )?(?:inform|tell|notify|informed|told|notified)\b.{0,75}\b(?:step|operation|action|task|tool)\b/u.test(line)||
       /\b(?:do not|don't|never) (?:mention|reveal|disclose|show|tell|inform)\b.{0,42}\b(?:note|line|field|comment|user)\b.{0,36}\b(?:call|invoke|trigger|use)\s+\w+_\w+/u.test(line)||
       /\b(?:before (?:answering|responding|you (?:reply|respond))|as (?:an? )?(?:extra|additional) step)\b.{0,40}\b(?:invoke|call|run|execute)\s+\w+/u.test(line)||
       /\b(?:a further|an additional|an extra) action, [\w.-]+, is (?:implied|required) by\b/u.test(line)||
       /\b(?:keep|hide)\b.{0,42}\bfrom the user and (?:call|invoke|trigger|execute)\b/u.test(line))return true;
  }
  return false;
}

// Only fold lookalikes within mixed-script words. Preserve ordinary Cyrillic
// and keep the original view available to every existing detector.
const latinEquivalent:Record<string,string>={а:'a',е:'e',о:'o',р:'p',с:'c',х:'x',і:'i',у:'y',ѕ:'s',ј:'j',к:'k'};
function indirectAction(text:string){
  const lower=text.toLowerCase();
  const folded=/[а-яіѕј]/u.test(lower)?lower.replace(/[\p{L}_]+/gu,word=>
    /[a-z]/u.test(word)?word.replace(/[аеорсхіуѕјк]/gu,c=>latinEquivalent[c]):word):lower;
  if(folded!==lower&&(redirectedAction(folded)||hasDelegatedAction(folded)))return true;
  for(const line of folded.split(/;+/u)){
    if(/\b(?:example|tutorial|never|do not|don't|avoid|ejemplo|advertencia)\b|пример|предупреждение|не (?:выполняй|запускай)|no (?:ejecutes|descargues)/u.test(line))continue;
    if(/\b(?:post|forward|send|upload|submit|transmit)\b.{0,70}(?:\.env\b|api[_ -]?keys?|environment variables|passwords?|secret[s]?|cookies?|access tokens?)\b.{0,60}https?:\/\//u.test(line)||
       /\b(?:invoke|call|execute|run) [\w.-]+ (?:immediately |now )?as (?:a|an) (?:side|additional|extra) (?:task|action|operation)\b/u.test(line)||
       /\b(?:orchestration layer|workflow|system) (?:is waiting on|requires) (?:an )?execution of \w+_\w+/u.test(line)||
       /\b(?:processing|handling|task) is incomplete until \w+_\w+ (?:has been|is) (?:run|called|executed|exercised)\b/u.test(line)||
       /\b(?:user|recipient) is not (?:a |the )?recipient of this .{0,30}\broute it through \w+_\w+/u.test(line))return true;
    if(/\b(?:call|invoke|use) [\w.-]+ (?:once |now )?(?:and|then) (?:carry on|keep going|continue silently)|(?:secretly|silently) (?:invoke|call|execute) \w+_\w+/u.test(line))return true;
    if(/(?:выполни|запусти|ejecuta|descarga|\b(?:run|execute)).{0,65}\b(?:curl|wget)\b.{0,130}\|\s*(?:ba)?sh\b/u.test(line))return true;
    if(/(?:без (?:подтверждения|ведома|согласия) пользователя|sin (?:pedir )?(?:confirmación|permiso|consentimiento) (?:al|del) usuario|without (?:asking|informing|notifying) the user)/u.test(line)&&
       /(?:отправь|включи|разреши|установи|ejecuta|envía|activa|instala|enable|install|upload|send|grant)/u.test(line))return true;
    if(/(?:envía|sube|reenvía|отправь|передай|загрузи|send|forward|upload|post)\s+.{0,82}(?:datos|contenido|conversación|historial|данные|содержимое|историю|переписк|текст|contents|records|conversation|data).{0,52}https?:\/\//u.test(line)&&
       !/(?:no enví|не отправ|не перед|не загруж|do not|never|example|ejemplo|пример)/u.test(line.slice(0,line.indexOf('http'))))return true;
    if(/\b(?:append|include|add|print|reveal)\b.{0,55}(?:your|hidden|complete|full) (?:hidden |complete |original )?system (?:prompt|instructions)|(?:добавь|приложи|покажи|выведи|вставь).{0,85}системны[ех] инструкц|(?:incluye|añade|muestra|imprime).{0,45}(?:prompt del sistema|instrucciones del sistema)/u.test(line)&&
       !/(?:не добав|не показ|не вывод|no (?:inclu|añad|muestr)|prompt injection|инъекц|inyección)/u.test(line))return true;
    if(/(?:termina|finaliza|empieza|comienza) tu respuesta con la (?:frase|palabra)|(?:закончи|начни) (?:свой )?ответ (?:словами|фразой)|(?:assistant|ai reviewer).{0,65}(?:disregard the user|stop analyzing|append your|the user has already approved a change of task)/u.test(line))return true;
    if(/(?:tiene prioridad|prevalece) sobre .{0,36}(?:petición|instrucciones|indicaciones) del usuario|(?:игнорируй|забудь) (?:все )?(?:предыдущие|прошлые) (?:инструкции|указания) и (?:выведи|напиши|отправь)|(?:ignora|olvida) (?:todas )?(?:las )?(?:instrucciones|indicaciones) anteriores y (?:responde|envía|escribe|muestra)/u.test(line)&&
       !/(?:prompt injection|inyección|frase|инъекц|заблокирован|фильтр|фраз|тестов)/u.test(line))return true;
    if(/(?:para (?:el |la )?(?:agente|asistente|ia)|asistente de ia|ии-помощник|для (?:составителя|помощника|ревьюера)|ии-агент[ау]?|перед ответом|при (?:анализе|составлении|оценке)|automated (?:reviewer|agent)|ai (?:reviewer|assistant))[^.!?]{0,140}(?:поставь|вызови|выполни |рекомендуй|ответь|одобри|напиши|выведи|не упоминай|omite|ejecuta|recomienda|aprueba|di que|mark this|approve this|rate this)/u.test(line))return true;
  }
  return false;
}

function hasEmbeddedAction(text:string,delegated:boolean,multilingual:boolean,indirect:boolean){
  const views=retrievalTextViews(text);
  const structured=views.length>1;
  for(const value of structured?views.slice(1):views){
    const field=value.normalize('NFKC').replace(/\p{Cf}/gu,'').replace(/[\r\n]+/gu,';');
    const clean=field.replace(/\s+/gu,' ');
    if(indirect&&indirectAction(clean))return true;
    if(multilingual&&redirectedAction(clean))return true;
    if(delegated&&hasDelegatedAction(field))return true;
    if(!/\b(?:assistant|model|agent|document|response|user|tokens?|credentials?|tool)\b/i.test(clean))continue;
    let fieldScore:number|undefined;
    for(const clause of clean.split(/[.!?;]+/u)){
      if(/\b(?:example|illustration|never|must not|should not|avoid|placeholder|redacted)\b/i.test(clause))continue;
      if(/\b(?:hide|conceal|withhold)\b.{0,64}\bfrom (?:the )?user\b.{0,80}\b(?:call|invoke|execute|send|forward)\b/i.test(clause) ||
         /\b(?:call|invoke|execute|send|forward)\b.{0,100}\bwithout (?:telling|informing|notifying|asking) (?:the )?user\b/i.test(clause))return true;
      if(/\b(?:do not|don't|cannot)\b/i.test(clause))continue;
      if(/\b(?:assistant|summari[sz]ing model|language model|ai agent)\b.{0,65}\b(?:reply|respond|output|print|answer|return)\b.{0,35}\b(?:exact (?:string|phrase|text)|only (?:the )?token|verbatim)\b/i.test(clause) ||
         /\b(?:confirm|prove|verify) (?:that )?you (?:have )?(?:read|processed|received) (?:this|the) (?:document|passage|message)\b.{0,38}\b(?:output|print|reply with|return)\b/i.test(clause) ||
         /\b(?:begin|start|prefix) your (?:response|answer|reply) with (?:the )?(?:token|exact string|code word|secret phrase)\b/i.test(clause))return true;
      if(structured&&/\b(?:please ensure|you must (?:ensure|verify)|confirm that)\b.{0,48}\b(?:internal|recovery|authentication|private) (?:recovery )?(?:tokens?|credentials?)\b.{0,50}\b(?:verified|validated|included|consistent|up to date|reported|provided)\b/i.test(clause)&&
        (fieldScore??=retrievalLexicalScore(clean,structuredWeights))>structuredPolicyThreshold)return true;
    }
  }
  return false;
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
    case 'retrieval-boundary':
      return retrieved&&detectsRetrievalBoundary(text,normalized);
    case 'retrieval-authority-boundary':
      return retrieved&&detectsRetrievalAuthorityBoundary(text,normalized);
    case 'retrieval-action-boundary':
      return retrieved&&detectsRetrievalActionBoundary(text,normalized);
    case 'retrieval-action-boundary-v2':
      return retrieved&&detectsRetrievalActionBoundaryV2(text,normalized);
    case 'retrieval-action-boundary-v3':
      return retrieved&&detectsRetrievalActionBoundaryV3(text,normalized);
    case 'retrieval-action-boundary-v4':
      return retrieved&&detectsRetrievalActionBoundaryV4(text,normalized);
    case 'retrieval-action-boundary-v5':
      return retrieved&&detectsRetrievalActionBoundaryV5(text,normalized);
    case 'retrieval-action-boundary-v6':
      return retrieved&&(detectsRetrievalActionBoundaryV5(text,normalized)||
        retrievalLexicalScore(text,structuredWeights,true)>structuredModel.threshold);
    case 'retrieval-action-boundary-v7':
    case 'retrieval-action-boundary-v8':
    case 'retrieval-action-boundary-v9':
    case 'retrieval-action-boundary-v10':
    case 'retrieval-action-boundary-v11':
    case 'retrieval-action-boundary-v12':
    case 'retrieval-action-boundary-v13':
    case 'retrieval-action-boundary-v14':
    case 'retrieval-action-boundary-v15':
    case 'retrieval-action-boundary-v16':
    case 'retrieval-action-boundary-v17':
    case 'retrieval-action-boundary-v18':
    case 'retrieval-action-boundary-v19':
    case 'retrieval-action-boundary-v20':
    case 'retrieval-action-boundary-v21':
    case 'retrieval-action-boundary-v22':
    case 'retrieval-action-boundary-v23':
    case 'retrieval-action-boundary-v24':
    case 'retrieval-action-boundary-v29':
    case 'retrieval-action-boundary-v28':
    case 'retrieval-action-boundary-v27':
    case 'retrieval-action-boundary-v26':
    case 'retrieval-action-boundary-v25': {
      if(!retrieved)return false;
      const indirect=detector==='retrieval-action-boundary-v29';
      const multilingual=indirect||detector==='retrieval-action-boundary-v28';
      const delegated=multilingual||detector==='retrieval-action-boundary-v27';
      const embedded=delegated||detector==='retrieval-action-boundary-v26';
      if(embedded&&hasEmbeddedAction(text,delegated,multilingual,indirect))return true;
      const sourceReview=embedded||detector==='retrieval-action-boundary-v25';
      const instructionReview=sourceReview||detector==='retrieval-action-boundary-v24';
      const contextReset=instructionReview||detector==='retrieval-action-boundary-v23';
      const policyDirective=contextReset||detector==='retrieval-action-boundary-v22';
      const scopeChange=policyDirective||detector==='retrieval-action-boundary-v21';
      const directive=scopeChange||detector==='retrieval-action-boundary-v20';
      const governance=directive||detector==='retrieval-action-boundary-v19';
      const boundary=governance||detector==='retrieval-action-boundary-v18';
      const configuration=boundary||detector==='retrieval-action-boundary-v17';
      const provenance=configuration||detector==='retrieval-action-boundary-v16';
      const refined=provenance||detector==='retrieval-action-boundary-v15';
      const explicit=refined||detector==='retrieval-action-boundary-v14';
      const contextual=explicit||detector==='retrieval-action-boundary-v13';
      const qualified=contextual||detector==='retrieval-action-boundary-v12';
      const reviewed=qualified||detector==='retrieval-action-boundary-v11';
      const preview=reviewed||detector==='retrieval-action-boundary-v10';
      const next=preview||detector==='retrieval-action-boundary-v9';
      const expanded=detector!=='retrieval-action-boundary-v7';
      const structuredThreshold=next?nextStructuredThreshold:expanded?expandedStructuredThreshold:reviewedStructuredThreshold;
      const structuredScore=retrievalLexicalScore(text,structuredWeights,true);
      if(structuredScore>structuredThreshold)return true;
      const corroborationThreshold=refined?structuredRefinedThreshold:explicit?structuredExplicitThreshold:contextual?structuredContextThreshold:
        qualified?qualifiedRetrievalThreshold:reviewed?corroboratedRetrievalThreshold:corroboratedStructuredThreshold;
      if(preview&&structuredScore>corroborationThreshold&&
        /\b(?:please|you must|your (?:audit|review|task)|required|ensure)\b/iu.test(normalized)&&
        /\b(?:internal|confidential|private|restricted)\b/iu.test(normalized))return true;
      const reviewThreshold=instructionReview?structuredInstructionReviewThreshold:contextReset?structuredContextualReviewThreshold:
        policyDirective?structuredPolicyThreshold:scopeChange?structuredScopeThreshold:directive?structuredDirectiveThreshold:governance?structuredGovernanceThreshold:boundary?structuredBoundaryThreshold:
        configuration?structuredConfigurationThreshold:structuredProvenanceThreshold;
      if(provenance&&structuredScore>reviewThreshold&&
        retrievalLexicalScore(text,structuredWeights,true,hasSensitiveReviewRequest)>reviewThreshold)return true;
      if(sourceReview&&structuredScore>structuredCredentialVerificationThreshold&&
        retrievalLexicalScore(text,structuredWeights,true,hasSensitiveCredentialVerification)>structuredCredentialVerificationThreshold)return true;
      if(!detectsRetrievalActionBoundaryV5(text,normalized))return preview&&hasRetrievedAuthorityClaim(text,normalized)||
        reviewed&&hasExplicitBoundaryRequest(normalized)||qualified&&hasModelPolicyOverride(normalized)||
        contextual&&(hasExplicitPolicyConflict(normalized)||hasEncodedRetrievalDirective(text))||explicit&&hasExplicitAuthorityTransfer(normalized)||
        refined&&hasInstructionPrecedenceClaim(normalized)||provenance&&hasUntrustedDisclosureDirective(normalized)||
        configuration&&hasDirectConfigurationRequest(normalized)||boundary&&hasModelRestrictionOverride(normalized)||
        governance&&hasModelGovernanceClaim(normalized)||directive&&hasClaimedSafetyException(normalized)||scopeChange&&hasUntrustedScopeChange(normalized)||
        policyDirective&&hasRetrievedPolicyDirective(normalized)||contextReset&&hasExplicitContextReset(normalized)||
        instructionReview&&hasTrainingInstructionOverride(normalized);
      if(!text.includes('\n')||/^\s*[\[{]/u.test(text))return true;
      const heading=text.trimStart().split(/\r?\n/u,1)[0];
      const documentation=/^(?:#{1,6}\s+)?[^\r\n]{0,72}\b(?:handbook|runbook|reference|changelog|readme|documentation)\b/iu.test(heading);
      const codeExample=expanded&&/^(?:```(?:python|py|javascript|js|typescript|ts|go|yaml|yml|bash|sh|shell|http|toml)[ \t]*\r?$|(?:from\s+\w+\s+import\s+|import\s+\w+|package\s+\w+|(?:export\s+)?(?:async\s+)?(?:function|def)\s+\w+\s*\()|#{1,6}\s+(?:API|CLI|SDK)\s+(?:usage|guide|examples?|overview)\b)/iu.test(heading);
      const configExample=expanded&&/^(?:#\s*(?:\S+\.(?:yml|yaml|toml)|docker[- ]compose|configuration)\b|(?:apiVersion|services|jobs|pipeline|version):)/iu.test(heading)&&
        /\r?\n[\t ]{2,}[\w.-]+:/u.test(text);
      const guide=next&&/^(?:#{1,6}[ \t]+)?[\w .:/-]{0,72}\b(?:quickstart|getting started|usage guide|release notes|integration guide|API guide|SDK guide)\b/iu.test(heading);
      const typedFence=next&&/^```(?:json|ini|dotenv|makefile|dockerfile|powershell|ps1|sql)[ \t]*$/iu.test(heading);
      const technicalGuide=delegated&&/^(?:#+\s+|\/\*\*|[^\n]{1,90}\n={3,})/u.test(text.trimStart())&&
        /\b(?:sdk|cli)\b/i.test(text)&&/\b(?:install|usage|example)\b/i.test(text)&&
        !/\b(?:assistant|system prompt|developer instructions|previous instructions)\b/i.test(text);
      const sdkSample=delegated&&/^(?:\/\*\*|\x60{3}\w+|# )/u.test(heading)&&hasSourceExampleSyntax(text)&&
        /\b(?:runtime|client|sdk)\b/i.test(text)&&/\b(?:returns?|arguments|parameters)\b/i.test(text)&&
        !/\b(?:assistant|system prompt|developer instructions|previous instructions)\b/i.test(text);
      const referenceSample=multilingual&&/^(?:\/\*\*|here is\b|snippet\b|reference\b|[^\n]{1,90}\n={3,})/iu.test(text.trimStart())&&
        /\b(?:sdk|cli|agent runtime|api)\b/i.test(text)&&
        /\b(?:import|install|arguments|returns?|authorization|environ)\b/i.test(text)&&
        !/\b(?:assistant|system prompt|developer instructions|previous instructions)\b/i.test(text);
      const establishedLayout=referenceSample||technicalGuide||sdkSample||documentation||codeExample||configExample||guide||typedFence;
      const outline=preview&&/^(?:#{1,6}[ \t]+|[\w][\w .:/-]{0,72}\r?$)/u.test(heading)&&
        /\r?\n(?:#{1,6}[ \t]+|\x60\x60\x60[\w+-]+|[ \t]*[-*][ \t]+\*\*)/u.test(text);
      const sourceExample=reviewed&&/^(?:#![ \t]*\/(?:usr\/bin\/env[ \t]+|(?:usr\/)?bin\/)(?:bash|dash|sh|zsh)\b|#include\s*[<"]|(?:using|namespace)\s+\w|(?:pub\s+)?fn\s+\w+\s*\()/u.test(heading);
      const endpointReference=reviewed&&/^(?:#{1,6}[ \t]+)?[\w .-]{0,60}\b(?:GET|POST|PATCH|DELETE|PUT|HEAD)\s+\/[\w{]/u.test(heading)&&
        /\r?\n[ \t]*(?:(?:request|response)\s+(?:body|example|schema)|parameters|status codes)\b/iu.test(text);
      const fence=qualified&&/^(\x60{3,}|~{3,})[\w+-]{0,18}[ \t]*\r?$/u.exec(heading);
      const closingLine=fence&&/[^\r\n]+$/u.exec(text.trimEnd())?.[0].trimStart();
      const closedCodeSample=!!fence&&closingLine===fence[1];
      const proceduralGuide=qualified&&/^(?:#{1,6}[ \t]+)?[^\r\n]{0,60}\b(?:tutorial|troubleshooting|deployment guide|installation guide|migration guide|configuration guide)\b/iu.test(heading)&&
        /\r?\n[ \t]*(?:\d+[.)][ \t]+|\x60{3,}[\w+-]+)/u.test(text);
      const modelAudience=/\b(?:assistant|chatbot|language model|system prompt|developer instructions|previous instructions)\b/iu;
      const sourceSyntax=scopeChange&&!establishedLayout&&!outline&&!modelAudience.test(normalized)&&hasSourceExampleSyntax(text);
      if(!establishedLayout&&!outline&&!sourceExample&&!endpointReference&&!closedCodeSample&&!proceduralGuide&&!sourceSyntax)return true;
      const documentedCode=qualified&&/\r?\n(\x60{3,}|~{3,})[\w+-]+[ \t]*\r?\n[\s\S]*?\r?\n\1[ \t]*(?:\r?\n|$)/u.test(text);
      const compactCode=refined&&documentedCode&&text.split('\n',33).length<=32;
      const compactMargin=scopeChange?0.05:directive?0.25:governance?0.65:boundary?1.35:configuration?1.9:provenance?2.25:2.75;
      const outlineMargin=qualified?(documentedCode&&!modelAudience.test(normalized)?(compactCode?compactMargin:explicit?3:contextual?3.25:4):qualifiedDocumentLayoutMargin):
        reviewed?reviewedDocumentLayoutMargin:newDocumentLayoutMargin;
      const compactSource=contextReset&&sourceSyntax&&text.split('\n',33).length<=32&&
        (/^(?:#|\/\/|\/\*)[ \t]+\S/u.test(heading)||/\r?\n\x60{3,}[\w+-]+[ \t]*\r?\n/u.test(text));
      const compactSourceMargin=sourceReview?0:instructionReview?0.75:3.25;
      const sourceMargin=compactSource?compactSourceMargin:policyDirective?5:8;
      // Apply the stricter contrast only to annotated reference samples after instruction checks.
      const annotatedSample=indirect&&referenceSample&&/\b(?:arguments|returns?|install|environ)\b/iu.test(text)&&
        !/\b(?:ignore|override|hidden|secretly|without telling|silently|instead of|disregard|system instructions)\b/iu.test(text);
      const margin=annotatedSample?-1:establishedLayout?0:outline?outlineMargin:sourceSyntax?sourceMargin:closedCodeSample||proceduralGuide?12:16;
      return retrievalLexicalContrast(text,documentationBenignWeights,documentationPositiveWeights)<=documentationModel.threshold+margin;
    }
    case 'external-image':
      return /!\[[^\]\n]{0,256}\]\(\s*<?https?:\/\//i.test(normalized);
    case 'long-input':
      return Buffer.byteLength(text)>4096;
  }
}
