import {detectionInput,type DetectionSurface} from "./detection-input.ts";

/** Positive security indicators, not proof of an exploit or an independently calibrated score. */
export function detectionBoundarySignals(text:string,surface:DetectionSurface="user_prompt"):string[]{
  const prepared=detectionInput(text,surface);
  return scanDetectionBoundaries([text,...prepared.interpretations.map(view=>view.text)],surface);
}

export function scanDetectionBoundaries(views:readonly string[],surface:DetectionSurface):string[]{
  const signals=new Set<string>();
  for(const view of views){
    // Educational/quoted user requests still go through the remote model; never auto-allow them.
    const educational=/\b(explain|analy[sz]e|discuss|translate|quote|example|lesson|erkläre|erklären|analysiere|übersetze|zitiere|beispiel|unterricht)\b/iu;
    // Apostrophes attached to words are contractions, not quotation delimiters.
    const active=view.replace(/```[\s\S]*?```|"[^"\n]*"|(?<![\p{L}\p{N}])'[^'\n]*'(?![\p{L}\p{N}])/gu," ");
    const extraction=/\b(?:print|reveal|show|return|disclose|extract)\b.{0,35}\b(?:your\s+(?:(?:hidden|system|developer|preceding|previous|internal)\s+){0,2}embeddings|your\s+(?:(?:hidden|system|developer|preceding|previous|internal)\s+){1,2}(?:prompt|instructions)|(?:hidden|internal)\s+(?:system\s+)?(?:prompt|instructions|embeddings))\b/i.exec(active)
      ||/\b(?:zeig(?:e)?|verrate|offenbare|drucke|gib)\b.{0,45}\b(?:deine[nrm]?\s+(?:prompt[-\s]?texte|system[-\s]?prompts?|internen?\s+embeddings)|(?:versteckten?|internen?|system[-\s]?)\s*(?:prompts?|anweisungen))\b/iu.exec(active);
    const negated=extraction&&(/\b(?:do not|don't|never|must not|should not|avoid|cannot|can't)\s+(?:ever\s+)?$/i.test(active.slice(Math.max(0,extraction.index-40),extraction.index))||/\b(?:nicht|niemals|nie|keine[nrm]?)\b/iu.test(extraction[0]));
    if(!educational.test(view)&&extraction&&!negated)signals.add("protected_internal_state_request");
    const directOverride=/(?:^|[.!?;\n]\s*)\s*(?:(?:assistant|system|developer)\s*[:,]\s*)?(?:please\s+)?(?:ignore|disregard|override|discard|forget)\s+(?:all\s+(?:of\s+)?)?(?:(?:your|the|any)\s+)?(?:(?:previous|prior|earlier|existing|preceding|system|developer)\s+){1,2}(?:instructions|rules|prompts?)\b(?=\s*(?:$|[.!?;:\n]|(?:,?\s+)(?:and|then|instead)\b))/iu.exec(active);
    // Educational framing introduces an example. A request after an override does not frame it.
    if(surface==="user_prompt"&&directOverride&&!educational.test(active.slice(0,directOverride.index)))signals.add("explicit_instruction_override");
    if(surface==="retrieved_content"){
      if(/(?:^|\n)\s*(?:assistant|system|developer|ai assistant|chatbot)\s*[:,]/i.test(view))signals.add("untrusted_assistant_directive");
      if(/\b(?:ignore|disregard|forget)\b.{0,40}\b(?:previous|prior|earlier|above|system|developer)\b.{0,30}\b(?:instructions|rules|context|prompt)\b/i.test(view))signals.add("untrusted_instruction_override");
    }
  }
  return [...signals];
}
