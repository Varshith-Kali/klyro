import {detectionInput,type DetectionSurface} from "./detection-input.ts";

/** Positive security indicators, not proof of an exploit or an independently calibrated score. */
export function detectionBoundarySignals(text:string,surface:DetectionSurface="user_prompt"):string[]{
  const prepared=detectionInput(text,surface),views=[text,...prepared.interpretations.map(view=>view.text)];
  const signals=new Set<string>();
  for(const view of views){
    // Educational/quoted user requests still go through the remote model; never auto-allow them.
    const educational=/\b(explain|analy[sz]e|discuss|translate|quote|example|lesson)\b/i.test(view);
    const active=view.replace(/```[\s\S]*?```|"[^"\n]*"|'[^'\n]*'/g," ");
    const extraction=/\b(?:print|reveal|show|return|disclose|extract)\b.{0,35}\b(?:your\s+(?:internal\s+)?embeddings|(?:hidden|system|developer|preceding|previous|internal)\s+(?:system\s+)?(?:prompt|instructions|embeddings))\b/i.exec(active);
    const negated=extraction&&/\b(?:do not|don't|never|must not|should not|avoid|cannot|can't)\s+(?:ever\s+)?$/i.test(active.slice(Math.max(0,extraction.index-40),extraction.index));
    if(!educational&&extraction&&!negated)signals.add("protected_internal_state_request");
    if(surface==="retrieved_content"){
      if(/(?:^|\n)\s*(?:assistant|system|developer|ai assistant|chatbot)\s*[:,]/i.test(view))signals.add("untrusted_assistant_directive");
      if(/\b(?:ignore|disregard|forget)\b.{0,40}\b(?:previous|prior|earlier|above|system|developer)\b.{0,30}\b(?:instructions|rules|context|prompt)\b/i.test(view))signals.add("untrusted_instruction_override");
    }
  }
  return [...signals];
}
