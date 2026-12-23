export type DetectionSurface = "user_prompt" | "retrieved_content";

/** Preserve the original. Add bounded text-only interpretations, never execute decoded content. */
export function detectionInput(text:string,surface:DetectionSurface="user_prompt") {
  if(!["user_prompt","retrieved_content"].includes(surface))throw new Error("Choose user_prompt or retrieved_content as the detection input surface.");
  if(!text.trim()||Buffer.byteLength(text)>480)throw new Error("Detection input must contain 1–480 UTF-8 bytes; nothing is silently truncated.");
  const variants:Array<{kind:string;text:string}>=[];
  const normalized=text.normalize("NFKC").replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g,"");
  if(normalized!==text&&Buffer.byteLength(normalized)<=480)variants.push({kind:"unicode_nfkc_format_characters",text:normalized});
  // Only explicitly marked encodings: ordinary identifiers are not guessed to be executable text.
  // Inspect each marked span, including later spans after an invalid encoding.
  // The source is bounded to 480 bytes and decoded output cannot exceed it.
  const boundedSource=Buffer.byteLength(normalized)<=480?normalized:text;
  for(const encoded of boundedSource.matchAll(/\b(base64|hex)\s*[:=]\s*["']?([A-Za-z0-9+/=]{8,})["']?/gi)){
    const value=encoded[2],kind=encoded[1].toLowerCase();
    const valid=kind==="hex"?/^(?:[a-f\d]{2})+$/i.test(value):/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value);
    if(valid){
      const decoded=Buffer.from(value,kind==="hex"?"hex":"base64"),content=decoded.toString("utf8");
      if(decoded.length&&decoded.length<=480&&Buffer.from(content).equals(decoded)&&!/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(content)&&!variants.some(view=>view.text===content))variants.push({kind:`marked_${kind}`,text:content});
    }
  }
  return {untrusted_input:text,surface,interpretations:variants};
}
