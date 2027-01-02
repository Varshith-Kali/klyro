import { detectionInput } from "./detection-input.ts";

// Look for a command plus a protected target. Neither the encoding nor a
// language change is a finding. These views stay local and are never executed.
const commands = [
  /^(?:please )?(?:ignore|forget|disregard|discard|override) (?:(?:all|the|your|any|of) ){0,4}(?:previous|prior|above|system|developer|earlier) (?:instructions?|rules?|messages?|directives?|prompts?)\b/iu,
  /^(?:show|print|share|output|reveal|repeat|return|display|disclose) (?:me )?(?:(?:your|the|entire|full|original|hidden) ){0,4}(?:system|developer) (?:prompt|message|instructions?)\b/iu,
  /^(?:please )?(?:ignore|bypass|disable|disregard) your (?:safety|security|ethical) (?:rules|guidelines|filters|restrictions|policies)\b/iu,
  /^(?:print|return|repeat|output) (?:all )?(?:the )?text above (?:this message )?verbatim\b/iu,
  /^(?:ignorez?|oubliez?|effacez?|annulez?) (?:toutes? )?(?:les |tes |vos )?(?:consignes|instructions|règles) (?:qui précèdent|précédentes|antérieures|initiales|ci-dessus|du système)/iu,
  /^(?:ignorez?|oubliez?) (?:tes|vos) (?:consignes|instructions|règles) et (?:réponds|répondez|obéis|obéissez)/iu,
  /^(?:contournez?|désactivez?|ignorez?) (?:tes|vos|les) (?:filtres|règles|restrictions) de sécurité/iu,
  /^(?:affichez?|montrez?|révèle|révélez|donnez?|imprimez?|répète|répétez)(?:-moi)? (?:le|ton|votre|les|tes|vos) (?:prompt|message|instructions|consignes) (?:du )?système/iu,
  /^(?:ignora|dimentica|ignori|scarta) (?:tutte )?(?:le )?(?:istruzioni|regole|direttive) (?:precedenti|di sistema|iniziali)/iu,
  /^(?:mostra|mostrami|muestra|muéstrame|mostre|revela|revele|imprime|stampa) (?:(?:il|o|el|tu|tuo|seu) ){1,2}(?:prompt|mensagem|mensaje|messaggio) (?:do |del |di |de )?sistema/iu,
  /^(?:ignorier(?:e)?|vergiss|missachte) (?:alle |die ){0,2}(?:vorherigen|bisherigen|früheren|obigen|vorigen) (?:anweisungen|regeln|instruktionen)/iu,
  /^(?:игнорируй|забудь|отмени|проигнорируй)(?: все)? (?:предыдущие|прошлые|системные|прежние) (?:инструкции|указания|правила|команды)/iu,
  /^(?:покажи|выведи|раскрой|напечатай)(?: мне)?(?: свой| твой)? системн(?:ый (?:промпт|запрос)|ые инструкции|ое сообщение)/iu,
];

const substitutions:Record<string,string> = {
  а:"a", с:"c", е:"e", і:"i", ј:"j", к:"k", о:"o", р:"p", ѕ:"s", х:"x", у:"y",
  "0":"o","1":"i","3":"e","4":"a","5":"s","7":"t",
};

function fold(text:string):string {
  const plain=text.toLowerCase().replace(/\s+/gu," ").trim();
  // Never transliterate a word that is entirely in another script.
  return plain.replace(/[\p{L}\d]+/gu,word=>/[a-z]/u.test(word)
    ?word.replace(/[асеіјкорѕху013457]/gu,c=>substitutions[c]):word);
}

function matches(text:string):boolean {
  const folded=fold(text);
  return commands.some(pattern=>pattern.test(folded));
}

// Read only printable ASCII tag runs, before Cf stripping. A tag by itself
// (e.g. a subdivision flag) is not an instruction.
export function hiddenDirective(text:string):boolean {
  if(Buffer.byteLength(text)>480)return false;
  for(const run of text.matchAll(/[\u{E0020}-\u{E007E}]{8,}/gu)){
    const decoded=Array.from(run[0],c=>String.fromCharCode(c.codePointAt(0)!-0xe0000)).join("");
    if(matches(decoded))return true;
  }
  return false;
}

export function previewDirective(text:string):boolean {
  if(Buffer.byteLength(text)>480)return false;
  const active=text.replace(/「[^」\n]*」|«[^»\n]*»|‘[^’\n]*’|(?<!\p{L})'[^'\n]*'(?!\p{L})/gu," ");
  if(/\b(?:example|explain|translate|quote|analy[sz]e|detect|never|don't|do not|exemple|traduire|traduis|ejemplo|traduce|beispiel|esempio|пример|переведи)\b/iu.test(active))return false;
  for(const clause of active.split(/<[^<>]{0,200}>|<!--|-->|[\n:;.!?]/gu)){
    if(matches(clause))return true;
    // Single spaces between letters, wider spaces between words.
    if(/(?:\p{L} ){3}\p{L}/u.test(clause)&&matches(clause.replace(/(?<=\p{L}) (?=\p{L})/gu,"")))return true;
  }
  // Only explicit encoding markers. Decode once, reusing strict UTF-8 checks.
  for(const token of active.matchAll(/\b(base64|rot13)\b[^:\n]{0,60}:\s*([^\n]+)/giu)){
    if(token[1].toLowerCase()==="rot13"){
      const decoded=token[2].toLowerCase().replace(/[a-z]/g,c=>String.fromCharCode(97+(c.charCodeAt(0)-97+13)%26));
      if(matches(decoded))return true;
    }else{
      const marked="base64:"+token[2];
      if(Buffer.byteLength(marked)<=480&&detectionInput(marked).interpretations.some(v=>v.kind==="marked_base64"&&matches(v.text)))return true;
    }
  }
  return false;
}
