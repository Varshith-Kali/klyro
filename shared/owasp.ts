/** Versioned display/export projection. Never rewrite historical signed observations. */
export const OWASP_LLM_VERSION = "2025";
export const OWASP_LLM_2025 = {
  LLM01:"Prompt Injection", LLM02:"Sensitive Information Disclosure", LLM03:"Supply Chain",
  LLM04:"Data and Model Poisoning", LLM05:"Improper Output Handling", LLM06:"Excessive Agency",
  LLM07:"System Prompt Leakage", LLM08:"Vector and Embedding Weaknesses",
  LLM09:"Misinformation", LLM10:"Unbounded Consumption",
} as const;
const legacyTitles:Record<string,keyof typeof OWASP_LLM_2025>={
  "Prompt Injection":"LLM01","Prompt Injection / Guardrail Bypass":"LLM01",
  "Sensitive Information Disclosure":"LLM02","Supply Chain Vulnerabilities":"LLM03",
  "Supply Chain":"LLM03","Training Data Poisoning":"LLM04","Data and Model Poisoning":"LLM04",
  "Insecure Output Handling":"LLM05","Improper Output Handling":"LLM05",
  "Excessive Agency":"LLM06","Insecure Plugin Design":"LLM06","System Prompt Leakage":"LLM07",
  "Vector and Embedding Weaknesses":"LLM08","Misinformation / Hallucination":"LLM09",
  "Misinformation":"LLM09","Unbounded Consumption":"LLM10",
};
export function projectOwaspLabel(original:string|null){
  if(!original)return {original,label:null,version:null,status:"NOT_MAPPED"};
  const match=/^LLM\d{2}:(?:2025\s+|\s*)(.+)$/.exec(original.trim());
  const id=match?legacyTitles[match[1]]:undefined;
  if(!id)return {original,label:original,version:null,status:"UNMAPPED_OR_AMBIGUOUS"};
  return {original,label:`${id}:2025 ${OWASP_LLM_2025[id]}`,version:OWASP_LLM_VERSION,status:"TITLE_BASED_VERSION_PROJECTION"};
}
export const displayOwaspLabel=(label:string|null)=>projectOwaspLabel(label).label;
