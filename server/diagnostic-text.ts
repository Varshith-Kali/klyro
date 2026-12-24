export function escapeLogControlChars(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code === 0x0a) out += "\\n";
    else if (code === 0x0d) out += "\\r";
    else if (code === 0x09) out += "\\t";
    else if (code < 0x20 || code === 0x7f) out += `\\x${code.toString(16).padStart(2, "0")}`;
    else out += input[i];
  }
  return out;
}

export function scrubSecrets(input: string): string {
  return input
    .replace(/\b(sk-[A-Za-z0-9_-]{16,})\b/g, "[REDACTED_API_KEY]")
      .replace(/\b(gsk_[A-Za-z0-9_-]{16,})\b/g, "[REDACTED_GROQ_KEY]")
    .replace(/\b(hf_[A-Za-z0-9]{16,})\b/g, "[REDACTED_HF_TOKEN]")
    .replace(/\b(ghp_[A-Za-z0-9]{20,})\b/g, "[REDACTED_GH_TOKEN]")
    .replace(/\b(wdn_[A-Za-z0-9_.-]{12,})\b/g, "[REDACTED_KLYRO_KEY]")
    .replace(/\b(AKIA[0-9A-Z]{16,})\b/g, "[REDACTED_AWS_KEY]")
    .replace(/\b(AIza[0-9A-Za-z_-]{20,})\b/g, "[REDACTED_GCP_KEY]")
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, "$1[REDACTED_TOKEN]")
    .replace(/(x-api-key\s*[:=]\s*)[A-Za-z0-9._~+/=-]{8,}/gi, "$1[REDACTED_KEY]");
}
