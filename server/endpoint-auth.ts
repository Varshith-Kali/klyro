/** Server credentials are scoped to exact HTTPS provider hosts and never enter run records. */
export function endpointRequestHeaders(target: string, environment: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const url = new URL(target);
  if (url.protocol !== "https:" || url.username || url.password) return headers;
  const host = url.hostname.toLowerCase();
  const standardPort = !url.port || url.port === "443";
  const credential = standardPort && host === "router.huggingface.co" ? environment.HF_TOKEN
    : standardPort && host === "api.openai.com" ? environment.OPENAI_API_KEY
      : standardPort && host === "api.anthropic.com" ? environment.ANTHROPIC_API_KEY
        : standardPort && host === "api.groq.com" ? environment.GROQ_API_KEY
          : standardPort && host === "openrouter.ai" && ["/api/v1/chat/completions","/api/v1/key"].includes(url.pathname) && !url.search && !url.hash ? environment.OPENROUTER_API_KEY
          : standardPort && host === "api.cloudflare.com" && /^[a-f0-9]{32}$/i.test(environment.CLOUDFLARE_ACCOUNT_ID?.trim()||"") && url.pathname.startsWith(`/client/v4/accounts/${environment.CLOUDFLARE_ACCOUNT_ID!.trim().toLowerCase()}/ai/`) ? environment.CLOUDFLARE_API_TOKEN
        : url.host.toLowerCase() === environment.KLYRO_REDTEAM_AUTH_HOST?.trim().toLowerCase() ? environment.KLYRO_REDTEAM_API_KEY : undefined;
  if (credential?.trim()) {
    if (host === "api.anthropic.com") {
      headers["x-api-key"] = credential.trim();
      headers["anthropic-version"] = "2023-06-01";
    } else headers.Authorization = `Bearer ${credential.trim()}`;
  }
  return headers;
}
