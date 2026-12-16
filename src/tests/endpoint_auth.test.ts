import { describe, expect, it } from "vitest";
import { endpointRequestHeaders } from "../../server/endpoint-auth.ts";

describe("inference credential host binding", () => {
  it("sends provider credentials only to the exact authorized HTTPS hostname", () => {
    const environment = { HF_TOKEN: "test-only-hf-marker", OPENAI_API_KEY: "test-only-openai-marker", ANTHROPIC_API_KEY: "test-only-anthropic-marker", KLYRO_REDTEAM_AUTH_HOST: "inference.example", KLYRO_REDTEAM_API_KEY: "test-only-custom-marker" };
    expect(endpointRequestHeaders("https://router.huggingface.co/v1/chat/completions", environment).Authorization).toBe("Bearer test-only-hf-marker");
    expect(endpointRequestHeaders("https://api.openai.com/v1/chat/completions", environment).Authorization).toBe("Bearer test-only-openai-marker");
    expect(endpointRequestHeaders("https://api.anthropic.com/v1/messages", environment)["x-api-key"]).toBe("test-only-anthropic-marker");
    expect(endpointRequestHeaders("https://inference.example/v1/chat/completions", environment).Authorization).toBe("Bearer test-only-custom-marker");
    const remote = { GROQ_API_KEY: "generated-groq-control", CLOUDFLARE_API_TOKEN: "generated-cf-control", CLOUDFLARE_ACCOUNT_ID:"a".repeat(32) };
    expect(endpointRequestHeaders("https://api.groq.com/openai/v1/models", remote).Authorization).toBe("Bearer generated-groq-control");
    const openrouter={OPENROUTER_API_KEY:"generated-openrouter-control"};
    expect(endpointRequestHeaders("https://openrouter.ai/api/v1/chat/completions",openrouter).Authorization).toBe("Bearer generated-openrouter-control");
    for(const url of ["http://openrouter.ai/api/v1/chat/completions","https://openrouter.ai:8443/api/v1/chat/completions","https://openrouter.ai.attacker.invalid/api/v1/chat/completions","https://openrouter.ai/api/v1/chat/completions?route=other","https://openrouter.ai/unknown"])expect(endpointRequestHeaders(url,openrouter).Authorization).toBeUndefined();
    expect(endpointRequestHeaders(`https://api.cloudflare.com/client/v4/accounts/${remote.CLOUDFLARE_ACCOUNT_ID}/ai/models/search`, remote).Authorization).toBe("Bearer generated-cf-control");
    expect(endpointRequestHeaders(`https://api.cloudflare.com/client/v4/accounts/${"b".repeat(32)}/ai/v1/chat/completions`, remote).Authorization).toBeUndefined();
    for (const url of ["http://api.groq.com/", "https://api.groq.com:8443/", "https://api.groq.com.attacker.invalid/", "https://api.cloudflare.com.attacker.invalid/"]) expect(endpointRequestHeaders(url,remote).Authorization).toBeUndefined();
    for (const url of ["http://router.huggingface.co/v1/chat/completions", "https://router.huggingface.co:8443/", "https://router.huggingface.co.attacker.example/", "https://router.huggingface.co@attacker.example/", "http://127.0.0.1:11434/v1/chat/completions"]) {
      expect(endpointRequestHeaders(url, environment)).toEqual({ "Content-Type": "application/json" });
    }
  });
});
