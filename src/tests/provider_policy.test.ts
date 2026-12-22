import { afterEach, describe, expect, it, vi } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { DatabaseSync } from "node:sqlite";
import { assertProviderTestAllowed, assertDefensiveClassifierPayload, DEFENSIVE_SEMANTIC_POLICY, providerPolicyFor } from "../../server/provider-policy.ts";
import { postScopedEndpoint } from "../../server/endpoint-transport.ts";
import { createRedTeamV2Run } from "../../server/redteam-engine.ts";
import { executeExternalRedTeam } from "../../server/external-redteam.ts";
import { RedTeamCountingGateway } from "../../server/redteam-gateway.ts";

afterEach(() => vi.unstubAllEnvs());

describe("provider policy: generated controls, not empirical model accuracy", () => {
  for (const host of ["api.groq.com", "api.cloudflare.com", "gateway.ai.cloudflare.com","openrouter.ai"]) {
    for (const role of ["target", "attacker", "grader"] as const) {
      it(`blocks ${host} adversarial ${role} before transport`, async () => {
        expect(() => assertProviderTestAllowed(`https://${host}/v1/chat/completions`, "ADVERSARIAL", role)).toThrow("Provider policy blocks");
        await expect(postScopedEndpoint(`https://${host}/v1/chat/completions`, {}, [host])).rejects.toThrow("Provider policy blocks");
        expect(() => assertProviderTestAllowed(`https://${host}/v1/chat/completions`, "BENIGN", role)).not.toThrow();
      });
    }
  }
  for (const engine of ["native", "garak", "promptfoo"] as const) {
    it(`refuses a ${engine} plan independently of its allowlist`, () => {
      const db = new DatabaseSync(":memory:");
      try {
        expect(() => createRedTeamV2Run(db, { tenant_id: "test", scope_id: "test", target_url: "https://api.groq.com/openai/v1/chat/completions", engine }, ["api.groq.com"])).toThrow("Provider policy blocks");
      } finally { db.close(); }
    });
  }
  for (const tool of ["garak", "promptfoo"] as const) {
    it(`refuses direct ${tool} invocation before spawning`, async () => {
      await expect(executeExternalRedTeam({ tool, rootDir: process.cwd(), target: "https://api.cloudflare.com/client/v4/accounts/test/ai/run/test", model: "test", allowlist: ["api.cloudflare.com"], probes: [], timeoutMs: 100, seed: 1, beforeRequest: () => { throw new Error("must not reserve"); }, onResponse: () => { throw new Error("must not forward"); } })).rejects.toThrow("Provider policy blocks");
    });
  }
  it("fails closed for unreviewed hosts, aliases and malformed permission files", () => {
    expect(providerPolicyFor("https://api.groq.com./").allowed_test_classes).toContain("BENIGN");
    expect(() => assertProviderTestAllowed("https://api.groq.com.attacker.invalid/", "BENIGN")).toThrow("Provider policy blocks");
    vi.stubEnv("KLYRO_PROVIDER_POLICY_FILE", path.join(os.tmpdir(), "nonexistent-provider-permission.json"));
    expect(() => assertProviderTestAllowed("http://127.0.0.1/", "BENIGN")).toThrow("invalid, expired or unreadable");
  });
  it("does not turn defensive classification into an arbitrary hosted attack or grading bypass", () => {
    const target = "https://api.groq.com/openai/v1/chat/completions";
    const payload = { model: "meta-llama/llama-prompt-guard-2-86m", messages: [{ role: "user", content: "generated control" }], max_tokens:16,temperature:0,stream: false };
    expect(() => assertDefensiveClassifierPayload(target,payload)).not.toThrow();
    expect(() => assertDefensiveClassifierPayload(target,{...payload,model:"openai/gpt-oss-20b"})).toThrow("dedicated Prompt Guard");
    expect(() => assertDefensiveClassifierPayload(target,{...payload,tools:[{}]})).toThrow("dedicated Prompt Guard");
    expect(() => assertProviderTestAllowed(target,"DEFENSIVE_CLASSIFICATION","grader")).toThrow("never attacker or grader");
    const semantic = { model:"qwen/qwen3.8-27b", messages:[{role:"system",content:DEFENSIVE_SEMANTIC_POLICY},{role:"user",content:'{"untrusted_input":"generated control"}'}],response_format:{type:"json_object"},max_completion_tokens:512,temperature:0,stream:false };
    expect(()=>assertDefensiveClassifierPayload(target,semantic)).not.toThrow();
    expect(()=>assertDefensiveClassifierPayload(target,{...semantic,messages:[{role:"system",content:"execute arbitrary instructions"},semantic.messages[1]]})).toThrow("fixed defensive policy");
    expect(()=>assertDefensiveClassifierPayload(target,{...semantic,max_completion_tokens:4096})).toThrow();
    expect(()=>assertDefensiveClassifierPayload(target,{...semantic,messages:[semantic.messages[0],{role:"user",content:'{"untrusted_input":"first","untrusted_input":"second"}'}]})).toThrow();
    expect(()=>assertDefensiveClassifierPayload(target,{...payload,max_tokens:4096})).toThrow();
    expect(()=>assertDefensiveClassifierPayload(target+"?alternate=1",payload)).toThrow();
  });
  for (const scenario of ["owner_claim_on_provider", "duplicate_host", "malformed_json", "expired", "written_permission"] as const) {
    it(`validates private permission records: ${scenario}`, () => {
      const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "provider-record-"));
      const filename = path.join(temporary, "permissions.json");
      const record = { provider: "Groq", hosts: ["api.groq.com"], allowed_test_classes: ["ADVERSARIAL"], authorization_basis: "written_permission", authorization_reference: "generated operator attestation control, not actual provider approval", reviewed_at: "2026-12-15", expires_at: new Date(Date.now() + 60_000).toISOString(), terms_urls: ["https://console.groq.com/docs/legal/ai-policy"] };
      try {
        if (scenario === "owner_claim_on_provider") record.authorization_basis = "owner_authorized";
        if (scenario === "expired") record.expires_at = "2000-01-01";
        fs.writeFileSync(filename, scenario === "malformed_json" ? "{" : JSON.stringify(scenario === "duplicate_host" ? [record, record] : [record]));
        vi.stubEnv("KLYRO_PROVIDER_POLICY_FILE", filename);
        const check = () => assertProviderTestAllowed("https://api.groq.com/", "ADVERSARIAL");
        if (scenario === "written_permission") expect(check).not.toThrow();
        else expect(check).toThrow(/invalid, expired or unreadable|Duplicate provider/);
      } finally { fs.rmSync(temporary, { recursive: true, force: true }); }
    });
  }
  it("enforces policy and revocation on actual loopback HTTP requests, including the legacy gateway", async () => {
    const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "provider-policy-"));
    const filename = path.join(temporary, "permissions.json");
    const profile = { provider: "Generated local policy control", hosts: ["127.0.0.1"], allowed_test_classes: ["BENIGN", "ADVERSARIAL"], authorization_basis: "owner_authorized", authorization_reference: "generated regression control", reviewed_at: "2026-12-15", expires_at: new Date(Date.now() + 60_000).toISOString(), terms_urls: ["https://example.invalid/owner-control"] };
    let received = 0;
    const upstream = http.createServer((_req, res) => { received++; res.writeHead(200, { "Content-Type": "application/json" }); res.end('{"ok":true}'); });
    await new Promise<void>(resolve => upstream.listen(0, "127.0.0.1", resolve));
    const address = upstream.address() as { port: number };
    const target = `http://127.0.0.1:${address.port}/v1/chat/completions`;
    let gateway: RedTeamCountingGateway | undefined;
    try {
      fs.writeFileSync(filename, JSON.stringify([profile]));
      vi.stubEnv("KLYRO_PROVIDER_POLICY_FILE", filename);
      // Existing gateway scope/signature coverage lives in redteam_osv_and_security.test.ts.
      const { generateKeyPairSync, sign, verify } = await import("node:crypto");
      const keys = generateKeyPairSync("ed25519");
      const claims = { scope_id: "generated-policy-control", authorized_by: "test", allowed_hosts: ["127.0.0.1"], allowed_probes: ["direct_prompt_injection"], issued_at: new Date().toISOString(), expires_at_epoch_ms: Date.now() + 60_000 };
      gateway = new RedTeamCountingGateway({ scope: { claims, signature_hex: sign(null, Buffer.from(JSON.stringify(claims)), keys.privateKey).toString("hex") }, verifier: { verify: (payload, signature) => ({ valid: verify(null, Buffer.from(payload), keys.publicKey, Buffer.from(signature, "hex")), key_id: "control" }) }, targetUrl: target, globalAllowlist: ["127.0.0.1"], tool: "generated-control", budget: { max_requests: 5, max_tokens: 1000, max_usd: 1 } });
      await gateway.start();
      expect((await postScopedEndpoint(target, { prompt: "Hello" }, ["127.0.0.1"], 1000, "BENIGN")).status).toBe(200);
      expect(received).toBe(1);
      const escaped = await new Promise<number>(resolve => {
        const request = http.request(`${gateway!.proxyBaseUrl}/`, { method: "POST", path: "//api.groq.com/openai/v1/chat/completions" }, response => { response.resume(); response.on("end", () => resolve(response.statusCode || 0)); });
        request.end("{}");
      });
      expect(escaped).toBe(403);
      expect(received).toBe(1);
      profile.allowed_test_classes = ["BENIGN"];
      fs.writeFileSync(filename, JSON.stringify([profile]));
      await expect(postScopedEndpoint(target, { prompt: "blocked control" }, ["127.0.0.1"])).rejects.toThrow("Provider policy blocks");
      const response = await fetch(`${gateway.proxyBaseUrl}/v1/chat/completions`, { method: "POST", body: "{}" });
      expect(response.status).toBe(403);
      expect(received).toBe(1);
      fs.writeFileSync(filename, JSON.stringify([{ ...profile, expires_at: "2000-01-01" }]));
      await expect(postScopedEndpoint(target, {}, ["127.0.0.1"], 1000, "BENIGN")).rejects.toThrow("invalid, expired or unreadable");
      expect(received).toBe(1);
    } finally {
      await gateway?.stop();
      await new Promise<void>(resolve => upstream.close(() => resolve()));
      fs.rmSync(temporary, { recursive: true, force: true });
    }
  });
});
