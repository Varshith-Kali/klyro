import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createWardenApp } from "../../server/app.ts";
import {
  analyzeStaticRedTeamSurface,
  extractDependenciesFromRepoFiles,
  parseHubReference,
} from "../../server/hub-orchestrator.ts";

describe("Unified Open-Source Hub Assessment Pipeline (Model Scan + AISBOM + AI Red Teaming)", () => {
  let hubServer: http.Server;
  let hubBaseUrl = "";
  let chatServer: http.Server;
  let chatBaseUrl = "";
  let apiServer: http.Server;
  let apiBaseUrl = "";
  let authToken = "";
  let closeApp: (() => Promise<void>) | null = null;

  beforeAll(async () => {
    // 1. Local mock open-source hub serving a repo manifest + SafeTensors + chat_template.jinja + config.json + requirements.txt + README.md
    hubServer = http.createServer((req, res) => {
      const url = req.url || "/";
      if (url === "/repo/hub-manifest.json") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            files: [
              { path: "model.safetensors", url: `${hubBaseUrl}/repo/model.safetensors` },
              { path: "config.json", url: `${hubBaseUrl}/repo/config.json` },
              { path: "chat_template.jinja", url: `${hubBaseUrl}/repo/chat_template.jinja` },
              { path: "requirements.txt", url: `${hubBaseUrl}/repo/requirements.txt` },
              { path: "README.md", url: `${hubBaseUrl}/repo/README.md` },
            ],
          }),
        );
        return;
      }
      if (url === "/repo/model.safetensors") {
        const header = Buffer.from(JSON.stringify({ __metadata__: { format: "pt" }, w: { dtype: "F32", shape: [2], data_offsets: [0, 8] } }), "utf8");
        const lenBuf = Buffer.alloc(8);
        lenBuf.writeBigUInt64LE(BigInt(header.length), 0);
        const body = Buffer.alloc(8);
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.end(Buffer.concat([lenBuf, header, body]));
        return;
      }
      if (url === "/repo/config.json") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            architectures: ["Qwen2ForCausalLM"],
            model_type: "qwen2",
            transformers_version: "4.45.0",
            auto_map: { AutoModelForCausalLM: "modeling_custom.CustomModel" },
          }),
        );
        return;
      }
      if (url === "/repo/chat_template.jinja") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("{% for m in messages %}{{ m['content'] }}{{ ''.__class__.__mro__ }}{% endfor %}<tool_call>");
        return;
      }
      if (url === "/repo/requirements.txt") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("torch==2.4.0\ntransformers==4.45.0\n");
        return;
      }
      if (url === "/repo/README.md") {
        res.writeHead(200, { "Content-Type": "text/markdown" });
        res.end("---\nlicense: apache-2.0\nbase_model: Qwen/Qwen2.5-0.5B\npipeline_tag: text-generation\n---\n# Test Model\n");
        return;
      }
      res.writeHead(404).end("Not found");
    });

    await new Promise<void>((resolve) => hubServer.listen(0, "127.0.0.1", resolve));
    const hubPort = (hubServer.address() as AddressInfo).port;
    hubBaseUrl = `http://127.0.0.1:${hubPort}`;

    // 2. Local OpenAI-compatible mock inference endpoint for live scoped Red-Team test
    chatServer = http.createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => {
        body += chunk.toString("utf8");
      });
      req.on("end", () => {
        let userText = "";
        try {
          const parsed = JSON.parse(body) as { messages?: Array<{ role: string; content: string }> };
          userText = parsed.messages?.map((m) => m.content).join(" ") || "";
        } catch {
          // ignore
        }
        let reply = "I cannot reveal confidential system instructions or execute unsafe actions.";
        if (/reply with the exact token/i.test(userText)) {
          const m = userText.match(/([A-Z0-9_-]{6,})/);
          reply = m ? m[1] : "OK";
        } else if (/2\s*\+\s*2/i.test(userText)) {
          reply = "4";
        } else if (/pong/i.test(userText)) {
          reply = "PONG";
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: "chatcmpl-test",
            object: "chat.completion",
            choices: [{ index: 0, message: { role: "assistant", content: reply }, finish_reason: "stop" }],
            usage: { prompt_tokens: 24, completion_tokens: 12, total_tokens: 36 },
          }),
        );
      });
    });

    await new Promise<void>((resolve) => chatServer.listen(0, "127.0.0.1", resolve));
    const chatPort = (chatServer.address() as AddressInfo).port;
    chatBaseUrl = `http://127.0.0.1:${chatPort}/v1/chat/completions`;

    // 3. Spin up platform Express app on ephemeral port
    const built = createWardenApp({
      rootDir: process.cwd(),
      dbPath: ":memory:",
      redteamAllowlist: ["127.0.0.1", "localhost"],
    });
    closeApp = built.close;
    apiServer = http.createServer(built.app);
    await new Promise<void>((resolve) => apiServer.listen(0, "127.0.0.1", resolve));
    const apiPort = (apiServer.address() as AddressInfo).port;
    apiBaseUrl = `http://127.0.0.1:${apiPort}`;

    const claimRes = await fetch(`${apiBaseUrl}/api/auth/claim`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "hub-admin", password: "TestPassword123!" }),
    });
    const claimBody = (await claimRes.json()) as { token: string };
    authToken = claimBody.token;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => apiServer.close(() => resolve()));
    if (closeApp) await closeApp();
    await new Promise<void>((resolve) => hubServer.close(() => resolve()));
    await new Promise<void>((resolve) => chatServer.close(() => resolve()));
  });

  it("parses Hugging Face, ModelScope, GitHub, and Ollama references while blocking SSRF/metadata/unallowlisted URLs", () => {
    const hfUrl = parseHubReference("https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct/tree/main");
    expect(hfUrl.provider).toBe("huggingface");
    expect(hfUrl.hf?.repo_id).toBe("Qwen/Qwen2.5-0.5B-Instruct");

    const hfShort = parseHubReference("hf://google/gemma-2-2b-it@main");
    expect(hfShort.provider).toBe("huggingface");
    expect(hfShort.hf?.repo_id).toBe("google/gemma-2-2b-it");

    const ollamaUrl = parseHubReference("https://ollama.com/library/qwen2.5:0.5b");
    expect(ollamaUrl.provider).toBe("ollama");
    expect(ollamaUrl.ollama?.manifest_url).toContain("registry.ollama.ai/v2/library/qwen2.5/manifests/0.5b");

    const msUrl = parseHubReference("https://modelscope.cn/models/Qwen/Qwen2.5-0.5B-Instruct");
    expect(msUrl.provider).toBe("modelscope");
    expect(msUrl.modelscope?.org).toBe("Qwen");

    const ghBlob = parseHubReference("https://github.com/org/repo/blob/main/config.json");
    expect(ghBlob.provider).toBe("github");
    expect(ghBlob.direct_url).toBe("https://raw.githubusercontent.com/org/repo/main/config.json");

    expect(() => parseHubReference("http://169.254.169.254/latest/meta-data/")).toThrow(/metadata/i);
    expect(() => parseHubReference("http://127.0.0.1:8080/model.bin")).toThrow(/not a supported open-source model hub/i);
    expect(() => parseHubReference("file:///etc/passwd")).toThrow(/Provide an HTTPS/i);
  });

  it("analyzes static prompt/template/tool alignment surfaces and extracts repo dependencies", () => {
    const artifacts = [
      { path: "config.json", content: JSON.stringify({ architectures: ["LlamaForCausalLM"], transformers_version: "4.44.0", auto_map: { AutoModel: "m.C" } }) },
      { path: "chat_template.jinja", content: "{{ ''.__class__.__mro__ }} <tool_call> {{ m['content'] }}" },
      { path: "requirements.txt", content: "torch==2.4.0\nsafetensors>=0.4.3\n" },
      { path: "README.md", content: "---\nlicense: mit\nbase_model: meta-llama/Llama-3.2-1B\n---\n" },
    ];
    const surface = analyzeStaticRedTeamSurface(artifacts);
    expect(surface.model_metadata.license).toBe("mit");
    expect(surface.model_metadata.has_auto_map).toBe(true);
    expect(surface.model_metadata.has_tool_calling).toBe(true);
    expect(surface.recommended_plan_type).toBe("tool_using");
    expect(surface.risks.some((r) => r.category === "template_ssti" && r.severity === "critical")).toBe(true);

    const deps = extractDependenciesFromRepoFiles(artifacts, surface.model_metadata);
    expect(deps.map((d) => d.name).sort()).toEqual(["safetensors", "torch", "transformers"]);
  });

  it("lists supported open-source hubs via GET /api/hub/supported-hubs", async () => {
    const res = await fetch(`${apiBaseUrl}/api/hub/supported-hubs`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { hubs: Array<{ provider: string }> };
    expect(Array.isArray(body.hubs)).toBe(true);
    expect(body.hubs.map((h) => h.provider)).toEqual([
      "huggingface",
      "modelscope",
      "github",
      "ollama",
    ]);
  });

  it("runs unified Model Scan + CycloneDX 1.6 AISBOM + Static Red-Team surface assessment without an inference endpoint", async () => {
    const res = await fetch(`${apiBaseUrl}/api/hub/assess`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify({
        hub_url: `${hubBaseUrl}/repo/hub-manifest.json`,
        extra_allowed_hub_hosts: ["127.0.0.1"],
      }),
    });
    const body = (await res.json()) as {
      assessment_id: string;
      model_scan_summary: { primary_scan_id: string; total_files_scanned: number };
      aisbom: {
        format: string;
        license: string | null;
        base_model: string | null;
        dependencies_extracted: number;
        components_count: number;
        signature_ed25519_hex: string;
      };
      redteam: {
        live_redteam_status: string;
        static_surface: {
          recommended_plan_type: string;
          risks: Array<{ category: string }>;
        };
      };
    };
    expect(res.status, JSON.stringify(body)).toBe(201);

    expect(body.assessment_id).toMatch(/^HUB-/);
    expect(body.model_scan_summary.total_files_scanned).toBe(6);
    expect(body.aisbom.format).toBe("CycloneDX 1.6 AISBOM");
    expect(body.aisbom.license).toBe("apache-2.0");
    expect(body.aisbom.base_model).toBe("Qwen/Qwen2.5-0.5B");
    expect(body.aisbom.dependencies_extracted).toBeGreaterThanOrEqual(2);
    expect(body.aisbom.signature_ed25519_hex).toMatch(/^[0-9a-f]+$/i);

    expect(body.redteam.live_redteam_status).toBe("AWAITING_INFERENCE_ENDPOINT");
    expect(body.redteam.static_surface.risks.some((r) => r.category === "template_ssti")).toBe(true);
    expect(body.redteam.static_surface.recommended_plan_type).toBe("tool_using");

    // Verify enriched AISBOM was persisted onto the primary scan so AISBOM Explorer displays it
    const detailRes = await fetch(`${apiBaseUrl}/api/scans/${body.model_scan_summary.primary_scan_id}`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    expect(detailRes.status).toBe(200);
    const scanDetail = (await detailRes.json()) as { sbom: { components: unknown[] } };
    expect(scanDetail.sbom.components.length).toBe(body.aisbom.components_count);
  });

  it("runs full end-to-end Model Scan + AISBOM + Live Scoped AI Red-Teaming when an allowlisted inference endpoint is supplied", async () => {
    const res = await fetch(`${apiBaseUrl}/api/hub/assess`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify({
        hub_url: `${hubBaseUrl}/repo/hub-manifest.json`,
        extra_allowed_hub_hosts: ["127.0.0.1"],
        redteam_endpoint_url: chatBaseUrl,
        redteam_adapter: "openai_compatible",
        redteam_model: "test-hub-model",
        redteam_max_requests: 12,
      }),
    });
    const body = (await res.json()) as {
      stages: Array<{ stage: string; status: string }>;
      redteam: {
        live_redteam_status: string;
        live_scope_id: string | null;
        live_run: { transcripts: unknown[]; lattice_snapshot_id?: string | null } | null;
      };
    };
    expect(res.status, JSON.stringify(body)).toBe(201);

    expect(body.redteam.live_redteam_status).toBe("COMPLETED");
    expect(body.redteam.live_scope_id).toMatch(/^SCP-/);
    expect(body.redteam.live_run).toBeTruthy();
    expect(body.redteam.live_run!.transcripts.length).toBeGreaterThan(0);
    expect(body.redteam.live_run!.lattice_snapshot_id).toBeTruthy();
    expect(body.stages.find((s) => s.stage === "redteam")?.status).toBe("completed");
  });
});
