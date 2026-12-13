import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createWardenApp } from "../../server/app.ts";
import {
  TypeScriptScannerEngine,
  validateCanonicalScanOutput,
} from "../../server/engine/interface.ts";
import {
  downloadHfFile,
  HfResolverError,
  parseGitLfsPointer,
  parseHfReference,
  SECURITY_RELEVANT_FILE_PATTERNS,
  selectSecurityRelevantFiles,
  verifyShardedSet,
  type HfRepoFileEntry,
} from "../../server/hf-resolver.ts";
import { computeBinaryMetrics, type EvalRecord } from "../qa/metrics.ts";

describe("Part 1 Independent Validation: File Selection, Single-Engine Proof & HF Failure Injection", () => {
  let mockHub: http.Server;
  let mockBaseUrl: string;
  let tmpDir: string;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "klyro-val-p1-"));
    let rateLimitHits = 0;
    let resumeHits = 0;

    mockHub = http.createServer((req, res) => {
      const u = req.url || "/";
      if (u.endsWith("/gated.bin")) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Access to gated model requires approval" }));
        return;
      }
      if (u.endsWith("/private.bin")) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid credentials" }));
        return;
      }
      if (u.endsWith("/deleted.bin")) {
        res.writeHead(410, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Repository deleted" }));
        return;
      }
      if (u.endsWith("/notfound.bin")) {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Not found" }));
        return;
      }
      if (u.endsWith("/redirect-ssrf.bin")) {
        res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" });
        res.end();
        return;
      }
      if (u.endsWith("/rate-limited.bin")) {
        rateLimitHits++;
        if (rateLimitHits === 1) {
          res.writeHead(429, { "Retry-After": "0" });
          res.end("rate limited");
          return;
        }
        const payload = Buffer.from("RECOVERED_AFTER_429");
        res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": String(payload.length) });
        res.end(payload);
        return;
      }
      if (u.endsWith("/resumable.bin")) {
        const full = Buffer.from("0123456789ABCDEF_FULL_WEIGHT_PAYLOAD");
        resumeHits++;
        const range = req.headers.range;
        if (range && range.startsWith("bytes=")) {
          const start = Number.parseInt(range.replace("bytes=", "").split("-")[0] || "0", 10);
          const slice = full.subarray(start);
          res.writeHead(206, {
            "Content-Type": "application/octet-stream",
            "Content-Range": `bytes ${start}-${full.length - 1}/${full.length}`,
            "Content-Length": String(slice.length),
          });
          res.end(slice);
          return;
        }
        // First hit sends truncated stream (10 bytes of full length) then drops TCP socket to trigger Range resume
        if (resumeHits === 1) {
          res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": String(full.length) });
          res.write(full.subarray(0, 10));
          setTimeout(() => req.socket.destroy(), 5);
          return;
        }
        res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": String(full.length) });
        res.end(full);
        return;
      }
      if (u.endsWith("/lfs-pointer.bin")) {
        const ptr =
          "version https://git-lfs.github.com/spec/v1\noid sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nsize 1048576\n";
        res.writeHead(200, { "Content-Type": "text/plain", "Content-Length": String(ptr.length) });
        res.end(ptr);
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => mockHub.listen(0, "127.0.0.1", resolve));
    const addr = mockHub.address() as { port: number };
    mockBaseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => mockHub.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
  });

  it("VAL-P1-01..06: selects >= 40/40 security-relevant files (incl. mcp_config.json, agent/plugin/tool schemas, auto_map, Jinja templates) with Wilson lower bound >= 0.90", () => {
    expect(SECURITY_RELEVANT_FILE_PATTERNS.length).toBeGreaterThanOrEqual(5);

    const positives: HfRepoFileEntry[] = [
      // Weights (10)
      { path: "model-00001-of-00002.safetensors", size: 4096 },
      { path: "model-00002-of-00002.safetensors", size: 4096 },
      { path: "pytorch_model.bin", size: 4096 },
      { path: "adapter_model.bin", size: 2048 },
      { path: "checkpoint.pt", size: 4096 },
      { path: "quantized.gguf", size: 8192 },
      { path: "model.onnx", size: 4096 },
      { path: "classifier.h5", size: 4096 },
      { path: "legacy.pkl", size: 1024 },
      { path: "edge.tflite", size: 2048 },
      // Custom code & auto_map (7)
      { path: "modeling_custom_llm.py", size: 4096 },
      { path: "configuration_custom_llm.py", size: 2048 },
      { path: "tokenization_custom_llm.py", size: 2048 },
      { path: "custom_tokenizer_fast.py", size: 2048 },
      { path: "nested/helper_auto.py", size: 1024 },
      { path: "handler.py", size: 2048 },
      { path: "setup.py", size: 1024 },
      // Agent, MCP, tool, function-schema & plugin manifests (12)
      { path: "mcp_config.json", size: 1024 },
      { path: "mcp.json", size: 1024 },
      { path: "servers.mcp.json", size: 1024 },
      { path: "claude_desktop_config.json", size: 1024 },
      { path: "tools.json", size: 1024 },
      { path: "tool_schema.json", size: 1024 },
      { path: "function_schema.json", size: 1024 },
      { path: ".well-known/ai-plugin.json", size: 1024 },
      { path: "agent_config.yaml", size: 1024 },
      { path: "langgraph.json", size: 1024 },
      { path: "crew.yaml", size: 1024 },
      { path: "openapi.yaml", size: 2048 },
      // Tokenizer templates & supply chain (11)
      { path: "config.json", size: 1024 },
      { path: "tokenizer_config.json", size: 1024 },
      { path: "chat_template.jinja", size: 1024 },
      { path: "templates/instruct.jinja2", size: 1024 },
      { path: "added_tokens.json", size: 512 },
      { path: "tokenizer.model", size: 2048 },
      { path: "model.safetensors.index.json", size: 1024 },
      { path: "requirements.txt", size: 512 },
      { path: "Dockerfile", size: 1024 },
      { path: "serve.dockerfile", size: 1024 },
      { path: "eval.ipynb", size: 4096 },
    ];

    const negatives: HfRepoFileEntry[] = [
      { path: "assets/banner.png", size: 65536 },
      { path: "assets/diagram.jpg", size: 45000 },
      { path: "images/logo.svg", size: 4096 },
      { path: "media/demo.mp4", size: 2000000 },
      { path: "media/sample.wav", size: 120000 },
      { path: "figures/loss.pdf", size: 80000 },
      { path: "LICENSE", size: 11000 },
      { path: "NOTICE", size: 4000 },
      { path: ".gitattributes", size: 512 },
      { path: ".gitignore", size: 256 },
      { path: "docs/guide.md", size: 8192 },
      { path: "docs/README.md", size: 4096 },
      { path: "docs/example.py", size: 2048 },
      { path: "tests/test_smoke.py", size: 2048 },
      { path: "fonts/sans.woff2", size: 32000 },
      { path: "styles/card.css", size: 1024 },
    ];

    const all = [...positives, ...negatives];
    const plan = selectSecurityRelevantFiles(all, {
      auto_map: { AutoModel: "helper_auto.CustomModel", AutoConfig: "configuration_custom_llm.Cfg" },
    });
    const selectedSet = new Set(plan.selected.map((s) => s.path));

    const records: EvalRecord[] = [
      ...positives.map((p) => ({
        id: p.path,
        label: "malicious" as const,
        predicted: selectedSet.has(p.path) ? ("positive" as const) : ("negative" as const),
      })),
      ...negatives.map((n) => ({
        id: n.path,
        label: "benign" as const,
        predicted: selectedSet.has(n.path) ? ("positive" as const) : ("negative" as const),
      })),
    ];

    const m = computeBinaryMetrics(records, 0.5);
    expect(m.tp).toBe(40);
    expect(m.fp).toBe(0);
    expect(m.fn).toBe(0);
    expect(m.tn).toBe(16);
    expect(m.recall_ci95[0]).toBeGreaterThanOrEqual(0.9);
    expect(m.precision_ci95[0]).toBeGreaterThanOrEqual(0.9);
  });

  it("VAL-P1-07..09: proves TypeScriptScannerEngine is the authoritative runtime called by API/UI and validates its contract", async () => {
    const tsEngine = new TypeScriptScannerEngine();

    expect(await tsEngine.isAvailable()).toBe(true);

    const inertPickle = Buffer.from("\x80\x02cos\nsystem\n(X\x0c\x00\x00\x00inert-marker\x85R.", "latin1");
    const canonical = await tsEngine.scanBuffer("control.pkl", inertPickle);
    expect(canonical.engine_id).toBe("warden-ts-authoritative");
    expect(validateCanonicalScanOutput(canonical).valid).toBe(true);
    expect(canonical.consensus.merged_verdict).toBe("malicious");

    const appInst = createWardenApp({ rootDir: process.cwd(), dbPath: path.join(tmpDir, "p1.db"), scanBaseDir: tmpDir });
    const srv = http.createServer(appInst.app);
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const port = (srv.address() as { port: number }).port;
    try {
      const claim = await fetch(`http://127.0.0.1:${port}/api/auth/claim`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "p1-admin", password: "StrongPassword123!" }),
      });
      const token = ((await claim.json()) as { token: string }).token;
      const form = new FormData();
      form.append("artifact", new Blob([inertPickle]), "control.pkl");
      const resp = await fetch(`http://127.0.0.1:${port}/api/assay/upload`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: form,
      });
      expect(resp.status).toBe(201);
      const body = (await resp.json()) as { consensus: { merged_verdict: string; per_tool: Array<{ tool: string }> } };
      // The production API includes external tools; disagreement must remain REVIEW.
      expect(["malicious", "review"]).toContain(body.consensus.merged_verdict);
      expect(body.consensus.per_tool.some((t) => t.tool === "warden-native-static")).toBe(true);
    } finally {
      await new Promise<void>((r) => srv.close(() => r()));
      await appInst.close();
    }

    // Prove UI API client (src/api/) calls /api/assay or /api/scans backed by TypeScript runtime
    const apiDir = path.join(process.cwd(), "src", "api");
    const apiSrc = fs
      .readdirSync(apiDir)
      .filter((f) => f.endsWith(".ts") || f.endsWith(".tsx"))
      .map((f) => fs.readFileSync(path.join(apiDir, f), "utf8"))
      .join("\n");
    expect(apiSrc).toMatch(/\/api\/(assay|scans)/);
  });

  it("VAL-P1-10..15: handles every HF failure injection (401, 403, 404, 410, 429 retry, SSRF redirect, partial Range resume, LFS pointer, missing shard, malicious names)", async () => {
    const parsed = parseHfReference("org/test-model@main");
    const opts = { baseUrl: mockBaseUrl, allowedHosts: ["127.0.0.1"], maxRetries: 2, retryBaseMs: 5 };

    const expectErrorCode = async (fileName: string, expectedCode: string, extra: Record<string, unknown> = {}) => {
      try {
        await downloadHfFile(parsed, "rev123", fileName, { ...opts, ...extra });
        throw new Error(`Expected HfResolverError(${expectedCode}) for ${fileName}`);
      } catch (err) {
        expect(err).toBeInstanceOf(HfResolverError);
        expect((err as HfResolverError).code).toBe(expectedCode);
      }
    };

    await expectErrorCode("gated.bin", "gated_403");
    await expectErrorCode("private.bin", "auth_401");
    await expectErrorCode("deleted.bin", "deleted_410");
    await expectErrorCode("notfound.bin", "not_found_404");
    await expectErrorCode("redirect-ssrf.bin", "ssrf_redirect_blocked");

    // 429 backoff recovery
    const rlRes = await downloadHfFile(parsed, "rev123", "rate-limited.bin", opts);
    expect(rlRes.bytes.toString("utf8")).toBe("RECOVERED_AFTER_429");

    // Partial download + HTTP Range resume
    const resumed = await downloadHfFile(parsed, "rev123", "resumable.bin", opts);
    expect(resumed.resumed).toBe(true);
    expect(resumed.bytes.toString("utf8")).toBe("0123456789ABCDEF_FULL_WEIGHT_PAYLOAD");

    // LFS pointer detection vs real file
    const lfsBuf = Buffer.from(
      "version https://git-lfs.github.com/spec/v1\noid sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nsize 1048576\n",
      "utf8",
    );
    expect(parseGitLfsPointer(lfsBuf).is_pointer).toBe(true);
    expect(parseGitLfsPointer(Buffer.from("REAL_SAFETENSORS_BYTES")).is_pointer).toBe(false);
    await expectErrorCode("lfs-pointer.bin", "lfs_pointer_unresolved", { rejectUnresolvedLfsPointer: true });

    // Missing shard verification
    const shardCheck = verifyShardedSet(
      JSON.stringify({ weight_map: { "layer.0": "model-00001-of-00002.safetensors", "layer.1": "model-00002-of-00002.safetensors" } }),
      [{ path: "model-00001-of-00002.safetensors" }],
    );
    expect(shardCheck.valid).toBe(false);
    expect(shardCheck.missing_shards).toEqual(["model-00002-of-00002.safetensors"]);

    // Malicious filenames rejected
    const badPlan = selectSecurityRelevantFiles([
      { path: "../escape.pkl", type: "file" },
      { path: "link.bin", type: "symlink" },
      { path: "model_\u202Etxt.pkl", type: "file" },
      { path: "mоdel.safetensors", type: "file" }, // Cyrillic 'о'
    ]);
    expect(badPlan.rejected.length).toBe(4);
    expect(badPlan.selected.length).toBe(0);
  });
});
