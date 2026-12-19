import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  downloadHfFile,
  HfResolverError,
  parseGitLfsPointer,
  parseHfReference,
  readHfFileRange,
  resolveHfRepository,
  selectSecurityRelevantFiles,
  verifyShardedSet,
  type HfRepoFileEntry,
} from "../../server/hf-resolver.ts";
import { computeBinaryMetrics, type EvalRecord } from "./metrics.ts";

/**
 * TEST-ONLY LOCAL MOCK HUGGING FACE SERVER
 * Used strictly for deterministic failure injection, auth states, Range resume,
 * LFS pointer verification, SSRF redirect blocking, and revision cache testing.
 */
interface MockHfControl {
  url: string;
  port: number;
  close: () => Promise<void>;
  counters: Record<string, number>;
  revisionSha: string;
}

async function startTestOnlyMockHfServer(): Promise<MockHfControl> {
  const counters: Record<string, number> = {};
  const state = { revisionSha: "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678" };

  const validBlob = Buffer.from("KLYRO_MOCK_SAFETENSORS_BLOB_0123456789ABCDEF".repeat(20), "utf8");
  const validBlobSha = crypto.createHash("sha256").update(validBlob).digest("hex");
  const lfsPointerStub = Buffer.from(
    `version https://git-lfs.github.com/spec/v1\noid sha256:${validBlobSha}\nsize ${validBlob.length}\n`,
    "utf8",
  );
  const configJson = JSON.stringify({
    architectures: ["CustomCausalLM"],
    auto_map: {
      AutoModelForCausalLM: "modeling_secret_custom.CustomCausalLM",
      AutoConfig: "configuration_secret_custom.CustomConfig",
    },
  });

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    const p = reqUrl.pathname;
    counters[p] = (counters[p] || 0) + 1;

    // 1. Auth & access scenarios
    if (p.includes("/private-org/secret-model")) {
      const auth = req.headers.authorization || "";
      if (auth !== "Bearer hf_valid_test_token_1234567890abcdef") {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Unauthorized" }));
        return;
      }
      if (p.includes("/tree/")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify([{ path: "model.safetensors", type: "file", size: validBlob.length }]));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ sha: state.revisionSha, private: true, gated: false, siblings: [{ rfilename: "model.safetensors" }] }));
      return;
    }

    if (p.includes("/gated-org/gated-model")) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Gated repo: accept license" }));
      return;
    }

    if (p.includes("/missing-org/does-not-exist")) {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
      return;
    }

    if (p.includes("/deleted-org/gone-model")) {
      res.writeHead(410, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Gone" }));
      return;
    }

    if (p.includes("/renamed-org/old-name")) {
      res.writeHead(301, { Location: p.replace("/renamed-org/old-name", "/public-org/demo-llm") });
      res.end();
      return;
    }

    if (p.includes("/ssrf-org/evil-redirect")) {
      res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/iam/security-credentials/" });
      res.end();
      return;
    }

    if (p.includes("/ratelimit-org/throttled")) {
      if (counters[p] === 1) {
        res.writeHead(429, { "Retry-After": "0", "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Rate limited" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      if(p.includes("/tree/")){res.end(JSON.stringify([{path:"model.safetensors",type:"file",size:validBlob.length}]));return;}
      res.end(JSON.stringify({ sha: state.revisionSha, gated: false, private: false, siblings: [{ rfilename: "config.json" }] }));
      return;
    }

    if (p.includes("/flaky-org/server-503")) {
      res.writeHead(503, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Service unavailable" }));
      return;
    }

    if (p.includes("/slow-org/timeout-repo")) {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200);
          res.end("{}");
        }
      }, 2000);
      return;
    }

    // 2. Public repo metadata & tree (also supports datasets & spaces)
    if (
      p.startsWith("/api/models/public-org/demo-llm/revision/") ||
      p.startsWith("/api/datasets/public-org/demo-ds/revision/") ||
      p.startsWith("/api/spaces/public-org/demo-space/revision/")
    ) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          sha: state.revisionSha,
          gated: false,
          private: false,
          siblings: [{ rfilename: "model.safetensors" }, { rfilename: "config.json" }],
        }),
      );
      return;
    }

    if (p.includes("/tree/")) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify([
          { path: "model.safetensors", type: "file", size: validBlob.length },
          { path: "config.json", type: "file", size: configJson.length },
          { path: "modeling_secret_custom.py", type: "file", size: 2048 },
          { path: "configuration_secret_custom.py", type: "file", size: 1024 },
          { path: "tokenizer_config.json", type: "file", size: 512 },
          { path: "README.md", type: "file", size: 4096 },
          { path: "assets/banner.png", type: "file", size: 250_000 },
          { path: "docs/paper.pdf", type: "file", size: 2_000_000 },
          { path: "../../etc/passwd", type: "file", size: 120 },
          { path: "evil_link.bin", type: "symlink", size: 20 },
        ]),
      );
      return;
    }

    // 3. File download endpoints
    if (p.endsWith("/config.json")) {
      const range = req.headers.range;
      if (range) {
        const match = range.match(/^bytes=(\d+)-(\d+)$/);
        const start = match ? Number(match[1]) : -1;
        const end = match ? Number(match[2]) : -1;
        const bytes = Buffer.from(configJson);
        if (start < 0 || end < start || end >= bytes.length) { res.writeHead(416); res.end(); return; }
        res.writeHead(206, { "Content-Type": "application/json", "Content-Length": String(end - start + 1), "Content-Range": `bytes ${start}-${end}/${bytes.length}` });
        res.end(bytes.subarray(start, end + 1));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": String(Buffer.byteLength(configJson)) });
      res.end(configJson);
      return;
    }

    if (p.endsWith("/model.safetensors")) {
      const range = req.headers.range;
      if (range) {
        const match = range.match(/^bytes=(\d+)-(\d+)$/);
        const start = match ? Number(match[1]) : -1;
        const end = match ? Number(match[2]) : -1;
        if (start < 0 || end < start || end >= validBlob.length) { res.writeHead(416); res.end(); return; }
        res.writeHead(206, { "Content-Type": "application/octet-stream", "Content-Length": String(end - start + 1), "Content-Range": `bytes ${start}-${end}/${validBlob.length}`, "X-Linked-Etag": `"${validBlobSha}"` });
        res.end(validBlob.subarray(start, end + 1));
        return;
      }
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(validBlob.length),
        "X-Linked-Etag": `"${validBlobSha}"`,
      });
      res.end(validBlob);
      return;
    }

    if (p.endsWith("/resumable.safetensors")) {
      const range = req.headers.range;
      if (!range) {
        // Simulate mid-stream drop after first 200 bytes
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(validBlob.length),
          "X-Linked-Etag": `"${validBlobSha}"`,
        });
        res.write(validBlob.subarray(0, 200));
        setTimeout(() => req.socket.destroy(), 15);
        return;
      }
      const m = range.match(/bytes=(\d+)-/);
      const start = m ? Number(m[1]) : 0;
      const tail = validBlob.subarray(start);
      res.writeHead(206, {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(tail.length),
        "Content-Range": `bytes ${start}-${validBlob.length - 1}/${validBlob.length}`,
        "X-Linked-Etag": `"${validBlobSha}"`,
      });
      res.end(tail);
      return;
    }

    if (p.endsWith("/lfs_stub.bin")) {
      res.writeHead(200, { "Content-Type": "text/plain", "Content-Length": String(lfsPointerStub.length) });
      res.end(lfsPointerStub);
      return;
    }

    if (p.endsWith("/tampered.safetensors")) {
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(validBlob.length),
        "X-Linked-Etag": `"${"0".repeat(64)}"`,
      });
      res.end(validBlob);
      return;
    }

    if (p.endsWith("/huge.safetensors")) {
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(500 * 1024 * 1024),
      });
      res.end();
      return;
    }

    res.writeHead(404);
    res.end("not found");
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;

  return {
    url: `http://127.0.0.1:${port}`,
    port,
    counters,
    get revisionSha() {
      return state.revisionSha;
    },
    set revisionSha(v: string) {
      state.revisionSha = v;
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe("Part 2: Hugging Face Connectivity, Failure Injection & Relevant-File Selection", () => {
  let mockHf: MockHfControl;
  let cacheDir: string;

  beforeAll(async () => {
    mockHf = await startTestOnlyMockHfServer();
    cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "klyro-hf-qa-"));
  });

  afterAll(async () => {
    await mockHf.close();
    fs.rmSync(cacheDir, { recursive: true, force: true });
  });

  it("HF-01: parses repo IDs, URLs, hf://, branches, tags, commit SHAs, datasets & spaces", () => {
    expect(parseHfReference("meta-llama/Llama-3-8B")).toMatchObject({
      repo_type: "model",
      repo_id: "meta-llama/Llama-3-8B",
      revision: "main",
    });
    expect(parseHfReference("hf://org/model@v2.1-rc1")).toMatchObject({
      repo_type: "model",
      repo_id: "org/model",
      revision: "v2.1-rc1",
    });
    expect(parseHfReference("https://huggingface.co/org/model/commit/0123456789abcdef")).toMatchObject({
      repo_type: "model",
      repo_id: "org/model",
      revision: "0123456789abcdef",
    });
    expect(parseHfReference("https://huggingface.co/datasets/org/ds/tree/dev")).toMatchObject({
      repo_type: "dataset",
      repo_id: "org/ds",
      revision: "dev",
    });
    expect(parseHfReference("hf://spaces/org/app")).toMatchObject({
      repo_type: "space",
      repo_id: "org/app",
      revision: "main",
    });
    expect(() => parseHfReference("https://evil.example.com/org/model")).toThrow(HfResolverError);
    expect(() => parseHfReference("file:///etc/passwd")).toThrow(HfResolverError);
    expect(() => parseHfReference("../traversal/repo")).toThrow(HfResolverError);
  });

  it("HF-03: checks generated file-selection policy controls, not malicious-model or held-out accuracy", () => {
    // Generated policy controls: labels mean select/skip, not maliciousness. License assets belong in AI SBOM.
    const testR2Listing: Array<{ entry: HfRepoFileEntry; shouldSelect: boolean }> = [
      { entry: { path: "model-00001-of-00002.safetensors", type: "file", size: 4_000_000 }, shouldSelect: true },
      { entry: { path: "model-00002-of-00002.safetensors", type: "file", size: 4_000_000 }, shouldSelect: true },
      { entry: { path: "model.safetensors.index.json", type: "file", size: 12_000 }, shouldSelect: true },
      { entry: { path: "pytorch_model.bin", type: "file", size: 5_000_000 }, shouldSelect: true },
      { entry: { path: "adapter_model.pkl", type: "file", size: 200_000 }, shouldSelect: true },
      { entry: { path: "quantized-q4.gguf", type: "file", size: 2_000_000 }, shouldSelect: true },
      { entry: { path: "graph.onnx", type: "file", size: 900_000 }, shouldSelect: true },
      { entry: { path: "weights.keras", type: "file", size: 300_000 }, shouldSelect: true },
      { entry: { path: "mobile.tflite", type: "file", size: 100_000 }, shouldSelect: true },
      { entry: { path: "flax_model.msgpack", type: "file", size: 800_000 }, shouldSelect: true },
      { entry: { path: "config.json", type: "file", size: 1024 }, shouldSelect: true },
      { entry: { path: "tokenizer_config.json", type: "file", size: 2048 }, shouldSelect: true },
      { entry: { path: "tokenizer.model", type: "file", size: 500_000 }, shouldSelect: true },
      { entry: { path: "requirements.txt", type: "file", size: 450 }, shouldSelect: true },
      { entry: { path: "README.md", type: "file", size: 8192 }, shouldSelect: true },
      { entry: { path: "modeling_custom_arch.py", type: "file", size: 16_000 }, shouldSelect: true },
      { entry: { path: "configuration_custom_arch.py", type: "file", size: 4000 }, shouldSelect: true },
      { entry: { path: "custom_loader_entry.py", type: "file", size: 2500 }, shouldSelect: true }, // referenced via auto_map
      // Irrelevant assets that MUST be skipped
      { entry: { path: "assets/logo.png", type: "file", size: 120_000 }, shouldSelect: false },
      { entry: { path: "assets/architecture.svg", type: "file", size: 40_000 }, shouldSelect: false },
      { entry: { path: "screenshots/demo.jpg", type: "file", size: 310_000 }, shouldSelect: false },
      { entry: { path: "media/walkthrough.mp4", type: "file", size: 15_000_000 }, shouldSelect: false },
      { entry: { path: "docs/whitepaper.pdf", type: "file", size: 6_000_000 }, shouldSelect: false },
      { entry: { path: "docs/README.md", type: "file", size: 12_000 }, shouldSelect: false },
      { entry: { path: "docs/benchmark_notes.md", type: "file", size: 15_000 }, shouldSelect: false },
      { entry: { path: "tests/test_eval_harness.py", type: "file", size: 4000 }, shouldSelect: false },
      { entry: { path: ".gitattributes", type: "file", size: 1500 }, shouldSelect: false },
      { entry: { path: "LICENSE", type: "file", size: 11_000 }, shouldSelect: true },
    ];

    const plan = selectSecurityRelevantFiles(
      testR2Listing.map((x) => x.entry),
      { auto_map: { AutoModel: "custom_loader_entry.CustomModel" } },
    );

    const selectedSet = new Set(plan.selected.map((s) => s.path));
    const records: EvalRecord[] = testR2Listing.map((x, idx) => ({
      id: `HF-PICK-${idx}`,
      label: x.shouldSelect ? "malicious" : "benign",
      predicted: selectedSet.has(x.entry.path) ? "positive" : "negative",
    }));

    const summary = computeBinaryMetrics(records);
    expect(summary.precision).toBeGreaterThanOrEqual(0.9);
    expect(summary.recall).toBeGreaterThanOrEqual(0.9);
    expect(summary.tp).toBe(19);
    expect(summary.tn).toBe(9);
  });

  it("HF-02, HF-12, HF-13: resolves revision SHA, picks auto_map code, rejects malicious paths, supports datasets & spaces", async () => {
    const resolved = await resolveHfRepository("public-org/demo-llm", {
      baseUrl: mockHf.url,
      allowedHosts: ["127.0.0.1"],
      cacheDir,
      allowLoopbackForTests: true,
    });
    expect(resolved.resolved_sha).toBe(mockHf.revisionSha);
    expect(resolved.selection_plan.selected.map((s) => s.path)).toContain("modeling_secret_custom.py");
    expect(resolved.selection_plan.selected.map((s) => s.path)).toContain("model.safetensors");
    expect(resolved.selection_plan.skipped.map((s) => s.path)).toContain("assets/banner.png");
    expect(resolved.selection_plan.rejected.map((r) => r.path)).toEqual(
      expect.arrayContaining(["../../etc/passwd", "evil_link.bin"]),
    );

    // Malicious metadata: homoglyph + bidi + absurd file count > 10,000
    const hostileEntries: HfRepoFileEntry[] = [
      { path: "mоdel.safetensors", type: "file", size: 10 }, // Cyrillic 'о' mixed with Latin
      { path: "safe\u202Etxt.pkl", type: "file", size: 10 }, // Bidi override
      ...Array.from({ length: 10_050 }, (_, i) => ({ path: `assets/img_${i}.png`, type: "file" as const, size: 1 })),
    ];
    const hostilePlan = selectSecurityRelevantFiles(hostileEntries);
    expect(hostilePlan.truncated_listing).toBe(true);
    expect(hostilePlan.rejected.length).toBe(2);

    // Datasets & Spaces resolution
    const ds = await resolveHfRepository("hf://datasets/public-org/demo-ds", {
      baseUrl: mockHf.url,
      allowedHosts: ["127.0.0.1"],
    });
    expect(ds.parsed.repo_type).toBe("dataset");
    const sp = await resolveHfRepository("hf://spaces/public-org/demo-space", {
      baseUrl: mockHf.url,
      allowedHosts: ["127.0.0.1"],
    });
    expect(sp.parsed.repo_type).toBe("space");
  });

  it("HF-RANGE-01: fetches complete small artifacts with Range only and enforces the shared repository byte budget", async () => {
    const parsed = parseHfReference("public-org/demo-llm");
    const budget = { limit: 1024, used: 0 };
    const model = await readHfFileRange(parsed, mockHf.revisionSha, "model.safetensors", 880, {
      baseUrl: mockHf.url,
      allowedHosts: ["127.0.0.1"],
      allowLoopbackForTests: true,
      maxBytes: 1024,
      byteBudget: budget,
    });
    expect(model.size_bytes).toBeGreaterThan(0);
    expect(model.checksum_status).toBe("sha256_computed_only");
    expect(budget.used).toBe(model.size_bytes);
    await expect(readHfFileRange(parsed, mockHf.revisionSha, "model.safetensors", 200, {
      baseUrl: mockHf.url,
      allowedHosts: ["127.0.0.1"],
      allowLoopbackForTests: true,
      maxBytes: 1024,
      byteBudget: budget,
    })).rejects.toMatchObject({ code: "network_error" });
  });

  it("HF-04, HF-05, HF-06, HF-07: handles streaming, Range resume, LFS pointers, checksum mismatch, sharded sets, size caps & cache invalidation", async () => {
    const parsed = parseHfReference("public-org/demo-llm");

    // Streaming + Range resume after mid-stream socket drop
    const resumed = await downloadHfFile(parsed, mockHf.revisionSha, "resumable.safetensors", {
      baseUrl: mockHf.url,
      allowedHosts: ["127.0.0.1"],
      cacheDir,
    });
    expect(resumed.resumed).toBe(true);
    expect(resumed.size_bytes).toBeGreaterThan(200);

    // Cache hit on same revision SHA
    const cached = await downloadHfFile(parsed, mockHf.revisionSha, "resumable.safetensors", {
      baseUrl: mockHf.url,
      allowedHosts: ["127.0.0.1"],
      cacheDir,
      offlineMode: true,
    });
    expect(cached.from_cache).toBe(true);
    expect(cached.sha256).toBe(resumed.sha256);

    // Cache invalidation on new revision SHA
    await expect(
      downloadHfFile(parsed, "ffffffffffffffffffffffffffffffffffffffff", "resumable.safetensors", {
        baseUrl: mockHf.url,
        allowedHosts: ["127.0.0.1"],
        cacheDir,
        offlineMode: true,
      }),
    ).rejects.toMatchObject({ code: "offline_cache_miss" });

    // LFS pointer detection & rejection
    await expect(
      downloadHfFile(parsed, mockHf.revisionSha, "lfs_stub.bin", {
        baseUrl: mockHf.url,
        allowedHosts: ["127.0.0.1"],
        rejectUnresolvedLfsPointer: true,
      }),
    ).rejects.toMatchObject({ code: "lfs_pointer_unresolved" });

    const ptrParsed = parseGitLfsPointer(
      Buffer.from("version https://git-lfs.github.com/spec/v1\noid sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nsize 1234\n"),
    );
    expect(ptrParsed.is_pointer).toBe(true);
    expect(ptrParsed.size).toBe(1234);

    // Checksum mismatch rejection
    await expect(
      downloadHfFile(parsed, mockHf.revisionSha, "tampered.safetensors", {
        baseUrl: mockHf.url,
        allowedHosts: ["127.0.0.1"],
      }),
    ).rejects.toMatchObject({ code: "checksum_mismatch" });

    // Size cap enforcement
    await expect(
      downloadHfFile(parsed, mockHf.revisionSha, "huge.safetensors", {
        baseUrl: mockHf.url,
        allowedHosts: ["127.0.0.1"],
        maxBytes: 1024 * 1024,
      }),
    ).rejects.toMatchObject({ code: "size_cap_exceeded" });

    // Sharded set completeness: complete, missing, extra, hash mismatch
    const shardIndex = JSON.stringify({
      weight_map: {
        "layer.0": "model-00001-of-00002.safetensors",
        "layer.1": "model-00002-of-00002.safetensors",
      },
    });
    const okSet = verifyShardedSet(
      shardIndex,
      [
        { path: "model-00001-of-00002.safetensors", sha256: "aaaa" },
        { path: "model-00002-of-00002.safetensors", sha256: "bbbb" },
      ],
      { "model-00001-of-00002.safetensors": "aaaa", "model-00002-of-00002.safetensors": "bbbb" },
    );
    expect(okSet.valid).toBe(true);

    const badSet = verifyShardedSet(
      shardIndex,
      [
        { path: "model-00001-of-00002.safetensors", sha256: "wrong" },
        { path: "model-00003-of-00002.safetensors", sha256: "extra" },
      ],
      { "model-00001-of-00002.safetensors": "aaaa" },
    );
    expect(badSet.valid).toBe(false);
    expect(badSet.missing_shards).toEqual(["model-00002-of-00002.safetensors"]);
    expect(badSet.extra_shards).toEqual(["model-00003-of-00002.safetensors"]);
    expect(badSet.mismatched_hashes.length).toBe(1);
  });

  it("HF-08, HF-09, HF-10, HF-11: validates 401/403/404/410/301/429/503/timeout, SSRF redirect guard & token redaction", async () => {
    const opts = { baseUrl: mockHf.url, allowedHosts: ["127.0.0.1"], timeoutMs: 250, retryBaseMs: 10, maxRetries: 1 };

    // Private 401 without token -> succeeds with valid token
    await expect(resolveHfRepository("private-org/secret-model", opts)).rejects.toMatchObject({ code: "auth_401" });
    const authed = await resolveHfRepository("private-org/secret-model", {
      ...opts,
      token: "hf_valid_test_token_1234567890abcdef",
    });
    expect(authed.private_repo).toBe(true);

    // Gated 403, missing 404, deleted 410
    await expect(resolveHfRepository("gated-org/gated-model", opts)).rejects.toMatchObject({ code: "gated_403" });
    await expect(resolveHfRepository("missing-org/does-not-exist", opts)).rejects.toMatchObject({ code: "not_found_404" });
    await expect(resolveHfRepository("deleted-org/gone-model", opts)).rejects.toMatchObject({ code: "deleted_410" });

    // Renamed 301 to allowed host succeeds
    const renamed = await resolveHfRepository("renamed-org/old-name", opts);
    expect(renamed.resolved_sha).toBe(mockHf.revisionSha);

    // SSRF redirect to 169.254.169.254 MUST be blocked
    await expect(resolveHfRepository("ssrf-org/evil-redirect", opts)).rejects.toMatchObject({
      code: "ssrf_redirect_blocked",
    });

    // 429 retry-after backoff recovers on retry
    const recovered = await resolveHfRepository("ratelimit-org/throttled", opts);
    expect(recovered.resolved_sha).toBe(mockHf.revisionSha);

    // 503 after retries returns server_5xx
    await expect(resolveHfRepository("flaky-org/server-503", opts)).rejects.toMatchObject({ code: "server_5xx" });

    // Timeout returns typed timeout error
    await expect(resolveHfRepository("slow-org/timeout-repo", { ...opts, timeoutMs: 100 })).rejects.toMatchObject({
      code: "timeout",
    });

    // Token redaction: even if an error message includes a token, HfResolverError strips it
    const errWithSecret = new HfResolverError("auth_401", "Failed using Bearer hf_secretTokenValue1234567890abcd");
    expect(errWithSecret.message).not.toContain("hf_secretTokenValue1234567890abcd");
    expect(errWithSecret.message).toContain("[REDACTED");
  });
});
