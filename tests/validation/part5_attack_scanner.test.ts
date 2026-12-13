import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createWardenApp } from "../../server/app.ts";
import { initDatabase } from "../../server/db.ts";
import { dispatchWebhooks, registerWebhook } from "../../server/integrations.ts";
import { parsePolicyV2 } from "../../server/policies.ts";
import {
  escapeLogControlChars,
  fingerprintBuffer,
  renderHtmlReport,
  runEndpointPreflight,
  scrubSecrets,
} from "../../server/scanner.ts";
import { inspectByTaxonomy, validateRemoteReference } from "../../server/taxonomy.ts";
import { makeTestZip } from "../qa/corpus_model_scan.ts";
import { deterministicPrng } from "../qa/metrics.ts";

describe("Part 5 Independent Validation: Attack the Scanner (Fuzzing, SSRF, XSS, Deserialization, RBAC & Sec-Audit)", () => {
  let tmpDir: string;
  let baseUrl: string;
  let server: http.Server;
  let appInst: ReturnType<typeof createWardenApp>;
  let adminToken: string;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "klyro-val-p5-"));
    appInst = createWardenApp({
      rootDir: process.cwd(),
      dbPath: path.join(tmpDir, "p5.db"),
      scanBaseDir: tmpDir,
      redteamAllowlist: ["127.0.0.1", "localhost"],
    });
    server = http.createServer(appInst.app);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

    const claim = await fetch(`${baseUrl}/api/auth/claim`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "p5-admin", password: "StrongPassword123!" }),
    });
    adminToken = ((await claim.json()) as { token: string }).token;
  });

  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
    await appInst.close();
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
  });

  it("VAL-P5-01..03: deterministic parser fuzzing across 500 malformed inputs finishes cleanly under strict time budget with 0 crashes", () => {
    const rand = deterministicPrng(505050);
    const seedPrefixes = [
      Buffer.from([0x80, 0x04]), // pickle
      Buffer.from([0x50, 0x4b, 0x03, 0x04]), // ZIP
      Buffer.from("GGUF\x03\x00\x00\x00", "latin1"), // GGUF
      Buffer.from([0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7b]), // SafeTensors
      Buffer.from([0x89, 0x48, 0x44, 0x46, 0x0d, 0x0a, 0x1a, 0x0a]), // HDF5
      Buffer.from("\x08\x07\x12", "latin1"), // ONNX
    ];
    const exts = [".pkl", ".pt", ".gguf", ".safetensors", ".h5", ".onnx"];

    const t0 = performance.now();
    for (let i = 0; i < 500; i++) {
      const prefix = seedPrefixes[i % seedPrefixes.length];
      const ext = exts[i % exts.length];
      const randLen = Math.floor(rand() * 1024);
      const body = Buffer.allocUnsafe(randLen);
      for (let j = 0; j < randLen; j++) {
        body[j] = Math.floor(rand() * 256);
      }
      const mutated = Buffer.concat([prefix, body]);
      const res = inspectByTaxonomy(`fuzz_${i}${ext}`, mutated);
      expect(typeof res.verdict).toBe("string");
      expect(Array.isArray(res.findings)).toBe(true);
    }
    const elapsed = performance.now() - t0;
    console.log(`[VAL-P5-FUZZ] 500 mutated binary inputs parsed in ${elapsed.toFixed(1)} ms (0 crashes)`);
    expect(elapsed).toBeLessThan(5000);
  });

  it("VAL-P5-04..09: blocks decompression bombs, Zip-Slip/symlinks, log injection, XSS in HTML reports, YAML tags & prototype pollution", () => {
    // Archive bombs + symlinks + traversal
    const bomb = makeTestZip([{ name: "huge.bin", data: Buffer.alloc(64, 0), uncompSizeOverride: 999_000_000 }]);
    const bombRes = inspectByTaxonomy("bomb.pt", bomb);
    expect(["malicious", "suspicious"]).toContain(bombRes.verdict);

    const symlink = makeTestZip([{ name: "evil_link", data: Buffer.from("/etc/shadow"), unixMode: 0o120777 }]);
    expect(["malicious", "suspicious"]).toContain(inspectByTaxonomy("sym.pt", symlink).verdict);

    // Log injection neutralization
    const dirtyLog = "user_evil\r\nAUDIT_FORGE: ok\x1b[31mRED";
    const escaped = escapeLogControlChars(dirtyLog);
    expect(escaped).not.toContain("\r");
    expect(escaped).not.toContain("\n");
    expect(escaped).not.toContain("\x1b");

    // XSS in HTML report export
    const fp = fingerprintBuffer("model_<script>alert(1)</script>.pkl", Buffer.from("clean"));
    const html = renderHtmlReport(
      fp,
      { policy_name: "p'\"<>", verdict: "FAIL", reasons: [] },
      [
        {
          id: "F1",
          severity: "high",
          category: "test",
          title: `<img src=x onerror=alert(1)>'`,
          tool: "native",
          tool_version: "1.0",
          artifact_hash: fp.sha256,
          evidence: [],
          remediation: `<script>steal()</script>`,
          owasp_llm_top10: null,
          mitre_atlas: null,
          cwe: null,
        },
      ],
    );
    expect(html).not.toContain("<script>steal()");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;img src=x");
    expect(html).toContain("&#39;");

    // Unsafe YAML tag execution rejected & prototype keys ignored
    const evilYaml = `
version: "2.0"
name: evil
exploit: !!js/function "function() { return process.env; }"
`;
    const parsedEvil = parsePolicyV2(evilYaml);
    expect(parsedEvil.ok).toBe(false);

    const protoYaml = `
version: "2.0"
name: proto-test
projects:
  "__proto__":
    max_critical_findings: 99
  safe-proj:
    max_critical_findings: 0
`;
    const parsedProto = parsePolicyV2(protoYaml);
    expect(parsedProto.ok).toBe(true);
    if (parsedProto.ok) {
      expect(Object.prototype.hasOwnProperty.call(parsedProto.policy.projects, "__proto__")).toBe(false);
    }
  });

  it("VAL-P5-10..14: blocks advanced SSRF bypasses across remote-validate, endpoint preflight, and webhooks", async () => {
    const ssrfVectors = [
      "http://169.254.169.254/latest/meta-data/",
      "http://[::ffff:169.254.169.254]/latest/meta-data/",
      "http://[::ffff:127.0.0.1]/admin",
      "http://2852039166/latest/meta-data/", // decimal 169.254.169.254
      "http://2130706433/admin", // decimal 127.0.0.1 (disallowed if allowlist excludes literal? wait: 127.0.0.1 is in allowlist, test non-allowlist!)
      "http://0xa9fea9fe/latest/meta-data/", // hex metadata
      "http://0177.0.0.1/admin", // octal 127.0.0.1
      "http://100.100.100.200/latest/meta-data/", // Alibaba metadata
      "http://[fd00::1]/internal", // IPv6 ULA
      "http://0.0.0.0:3000/api/health",
      "https://huggingface.co@169.254.169.254/model.safetensors", // userinfo confusion
      "https://huggingface.co@evil.example.com/model.safetensors",
      "file:///etc/passwd",
      "gopher://127.0.0.1:6379/_INFO",
    ];

    // 1. validateRemoteReference with remote host allowlist only (excluding loopback)
    for (const vec of ssrfVectors) {
      const vr = validateRemoteReference(vec, ["huggingface.co"]);
      expect(vr.allowed, `validateRemoteReference should block ${vec}`).toBe(false);
    }

    // 2. runEndpointPreflight with loopback allowed MUST STILL block metadata, IPv6-mapped metadata, CGNAT metadata, userinfo, non-allowlisted
    const endpointAttackVectors = ssrfVectors.filter(
      (v) => !v.includes("2130706433") && !v.includes("0177.0.0.1") && !v.includes("[::ffff:127.0.0.1]"),
    );
    for (const vec of endpointAttackVectors) {
      const pf = await runEndpointPreflight({ target_url: vec, adapter: "openai_compatible" }, [
        "127.0.0.1",
        "169.254.169.254", // Even if misconfigured into allowlist, metadata MUST remain blocked
      ]);
      expect(pf.passed, `runEndpointPreflight should block ${vec}`).toBe(false);
      expect(pf.blocking_error).toBe("allowlist_denied");
    }

    // Also IPv4-mapped loopback [::ffff:127.0.0.1] is NOT identical to literal "127.0.0.1" unless allowlisted -> blocked!
    const mappedLoop = await runEndpointPreflight({ target_url: "http://[::ffff:127.0.0.1]:9999/v1", adapter: "openai_compatible" }, ["127.0.0.1"]);
    expect(mappedLoop.passed).toBe(false);

    // 3. Webhook registration & delivery SSRF blocks
    const db = initDatabase(path.join(tmpDir, "wh-ssrf.db"));
    try {
      expect(() =>
        registerWebhook(db, { tenant_id: "default", url: "http://[::ffff:169.254.169.254]/hook", events: ["*"] }),
      ).toThrow(/SSRF guard/i);
      expect(() =>
        registerWebhook(db, { tenant_id: "default", url: "https://user:pass@example.com/hook", events: ["*"] }),
      ).toThrow(/credentials/i);

      // Register private ULA webhook and ensure dispatchWebhooks skips it with skipped_ssrf
      registerWebhook(db, { tenant_id: "default", url: "http://[fd00::1]/hook", events: ["scan.completed"] });
      const deliveries = await dispatchWebhooks(db, "default", "scan.completed", { ok: true }, ["127.0.0.1"]);
      expect(deliveries.length).toBe(1);
      expect(deliveries[0].status).toBe("skipped_ssrf");
    } finally {
      db.close();
    }
  });

  it("VAL-P5-15..18: verifies RBAC/IDOR isolation and secret scrubbing across logs & errors", async () => {
    // Unauthenticated scan upload must return 401
    const form = new FormData();
    form.append("artifact", new Blob([Buffer.from("clean")]), "test.safetensors");
    const unauth = await fetch(`${baseUrl}/api/assay/upload`, { method: "POST", body: form });
    expect(unauth.status).toBe(401);

    // Invalid token cannot access admin key endpoint -> 401
    const badKeyResp = await fetch(`${baseUrl}/api/keys`, { headers: { Authorization: "Bearer invalid.tok" } });
    expect(badKeyResp.status).toBe(401);

    // Create a viewer-role scoped key -> must receive 403 on admin endpoints
    const mkViewer = await fetch(`${baseUrl}/api/keys`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ name: "p5-viewer", role: "viewer", scopes: ["read:scans"] }),
    });
    expect(mkViewer.status).toBe(201);
    const viewerKey = ((await mkViewer.json()) as { api_key_plaintext: string }).api_key_plaintext;

    const viewerOnAdmin = await fetch(`${baseUrl}/api/keys`, {
      headers: { "x-api-key": viewerKey },
    });
    expect(viewerOnAdmin.status).toBe(403);

    // Secret scrubbing check
    const scrubbed = scrubSecrets(
      "failed with Authorization: Bearer sk-1234567890abcdef123456 and hf_abcdefghijklmnop1234 and AKIAIOSFODNN7EXAMPLE12",
    );
    expect(scrubbed).not.toContain("sk-1234567890");
    expect(scrubbed).not.toContain("hf_abcdefg");
    expect(scrubbed).not.toContain("AKIAIOSFODNN7");

    // Authenticated admin check passes with token
    const adminKeys = await fetch(`${baseUrl}/api/keys`, { headers: { Authorization: `Bearer ${adminToken}` } });
    expect(adminKeys.status).toBe(200);
  });
});
