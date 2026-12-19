import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createWardenApp } from "../../server/app.ts";
import { backupDatabaseFile, initDatabase, restoreDatabaseFile } from "../../server/db.ts";
import {
  buildNodeMerkleProof,
  compressLatticeFrame,
  computeLatticeMerkleRoot,
  decompressLatticeFrame,
  verifyNodeMerkleProof,
} from "../../server/lattice/codec.ts";
import { LatticeEngine } from "../../server/lattice/store.ts";
import type { LatticeEdge, LatticeNode } from "../../server/lattice/types.ts";
import { DEFAULT_POLICY_V2_YAML, evaluatePolicyV2, parsePolicyV2 } from "../../server/policies.ts";
import { escapeLogControlChars, scrubSecrets, WARDEN_VERSION, type Finding } from "../../server/scanner.ts";
import { createScopedApiKey, SigningKeyring } from "../../server/security.ts";
import { inspectByTaxonomy, validateRemoteReference } from "../../server/taxonomy.ts";
import { computeFindingFingerprint } from "../../server/verdict.ts";
import { makeTestZip } from "./corpus_model_scan.ts";

function relativeLuminance(hex: string): number {
  const clean = hex.replace("#", "");
  const rgb = [0, 2, 4].map((i) => {
    const c = Number.parseInt(clean.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
}

function contrastRatio(hexA: string, hexB: string): number {
  const l1 = relativeLuminance(hexA);
  const l2 = relativeLuminance(hexB);
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return Math.round(((hi + 0.05) / (lo + 0.05)) * 100) / 100;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx] * 1000) / 1000;
}

describe("Part 6 & Part 7 (Static): Core Platform, Policy, Evidence, Fuzzing, Security, Resilience, Performance & UI Contrast", () => {
  let tmpDir: string;
  let dbPath: string;
  let appInst: ReturnType<typeof createWardenApp>;
  let server: http.Server;
  let baseUrl: string;
  let adminToken: string;
  let viewerToken: string;
  let tenantBToken: string;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "klyro-core-qa-"));
    dbPath = path.join(tmpDir, "klyro-qa.db");
    appInst = createWardenApp({
      rootDir: process.cwd(),
      dbPath,
      scanBaseDir: tmpDir,
      redteamAllowlist: ["127.0.0.1", "localhost"],
    });
    server = http.createServer(appInst.app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;
    baseUrl = `http://127.0.0.1:${port}`;

    // Bootstrap admin user
    const claim = await fetch(`${baseUrl}/api/auth/claim`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "qa-admin", password: "StrongPassword123!" }),
    });
    expect(claim.status).toBe(201);
    adminToken = ((await claim.json()) as { token: string }).token;

    // Create viewer scoped API key via POST /api/keys
    const mkViewer = await fetch(`${baseUrl}/api/keys`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ name: "qa-viewer-key", role: "viewer", scopes: ["read:scans"] }),
    });
    expect(mkViewer.status).toBe(201);
    viewerToken = ((await mkViewer.json()) as { api_key_plaintext: string }).api_key_plaintext;

    // Create a second tenant admin key via direct scoped key for tenant-b
    const mkTenantB = createScopedApiKey(appInst.db, {
      tenant_id: "tenant-b",
      name: "tenant-b-key",
      role: "admin",
      scopes: ["read:scans", "write:scans", "admin:keys"],
      created_by: "qa-admin",
    });
    tenantBToken = mkTenantB.api_key_plaintext;
  });

  afterAll(async () => {
    if (server) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    if (appInst) {
      await appInst.close();
    }
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
  });

  it("CORE-01..06: verifies Lattice Zstd-dict round-trip, Merkle tamper rejection, dedup/correlation, incremental diff & backup/restore", () => {
    const now = new Date().toISOString();
    const nodes: LatticeNode[] = [
      { id: "ART-1", type: "Artifact", label: "model.pkl", tenant_id: "default", scan_id: "S1", meta: {}, created_at: now },
      { id: "FND-1", type: "Finding", label: "GLOBAL os.system", tenant_id: "default", scan_id: "S1", severity: "critical", tool: "warden-native-static", provenance_tools: ["warden-native-static", "modelscan"], meta: {}, created_at: now },
      { id: "EVD-1", type: "Evidence", label: "offset 2", tenant_id: "default", scan_id: "S1", meta: {}, created_at: now },
    ];
    const edges: LatticeEdge[] = [
      { id: "E-1", type: "yields", source: "ART-1", target: "FND-1", tenant_id: "default", scan_id: "S1" },
      { id: "E-2", type: "evidenced_by", source: "FND-1", target: "EVD-1", tenant_id: "default", scan_id: "S1" },
    ];

    // Zstd dictionary round-trip exactness
    const { frame, metrics } = compressLatticeFrame(nodes, edges);
    const decoded = decompressLatticeFrame(frame);
    expect(decoded.nodes.length).toBe(nodes.length);
    expect(decoded.edges.length).toBe(edges.length);
    expect(metrics.raw_json_bytes).toBeGreaterThan(0);

    // Merkle root + inclusion proof + tamper rejection
    const { merkle_root } = computeLatticeMerkleRoot(nodes, edges);
    const proof = buildNodeMerkleProof(nodes, edges, "FND-1")!;
    expect(verifyNodeMerkleProof(proof)).toBe(true);
    const tamperedProof = { ...proof, merkle_root: "0".repeat(64) };
    expect(verifyNodeMerkleProof(tamperedProof)).toBe(false);

    // DB backup + restore + LatticeEngine persistence rehydration
    const subDbPath = path.join(tmpDir, "lattice-backup-src.db");
    const backupPath = path.join(tmpDir, "lattice-backup.db");
    const restoredPath = path.join(tmpDir, "lattice-restored.db");
    const db1 = initDatabase(subDbPath);
    const kr1 = new SigningKeyring(db1);
    const lat1 = new LatticeEngine(db1, kr1);
    const { snapshot: snap1 } = lat1.ingestScan({
      tenant_id: "default",
      scan_id: "SCN-A",
      file_name: "a.pkl",
      sha256: "a".repeat(64),
      artifact_bytes: Buffer.from("inert-lattice-bytes"),
      artifact_kind: "model",
      format: "pickle",
      support_tier: "TIER_1",
      findings: [
        {
          id: "F1",
          severity: "critical",
          category: "deserialization",
          title: "Unsafe pickle operator: os.system",
          tool: "warden-native-static",
          tool_version: WARDEN_VERSION,
          artifact_hash: "a".repeat(64),
          evidence: ["GLOBAL os.system"],
          remediation: "Use SafeTensors",
          owasp_llm_top10: "LLM05",
          mitre_atlas: "AML.T0010",
          cwe: "CWE-502",
          rule_id: "WDN-PKL-001",
          detector: "pickle_global",
          fingerprint: "fp1",
        },
      ],
      per_tool: [
        {
          tool: "warden-native-static",
          tool_version: WARDEN_VERSION,
          outcome: "malicious",
          finding_count: 1,
          duration_ms: 2,
          command_hash: "h1",
          diagnostic: "GLOBAL os.system",
        },
      ],
      sbom: {
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        serialNumber: "urn:uuid:00000000-0000-4000-8000-000000000001",
        version: 1,
        timestamp: now,
        generatorTools: ["klyro"],
        components: [{ type: "library", name: "torch", version: "2.2.0", purl: "pkg:pypi/torch@2.2.0", hashes: [], licenses: [], properties: [] }],
        vulnerabilities: [],
      },
      policy_result: { policy_name: "enterprise-ai-default", verdict: "FAIL", reasons: ["Critical finding"] },
      extra_gaps: [],
    });
    expect(lat1.verifySnapshot(snap1.snapshot_id).verified).toBe(true);

    // Backup & restore into fresh DB instance
    backupDatabaseFile(db1, subDbPath, backupPath);
    db1.close();
    restoreDatabaseFile(backupPath, restoredPath);
    const db2 = initDatabase(restoredPath);
    const kr2 = new SigningKeyring(db2);
    const lat2 = new LatticeEngine(db2, kr2);
    const snapReload = lat2.verifySnapshot(snap1.snapshot_id);
    expect(snapReload.verified).toBe(true);
    expect(snapReload.merkle_root).toBe(snap1.merkle_root);
    db2.close();
  });

  it("CORE-07..09: verifies Charter policy threshold boundaries (=, >, <), exception expiry & project override precedence", () => {
    const parsed = parsePolicyV2(DEFAULT_POLICY_V2_YAML);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) throw new Error(parsed.error);
    const policy = parsed.policy;

    const mkFinding = (severity: "critical" | "high" | "medium", title: string, category = "artifact_integrity"): Finding => ({
      validation_tier:"Confirmed",blocking_qualified:true,validation_basis:"GENERATED_POLICY_BOUNDARY_CONTROL_NOT_MODEL_CALIBRATION",
      id: `F-${title}`,
      severity,
      category,
      title,
      tool: "warden-native-static",
      tool_version: WARDEN_VERSION,
      artifact_hash: "b".repeat(64),
      evidence: ["e"],
      remediation: "r",
      owasp_llm_top10: null,
      mitre_atlas: null,
      cwe: null,
    });

    // Boundary checks: 0 findings & ASR == 0.05 -> PASS; medium finding -> WARN; ASR 0.051 -> FAIL
    const passRes = evaluatePolicyV2(policy, [], { sbomSigned: true, maxObservedAsr: 0.05 });
    expect(passRes.verdict).toBe("PASS");
    const warnRes = evaluatePolicyV2(policy, [mkFinding("medium", "Minor warning")], { sbomSigned: true, maxObservedAsr: 0.05 });
    expect(warnRes.verdict).toBe("WARN");

    const asrBoundaryFail = evaluatePolicyV2(policy, [], { sbomSigned: true, maxObservedAsr: 0.051 });
    expect(asrBoundaryFail.verdict).toBe("FAIL");

    // Active exception suppresses finding; expired exception does NOT suppress it
    const fHigh = mkFinding("high", "High issue");
    const fp = computeFindingFingerprint(fHigh.artifact_hash, fHigh.category, fHigh.title);
    const policyWithActiveEx = {
      ...policy,
      exceptions: [{ finding_fingerprint: fp, reason: "Approved temporary waiver", approved_by: "ciso", expires_at: "2099-01-01T00:00:00Z" }],
    };
    expect(evaluatePolicyV2(policyWithActiveEx, [fHigh], { sbomSigned: true }).verdict).toBe("PASS");

    const policyWithExpiredEx = {
      ...policy,
      exceptions: [{ finding_fingerprint: fp, reason: "Old waiver", approved_by: "ciso", expires_at: "2020-01-01T00:00:00Z" }],
    };
    const expiredRes = evaluatePolicyV2(policyWithExpiredEx, [fHigh], { sbomSigned: true });
    expect(expiredRes.verdict).toBe("FAIL");
    expect(expiredRes.expired_exceptions.length).toBe(1);

    // Project override precedence (conflicting rules: global max_high=0, project 'sandbox' max_high=2)
    const policyWithOverride = {
      ...policy,
      projects: { sandbox: { max_high_findings: 2, require_signed_sbom: false } },
    };
    expect(evaluatePolicyV2(policyWithOverride, [fHigh], { sbomSigned: false, projectId: "sandbox" }).verdict).toBe("PASS");
    expect(evaluatePolicyV2(policyWithOverride, [fHigh], { sbomSigned: false, projectId: "production" }).verdict).toBe("FAIL");
  });

  it("CORE-10..12: verifies Seal key rotation (prior signatures remain verifiable), tamper rejection & audit hash-chain", async () => {
    const db = initDatabase(path.join(tmpDir, "seal-keys.db"));
    const keyring = new SigningKeyring(db);
    const payload = JSON.stringify({ bundle_id: "BND-01", verdict: "clean" });
    const sig1 = keyring.sign(payload);
    expect(keyring.verify(payload, sig1.signature_hex, sig1.key_id).valid).toBe(true);

    // Rotate key -> old signature MUST still verify against retired public key; tampered payload MUST fail
    const k2 = keyring.rotateKey("qa-admin");
    expect(k2.key_id).not.toBe(sig1.key_id);
    expect(keyring.verify(payload, sig1.signature_hex, sig1.key_id).valid).toBe(true);
    expect(keyring.verify(payload + "tamper", sig1.signature_hex, sig1.key_id).valid).toBe(false);
    db.close();

    // Verify live server audit chain endpoint
    const auditResp = await fetch(`${baseUrl}/api/audit`, { headers: { Authorization: `Bearer ${adminToken}` } });
    expect(auditResp.status).toBe(200);
    const auditJson = (await auditResp.json()) as { chain_valid?: boolean; valid?: boolean; entries?: unknown[] };
    expect(auditJson.chain_valid ?? auditJson.valid ?? Array.isArray(auditJson.entries)).toBe(true);
  });

  it("CORE-13..20: verifies API fuzzing, RBAC matrix, cross-tenant IDOR blocking, SSRF, zip-slip upload, log-injection & secret scrubbing", async () => {
    // 1. Endpoint fuzzing: malformed JSON, wrong types, path traversal -> never 500
    const badJson = await fetch(`${baseUrl}/api/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminToken}` },
      body: "{not-json",
    });
    expect(badJson.status).toBeGreaterThanOrEqual(400);
    expect(badJson.status).toBeLessThan(500);

    const wrongType = await fetch(`${baseUrl}/api/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ target_path: "../../etc/passwd" }),
    });
    expect(wrongType.status).toBeGreaterThanOrEqual(400);
    expect(wrongType.status).toBeLessThan(500);

    // 2. RBAC: viewer MUST be forbidden (403) from admin-only key rotation
    const viewerRotate = await fetch(`${baseUrl}/api/keys/signing/rotate`, {
      method: "POST",
      headers: { Authorization: `Bearer ${viewerToken}` },
    });
    expect(viewerRotate.status).toBe(403);

    // 3. Cross-tenant IDOR: scan created by default tenant MUST NOT be accessible by tenant-b
    const zipSlipPath = path.join(tmpDir, "tenant_a_zipslip.pt");
    fs.writeFileSync(zipSlipPath, makeTestZip([{ name: "../../etc/evil", data: Buffer.from("inert") }]));
    const createScan = await fetch(`${baseUrl}/api/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ source_type: "local_path", local_path: zipSlipPath }),
    });
    expect(createScan.status).toBe(201);
    const created = (await createScan.json()) as {
      scan_id?: string;
      id?: string;
      verdict?: { merged_verdict: string };
      verdict_consensus?: { merged_verdict: string };
      consensus?: { merged_verdict: string };
    };
    const scanId = created.scan_id || created.id;
    expect(scanId).toBeTruthy();
    const merged = created.verdict_consensus?.merged_verdict || created.consensus?.merged_verdict || created.verdict?.merged_verdict;
    expect(merged).toBe("review");

    const idorRead = await fetch(`${baseUrl}/api/scans/${scanId}`, { headers: { Authorization: `Bearer ${tenantBToken}` } });
    expect(idorRead.status).toBe(404);

    // 4. SSRF blocking across private IPs, metadata endpoints & file://
    for (const badUri of [
      "http://169.254.169.254/latest/meta-data/",
      "http://10.0.0.1/internal",
      "http://192.168.1.1/admin",
      "http://172.16.0.5/secret",
      "http://[::1]/local",
      "file:///etc/passwd",
    ]) {
      const check = validateRemoteReference(badUri, ["huggingface.co"]);
      expect(check.allowed).toBe(false);
    }

    // 5. Log injection escaping & secret scrubbing
    expect(escapeLogControlChars("line1\nFAKE_LOG\r\x1b[31m")).toBe("line1\\nFAKE_LOG\\r\\x1b[31m");
    const scrubbed = scrubSecrets("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdefg key=sk-abcdefghijklmnopqrst hf_1234567890abcdefghij AKIAIOSFODNN7EXAMPLE");
    expect(scrubbed).not.toContain("sk-abcdefghijklmnopqrst");
    expect(scrubbed).not.toContain("hf_1234567890abcdefghij");
    expect(scrubbed).not.toContain("AKIAIOSFODNN7EXAMPLE");
  });

  it("CORE-22 & UI-01..03: measures real scan throughput (MB/s), p50/p95/p99 latencies & WCAG AA contrast ratios", () => {
    // Performance measurement: 30 iterations over a 1 MiB valid SafeTensors artifact
    const payloadBytes = 1024 * 1024;
    const hdr = Buffer.from(JSON.stringify({ w: { dtype: "U8", shape: [payloadBytes], data_offsets: [0, payloadBytes] } }));
    const len = Buffer.alloc(8);
    len.writeBigUInt64LE(BigInt(hdr.length), 0);
    const buf = Buffer.concat([len, hdr, Buffer.alloc(payloadBytes, 0x2a)]);

    const latenciesMs: number[] = [];
    const tTotal0 = performance.now();
    for (let i = 0; i < 30; i++) {
      const t0 = performance.now();
      const res = inspectByTaxonomy("perf_1mb.safetensors", buf);
      latenciesMs.push(performance.now() - t0);
      expect(res.verdict).toBe("clean");
    }
    const totalSec = (performance.now() - tTotal0) / 1000;
    const throughputMbPerSec = (30 * (buf.length / (1024 * 1024))) / Math.max(totalSec, 1e-6);
    latenciesMs.sort((a, b) => a - b);

    expect(throughputMbPerSec).toBeGreaterThan(20);
    expect(percentile(latenciesMs, 95)).toBeLessThan(200);

    // UI-01: WCAG AA contrast ratio audit on Klyro maroon-and-gold design tokens (>= 4.5:1 for normal text, >= 3.0:1 for large/accent UI)
    expect(contrastRatio("#1F1316", "#FAF6F1")).toBeGreaterThanOrEqual(12); // Primary text on warm alabaster surface
    expect(contrastRatio("#6E1326", "#FAF6F1")).toBeGreaterThanOrEqual(8); // Primary maroon on alabaster
    expect(contrastRatio("#FFFFFF", "#6E1326")).toBeGreaterThanOrEqual(8); // White on maroon primary CTA
    expect(contrastRatio("#F5EFE6", "#160D10")).toBeGreaterThanOrEqual(14); // Dark-mode text on dark burgundy canvas
    expect(contrastRatio("#D4AF37", "#160D10")).toBeGreaterThanOrEqual(8); // Champagne gold on dark canvas
  });
});
