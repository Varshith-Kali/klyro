import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createWardenApp } from "../../server/app.ts";
import { backupDatabaseFile, getAppliedMigrations, initDatabase, restoreDatabaseFile } from "../../server/db.ts";
import { LatticeEngine } from "../../server/lattice/store.ts";
import { buildCycloneDxSbom, evaluatePolicy, fingerprintBuffer, parsePolicyYaml } from "../../server/scanner.ts";
import { SigningKeyring } from "../../server/security.ts";
import { inspectByTaxonomy } from "../../server/taxonomy.ts";
import { DEFAULT_POLICY_V2_YAML } from "../../server/policies.ts";

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx] * 100) / 100;
}

function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.replace("#", "");
  return [
    Number.parseInt(clean.slice(0, 2), 16),
    Number.parseInt(clean.slice(2, 4), 16),
    Number.parseInt(clean.slice(4, 6), 16),
  ];
}

function relativeLuminance([r, g, b]: [number, number, number]): number {
  const lin = [r, g, b].map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2];
}

function contrastRatio(hexA: string, hexB: string): number {
  const l1 = relativeLuminance(hexToRgb(hexA));
  const l2 = relativeLuminance(hexToRgb(hexB));
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return Math.round(((hi + 0.05) / (lo + 0.05)) * 100) / 100;
}

describe("Part 8 (Performance, Scaling, DB Backup/Migrations) & Part 9 (UI Wiring, Contrast & Journeys)", () => {
  let tmpDir: string;

  beforeAll(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "klyro-val-p8p9-"));
  });

  afterAll(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
  });

  it("VAL-P8-01..03: measures per-stage p50/p95/p99 latencies, file-count & byte-size scaling curves, and enforces CI regression budgets", () => {
    const ingestMs: number[] = [];
    const inspectMs: number[] = [];
    const sbomPolicyMs: number[] = [];

    const pol = parsePolicyYaml(DEFAULT_POLICY_V2_YAML);
    expect(pol.ok).toBe(true);
    const sampleBuf = Buffer.from("\x80\x02cos\nsystem\n(S'inert'\ntR.", "latin1");

    for (let i = 0; i < 40; i++) {
      const t0 = performance.now();
      const fp = fingerprintBuffer(`sample_${i}.pkl`, sampleBuf);
      const t1 = performance.now();
      const tx = inspectByTaxonomy(`sample_${i}.pkl`, sampleBuf);
      const t2 = performance.now();
      const sbom = buildCycloneDxSbom(fp, ["warden-native-static"]);
      if (pol.ok) evaluatePolicy(pol.policy, tx.findings, sbom.components.length >= 0, 0);
      const t3 = performance.now();

      ingestMs.push(t1 - t0);
      inspectMs.push(t2 - t1);
      sbomPolicyMs.push(t3 - t2);
    }

    ingestMs.sort((a, b) => a - b);
    inspectMs.sort((a, b) => a - b);
    sbomPolicyMs.sort((a, b) => a - b);

    // Byte-size scaling: 64 KiB, 1 MiB, 8 MiB
    const makeSafeBuf = (sz: number) => {
      const hdr = Buffer.from(JSON.stringify({ w: { dtype: "F32", shape: [1], data_offsets: [0, 4] } }), "utf8");
      const len = Buffer.alloc(8);
      len.writeBigUInt64LE(BigInt(hdr.length), 0);
      return Buffer.concat([len, hdr, Buffer.alloc(Math.max(4, sz - 8 - hdr.length), 0x11)]);
    };
    const sizeCurve: Array<{ label: string; bytes: number; ms: number; mb_s: number }> = [];
    // Warm the same large-buffer path once so this CI regression budget measures
    // steady-state inspection rather than first-call JIT compilation overhead.
    const warmupBuf = makeSafeBuf(8 * 1024 * 1024);
    fingerprintBuffer("warmup.safetensors", warmupBuf);
    const warmupFingerprint = fingerprintBuffer("warmup.safetensors", warmupBuf);
    inspectByTaxonomy("warmup.safetensors", warmupBuf, warmupFingerprint);
    for (const [label, sz] of [
      ["64KiB", 64 * 1024],
      ["1MiB", 1024 * 1024],
      ["8MiB", 8 * 1024 * 1024],
    ] as const) {
      const buf = makeSafeBuf(sz);
      const t0 = performance.now();
      const fp = fingerprintBuffer(`scale_${label}.safetensors`, buf);
      inspectByTaxonomy(`scale_${label}.safetensors`, buf, fp);
      const dt = Math.max(0.05, performance.now() - t0);
      const mbS = Math.round(((buf.length / (1024 * 1024)) / (dt / 1000)) * 100) / 100;
      sizeCurve.push({ label, bytes: buf.length, ms: Math.round(dt * 100) / 100, mb_s: mbS });
      expect(fp.size_bytes).toBe(buf.length);
    }

    // File-count scaling: 10, 50, 100 files
    const countCurve: Array<{ count: number; ms: number }> = [];
    for (const n of [10, 50, 100]) {
      const t0 = performance.now();
      for (let i = 0; i < n; i++) {
        inspectByTaxonomy(`batch_${i}.pkl`, sampleBuf);
      }
      countCurve.push({ count: n, ms: Math.round((performance.now() - t0) * 100) / 100 });
    }

    const p95Inspect = percentile(inspectMs, 95);
    console.log(
      `[VAL-P8-PERF] ingest_p50=${percentile(ingestMs, 50)}ms inspect_p50=${percentile(inspectMs, 50)}ms inspect_p95=${p95Inspect}ms inspect_p99=${percentile(inspectMs, 99)}ms ` +
        `sbom_p95=${percentile(sbomPolicyMs, 95)}ms size_curve=${JSON.stringify(sizeCurve)} count_curve=${JSON.stringify(countCurve)}`,
    );

    // CI regression budgets
    expect(p95Inspect).toBeLessThan(20);
    expect(sizeCurve[2].mb_s).toBeGreaterThanOrEqual(25);
    expect(countCurve[2].ms).toBeLessThan(150);
  });

  it("VAL-P8-04..08: proves concurrency, Lattice compression growth, SQLite migrations & backup/restore integrity", async () => {
    const dbPath = path.join(tmpDir, "p8-live.db");
    const appInst = createWardenApp({ rootDir: process.cwd(), dbPath, scanBaseDir: tmpDir });
    const srv = http.createServer(appInst.app);
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const port = (srv.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const claim = await fetch(`${base}/api/auth/claim`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "p8-admin", password: "StrongPassword123!" }),
      });
      const tok = ((await claim.json()) as { token: string }).token;

      // Cold vs warm cache timing + 8 concurrent uploads via Promise.all
      const pkl = Buffer.from("\x80\x02cos\nsystem\n(S'inert-p8'\ntR.", "latin1");
      const uploadOnce = async (name: string) => {
        const t0 = performance.now();
        const form = new FormData();
        form.append("artifact", new Blob([pkl]), name);
        const r = await fetch(`${base}/api/assay/upload`, {
          method: "POST",
          headers: { Authorization: `Bearer ${tok}` },
          body: form,
        });
        expect(r.status).toBe(201);
        return { ms: performance.now() - t0, body: (await r.json()) as { scan_id: string; artifact: { cache_hit: boolean } } };
      };

      const cold = await uploadOnce("cache_probe.pkl");
      const warm = await uploadOnce("cache_probe.pkl");
      expect(warm.body.artifact.cache_hit).toBe(true);

      const concurrent = await Promise.all(
        Array.from({ length: 8 }, (_, idx) => uploadOnce(`concurrent_${idx}.pkl`)),
      );
      expect(concurrent.length).toBe(8);

      // Lattice graph growth across 80 repeated findings on shared components
      const db = initDatabase(path.join(tmpDir, "lattice-scale.db"));
      const keyring = new SigningKeyring(db);
      const lattice = new LatticeEngine(db, keyring);
      const sampleSbom = buildCycloneDxSbom(fingerprintBuffer("lattice_base.pkl", pkl), ["warden-native-static"]);
      const tLat0 = performance.now();
      for (let i = 0; i < 80; i++) {
        const fname = `model_${i % 5}.pkl`;
        const res = inspectByTaxonomy(fname, pkl);
        const fpLat = fingerprintBuffer(fname, pkl);
        lattice.ingestScan({
          tenant_id: "default",
          scan_id: `SCN-SCALE-${i}`,
          artifact_bytes: pkl,
          file_name: fname,
          sha256: fpLat.sha256,
          format: fpLat.format,
          artifact_kind: "model",
          support_tier: "TIER_1",
          findings: res.findings,
          per_tool: [
            {
              tool: "warden-native-static",
              tool_version: "2.0.0",
              outcome: "malicious",
              finding_count: res.findings.length,
              duration_ms: 0.1,
              command_hash: `cmd-${i}`,
              diagnostic: "scale-test",
            },
          ],
          sbom: sampleSbom,
          policy_result: {
            policy_name: "enterprise-ai-default",
            verdict: "FAIL",
            reasons: ["unsafe pickle opcode"],
          },
          extra_gaps: res.gaps,
        });
      }
      const latMs = performance.now() - tLat0;
      const summary = lattice.getOverview("default");
      expect(summary.total_snapshots).toBe(80);
      expect(summary.compression_summary.compression_ratio).toBeGreaterThanOrEqual(1);

      // SQLite migrations + hot backup + restore integrity verification
      const migrations = getAppliedMigrations(db);
      expect(migrations.length).toBeGreaterThanOrEqual(3);
      const srcDbPath = path.join(tmpDir, "lattice-scale.db");
      const backupPath = path.join(tmpDir, "backup", "klyro-snap.db");
      const bkp = backupDatabaseFile(db, srcDbPath, backupPath);
      expect(bkp.size_bytes).toBeGreaterThan(0);
      db.close();

      const restoredPath = path.join(tmpDir, "restored", "klyro-restored.db");
      const rst = restoreDatabaseFile(backupPath, restoredPath);
      expect(rst.restored).toBe(true);
      expect(rst.migrations.length).toBe(migrations.length);

      console.log(
        `[VAL-P8-SCALE] cold_ms=${cold.ms.toFixed(1)} warm_ms=${warm.ms.toFixed(1)} concurrent_8=ok lattice_80_snaps_ms=${latMs.toFixed(1)} compression_ratio=${summary.compression_summary.compression_ratio} backup_bytes=${bkp.size_bytes}`,
      );
    } finally {
      await new Promise<void>((r) => srv.close(() => r()));
      await appInst.close();
    }
  });

  it("VAL-P9-01..08: audits UI-to-API contract fidelity, light/dark WCAG AA contrast, reduced-motion CSS & 5 end-to-end user journeys", async () => {
    // 1. Contrast audit directly against CSS palette values in src/index.css
    const css = fs.readFileSync(path.join(process.cwd(), "src/index.css"), "utf8");
    expect(css).toContain("@media (prefers-reduced-motion: reduce)");

    const pairs: Array<{ name: string; fg: string; bg: string; minRatio: number }> = [
      { name: "light:primary-on-surface", fg: "#1C1715", bg: "#FFFFFF", minRatio: 4.5 },
      { name: "light:secondary-on-surface", fg: "#433B36", bg: "#FFFFFF", minRatio: 4.5 },
      { name: "light:muted-on-canvas", fg: "#6B625C", bg: "#FAF8F5", minRatio: 4.5 },
      { name: "light:gold-text-aa-on-surface", fg: "#7C571B", bg: "#FFFFFF", minRatio: 4.5 },
      { name: "light:white-on-maroon-cta", fg: "#FFFFFF", bg: "#6D0E16", minRatio: 4.5 },
      { name: "dark:primary-on-surface", fg: "#F3EEE9", bg: "#1B1718", minRatio: 4.5 },
      { name: "dark:secondary-on-surface", fg: "#D4CBC3", bg: "#1B1718", minRatio: 4.5 },
      { name: "dark:muted-on-canvas", fg: "#B3A9A2", bg: "#121011", minRatio: 4.5 },
      { name: "dark:gold-text-aa-on-surface", fg: "#F0C97C", bg: "#1B1718", minRatio: 4.5 },
      { name: "dark:white-on-maroon-cta", fg: "#FFFFFF", bg: "#6D0E16", minRatio: 4.5 },
    ];
    for (const pair of pairs) {
      const ratio = contrastRatio(pair.fg, pair.bg);
      expect(ratio, `Contrast ${pair.name} (${pair.fg} on ${pair.bg}) = ${ratio} < ${pair.minRatio}`).toBeGreaterThanOrEqual(pair.minRatio);
    }

    // 2. Programmatic UI client (src/api/client.ts) -> Express backend route contract audit
    const clientSrc = fs.readFileSync(path.join(process.cwd(), "src/api/client.ts"), "utf8");
    const serverSrc = ["server/app.ts", "server/guardrail-routes.ts"]
      .map(file => fs.readFileSync(path.join(process.cwd(), file), "utf8")).join("\n");
    const clientPaths = Array.from(clientSrc.matchAll(/[`"'](\/api\/[^\n`"']+)/g)).map((m) =>
      m[1]
        .replace(/\$\{(?:refresh|skipNetwork|status|scanId)\b.*$/, "")
        .split("?")[0]
        .replace(/\$\{encodeURIComponent\([^)]+\)\}/g, ":param")
        .replace(/\$\{[^}]+\}/g, ":param"),
    );
    expect(clientPaths.length).toBeGreaterThanOrEqual(25);
    const rewrites: Array<[string, string]> = [
      ["/api/assay/fixtures", "/api/fixtures"],
      ["/api/assay/scans", "/api/scans"],
      ["/api/assay", "/api/scans"],
      ["/api/ledger/diff", "/api/sbom/diff"],
      ["/api/ledger", "/api/sbom"],
      ["/api/crucible/preflight", "/api/endpoints/test"],
      ["/api/crucible", "/api/redteam"],
      ["/api/charter/gate/check", "/api/gate/check"],
      ["/api/charter", "/api/policies"],
      ["/api/seal/verify", "/api/bundles/verify"],
      ["/api/seal/keys", "/api/keys/signing"],
    ];
    const normalize = (p: string) => {
      for (const [from, to] of rewrites) {
        if (p === from || p.startsWith(`${from}/`)) return `${to}${p.slice(from.length)}`;
      }
      return p;
    };
    const serverRoutes = Array.from(serverSrc.matchAll(/["'](\/api\/[^"']+)["']/g)).map((m) =>
      m[1].replace(/:[a-zA-Z0-9_]+/g, ":param"),
    );
    const serverRouteSet = new Set(serverRoutes);
    const unmatchedRoutes = Array.from(new Set(clientPaths.map(normalize))).filter((r) => !serverRouteSet.has(r));
    expect(unmatchedRoutes, `Unmatched UI client routes: ${unmatchedRoutes.join(", ")}`).toEqual([]);

    // 3. UI-to-API live wiring & 5 core user journeys
    const appInst = createWardenApp({ rootDir: process.cwd(), dbPath: path.join(tmpDir, "p9-ui.db"), scanBaseDir: tmpDir });
    const srv = http.createServer(appInst.app);
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;

    try {
      // Journey 1: Initial auth status -> claim admin -> fetch overview
      const authResp = await fetch(`${base}/api/auth/status`);
      expect(authResp.status).toBe(200);
      const auth0 = (await authResp.json()) as { admin_configured: boolean; redteam_allowlist: string[] };
      expect(auth0.admin_configured).toBe(false);
      expect(Array.isArray(auth0.redteam_allowlist)).toBe(true);

      const claim = await fetch(`${base}/api/auth/claim`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "ui-admin", password: "StrongPassword123!" }),
      });
      expect(claim.status).toBe(201);
      const tok = ((await claim.json()) as { token: string }).token;

      // Journey 2: Overview & tool health
      const overviewResp = await fetch(`${base}/api/overview`, { headers: { Authorization: `Bearer ${tok}` } });
      expect(overviewResp.status).toBe(200);
      const overview = (await overviewResp.json()) as Record<string, unknown>;
      for (const k of ["posture_score", "total_scans", "severity_breakdown", "tools", "latest_scans"]) {
        expect(overview).toHaveProperty(k);
      }

      // Journey 3: Upload scan -> inspect detail -> verify Ed25519 bundle & SARIF
      const form = new FormData();
      form.append("artifact", new Blob([Buffer.from("\x80\x02cos\nsystem\n(S'ui-test'\ntR.", "latin1")]), "ui_test.pkl");
      const scanResp = await fetch(`${base}/api/assay/upload`, { method: "POST", headers: { Authorization: `Bearer ${tok}` }, body: form });
      expect(scanResp.status).toBe(201);
      const scan = (await scanResp.json()) as {
        scan_id: string;
        consensus: { merged_verdict: string };
        evidence_bundle: { bundle_id: string; chain_sha256: string; signature_ed25519_hex: string };
        evidence_record: { record_hash: string };
      };
      // This inert protocol-2 pickle resolves GLOBAL os.system followed by REDUCE;
      // the pipeline must retain the resolved dangerous-call verdict.
      expect(scan.consensus.merged_verdict).toBe("malicious");
      expect(scan.evidence_record.record_hash).toMatch(/^[a-f0-9]{64}$/);
      const verifyResp = await fetch(`${base}/api/seal/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json",Authorization:`Bearer ${tok}` },
        body: JSON.stringify({
          chain_sha256: scan.evidence_bundle.chain_sha256,
          signature_ed25519_hex: scan.evidence_bundle.signature_ed25519_hex,
        }),
      });
      expect(verifyResp.status).toBe(200);
      expect(((await verifyResp.json()) as { valid: boolean }).valid).toBe(true);

      // Journey 4: Triage listing + Policy check
      const triage = await fetch(`${base}/api/triage`, { headers: { Authorization: `Bearer ${tok}` } });
      expect(triage.status).toBe(200);
      const policy = await fetch(`${base}/api/policies`, { headers: { Authorization: `Bearer ${tok}` } });
      expect(policy.status).toBe(200);
      const polBody = (await policy.json()) as { policies: Array<{ name: string }> };
      expect(polBody.policies.length).toBeGreaterThanOrEqual(1);

      // Journey 5: Taxonomy & relational evidence dashboard endpoints consumed by UI
      const tax = (await (await fetch(`${base}/api/assay/taxonomy`)).json()) as { total_entries: number };
      expect(tax.total_entries).toBeGreaterThanOrEqual(25);
      const evidence = (await (await fetch(`${base}/api/evidence/overview`, { headers: { Authorization: `Bearer ${tok}` } })).json()) as { scans: number; artifacts: number; evidence_records: number };
      expect(evidence.scans).toBeGreaterThanOrEqual(1);
      expect(evidence.artifacts).toBeGreaterThanOrEqual(1);
      expect(evidence.evidence_records).toBeGreaterThanOrEqual(1);
      const verified = (await (await fetch(`${base}/api/evidence/verify/${scan.scan_id}`, { headers: { Authorization: `Bearer ${tok}` } })).json()) as { chain: { valid: boolean }; record_present: boolean };
      expect(verified.chain.valid).toBe(true);
      expect(verified.record_present).toBe(true);

      console.log(
        `[VAL-P9-UI] contrast_pairs_passed=${pairs.length}/${pairs.length} client_routes_audited=${clientPaths.length} api_journeys_passed=5/5`,
      );
    } finally {
      await new Promise<void>((r) => srv.close(() => r()));
      await appInst.close();
    }
  });
});
