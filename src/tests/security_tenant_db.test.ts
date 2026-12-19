import { afterAll, beforeAll, describe, expect, it } from "vitest";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { createWardenApp } from "../../server/app.ts";
import {
  backupDatabaseFile,
  deleteTenantData,
  exportTenantData,
  getAppliedMigrations,
  initDatabase,
  restoreDatabaseFile,
  runRetentionPrune,
} from "../../server/db.ts";
import { createScopedApiKey, verifyOidcBearerToken } from "../../server/security.ts";

describe("B8 Security Hardening, Multi-Tenant IDOR Isolation, Key Rotation, B9 Observability & B11 Data Layer", () => {
  let tmpDir: string;
  let dbPath: string;
  let server: http.Server;
  let baseUrl: string;
  let tenantAKey: string;
  let tenantBKey: string;
  let tenantKeysAdmin: string;
  let tenantCryptoAdmin: string;
  let closeApp: () => Promise<void>;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "warden-sec-"));
    dbPath = path.join(tmpDir, "warden-sec.sqlite");
    const created = createWardenApp({
      rootDir: process.cwd(),
      dbPath,
      redteamAllowlist: ["127.0.0.1", "localhost"],
    });

    // Provision real scoped API keys for isolated tenants (zero-trust: no anonymous mutations!)
    tenantAKey = createScopedApiKey(created.db, {
      tenant_id: "tenant-a",
      name: "tenant-a-admin",
      role: "admin",
      scopes: ["*"],
      created_by: "test-bootstrap",
    }).api_key_plaintext;

    tenantBKey = createScopedApiKey(created.db, {
      tenant_id: "tenant-b",
      name: "tenant-b-admin",
      role: "admin",
      scopes: ["*"],
      created_by: "test-bootstrap",
    }).api_key_plaintext;

    tenantKeysAdmin = createScopedApiKey(created.db, {
      tenant_id: "tenant-keys",
      name: "tenant-keys-admin",
      role: "admin",
      scopes: ["*"],
      created_by: "test-bootstrap",
    }).api_key_plaintext;

    tenantCryptoAdmin = createScopedApiKey(created.db, {
      tenant_id: "tenant-crypto",
      name: "tenant-crypto-admin",
      role: "admin",
      scopes: ["*"],
      created_by: "test-bootstrap",
    }).api_key_plaintext;

    server = http.createServer(created.app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
    closeApp = async () => {
      await created.jobQueue.shutdown(500);
      await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
      created.db.close();
    };
  });

  afterAll(async () => {
    await closeApp();
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
  });

  it("serves B9 observability endpoints (/health, /ready, /metrics, /api/diagnostics, /api/openapi.json) with iframe-safe headers", async () => {
    const health = await fetch(`${baseUrl}/health`);
    expect(health.status).toBe(200);
    // Must not send X-Frame-Options so iframe previews remain functional
    expect(health.headers.get("x-frame-options")).toBeNull();
    expect(health.headers.get("x-content-type-options")).toBe("nosniff");

    const ready = await fetch(`${baseUrl}/ready`);
    expect(ready.status).toBe(200);
    const readyJson = (await ready.json()) as { ready: boolean; runtime:{backend_source_sha256:string} };
    expect(readyJson.ready).toBe(true);
    expect(readyJson.runtime.backend_source_sha256).toMatch(/^[a-f0-9]{64}$/);expect(readyJson).not.toHaveProperty("active_signing_key");

    expect((await fetch(`${baseUrl}/metrics`)).status).toBe(401);
    const metrics = await fetch(`${baseUrl}/metrics`,{headers:{Authorization:`Bearer ${tenantAKey}`}});
    expect(metrics.status).toBe(200);
    const metricsText = await metrics.text();
    expect(metricsText).toContain("warden_");

    const diag = await fetch(`${baseUrl}/api/diagnostics`,{headers:{Authorization:`Bearer ${tenantAKey}`}});
    expect(diag.status).toBe(200);
    const diagJson = (await diag.json()) as { migrations: unknown[]; recent_spans: unknown[] };
    expect(diagJson.migrations.length).toBeGreaterThanOrEqual(3);

    const openapi = await fetch(`${baseUrl}/api/openapi.json`);
    expect(openapi.status).toBe(200);
    const spec = (await openapi.json()) as { openapi: string; paths: Record<string, unknown> };
    expect(spec.openapi).toBe("3.1.0");
    expect(Object.keys(spec.paths).length).toBeGreaterThan(5);
  });

  it("enforces strict Tenant A vs Tenant B IDOR isolation across scans, triage, and tenant lifecycle", async () => {
    // Discover live inert fixture name from /api/fixtures
    const fixturesRes = (await (await fetch(`${baseUrl}/api/fixtures`,{headers:{Authorization:`Bearer ${tenantAKey}`}})).json()) as {
      fixtures: Array<{ name: string }>;
    };
    const fixtureName = fixturesRes.fixtures[0].name;

    // Tenant A runs a scan of an inert fixture
    const createRes = await fetch(`${baseUrl}/api/scans`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${tenantAKey}`,
      },
      body: JSON.stringify({ source_type: "inert_fixture", fixture_name: fixtureName }),
    });
    expect(createRes.status).toBe(201);
    const scanA = (await createRes.json()) as { scan_id: string; tenant_id: string };
    expect(scanA.tenant_id).toBe("tenant-a");

    // Tenant A can read its scan
    const readA = await fetch(`${baseUrl}/api/scans/${scanA.scan_id}`, {
      headers: { Authorization: `Bearer ${tenantAKey}` },
    });
    expect(readA.status).toBe(200);

    // Tenant B MUST receive 404 (IDOR prevented, existence not leaked)
    const readB = await fetch(`${baseUrl}/api/scans/${scanA.scan_id}`, {
      headers: { Authorization: `Bearer ${tenantBKey}` },
    });
    expect(readB.status).toBe(404);

    // Tenant B scan list must NOT include Tenant A's scan
    const listB = (await (
      await fetch(`${baseUrl}/api/scans`, { headers: { Authorization: `Bearer ${tenantBKey}` } })
    ).json()) as { scans: Array<{ scan_id: string }> };
    expect(listB.scans.some((s) => s.scan_id === scanA.scan_id)).toBe(false);

    // Tenant B MUST receive 403 when attempting to export or delete Tenant A's data
    const exportCross = await fetch(`${baseUrl}/api/tenants/tenant-a/export`, {
      headers: { Authorization: `Bearer ${tenantBKey}` },
    });
    expect(exportCross.status).toBe(403);

    const deleteCross = await fetch(`${baseUrl}/api/tenants/tenant-a/data`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${tenantBKey}` },
    });
    expect(deleteCross.status).toBe(403);
  });

  it("supports scoped API keys and development-only HS256 JWT verification", async () => {
    // Create a read-only scoped key for tenant-keys
    const keyRes = await fetch(`${baseUrl}/api/keys`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${tenantKeysAdmin}`,
      },
      body: JSON.stringify({
        name: "ci-readonly",
        role: "viewer",
        scopes: ["read:scans"],
      }),
    });
    expect(keyRes.status).toBe(201);
    const keyJson = (await keyRes.json()) as { api_key_plaintext: string; summary: { key_id: string } };
    expect(keyJson.api_key_plaintext).toMatch(/^wdn_/);

    // Scoped key can read scans
    const okRead = await fetch(`${baseUrl}/api/scans`, {
      headers: { Authorization: `Bearer ${keyJson.api_key_plaintext}` },
    });
    expect(okRead.status).toBe(200);

    // Scoped key is FORBIDDEN from rotating signing keys (requires admin / admin:keys)
    const deniedRotate = await fetch(`${baseUrl}/api/keys/signing/rotate`, {
      method: "POST",
      headers: { Authorization: `Bearer ${keyJson.api_key_plaintext}` },
    });
    expect(deniedRotate.status).toBe(403);

    // Revoke the key
    const revokeRes = await fetch(`${baseUrl}/api/keys/${keyJson.summary.key_id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${tenantKeysAdmin}` },
    });
    expect(revokeRes.status).toBe(200);

    const prevIss = process.env.KLYRO_OIDC_ISSUER;
    const prevAud = process.env.KLYRO_OIDC_AUDIENCE;
    const prevSec = process.env.KLYRO_OIDC_HS256_SECRET;
    const prevHsFlag = process.env.KLYRO_OIDC_ALLOW_HS256_DEV;
    const prevNodeEnv = process.env.NODE_ENV;
    process.env.KLYRO_OIDC_ISSUER = "https://idp.example.test";
    process.env.KLYRO_OIDC_AUDIENCE = "klyro-test";
    process.env.KLYRO_OIDC_HS256_SECRET = "super-secret-oidc-test-key";
    process.env.KLYRO_OIDC_ALLOW_HS256_DEV = "1";
    process.env.NODE_ENV = "development";
    try {
      const makeToken = (header: Record<string, string>, claims: Record<string, unknown>) => {
        const hdr = Buffer.from(JSON.stringify(header)).toString("base64url");
        const pay = Buffer.from(JSON.stringify(claims)).toString("base64url");
        const sig = crypto.createHmac("sha256", "super-secret-oidc-test-key").update(`${hdr}.${pay}`).digest("base64url");
        return `${hdr}.${pay}.${sig}`;
      };
      const claims = {
          iss: "https://idp.example.test",
          aud: "klyro-test",
          sub: "oidc-alice",
          tenant_id: "tenant-oidc",
          role: "analyst",
          scopes: ["read:scans", "write:scans"],
          exp: Math.floor(Date.now() / 1000) + 300,
        };
      const principal = await verifyOidcBearerToken(makeToken({ alg: "HS256", typ: "JWT" }, claims));
      expect(principal).not.toBeNull();
      expect(principal?.tenant_id).toBe("tenant-oidc");
      expect(principal?.auth_method).toBe("oidc");
      expect(await verifyOidcBearerToken(makeToken({ alg: "RS256", typ: "JWT" }, claims))).toBeNull();
      expect(await verifyOidcBearerToken(makeToken({ alg: "HS256", typ: "JWT" }, { ...claims, exp: 1 }))).toBeNull();
      expect(await verifyOidcBearerToken(makeToken({ alg: "HS256", typ: "JWT" }, { ...claims, aud: "wrong" }))).toBeNull();
      expect(await verifyOidcBearerToken(makeToken({ alg: "HS256", typ: "JWT" }, { ...claims, iss: "https://wrong.test" }))).toBeNull();
      process.env.NODE_ENV = "production";
      expect(await verifyOidcBearerToken(makeToken({ alg: "HS256", typ: "JWT" }, claims))).toBeNull();
    } finally {
      if (prevIss === undefined) delete process.env.KLYRO_OIDC_ISSUER;
      else process.env.KLYRO_OIDC_ISSUER = prevIss;
      if (prevAud === undefined) delete process.env.KLYRO_OIDC_AUDIENCE;
      else process.env.KLYRO_OIDC_AUDIENCE = prevAud;
      if (prevSec === undefined) delete process.env.KLYRO_OIDC_HS256_SECRET;
      else process.env.KLYRO_OIDC_HS256_SECRET = prevSec;
      if (prevHsFlag === undefined) delete process.env.KLYRO_OIDC_ALLOW_HS256_DEV;
      else process.env.KLYRO_OIDC_ALLOW_HS256_DEV = prevHsFlag;
      if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = prevNodeEnv;
    }
  });

  it("rotates Ed25519 signing keys while still verifying pre-rotation and post-rotation bundles + offline CLI", async () => {
    const fixturesRes = (await (await fetch(`${baseUrl}/api/fixtures`,{headers:{Authorization:`Bearer ${tenantAKey}`}})).json()) as {
      fixtures: Array<{ name: string }>;
    };
    const fixtureName = fixturesRes.fixtures[0].name;

    // Sign bundle #1 before rotation
    const scan1 = (await (
      await fetch(`${baseUrl}/api/scans`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${tenantCryptoAdmin}`,
        },
        body: JSON.stringify({ source_type: "inert_fixture", fixture_name: fixtureName }),
      })
    ).json()) as {
      scan_id: string;
      evidence_bundle: { key_id: string; chain_sha256: string; signature_ed25519_hex: string; verifying_key_hex: string };
    };

    // Rotate signing key
    const rotRes = await fetch(`${baseUrl}/api/keys/signing/rotate`, {
      method: "POST",
      headers: { Authorization: `Bearer ${tenantCryptoAdmin}` },
    });
    expect(rotRes.status).toBe(201);
    const rotated = (await rotRes.json()) as { rotated: boolean; active_key: { key_id: string } };
    expect(rotated.rotated).toBe(true);
    expect(rotated.active_key.key_id).not.toBe(scan1.evidence_bundle.key_id);

    // Sign bundle #2 after rotation
    const scan2 = (await (
      await fetch(`${baseUrl}/api/scans`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${tenantCryptoAdmin}`,
        },
        body: JSON.stringify({ source_type: "inert_fixture", fixture_name: fixtureName }),
      })
    ).json()) as {
      scan_id: string;
      evidence_bundle: { key_id: string; chain_sha256: string; signature_ed25519_hex: string; verifying_key_hex: string };
    };
    expect(scan2.evidence_bundle.key_id).toBe(rotated.active_key.key_id);

    // BOTH pre-rotation and post-rotation bundles must verify via API
    for (const bundle of [scan1.evidence_bundle, scan2.evidence_bundle]) {
      const verRes = (await (
        await fetch(`${baseUrl}/api/bundles/verify`, {
          method: "POST",
          headers: { "Content-Type": "application/json",Authorization:`Bearer ${tenantAKey}` },
          body: JSON.stringify({
            chain_sha256: bundle.chain_sha256,
            signature_ed25519_hex: bundle.signature_ed25519_hex,
            key_id: bundle.key_id,
          }),
        })
      ).json()) as { valid: boolean };
      expect(verRes.valid).toBe(true);
    }

    // Verify offline using zero-dependency bin/warden-verify.mjs CLI (exit 0 valid, exit 1 tampered)
    const validBundleFile = path.join(tmpDir, "bundle-valid.json");
    fs.writeFileSync(validBundleFile, JSON.stringify(scan1.evidence_bundle, null, 2));
    const cliOut = execFileSync(process.execPath, [path.resolve(process.cwd(), "bin/warden-verify.mjs"), validBundleFile], {
      encoding: "utf8",
    });
    expect(JSON.parse(cliOut).valid).toBe(true);

    const tamperedFile = path.join(tmpDir, "bundle-tampered.json");
    fs.writeFileSync(
      tamperedFile,
      JSON.stringify({ ...scan1.evidence_bundle, chain_sha256: "f".repeat(64) }, null, 2),
    );
    let tamperedExit = 0;
    try {
      execFileSync(process.execPath, [path.resolve(process.cwd(), "bin/warden-verify.mjs"), tamperedFile], {
        encoding: "utf8",
      });
    } catch (err: unknown) {
      tamperedExit = (err as { status?: number }).status ?? 1;
    }
    expect(tamperedExit).toBe(1);
  });

  it("B11: verifies versioned migrations, SQLite backup & restore round-trip, retention prune, and tenant export/delete", () => {
    const localDbPath = path.join(tmpDir, "b11.sqlite");
    const backupPath = path.join(tmpDir, "b11-backup.sqlite");
    const restoredPath = path.join(tmpDir, "b11-restored.sqlite");

    const db = initDatabase(localDbPath);
    try {
      const migrations = getAppliedMigrations(db);
      expect(migrations.length).toBeGreaterThanOrEqual(3);

      db.prepare(
        `INSERT INTO scans (id, created_at, file_name, sha256, format, size_bytes, verdict, policy_verdict, findings_count, payload_json, tenant_id, project_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run("SCN-OLD", "2020-01-01T00:00:00.000Z", "old.pkl", "a".repeat(64), "pickle", 128, "clean", "PASS", 0, "{}", "t-erase", "p1");
      db.prepare(
        `INSERT INTO scans (id, created_at, file_name, sha256, format, size_bytes, verdict, policy_verdict, findings_count, payload_json, tenant_id, project_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run("SCN-NEW", new Date().toISOString(), "new.safetensors", "b".repeat(64), "safetensors", 256, "clean", "PASS", 0, "{}", "t-erase", "p1");

      // Backup & restore round-trip with PRAGMA integrity_check
      const bak = backupDatabaseFile(db, localDbPath, backupPath);
      expect(bak.backup_path).toBe(backupPath);
      expect(bak.size_bytes).toBeGreaterThan(0);

      const rest = restoreDatabaseFile(backupPath, restoredPath);
      expect(rest.restored).toBe(true);
      expect(rest.migrations.length).toBeGreaterThanOrEqual(3);

      // Export tenant data
      const exp = exportTenantData(db, "t-erase");
      expect(exp.scans.length).toBe(2);

      // Retention prune removes only the 2020 record
      const pruned = runRetentionPrune(db, 30);
      expect(pruned.pruned_scans).toBe(1);

      // Tenant right-to-erasure removes remaining tenant rows
      const deleted = deleteTenantData(db, "t-erase");
      expect(deleted.scans).toBe(1);
      expect(exportTenantData(db, "t-erase").scans.length).toBe(0);
    } finally {
      db.close();
    }
  });
});
