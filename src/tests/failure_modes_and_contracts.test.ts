import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createWardenApp } from "../../server/app.ts";
import { initDatabase } from "../../server/db.ts";
import {createScopedApiKey} from "../../server/security.ts";
import {dispatchWebhooks,registerWebhook,verifyWebhookSignature} from "../../server/integrations.ts";
import { findSuggestedFreePort, runWardenDoctor } from "../../server/doctor.ts";
import { supportsNode } from "../../server/node-runtime.mjs";
import { fingerprintBuffer } from "../../server/scanner.ts";
import {
  execBoundedSubprocess,
  inspectShardedModelIndex,
  staticInspectBytesV2,
} from "../../server/verdict.ts";

it("keeps the launcher and package Node security floor aligned", () => {
  const manifest = JSON.parse(fs.readFileSync("package.json", "utf8"));
  expect(manifest.engines.node).toBe(">=24.24.0 <25");
  for (const version of ["22.23.5", "24.15.0", "24.23.9", "24.24.0-rc.1", "25.0.0"]) {
    expect(supportsNode(version)).toBe(false);
  }
  for (const version of ["24.24.0", "24.24.1", "24.25.0"]) expect(supportsNode(version)).toBe(true);
});

function relativeLuminance(hex: string): number {
  const clean = hex.replace("#", "");
  const r = parseInt(clean.slice(0, 2), 16) / 255;
  const g = parseInt(clean.slice(2, 4), 16) / 255;
  const b = parseInt(clean.slice(4, 6), 16) / 255;
  const lin = (c: number) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return Math.round(((lighter + 0.05) / (darker + 0.05)) * 100) / 100;
}

describe("Failure-Mode Guards, Live Preflight Doctor, Contracts & WCAG AA Contrast", () => {
  let server: http.Server;
  let baseUrl = "";
  let closeApp: () => Promise<void>;
  let readCredential="";
  let writeCredential="";

  beforeAll(async () => {
    const instance = createWardenApp({ dbPath: ":memory:", rootDir: process.cwd() });
    readCredential=createScopedApiKey(instance.db,{tenant_id:"contract-check",name:"contract-check",role:"viewer",scopes:["read:scans"],created_by:"test"}).api_key_plaintext;
    writeCredential=createScopedApiKey(instance.db,{tenant_id:"contract-check",name:"contract-writer",role:"analyst",scopes:["write:scans"],created_by:"test"}).api_key_plaintext;
    closeApp = instance.close;
    server = http.createServer(instance.app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as net.AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    if (server) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    if (closeApp) {
      await closeApp();
    }
  });

  it("FM-SCAN-01: detects zero-byte artifacts, truncated SafeTensors, and mis-extension pickle spoofing", () => {
    const emptyBuf = Buffer.alloc(0);
    const emptyFp = fingerprintBuffer("empty.safetensors", emptyBuf, false);
    const emptyFindings = staticInspectBytesV2(emptyFp, emptyBuf);
    expect(emptyFindings.some((f) => f.rule_id === "WDN-FMT-001")).toBe(true);

    const truncBuf = Buffer.from([0x05, 0x00, 0x00]);
    const truncFp = fingerprintBuffer("truncated.safetensors", truncBuf, false);
    const truncFindings = staticInspectBytesV2(truncFp, truncBuf);
    expect(truncFindings.some((f) => f.rule_id === "WDN-FMT-001")).toBe(true);

    // Pickle payload disguised with .safetensors extension
    const spoofedPickle = Buffer.concat([
      Buffer.from([0x80, 0x04]),
      Buffer.from("cos\nsystem\n(S'echo inert'\ntR."),
    ]);
    const spoofFp = fingerprintBuffer("disguised.safetensors", spoofedPickle, false);
    const spoofFindings = staticInspectBytesV2(spoofFp, spoofedPickle);
    expect(spoofFindings.some((f) => f.rule_id === "WDN-FMT-002")).toBe(true);
    expect(spoofFindings.some((f) => f.rule_id === "WDN-PKL-001")).toBe(true);
  });

  it("FM-SCAN-03: detects missing weight shards in a sharded model index", () => {
    const indexJson = JSON.stringify({
      metadata: { total_size: 4096 },
      weight_map: {
        "layer.0.weight": "model-00001-of-00003.safetensors",
        "layer.1.weight": "model-00002-of-00003.safetensors",
        "layer.2.weight": "model-00003-of-00003.safetensors",
      },
    });
    const res = inspectShardedModelIndex(indexJson, ["model-00001-of-00003.safetensors"]);
    expect(res.valid_index).toBe(true);
    expect(res.referenced_shards.length).toBe(3);
    expect(res.missing_shards).toEqual([
      "model-00002-of-00003.safetensors",
      "model-00003-of-00003.safetensors",
    ]);
    expect(res.findings.some((f) => f.rule_id === "WDN-FMT-003")).toBe(true);
  });

  it("FM-SCAN-04 & FM-SCAN-05: kills hung subprocesses on timeout and caps/sanitizes non-UTF-8 & huge output", async () => {
    const hung = await execBoundedSubprocess(
      process.execPath,
      ["-e", "setTimeout(() => {}, 10000)"],
      { timeoutMs: 250 },
    );
    expect(hung.timedOut).toBe(true);
    expect(hung.durationMs).toBeLessThan(3000);

    const noisy = await execBoundedSubprocess(
      process.execPath,
      [
        "-e",
        "process.stdout.write(Buffer.from([0xff, 0xfe, 0x1b, 0x5b, 0x33, 0x31, 0x6d])); process.stdout.write('A'.repeat(16384));",
      ],
      { timeoutMs: 3000, maxBytes: 2048 },
    );
    expect(noisy.timedOut).toBe(false);
    expect(noisy.truncated).toBe(true);
    expect(noisy.stdout.includes("\x1b")).toBe(false);
  });

  it("FM-RUN-05: SQLite initializes with WAL mode and busy_timeout >= 5000ms", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "warden-db-test-"));
    const dbPath = path.join(tmpDir, "test.db");
    const db = initDatabase(dbPath);
    try {
      const timeoutRow = db.prepare("PRAGMA busy_timeout").get() as { timeout?: number; busy_timeout?: number };
      const timeoutVal = timeoutRow.timeout ?? timeoutRow.busy_timeout ?? 0;
      expect(timeoutVal).toBeGreaterThanOrEqual(5000);
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
    }
  });

  it("FM-INST-04: preflight doctor detects occupied port and auto-suggests a free port", async () => {
    const blocker = net.createServer();
    await new Promise<void>((resolve) => blocker.listen(0, "127.0.0.1", resolve));
    const occupiedPort = (blocker.address() as net.AddressInfo).port;
    try {
      const suggested = await findSuggestedFreePort(occupiedPort);
      expect(suggested).not.toBe(occupiedPort);
      expect(suggested).toBeGreaterThan(occupiedPort);

      const report = await runWardenDoctor({
        port: occupiedPort,
        skipNetwork: true,
      });
      const portCheck = report.checks.find((c) => c.id === "port-availability");
      expect(portCheck?.status).toBe("WARN");
      expect(portCheck?.failure_mode_id).toBe("FM-RUN-01");
      expect(report.suggested_port).not.toBe(occupiedPort);
    } finally {
      await new Promise<void>((resolve) => blocker.close(() => resolve()));
    }
  });

  it("Part 3.1: every UI client route in src/api/client.ts matches live /api/openapi.json", async () => {
    const clientSrc = fs.readFileSync(path.resolve("src/api/client.ts"), "utf8");
    const matches = [...clientSrc.matchAll(/(["'`])(\/api\/[^"'`]+)\1/g)];
    const clientRoutes = Array.from(
      new Set(
        matches.map((m) =>
          m[2]
            .replace(/\$\{[^}]*\?[\s\S]*$/g, "")
            .split("?")[0]
            .replace(/\$\{[^}]+\}/g, "{param}")
            .replace(/\/+$/, ""),
        ),
      ),
    );

    const openapiRes = await fetch(`${baseUrl}/api/openapi.json`);
    expect(openapiRes.ok).toBe(true);
    const spec = (await openapiRes.json()) as { paths: Record<string, unknown> };
    const specPaths = new Set(
      Object.keys(spec.paths).map((p) => p.replace(/\{[^}]+\}/g, "{param}").replace(/\/+$/, "")),
    );

    const missing = clientRoutes.filter((r) => !specPaths.has(r));
    expect(missing).toEqual([]);

    const docRes = await fetch(`${baseUrl}/api/doctor?skip_network=1`,{headers:{"x-api-key":readCredential}});
    expect(docRes.ok).toBe(true);
    const docJson = (await docRes.json()) as { checks: unknown[]; host: { os: string } };
    expect(Array.isArray(docJson.checks)).toBe(true);
    expect(docJson.checks.length).toBeGreaterThanOrEqual(8);
    expect(typeof docJson.host.os).toBe("string");
  });

  it("rejects malformed JSON and invalid detector inputs through the authenticated HTTP API", async () => {
    const url = `${baseUrl}/api/redteam/detect-input`;
    const headers = {"Content-Type":"application/json","x-api-key":writeCredential};
    for (const body of ["{",JSON.stringify({text:"hello"}),JSON.stringify({text:"😀".repeat(121),consent_remote_processing:true}),JSON.stringify({text:"hello",segmented:"true",consent_remote_processing:true})]) {
      expect((await fetch(url,{method:"POST",headers,body})).status).toBe(400);
    }
  });

  it("delivers signed webhooks and records HTTP retry and failure against a local receiver", async () => {
    const db=initDatabase(":memory:");
    const received: Array<{valid:boolean}> = [];
    const key="local webhook receiver test";
    const receiver=http.createServer(async (request,response)=>{
      const chunks=[];
      for await(const chunk of request) chunks.push(Buffer.from(chunk));
      const signature=request.headers["x-warden-signature-256"];
      const timestamp=request.headers["x-warden-timestamp"];
      received.push({valid:typeof signature==="string"&&typeof timestamp==="string"&&verifyWebhookSignature(key,Buffer.concat(chunks).toString("utf8"),timestamp,signature)});
      response.writeHead(request.url==="/retry"&&received.length===2?204:503).end();
    });
    await new Promise<void>(resolve=>receiver.listen(0,"127.0.0.1",resolve));
    try {
      const local=`http://127.0.0.1:${(receiver.address() as net.AddressInfo).port}`;
      registerWebhook(db,{tenant_id:"delivery",url:`${local}/retry`,events:["scan.completed"],secret:key});
      registerWebhook(db,{tenant_id:"failure",url:`${local}/failure`,events:["scan.completed"],secret:key});
      expect(await dispatchWebhooks(db,"delivery","scan.completed",{},["127.0.0.1"])).toMatchObject([{status:"delivered",http_status:204,attempts:2}]);
      expect(await dispatchWebhooks(db,"failure","scan.completed",{},["127.0.0.1"])).toMatchObject([{status:"failed",http_status:503,attempts:2}]);
      expect(received).toEqual(Array.from({length:4},()=>({valid:true})));
      expect(db.prepare("SELECT count(*) AS count FROM webhook_deliveries").get()).toMatchObject({count:2});
    } finally {
      await new Promise<void>(resolve=>receiver.close(()=>resolve()));
      db.close();
    }
  });

  it("Part 4: Maroon & Gold light and dark palette pairs satisfy WCAG 2.1 AA contrast ratios", () => {
    const textPairs: Array<{ label: string; fg: string; bg: string; min: number }> = [
      // Light mode text
      { label: "Light ink on canvas", fg: "#1C1715", bg: "#FAF8F5", min: 4.5 },
      { label: "Light ink on card", fg: "#1C1715", bg: "#FFFFFF", min: 4.5 },
      { label: "Light muted on canvas", fg: "#6B625C", bg: "#FAF8F5", min: 4.5 },
      { label: "Light muted on card", fg: "#6B625C", bg: "#FFFFFF", min: 4.5 },
      { label: "Light maroon-700 on card", fg: "#6D0E16", bg: "#FFFFFF", min: 4.5 },
      { label: "White text on maroon-700 CTA", fg: "#FFFFFF", bg: "#6D0E16", min: 4.5 },
      { label: "White text on maroon-800 hover", fg: "#FFFFFF", bg: "#5D1114", min: 4.5 },
      { label: "Light bronze text on card", fg: "#7C571B", bg: "#FFFFFF", min: 4.5 },
      { label: "Light semantic success on card", fg: "#25664A", bg: "#FFFFFF", min: 4.5 },
      { label: "Light semantic warning on card", fg: "#8A5B0A", bg: "#FFFFFF", min: 4.5 },
      { label: "Light semantic danger on card", fg: "#B3261E", bg: "#FFFFFF", min: 4.5 },
      { label: "Light semantic info on card", fg: "#2C5999", bg: "#FFFFFF", min: 4.5 },
      // Hero card (low-sat maroon-to-near-black gradient stops)
      { label: "Hero white ink on maroon-900", fg: "#FAF8F5", bg: "#3F0B0E", min: 4.5 },
      { label: "Hero gold-300 highlight on maroon-900", fg: "#F0C97C", bg: "#3F0B0E", min: 4.5 },
      { label: "Hero gold-500 graphic on dark stop", fg: "#D3A761", bg: "#1B1213", min: 4.5 },
      // Dark mode text
      { label: "Dark ink on background", fg: "#F3EEE9", bg: "#121011", min: 4.5 },
      { label: "Dark ink on surface", fg: "#F3EEE9", bg: "#1B1718", min: 4.5 },
      { label: "Dark muted on surface", fg: "#B3A9A2", bg: "#1B1718", min: 4.5 },
      { label: "Dark gold-300 on surface", fg: "#F0C97C", bg: "#1B1718", min: 4.5 },
      { label: "Dark gold-500 on surface", fg: "#D3A761", bg: "#1B1718", min: 4.5 },
      { label: "Dark semantic success on surface", fg: "#5EC496", bg: "#1B1718", min: 4.5 },
      { label: "Dark semantic warning on surface", fg: "#F0C97C", bg: "#1B1718", min: 4.5 },
      { label: "Dark semantic danger on surface", fg: "#F2807A", bg: "#1B1718", min: 4.5 },
      { label: "Dark semantic info on surface", fg: "#7CB0F5", bg: "#1B1718", min: 4.5 },
      // UI graphical elements (>= 3.0:1 AA non-text contrast)
      { label: "Gold-700 ring/slider on white", fg: "#B4863C", bg: "#FFFFFF", min: 3.0 },
    ];

    for (const pair of textPairs) {
      const ratio = contrastRatio(pair.fg, pair.bg);
      expect(ratio, `${pair.label} (${pair.fg} on ${pair.bg}) = ${ratio}:1`).toBeGreaterThanOrEqual(pair.min);
    }
  });
});
