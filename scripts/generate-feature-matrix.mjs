#!/usr/bin/env node
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { createWardenApp } from "../server/app.ts";

const root = process.cwd();
const text = (p) => fs.readFileSync(path.join(root, p), "utf8");
const filesUnder = (dir) => fs.existsSync(path.join(root, dir))
  ? fs.readdirSync(path.join(root, dir), { withFileTypes: true }).flatMap((e) => {
      const rel = path.join(dir, e.name);
      return e.isDirectory() ? filesUnder(rel) : [rel];
    })
  : [];
const add = (kind, name, description, owner, tags = []) => ({
  feature_id: `${kind}:${name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`,
  feature_type: kind,
  name,
  description,
  owner_module: owner,
  tags,
});

const features = [];
const appSource = text("server/app.ts");
async function readOpenApiOperations() {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "feature-matrix-openapi-"));
  const instance = createWardenApp({
    rootDir: root,
    dbPath: path.join(tempRoot, `${randomUUID()}.sqlite`),
    scanBaseDir: tempRoot,
    redteamAllowlist: ["127.0.0.1"],
  });
  const server = http.createServer(instance.app);
  try {
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    const address = server.address();
    const response = await fetch(`http://127.0.0.1:${address.port}/api/openapi.json`);
    if (!response.ok) throw new Error(`OpenAPI returned HTTP ${response.status}`);
    const spec = await response.json();
    if (!spec.paths || typeof spec.paths !== "object") throw new Error("OpenAPI document has no paths object");
    return Object.entries(spec.paths).flatMap(([route, methods]) =>
      Object.entries(methods).filter(([method, operation]) =>
        ["get", "post", "put", "patch", "delete"].includes(method) && operation && typeof operation === "object",
      ).map(([method, operation]) => [method, route, operation.summary || `${method.toUpperCase()} ${route}`]),
    );
  } finally {
    await new Promise((resolve) => server.close(() => resolve()));
    await instance.close();
    fs.rmSync(tempRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}
for (const [method, route, summary] of await readOpenApiOperations()) {
  const group = route.includes("redteam") ? "redteam" : route.includes("scan") || route.includes("hub") ? "scan" :
    route.includes("sbom") || route.includes("aibom") ? "sbom" : route.includes("lattice") ? "graph" :
    route.includes("triage") || route.includes("findings") ? "triage" : route.includes("polic") ? "policy" :
    route.includes("webhook") || route.includes("integrat") || route.includes("schedule") || route.includes("notification") ? "integrations" :
    route.includes("auth") || route.includes("keys") || route.includes("tenant") ? "auth" : "platform";
  features.push(add("api", `${method.toUpperCase()} ${route}`, summary, "server/app.ts", [group]));
}

for (const page of filesUnder("src/pages").filter((p) => /\.(tsx|ts)$/.test(p))) {
  const screenName = path.basename(page).replace(/\.(tsx|ts)$/, "");
  features.push(add("ui-screen", screenName, `Primary console screen implemented by ${page}`, page,
    [page.toLowerCase().includes("redteam") ? "redteam" : page.toLowerCase().includes("sbom") ? "sbom" :
      page.toLowerCase().includes("lattice") ? "graph" : page.toLowerCase().includes("triage") ? "triage" :
      page.toLowerCase().includes("polic") ? "policy" : "platform"]));
  const src = text(page);
  const controls = new Set();
  for (const m of src.matchAll(/(?:aria-label|title|data-testid)\s*=\s*["']([^"']{2,100})["']/g)) controls.add(m[1].trim());
  for (const m of src.matchAll(/<button\b[^>]*>([^<]{2,80})<\/button>/g)) controls.add(m[1].trim());
  for (const label of controls) features.push(add("ui-control", `${screenName}/${label}`, `Accessible or named control on ${screenName}: ${label}`, page, [screenName]));
}

const pkg = JSON.parse(text("package.json"));
for (const [name, command] of Object.entries(pkg.scripts || {})) {
  features.push({ ...add("cli", name, `Package command: ${command}`, "package.json", [name]), command });
}

for (const file of filesUnder("server").filter((p) => /engine|scanner|worker/i.test(p) && /\.(ts|mjs)$/.test(p))) {
  const src = text(file);
  for (const m of src.matchAll(/(?:engineId\s*=\s*["']|tool:\s*["'])([A-Za-z0-9_.@/-]+)/g)) {
    features.push(add("engine-adapter", m[1], `Engine identifier declared in ${file}`, file, ["scan"]));
  }
}

for (const file of ["server/jobs.ts", "server/worker-service.ts", "server/app.ts"]) {
  const src = text(file);
  for (const m of src.matchAll(/(?:kind|registerHandler)\s*[:(]\s*["']([a-z][a-z0-9_-]+)["']/gi)) {
    features.push(add("background-job", m[1], `Background job kind referenced in ${file}`, file, ["queue"]));
  }
}

const policySource = text("server/policies.ts");
for (const m of policySource.matchAll(/^\s{0,6}([a-z][a-z0-9_]+)\??:\s*(?:boolean|number|string)/gm)) {
  if (/block_|require_|max_/.test(m[1])) features.push(add("policy-rule", m[1], `Policy rule field ${m[1]}`, "server/policies.ts", ["policy"]));
}

for (const m of appSource.matchAll(/(?:process\.env\.|process\.env\[\s*["'])([A-Z][A-Z0-9_]+)/g)) {
  features.push(add("configuration", m[1], `Environment configuration option ${m[1]}`, "server/app.ts", ["config"]));
}

for (const file of ["server/integrations.ts", "server/security.ts", "server/triage.ts", "server/lattice/store.ts", "server/storage/postgres-queue.ts", "server/storage/sqlite-queue-adapter.ts"]) {
  if (fs.existsSync(path.join(root, file))) {
    const base = path.basename(file, path.extname(file));
    features.push(add("module", base, `Backend module ${file}`, file, [base]));
  }
}

const sourceDerivedFeatures = [
  ["integration", "hmac-webhooks", "HMAC signed webhook delivery and verification", "server/integrations.ts", "webhook"],
  ["integration", "registry-pre-download-gate", "Pre-download model registry gate", "server/app.ts", "gate"],
  ["integration", "sarif-export", "SARIF 2.1.0 evidence bundle export", "server/app.ts", "sarif"],
  ["integration", "notifications", "Tenant scoped notification list and read lifecycle", "server/integrations.ts", "notification"],
  ["integration", "scheduled-drift-rescan", "Scheduled assessment and revision drift detection", "server/integrations.ts", "schedule"],
  ["security", "api-key-scopes-and-rotation", "Scoped API key lifecycle and rotation", "server/security.ts", "auth"],
  ["security", "oidc-token-validation", "Optional OIDC bearer token validation", "server/security.ts", "oidc"],
  ["security", "signed-evidence-keyring", "Ed25519 signing keyring and verification", "server/security.ts", "signing"],
  ["policy", "project-overrides-and-expiring-exceptions", "Policy project overrides and expiring exceptions", "server/policies.ts", "policy"],
  ["export", "cyclonedx-json", "CycloneDX JSON export", "server/app.ts", "sbom"],
  ["export", "signed-html-report", "Signed HTML report export", "server/app.ts", "bundle"],
  ["export", "json-evidence-bundle", "JSON evidence bundle export", "server/app.ts", "bundle"],
  ["storage", "sqlite-backup-and-restore", "SQLite backup and restore", "server/db.ts", "backup"],
  ["storage", "retention", "Tenant data retention", "server/app.ts", "retention"],
  ["observability", "health-ready-metrics", "Health, readiness and metrics endpoints", "server/observability.ts", "metrics"],
];
for (const [kind, name, description, owner, tag] of sourceDerivedFeatures) features.push(add(kind, name, description, owner, [tag]));
for (const fmt of ["json", "sarif", "cyclonedx", "html"]) features.push(add("export", fmt, `Evidence bundle ${fmt} output format`, "server/app.ts", ["bundle", fmt]));

for (const file of [...filesUnder("server"), ...filesUnder("scripts"), ...filesUnder("tools")].filter((p) => /\.(ts|mjs|js|ps1|sh)$/.test(p))) {
  const src = text(file);
  for (const m of src.matchAll(/process\.env\.([A-Z][A-Z0-9_]+)/g)) {
    features.push(add("configuration", m[1], `Environment setting referenced in ${file}`, file, ["config"]));
  }
}

const testFiles = [...filesUnder("src/tests"), ...filesUnder("tests")].filter((p) => /\.(test|spec)\.(ts|tsx|js|mjs)$/.test(p));
const testText = new Map(testFiles.map((f) => [f, text(f)]));
const pinnedTools = JSON.parse(text("tools/pinned-tools.json"));
features.push(add("engine-adapter", "native-static", "Built-in static scanner", "server/scanner.ts", ["scan"]));
for (const tool of pinnedTools.tools) features.push(add("engine-adapter", tool.name, `${tool.ecosystem} tool ${tool.package} at locked version ${tool.locked_version}`, "tools/pinned-tools.json", ["scan", tool.name]));
for (const f of features) {
  const normalizedName = f.name.toLowerCase().replace(/\\/g, "/");
  const candidates = [...testText.entries()].filter(([file, src]) => {
    const corpus = `${file}\n${src}`.toLowerCase();
    if (f.feature_type === "api") {
      const [, method, , route] = f.name.match(/^(GET|POST|PUT|PATCH|DELETE) (.+)$/) || [];
      return Boolean(route && corpus.includes(route.toLowerCase()));
    }
    if (f.feature_type === "ui-screen") return corpus.includes(normalizedName.replace(/[^a-z0-9]/g, ""));
    if (f.feature_type === "ui-control") return corpus.includes(f.name.split("/").at(-1).toLowerCase());
    if (f.feature_type === "cli") return corpus.includes(f.name.toLowerCase()) || corpus.includes(`scripts/${f.name.toLowerCase()}`);
    if (f.feature_type === "engine-adapter") return corpus.includes(f.name.toLowerCase()) || corpus.includes(f.name.toLowerCase().replaceAll("-", "_"));
    if (f.feature_type === "background-job" || f.feature_type === "policy-rule" || f.feature_type === "configuration") return corpus.includes(f.name.toLowerCase());
    if (f.feature_type === "module") return corpus.includes(f.name.toLowerCase());
    return false;
  });
  f.test_ids = candidates.flatMap(([file, src]) => {
    const titles = [...src.matchAll(/\b(?:it|test)\s*\(\s*["'`]([^"'`]+)["'`]/g)].map((m) => `${file}#${m[1]}`);
    return titles.length ? titles : [`${file}#suite`];
  }).slice(0, 20);
  // The current scripts do not yet emit normalized benchmark records with external
  // confirmation; therefore source-file presence is not falsely treated as a benchmark.
  f.benchmark_ids = [];
  f.evidence_file = f.test_ids.length ? "evidence/host-runs/20261213-152120/04-unit-integration-security.log" : null;
  f.status = f.test_ids.length ? "TESTED_NOT_BENCHMARKED" : "UNTESTED";
}

const unique = [...new Map(features.map((f) => [f.feature_id, f])).values()].sort((a, b) => a.feature_id.localeCompare(b.feature_id));
const doc = {
  schema_version: "1.0.0",
  generated_at: new Date().toISOString(),
  source_files: ["server/app.ts", "src/pages", "package.json", "server", "server/policies.ts", ...testFiles],
  evidence_policy: "Static discovery establishes inventory only. Tests are linked only by source references; no benchmark is declared unless a normalized record has external confirmation.",
  features: unique,
};
fs.writeFileSync(path.join(root, "features.json"), `${JSON.stringify(doc, null, 2)}\n`);
const benchmarkPath = path.join(root, "benchmark-records.json");
if (!fs.existsSync(benchmarkPath)) {
  fs.writeFileSync(benchmarkPath, `${JSON.stringify({ schema_version: "1.0.0", records: [] }, null, 2)}\n`);
}
const counts = Object.fromEntries(["TESTED_AND_BENCHMARKED", "TESTED_NOT_BENCHMARKED", "BENCHMARK_ONLY", "UNTESTED", "NOT_APPLICABLE"].map((s) => [s, unique.filter((f) => f.status === s).length]));
const rows = unique.map((f) => `| ${f.feature_id} | ${f.feature_type} | ${f.owner_module} | ${f.test_ids.length} | ${f.benchmark_ids.length} | ${f.status} |`).join("\n");
fs.writeFileSync(path.join(root, "FEATURE_MATRIX.md"), `# Feature Coverage Matrix\n\nGenerated from source inventories by \`scripts/generate-feature-matrix.mjs\`. This inventory does not itself prove behavior.\n\nCounts: ${Object.entries(counts).map(([k,v]) => `${k}=${v}`).join(", ")} (total ${unique.length}).\n\n| Feature ID | Kind | Owner | Linked test references | Benchmarks | Status |\n| --- | --- | --- | ---: | ---: | --- |\n${rows}\n`);
console.log(JSON.stringify({ feature_count: unique.length, counts, outputs: ["features.json", "FEATURE_MATRIX.md"] }, null, 2));
