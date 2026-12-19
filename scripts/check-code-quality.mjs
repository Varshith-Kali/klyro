#!/usr/bin/env node
/**
 * Phase 5 — Code Quality, Circular Dependency, Type Hygiene & SPDX License Gate
 *
 * 1. Builds static ESM import graph across `server/`, `shared/` and `src/` (non-test) and detects circular imports.
 * 2. Audits hardened core modules for zero explicit `: any` or `as any` type escapes.
 * 3. Inventories SPDX licenses of every direct runtime dependency in `package.json` from `node_modules/`.
 * 4. Writes machine-readable report to `evidence/cloud-runs/code-quality.json`.
 */

import fs from "node:fs";
import path from "node:path";
import { getEvidenceOutputDirectory, getRunLocation } from "./evidence-location.mjs";

const ROOT = process.cwd();
const ALLOWED_PERMISSIVE = new Set([
  "MIT",
  "ISC",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "0BSD",
  "BlueOak-1.0.0",
  "CC0-1.0",
  "Unlicense",
  "(MIT OR CC0-1.0)",
  "(MIT OR Apache-2.0)",
  "(BSD-2-Clause OR MIT OR Apache-2.0)",
  "MIT AND ISC",
]);

function walkCodeFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      if (ent.name === "tests" || ent.name === "node_modules" || ent.name === "dist") continue;
      walkCodeFiles(full, out);
    } else if (/\.(ts|tsx|mjs|js)$/.test(ent.name) && !ent.name.endsWith(".d.ts")) {
      out.push(full);
    }
  }
  return out;
}

function resolveLocalImport(fromFile, spec) {
  if (!spec.startsWith(".")) return null;
  const base = path.resolve(path.dirname(fromFile), spec);
  const candidates = [
    base,
    `${base}.ts`,
    `${base}.tsx`,
    `${base}.mjs`,
    `${base}.js`,
    path.join(base, "index.ts"),
    path.join(base, "index.tsx"),
    path.join(base, "index.js"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c) && fs.statSync(c).isFile()) return c;
  }
  return null;
}

function findCircularImports(files) {
  const graph = new Map();
  const importRegex = /(?:import|export)\s+(?:[\s\S]*?from\s+)?["']([^"']+)["']/g;

  for (const file of files) {
    const src = fs.readFileSync(file, "utf8");
    const deps = [];
    for (const m of src.matchAll(importRegex)) {
      const target = resolveLocalImport(file, m[1]);
      if (target) deps.push(target);
    }
    graph.set(file, Array.from(new Set(deps)));
  }

  const visited = new Set();
  const inStack = new Set();
  const cycles = [];

  function dfs(node, trail) {
    visited.add(node);
    inStack.add(node);
    for (const dep of graph.get(node) || []) {
      if (!visited.has(dep)) {
        dfs(dep, [...trail, dep]);
      } else if (inStack.has(dep)) {
        const idx = trail.indexOf(dep);
        if (idx !== -1) {
          const cycle = trail.slice(idx).concat(dep).map((p) => path.relative(ROOT, p).replace(/\\/g, "/"));
          cycles.push(cycle);
        }
      }
    }
    inStack.delete(node);
  }

  for (const file of files) {
    if (!visited.has(file)) dfs(file, [file]);
  }
  return cycles;
}

function auditAnyHygiene(relFiles) {
  const findings = [];
  for (const rel of relFiles) {
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) continue;
    const raw = fs.readFileSync(abs, "utf8");
    const stripped = raw
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "");
    const lines = stripped.split(/\r?\n/);
    lines.forEach((line, i) => {
      if (/(?::\s*any\b|\bas\s+any\b|<any>)/.test(line)) {
        findings.push({ file: rel, line: i + 1, snippet: line.trim().slice(0, 120) });
      }
    });
  }
  return findings;
}

function auditLicenses() {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  const deps = Object.keys(pkg.dependencies || {}).sort();
  const inventory = [];
  const disallowed = [];

  for (const name of deps) {
    const depPkgPath = path.join(ROOT, "node_modules", name, "package.json");
    let license = "UNKNOWN";
    let version = pkg.dependencies[name];
    if (fs.existsSync(depPkgPath)) {
      const depPkg = JSON.parse(fs.readFileSync(depPkgPath, "utf8"));
      version = depPkg.version || version;
      if (typeof depPkg.license === "string") {
        license = depPkg.license;
      } else if (depPkg.license && typeof depPkg.license.type === "string") {
        license = depPkg.license.type;
      } else if (Array.isArray(depPkg.licenses) && depPkg.licenses[0]?.type) {
        license = depPkg.licenses.map((l) => l.type).join(" OR ");
      }
    }
    const permissive = ALLOWED_PERMISSIVE.has(license) || /^(MIT|ISC|Apache-2\.0|BSD-[23]-Clause)/.test(license);
    const copyleft = /\b(GPL|AGPL|LGPL|SSPL|EUPL)\b/i.test(license);
    inventory.push({ name, version, license, permissive, copyleft });
    if (!permissive || copyleft) {
      disallowed.push({ name, version, license });
    }
  }
  return { total_runtime_deps: deps.length, inventory, disallowed };
}

function main() {
  const codeFiles = [
    ...walkCodeFiles(path.join(ROOT, "server")),
    ...walkCodeFiles(path.join(ROOT, "shared")),
    ...walkCodeFiles(path.join(ROOT, "src")),
  ];

  const cycles = findCircularImports(codeFiles);

  const strictAnyFiles = [
    "server/lattice/types.ts",
    "server/lattice/codec.ts",
    "server/lattice/store.ts",
    "server/lattice/postgres-store.ts",
    "server/verdict.ts",
    "server/tiered-range-scanner.ts",
    "server/provider-policy.ts",
    "server/provider-quota.ts",
    "server/prompt-injection-detector.ts",
    "server/endpoint-transport.ts",
    "server/endpoint-auth.ts",
    "server/cloudflare-ai.ts",
    "server/cloudflare-provider.ts",
    "server/probe-planner.ts",
    "src/components/Dropdowns.tsx",
  ];
  const anyViolations = auditAnyHygiene(strictAnyFiles);
  const licenses = auditLicenses();

  const passed =
    cycles.length === 0 &&
    anyViolations.length === 0 &&
    licenses.disallowed.length === 0;

  const report = {
    run_location: getRunLocation(),
    data_label: "REAL_TOOL",
    checked_at: new Date().toISOString(),
    files_analyzed: codeFiles.length,
    circular_imports_count: cycles.length,
    circular_imports: cycles,
    strict_any_files_audited: strictAnyFiles.length,
    any_violations_count: anyViolations.length,
    any_violations: anyViolations,
    license_audit: {
      total_runtime_deps: licenses.total_runtime_deps,
      disallowed_count: licenses.disallowed.length,
      disallowed: licenses.disallowed,
      inventory: licenses.inventory,
    },
    passed,
  };

  const outDir = getEvidenceOutputDirectory(ROOT);
  fs.writeFileSync(path.join(outDir, "code-quality.json"), JSON.stringify(report, null, 2), "utf8");
  console.log(JSON.stringify(report, null, 2));
  if (!passed) process.exit(1);
}

main();
