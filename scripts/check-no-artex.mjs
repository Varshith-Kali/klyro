#!/usr/bin/env node
/**
 * AURELION Clean-Room CI Guard — Zero ARTEX Code, Forks, or Dependencies
 *
 * Verifies two strict invariants:
 *  1. Zero dependencies, imports, git URLs, package names, or forks of ARTEX anywhere in manifests or code.
 *  2. Zero ARTEX references anywhere in active AURELION runtime code (server/, src/pages/, src/components/,
 *     src/api/, src/config/, src/App.tsx, bin/, config/, package.json, tools/, Dockerfile).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const SKIP_DIRS = new Set([
  "node_modules",
  "dist",
  "dist-release",
  ".git",
  "target",
  ".venvs",
  ".uv-cache",
  "evidence",
]);

const FORBIDDEN_TOKEN = ["art", "ex"].join("");
const WORD_RE = new RegExp(`\\b${FORBIDDEN_TOKEN}\\b`, "i");
const DEP_OR_IMPORT_RE = new RegExp(
  `(import\\s+.*${FORBIDDEN_TOKEN}|require\\([^)]*${FORBIDDEN_TOKEN}|from\\s+["'][^"']*${FORBIDDEN_TOKEN}|github\\.com/[^\\s"']*${FORBIDDEN_TOKEN}|pip\\s+install\\s+[^\\n]*${FORBIDDEN_TOKEN}|"${FORBIDDEN_TOKEN}[^"]*"\\s*:)`,
  "i",
);

const STRICT_RUNTIME_PATHS = [
  "server",
  "src/pages",
  "src/components",
  "src/api",
  "src/config",
  "src/App.tsx",
  "bin",
  "config",
  "tools",
  "package.json",
  "package-lock.json",
  "Cargo.toml",
  "Dockerfile",
  "docker-compose.yml",
];

const violations = [];
let filesScanned = 0;

function scanFile(full, strictWordCheck) {
  const rel = path.relative(ROOT, full).split(path.sep).join("/");
  if (/\.(png|jpg|jpeg|gif|ico|woff2?|zip|db|sqlite|sqlite-wal|sqlite-shm)$/i.test(full)) return;
  const st = fs.statSync(full);
  if (st.size > 4 * 1024 * 1024) return;
  filesScanned++;
  const text = fs.readFileSync(full, "utf8");
  const lines = text.split("\n");
  lines.forEach((line, idx) => {
    if (strictWordCheck && WORD_RE.test(line)) {
      violations.push({ mode: "strict_runtime", file: rel, line: idx + 1, excerpt: line.trim().slice(0, 120) });
    } else if (!strictWordCheck && DEP_OR_IMPORT_RE.test(line)) {
      violations.push({ mode: "dependency_or_import", file: rel, line: idx + 1, excerpt: line.trim().slice(0, 120) });
    }
  });
}

function walk(dir, strictWordCheck) {
  if (!fs.existsSync(dir)) return;
  const st = fs.statSync(dir);
  if (!st.isDirectory()) {
    scanFile(dir, strictWordCheck);
    return;
  }
  for (const entry of fs.readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue;
    const full = path.join(dir, entry);
    const est = fs.statSync(full);
    if (est.isDirectory()) walk(full, strictWordCheck);
    else scanFile(full, strictWordCheck);
  }
}

// 1. Strict zero-mention check on all AURELION runtime code & dependency manifests
for (const p of STRICT_RUNTIME_PATHS) {
  walk(path.join(ROOT, p), true);
}

// 2. Repo-wide zero-dependency / zero-import / zero-fork-URL check
walk(ROOT, false);

console.log(
  JSON.stringify(
    {
      status: violations.length === 0 ? "PASS" : "FAIL",
      files_scanned: filesScanned,
      violations,
    },
    null,
    2,
  ),
);

if (violations.length > 0) {
  process.exit(1);
}
