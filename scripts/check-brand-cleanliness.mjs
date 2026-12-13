#!/usr/bin/env node
/**
 * Brand & Retired-Identifier Cleanliness Guard
 * Sweeps UI surfaces, launchers (run-native.ps1/.sh), canonical CLI verifier (bin/verify-bundle.mjs),
 * and evidence self-SBOM for retired brand names outside documented compatibility shims.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const STRICT_BRAND_FILES = [
  "index.html",
  "src/config/brand.ts",
  "src/App.tsx",
  "run-native.ps1",
  "run-native.sh",
  "bin/verify-bundle.mjs",
  "evidence/platform-self-sbom.cdx.json",
  ...fs
    .readdirSync(path.join(ROOT, "src/pages"), { withFileTypes: true })
    .filter((entry) => entry.isFile() && /\.tsx?$/.test(entry.name))
    .map((entry) => `src/pages/${entry.name}`),
  ...fs
    .readdirSync(path.join(ROOT, "src/components"), { withFileTypes: true })
    .filter((entry) => entry.isFile() && /\.tsx?$/.test(entry.name))
    .map((entry) => `src/components/${entry.name}`),
];

const LEGACY_WORDS = [["WAR", "DEN"].join(""), ["AUR", "ELION"].join("")];
const LEGACY_RES = LEGACY_WORDS.map((w) => new RegExp(`\\b${w}\\b`, "gi"));

const violations = [];

for (const rel of STRICT_BRAND_FILES) {
  const full = path.join(ROOT, rel);
  if (!fs.existsSync(full)) continue;
  const lines = fs.readFileSync(full, "utf8").split("\n");
  lines.forEach((line, idx) => {
    if (line.includes("legacy-alias-ok")) return;
    for (const re of LEGACY_RES) {
      if (re.test(line)) {
        violations.push({ file: rel, line: idx + 1, excerpt: line.trim().slice(0, 120) });
      }
      re.lastIndex = 0;
    }
  });
}

const brandCfg = JSON.parse(fs.readFileSync(path.join(ROOT, "config/brand.json"), "utf8"));
for (const key of ["legacyName", "legacyAliasRelease"]) {
  if (key in brandCfg) {
    violations.push({ file: "config/brand.json", line: 2, excerpt: `Public brand config must not expose ${key}` });
  }
}

console.log(
  JSON.stringify(
    {
      status: violations.length === 0 ? "PASS" : "FAIL",
      checked_files: STRICT_BRAND_FILES.length + 1,
      scanned_surface: "UI pages/components, app shell, launchers, canonical CLI verifier, self-SBOM, and brand configuration",
      violations,
    },
    null,
    2,
  ),
);

if (violations.length > 0) {
  process.exit(1);
}
