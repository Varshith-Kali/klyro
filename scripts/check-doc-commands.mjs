#!/usr/bin/env node
/**
 * Documentation Command Resolver Guard (`bun run check:doc-commands`)
 * Verifies every CLI file reference and `bun run <script>` reference in repository Markdown docs
 * resolves to an existing repository file or package.json script.
 */
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
const scripts = new Set(Object.keys(pkg.scripts || {}));

function markdownFiles(dir = "") {
  return fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true }).flatMap((entry) => {
    const rel = path.join(dir, entry.name);
    if (entry.isDirectory() && !["node_modules", ".git", ".tools", ".venvs", "evidence"].includes(entry.name)) return markdownFiles(rel);
    return entry.isFile() && entry.name.endsWith(".md") ? [rel] : [];
  });
}
const DOCS = markdownFiles().sort();

const violations = [];
let commandsChecked = 0;

for (const doc of DOCS) {
  const lines = fs.readFileSync(path.join(ROOT, doc), "utf8").split("\n");
  lines.forEach((line, idx) => {
    const lineNo = idx + 1;

    // 1. Bun is the sole root project package manager.
    for (const m of line.matchAll(/\bnpm\s+(?:run|test|ci)\b[^`|]*/g)) {
      violations.push({ file: doc, line: lineNo, kind: "wrong_package_manager", command: m[0].trim() });
    }
    for (const m of line.matchAll(/\bnpx\s+(?:tsx|playwright)\b[^`|]*/g)) {
      violations.push({ file: doc, line: lineNo, kind: "wrong_package_manager", command: m[0].trim() });
    }
    for (const m of line.matchAll(/\bbun\s+run\s+([A-Za-z0-9:_-]+)/g)) {
      const name = m[1];
      if (name === "script" || name.startsWith("<")) continue;
      commandsChecked++;
      if (!scripts.has(name)) {
        violations.push({ file: doc, line: lineNo, kind: "missing_bun_script", command: `bun run ${name}` });
      }
    }

    // 2. Check direct script invocations (`node <path>`, `npx tsx <path>`, `pwsh -File <path>`, `bash <path>`)
    const fileCmdPatterns = [
      /\bnode\s+((?:bin|scripts|server|tools)\/[A-Za-z0-9._/-]+\.(?:mjs|js|cjs))/g,
      /\b(?:bun\s+x\s+tsx|tsx)\s+((?:bin|scripts|server|tools)\/[A-Za-z0-9._/-]+\.(?:ts|mjs|js))/g,
      /\bpwsh\s+-File\s+([A-Za-z0-9._/-]+\.ps1)/g,
      /\bbash\s+([A-Za-z0-9._/-]+\.sh)/g,
    ];
    for (const re of fileCmdPatterns) {
      for (const m of line.matchAll(re)) {
        const rel = m[1];
        commandsChecked++;
        if (!fs.existsSync(path.join(ROOT, rel))) {
          violations.push({ file: doc, line: lineNo, kind: "missing_file", command: rel });
        }
      }
    }
  });
}

const report = {
  status: violations.length === 0 ? "PASS" : "FAIL",
  docs_scanned: DOCS.length,
  commands_checked: commandsChecked,
  violations,
};

console.log(JSON.stringify(report, null, 2));
if (violations.length > 0) {
  process.exit(1);
}
