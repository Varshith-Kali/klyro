import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const scriptsDir = path.join(root, "scripts");
const extensions = new Set([".mjs", ".js", ".ts", ".ps1", ".sh"]);
const forbidden = /https?:\/\/(?:127\.0\.0\.1|localhost|\[?::1\]?):3000\b/i;
const violations = [];

for (const entry of fs.readdirSync(scriptsDir, { withFileTypes: true })) {
  if (!entry.isFile() || !extensions.has(path.extname(entry.name))) continue;
  const fullPath = path.join(scriptsDir, entry.name);
  const content = fs.readFileSync(fullPath, "utf8");
  for (const [index, line] of content.split(/\r?\n/).entries()) {
    if (forbidden.test(line)) violations.push({ file: path.relative(root, fullPath), line: index + 1 });
  }
}

const result = { status: violations.length ? "FAIL" : "PASS", scripts_scanned: fs.readdirSync(scriptsDir).filter((name) => extensions.has(path.extname(name))).length, forbidden_fixed_instance_targets: violations };
console.log(JSON.stringify(result, null, 2));
if (violations.length) process.exitCode = 1;
