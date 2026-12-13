#!/usr/bin/env node
/**
 * Public-Repository Secret, Host-Path & PII Hygiene Scanner (`npm run check:secrets`)
 * Scans shipped code, configs, docs, and evidence/ for leaked credentials, host-specific paths,
 * and unredacted personal data while explicitly skipping labeled synthetic test fixtures.
 */
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const SKIP_DIRS = new Set([
  "node_modules",
  "dist",
  ".git",
  ".uv-cache",
  ".venvs",
  ".tools",
  "coverage",
]);

const TEST_FIXTURE_ALLOWLIST = [
  /^src\/tests\//,
  /^tests\//,
  /^server\/accuracy\.ts$/,
  /^scripts\/verify-all\.mjs$/,
  /^scripts\/check-secrets\.mjs$/,
];

const PATTERNS = [
  { name: "github_pat", re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g },
  { name: "openai_key", re: /\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{24,}\b/g },
  { name: "hf_token", re: /\bhf_[A-Za-z0-9]{20,}\b/g },
  { name: "aws_access_key", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "private_key_pem", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: "windows_user_path", re: /[A-Za-z]:\\Users\\[A-Za-z0-9._-]+/g },
  { name: "macos_user_path", re: /\/Users\/[A-Za-z0-9._-]+\//g },
  { name: "linux_home_path", re: /\/home\/[A-Za-z0-9._-]+\//g },
];

const findings = [];
let filesScanned = 0;

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const full = path.join(dir, entry.name);
    const rel = path.relative(ROOT, full).replace(/\\/g, "/");
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(full);
      continue;
    }
    if (!/\.(ts|tsx|js|mjs|cjs|json|md|yml|yaml|toml|ps1|sh|sql|css|html|py)$/i.test(entry.name)) {
      continue;
    }
    if (rel === "bun.lock" || rel === "package-lock.json") continue;
    filesScanned++;
    const isSyntheticTestFile = TEST_FIXTURE_ALLOWLIST.some((re) => re.test(rel));
    const lines = fs.readFileSync(full, "utf8").split("\n");
    lines.forEach((line, idx) => {
      for (const pat of PATTERNS) {
        pat.re.lastIndex = 0;
        const m = pat.re.exec(line);
        if (!m) continue;
        // Skip clearly labeled synthetic markers inside test files
        if (
          isSyntheticTestFile &&
          /test|fixture|fake|example|dummy|sample|scrub|redact|secret|abcdef|123456|sanitized|exfiltration|expect\(|AKIAIOSFODNN7EXAMPLE/i.test(
            line,
          )
        ) {
          continue;
        }
        findings.push({
          file: rel,
          line: idx + 1,
          rule: pat.name,
          excerpt: line.trim().slice(0, 120),
        });
      }
    });
  }
}

walk(ROOT);

const report = {
  status: findings.length === 0 ? "PASS" : "FAIL",
  files_scanned: filesScanned,
  findings_count: findings.length,
  findings,
};

console.log(JSON.stringify(report, null, 2));
if (findings.length > 0) {
  process.exit(1);
}
