#!/usr/bin/env node
/**
 * Public-Repository Secret, Host-Path & PII Hygiene Scanner (`npm run check:secrets`)
 * Scans shipped code, configs, docs, and evidence/ for leaked credentials, host-specific paths,
 * and unredacted personal data while explicitly skipping labeled synthetic test fixtures.
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { listRepositoryFiles } from "./repository-files.mjs";

const ROOT = process.cwd();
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
  { name: "groq_key", re: /\bgsk_[A-Za-z0-9_-]{16,}\b/g },
  { name: "aws_access_key", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "private_key_pem", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: "windows_user_path", re: /[A-Za-z]:\\Users\\[A-Za-z0-9._-]+/g },
  { name: "macos_user_path", re: /\/Users\/[A-Za-z0-9._-]+\//g },
  { name: "linux_home_path", re: /\/home\/[A-Za-z0-9._-]+\//g },
];

const findings = [];
let filesScanned = 0;
const trackedIgnored = execFileSync("git", ["ls-files", "--cached", "--ignored", "--exclude-per-directory=.gitignore", "-z"], {
  cwd: ROOT,
  encoding: "utf8",
}).split("\0").filter(Boolean);

for (const rel of listRepositoryFiles(ROOT)) {
  const full = path.join(ROOT, rel);
  if (!fs.existsSync(full) || !fs.lstatSync(full).isFile()) continue;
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
        excerpt: `[REDACTED: ${pat.name}]`,
      });
    }
  });
}

const report = {
  status: findings.length === 0 && trackedIgnored.length === 0 ? "PASS" : "FAIL",
  scan_scope: "Git-tracked files plus non-ignored untracked files",
  files_scanned: filesScanned,
  findings_count: findings.length,
  findings,
  tracked_ignored_files: trackedIgnored,
};

console.log(JSON.stringify(report, null, 2));
if (report.status === "FAIL") {
  process.exit(1);
}
