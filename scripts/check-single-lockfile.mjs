#!/usr/bin/env node
/**
 * Single-Lockfile Enforcement Guard (`npm run check:lockfile`)
 * Fails if multiple JS package-manager lockfiles coexist in the repository root.
 */
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const CANDIDATES = ["bun.lock", "bun.lockb", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"];
const present = CANDIDATES.filter((name) => fs.existsSync(path.join(ROOT, name)));

const result = {
  status: present.length === 1 ? "PASS" : "FAIL",
  present_lockfiles: present,
  rule: "Repository must maintain exactly one package-manager lockfile (currently bun.lock).",
};

console.log(JSON.stringify(result, null, 2));
if (present.length !== 1) {
  process.exit(1);
}
