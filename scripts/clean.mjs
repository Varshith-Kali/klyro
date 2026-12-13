import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { cleanupExpiredPlatformCache, platformScratchDir } from "../server/disk-guard.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const targets = ["dist", "coverage", "test-results", "playwright-report", ".vite"];

for (const relative of targets) {
  const target = path.resolve(root, relative);
  if (path.dirname(target) !== root) throw new Error(`Refusing cleanup outside workspace: ${target}`);
  if (!fs.existsSync(target)) continue;
  const stat = fs.lstatSync(target);
  if (stat.isSymbolicLink()) throw new Error(`Refusing to follow symbolic link during cleanup: ${target}`);
  fs.rmSync(target, { recursive: stat.isDirectory(), force: true });
  console.log(`removed ${relative}`);
}

const cacheResult = cleanupExpiredPlatformCache(platformScratchDir(), 0, Date.now() + 1);
console.log(`cleared platform-owned temporary model cache: ${cacheResult.removed_entries} entries, ${cacheResult.removed_bytes} bytes`);
