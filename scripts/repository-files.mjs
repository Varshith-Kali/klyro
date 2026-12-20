import { execFileSync } from "node:child_process";

const SCANNABLE_EXT = /\.(ts|tsx|js|mjs|cjs|json|jsonc|md|yml|yaml|toml|ps1|sh|sql|css|html|py)$/i;

export function listRepositoryFiles(rootDir) {
  const raw = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard", "-z"], {
    cwd: rootDir,
    maxBuffer: 16 * 1024 * 1024,
  });
  return raw
    .toString("utf8")
    .split("\0")
    .filter((rel) => rel && SCANNABLE_EXT.test(rel) && rel !== "bun.lock" && rel !== "package-lock.json")
    .sort();
}
