import { describe, expect, it } from "vitest";
import { listRepositoryFiles } from "../../scripts/repository-files.mjs";

describe("repository file selection", () => {
  it("scans repository inputs without walking ignored environments or credentials", () => {
    const files = listRepositoryFiles(process.cwd());
    expect(files).toContain("scripts/check-secrets.mjs");
    expect(files).toContain("package.json");
    expect(files).not.toContain(".env");
    expect(files.some((file) => file.startsWith("node_modules/"))).toBe(false);
    expect(files.some((file) => file.startsWith(".venvs/"))).toBe(false);
  });
});
