import { execFileSync } from "node:child_process";
import path from "node:path";
import { describe, expect, it } from "vitest";

describe("scanner-input model-load guard", () => {
  it("blocks pickle global resolution and model-runtime imports at runtime", () => {
    const python = process.platform === "win32" ? "python" : "python3";
    const output = execFileSync(python, [path.join(process.cwd(), "tests/security/no_model_load_guard_test.py")], {
      cwd: process.cwd(),
      encoding: "utf8",
      timeout: 10_000,
      windowsHide: true,
    });
    expect(output).toContain("pickle.find_class");
    expect(output).toContain("pickle_resolution=blocked");
    expect(output).toContain("torch_import=blocked");
  });
});
