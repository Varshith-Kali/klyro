import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expect, it, vi } from "vitest";
import { runBoundedProcess } from "../../server/bounded-process.ts";
import { garakPythonPath } from "../../server/garak-dependency-security.ts";
import { probeExternalTools } from "../../server/scanner.ts";

vi.mock("../../server/bounded-process.ts", () => ({ runBoundedProcess: vi.fn() }));

it("rejects an unpinned Promptfoo installation before launching its CLI", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "klyro-promptfoo-health-"));
  const command = vi.mocked(runBoundedProcess);
  command.mockClear();
  try {
    const dir = path.join(root, "npm-tools/node_modules/promptfoo");
    fs.mkdirSync(dir, {recursive:true});
    fs.writeFileSync(path.join(dir,"package.json"),JSON.stringify({name:"promptfoo",version:"0.0.0"}));
    vi.stubEnv("WARDEN_VENV_ROOT",root);
    const [engine] = await probeExternalTools(process.cwd(),"promptfoo");
    expect(engine).toMatchObject({tool:"promptfoo",status:"tool_unavailable",version:"0.0.0"});
    expect(command).not.toHaveBeenCalled();
  } finally {
    vi.unstubAllEnvs();
    fs.rmSync(root,{recursive:true,force:true});
  }
});

it("reports affected Garak dependency versions without launching the CLI", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "klyro-garak-health-"));
  const executable = garakPythonPath(root);
  try {
    fs.mkdirSync(path.dirname(executable), { recursive: true });
    fs.writeFileSync(executable, "");
    const command = vi.mocked(runBoundedProcess);
    command.mockResolvedValue({
      code: 0, failure: null, stderr: "",
      stdout: JSON.stringify([["0.18.0"], ["13.0.0"], ["5.19.0"]]),
    });

    const [engine] = await probeExternalTools(root, "garak");

    expect(engine).toMatchObject({ tool: "garak", status: "tool_unavailable" });
    expect(engine.version).toContain("Garak 0.18.0");
    expect(engine.reason).toContain("Pillow CVE-2026-137940");
    expect(engine.reason).toContain("Transformers CVE-2026-145808");
    expect(command).toHaveBeenCalledTimes(1);
    expect(command).toHaveBeenCalledWith(executable, ["-I", "-S", "-c", expect.any(String)], expect.any(Object));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
