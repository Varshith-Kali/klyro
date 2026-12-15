import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { executeExternalScanner, probeExternalTools } from "../../server/scanner.ts";
import { PersistentToolWorkerPool } from "../../server/workers/tool-worker-pool.ts";

const root = process.cwd();
const python = path.join(root, ".venvs", "venv-scan", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");

describe.skipIf(!fs.existsSync(python))("real Fickling integration on generated static archive controls", () => {
  it("preserves a real ModelAudit high-severity non-pickle finding", async () => {
    const health = (await probeExternalTools(root, "modelaudit"))[0];
    expect(health.status).toBe("available");
    const control = Buffer.from('<?xml version="1.0"?><!DOCTYPE PMML [<!ENTITY xxe SYSTEM "file:///never-open-this-generated-control">]><PMML version="4.4"><Header>&xxe;</Header></PMML>');
    const result = await executeExternalScanner("modelaudit", health, control, "generated-xxe-control.pmml", "generated-control-digest");
    expect(result.findings.some(finding => finding.severity === "high" || finding.severity === "critical")).toBe(true);
  }, 30000);

  it("inspects pickle members consistently through CLI and worker and rejects an archive without pickles", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fickling-zip-"));
    const pool = new PersistentToolWorkerPool({ rootDir: root, pythonExecutable: python, defaultTimeoutMs: 10_000 });
    try {
      execFileSync(python, ["-c", "import zipfile,sys,pathlib; d=pathlib.Path(sys.argv[1]); [(lambda z,p: (z.writestr('archive/data.pkl',p),z.close()))(zipfile.ZipFile(d/n,'w'),p) for n,p in [('benign.bin',b'\\x80\\x04N.'),('unsafe.bin',b'cos\\nsystem\\n(Vstatic-never-executed-marker\\ntR.')]]; z=zipfile.ZipFile(d/'no-pickle.bin','w');z.writestr('README.txt','metadata only');z.close()", dir]);
      const health = (await probeExternalTools(root, "fickling"))[0];
      expect(health.status).toBe("available");
      for (const name of ["benign.bin", "unsafe.bin"]) {
        const bytes = fs.readFileSync(path.join(dir, name));
        const cli = await executeExternalScanner("fickling", health, bytes, name, "static-regression-control");
        const worker = await pool.scanBytes("fickling", name, bytes);
        if (name === "benign.bin") {
          expect(cli.verdict.outcome, cli.verdict.diagnostic).toBe("clean");
          expect(worker.status).toBe("clean");
        } else {
          expect(cli.findings.length).toBeGreaterThan(0);
          expect(worker.findings?.length).toBeGreaterThan(0);
          expect(["suspicious", "malicious"]).toContain(cli.verdict.outcome);
          expect(["suspicious", "malicious"]).toContain(worker.status);
        }
      }
      const missing = await executeExternalScanner("fickling", health, fs.readFileSync(path.join(dir, "no-pickle.bin")), "no-pickle.bin", "static-regression-control");
      expect(missing.verdict.outcome).toBe("error");
      const metadata = await pool.scanBytes("modelscan", "config.json", Buffer.from("{}"));
      expect(metadata.status).toBe("not_applicable");
    } finally {
      await pool.shutdownAll();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);
});
