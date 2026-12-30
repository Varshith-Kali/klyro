import {toolRoot} from "./tool-installation.ts";
import path from "node:path";
import { runBoundedProcess } from "./bounded-process.ts";

export function garakPythonPath(rootDir: string) {
  return path.join(toolRoot(rootDir), "venv-redteam", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
}

export async function inspectGarakDependencies(executable: string) {
  const unverified = { installed: "unverified", blockedReason: "Garak execution is blocked because it is not installed in the selected environment or its dependency versions could not be verified." };
  const env = Object.fromEntries(["PATH", "Path", "SystemRoot", "WINDIR", "TEMP", "TMP"].map(name => [name, process.env[name]]));
  try {
    // Skip Python site startup and read only distribution metadata in the selected environment.
    const script = [
      "import json, os, sys",
      "from pathlib import Path",
      "from importlib.metadata import distributions",
      "root = Path(sys.executable).parent.parent",
      "site = root / ('Lib' if os.name == 'nt' else 'lib/python%d.%d' % sys.version_info[:2]) / 'site-packages'",
      "names = ('garak', 'pillow', 'transformers')",
      "print(json.dumps([[d.version for d in distributions(name=key, path=[str(site)])] for key in names]))",
    ].join("\n");
    const result = await runBoundedProcess(executable, ["-I", "-S", "-c", script], { env, timeoutMs: 5000, maxBytes: 4096 });
    if (result.code !== 0 || result.failure) return unverified;
    const groups: unknown = JSON.parse(result.stdout);
    if (!Array.isArray(groups) || groups.length !== 3 || !groups.every(group => Array.isArray(group) && group.length === 1 && typeof group[0] === "string" && /^\d+\.\d+\.\d+$/.test(group[0]))) return unverified;
    const [[garak], [pillow], [transformers]] = groups;
    const [pillowMajor, pillowMinor] = pillow.split(".").map(Number);
    const [transformersMajor, transformersMinor] = transformers.split(".").map(Number);
    const advisories = [];
    if (pillowMajor < 13 || (pillowMajor === 13 && pillowMinor < 1)) advisories.push("Pillow CVE-2026-137940");
    if (transformersMajor < 5 || (transformersMajor === 5 && transformersMinor < 25)) advisories.push("Transformers CVE-2026-145808");
    return {
      installed: `Garak ${garak} · Pillow ${pillow} · Transformers ${transformers}`,
      blockedReason: advisories.length ? `Garak execution is blocked by ${advisories.join(" and ")}. Install a compatible, security-cleared tool lock.`
        : garak === "0.18.0" ? "Garak 0.18.0 cannot run on the patched Transformers range declared by this security gate. Install a compatible Garak release." : "Unreviewed Garak dependency set. A security-cleared lock is required.",
    };
  } catch {
    return unverified;
  }
}
