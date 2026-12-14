// Pure zero-dependency ESM preflight engine shared by `bin/warden-doctor.mjs` (works before npm install)
// and `server/doctor.ts` (mounted live at GET /api/doctor and displayed in the Diagnostics console).

import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

function semverGte(actual, floor) {
  if (!actual || !floor) return true;
  const a = actual.split(".").map((n) => parseInt(n, 10) || 0);
  const b = floor.split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const av = a[i] || 0;
    const bv = b[i] || 0;
    if (av > bv) return true;
    if (av < bv) return false;
  }
  return true;
}

function extractSemver(raw) {
  const m = String(raw || "").match(/(\d+\.\d+(?:\.\d+)?)/);
  return m ? m[1] : "";
}

async function probeBinary(cmd, args, timeoutMs = 2500) {
  const t0 = Date.now();
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, {
      timeout: timeoutMs,
      maxBuffer: 256 * 1024,
      env: { ...process.env, PROMPTFOO_DISABLE_TELEMETRY: "1" },
    });
    const out = `${stdout || ""}\n${stderr || ""}`.trim().split(/\r?\n/)[0] || "";
    return { ok: true, output: out, version: extractSemver(out), latency_ms: Date.now() - t0 };
  } catch (err) {
    return {
      ok: false,
      output: err instanceof Error ? err.message : String(err),
      version: "",
      latency_ms: Date.now() - t0,
    };
  }
}

export async function isPortFree(port, host = "127.0.0.1") {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once("error", () => resolve(false));
    srv.once("listening", () => {
      srv.close(() => resolve(true));
    });
    srv.listen(port, host);
  });
}

export async function findSuggestedFreePort(startPort = 3000, maxAttempts = 50) {
  for (let p = startPort; p < startPort + maxAttempts; p++) {
    if (await isPortFree(p)) return p;
  }
  return startPort + maxAttempts;
}

function detectWsl2() {
  if (process.env.WSL_DISTRO_NAME || process.env.WSL_INTEROP) return true;
  if (process.platform === "linux") {
    try {
      const procVer = fs.readFileSync("/proc/version", "utf8");
      return /microsoft|wsl/i.test(procVer);
    } catch {
      return false;
    }
  }
  return false;
}

function getFreeDiskMb(targetDir) {
  try {
    if (typeof fs.statfsSync === "function") {
      const stat = fs.statfsSync(targetDir);
      return Math.floor((Number(stat.bavail) * Number(stat.bsize)) / (1024 * 1024));
    }
  } catch {
    // ignore
  }
  return null;
}

function checkShellCrlf(rootDir) {
  const candidates = ["run.sh", "run-native.sh", "scripts/doctor.sh", "scripts/verify-local.sh", "tools/bootstrap_tools.sh"];
  const offending = [];
  for (const rel of candidates) {
    const full = path.join(rootDir, rel);
    if (!fs.existsSync(full)) continue;
    try {
      const buf = fs.readFileSync(full);
      if (buf.includes(0x0d)) offending.push(rel);
    } catch {
      // ignore
    }
  }
  return offending;
}

async function probeEndpoint(url, timeoutMs = 2500) {
  const t0 = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { method: "HEAD", redirect: "manual", signal: controller.signal });
    clearTimeout(timer);
    return {
      ok: res.status >= 200 && res.status < 500,
      status: res.status,
      dateHeader: res.headers.get("date"),
      latency_ms: Date.now() - t0,
      error: null,
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      status: 0,
      dateHeader: null,
      latency_ms: Date.now() - t0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Run WARDEN Preflight Doctor checks.
 * Every check yields PASS | WARN | FAIL with exact reason, failure_mode_id, and copyable fix_command.
 */
export async function runWardenDoctor(options = {}) {
  const rootDir = path.resolve(options.rootDir || process.cwd());
  const dataDir = path.resolve(options.dataDir || process.env.WARDEN_DATA_DIR || path.dirname(process.env.WARDEN_DB_PATH || path.join(rootDir, "data", "warden.db")));
  const port = Number(options.port || process.env.PORT || 3000);
  const mode = options.mode || "auto"; // container | native | auto
  const skipNetwork = Boolean(options.skipNetwork);
  const startedAt = new Date().toISOString();
  const checks = [];

  const push = (check) => {
    checks.push({
      latency_ms: 0,
      fix_command: "",
      failure_mode_id: "",
      ...check,
    });
  };

  // 1. OS, CPU Arch & WSL2 Detection
  const wsl2 = detectWsl2();
  const archSupported = ["x64", "arm64"].includes(process.arch);
  push({
    id: "os-arch",
    name: "OS & CPU Architecture",
    category: "host",
    status: archSupported ? "PASS" : "WARN",
    value: `${process.platform}/${process.arch}${wsl2 ? " (WSL2)" : ""}`,
    reason: archSupported
      ? `Supported architecture (${process.platform}/${process.arch}${wsl2 ? ", WSL2 detected" : ""}).`
      : `Unverified CPU architecture '${process.arch}'; container multi-arch targets linux/amd64 and linux/arm64.`,
    fix_command: archSupported ? "" : "Use a linux/amd64 or linux/arm64 host (Intel/AMD or Apple Silicon).",
    failure_mode_id: "FM-INST-02",
  });

  // 2. RAM & Free Disk Space
  const totalRamMb = Math.round(os.totalmem() / (1024 * 1024));
  const freeRamMb = Math.round(os.freemem() / (1024 * 1024));
  push({
    id: "host-ram",
    name: "Host Memory (RAM)",
    category: "host",
    status: totalRamMb >= 2048 ? "PASS" : totalRamMb >= 1024 ? "WARN" : "FAIL",
    value: `${freeRamMb} MiB free / ${totalRamMb} MiB total`,
    reason:
      totalRamMb >= 2048
        ? "Sufficient RAM for control plane, SQLite WAL, and streaming model inspection."
        : "Low system RAM; large models must use streaming mode and external Python scanners may OOM.",
    fix_command: totalRamMb >= 2048 ? "" : "Allocate at least 2 GiB RAM (4 GiB for Docker Desktop).",
    failure_mode_id: "FM-RUN-02",
  });

  const freeDiskMb = getFreeDiskMb(rootDir);
  push({
    id: "disk-space",
    name: "Free Disk Space",
    category: "host",
    status: freeDiskMb === null ? "WARN" : freeDiskMb >= 2048 ? "PASS" : freeDiskMb >= 512 ? "WARN" : "FAIL",
    value: freeDiskMb === null ? "unknown" : `${freeDiskMb} MiB free`,
    reason:
      freeDiskMb === null
        ? "Unable to determine free disk space via statfsSync."
        : freeDiskMb >= 2048
          ? `${freeDiskMb} MiB available (recommended >= 2048 MiB).`
          : `Only ${freeDiskMb} MiB free; scanning large models or building Docker images requires >= 2048 MiB.`,
    fix_command: freeDiskMb !== null && freeDiskMb < 2048 ? "npm run clean; review the Diagnostics disk status before retrying" : "",
    failure_mode_id: "FM-RUN-03",
  });

  // Native mode is the supported local path; container detection is diagnostic only.
  if (mode === "native") {
    push({
      id: "container-runtime",
      name: "Container Runtime",
      category: "container",
      status: "PASS",
      value: "Not required (native mode)",
      reason: "Native Windows mode does not use Docker, Podman, or WSL.",
    });
  } else {
  // 3. Container Runtime (Docker or Podman + Compose v2)
  const dockerVer = await probeBinary("docker", ["--version"]);
  const dockerCompose = dockerVer.ok ? await probeBinary("docker", ["compose", "version"]) : { ok: false, output: "", version: "", latency_ms: 0 };
  const dockerInfo = dockerVer.ok ? await probeBinary("docker", ["info", "--format", "{{.ServerVersion}}"], 3000) : { ok: false, output: "", version: "", latency_ms: 0 };
  const podmanVer = !dockerVer.ok ? await probeBinary("podman", ["--version"]) : { ok: false, output: "", version: "", latency_ms: 0 };
  const podmanCompose = podmanVer.ok ? await probeBinary("podman", ["compose", "version"]) : { ok: false, output: "", version: "", latency_ms: 0 };

  if (dockerVer.ok && dockerCompose.ok && dockerInfo.ok) {
    push({
      id: "container-runtime",
      name: "Docker / Podman + Compose v2",
      category: "container",
      status: "PASS",
      value: `Docker ${dockerVer.version} / Compose ${dockerCompose.version || "v2"}`,
      reason: "Docker daemon is reachable and Compose v2 is ready.",
      latency_ms: dockerVer.latency_ms + dockerInfo.latency_ms,
    });
  } else if (podmanVer.ok && podmanCompose.ok) {
    push({
      id: "container-runtime",
      name: "Docker / Podman + Compose v2",
      category: "container",
      status: "PASS",
      value: `Podman ${podmanVer.version} / Compose ${podmanCompose.version || "ready"}`,
      reason: "Rootless Podman + compose detected.",
      latency_ms: podmanVer.latency_ms,
    });
  } else {
    push({
      id: "container-runtime",
      name: "Docker / Podman + Compose v2",
      category: "container",
      status: mode === "container" ? "FAIL" : "WARN",
      value: dockerVer.ok ? "Docker installed (daemon stopped or no compose v2)" : "Not installed",
      reason: dockerVer.ok
        ? "Docker binary found, but daemon is not running or `docker compose` v2 plugin is unavailable."
        : "Neither Docker nor Podman detected in PATH. Native mode (`./run-native.sh`) remains available.",
      fix_command:
        process.platform === "win32"
          ? "Start Docker Desktop (WSL2 backend) or run .\\run-native.ps1"
          : "Start Docker/Podman daemon or run ./run-native.sh",
      failure_mode_id: "FM-INST-02",
    });
  }
  }

  // 4. Native Toolchains (Node and Python)
  const nodeVer = extractSemver(process.version);
  const nodeSupported = semverGte(nodeVer, "24.15.0") && !semverGte(nodeVer, "25.0.0");
  push({
    id: "node-runtime",
    name: "Node.js Runtime (>=24.15.0 <25)",
    category: "toolchain",
    status: nodeSupported ? "PASS" : "FAIL",
    value: process.version,
    reason: nodeSupported
      ? `Node ${process.version} is within the supported Node 24 LTS range.`
      : `Node ${process.version} is outside the supported >=24.15.0 <25 range.`,
    fix_command: nodeSupported ? "" : "Install pinned Node.js LTS 24.24.0 from https://nodejs.org",
    failure_mode_id: "FM-INST-05",
  });

  const py = await probeBinary(process.platform === "win32" ? "python" : "python3", ["--version"]);
  push({
    id: "python-runtime",
    name: "Python 3 (>= 3.10.0)",
    category: "toolchain",
    status: py.ok && semverGte(py.version, "3.10.0") ? "PASS" : "WARN",
    value: py.ok ? py.version || py.output : "not installed",
    reason: py.ok
      ? `Python ${py.version} available for optional isolated scanner venvs.`
      : "python3 not found; native Python scanner environments cannot be probed.",
    fix_command: py.ok ? "" : "Install Python 3.11+ and rerun scripts/setup-windows.ps1.",
    failure_mode_id: "FM-INST-01",
    latency_ms: py.latency_ms,
  });

  // 5. Port Conflict Detection + Auto-Suggested Free Port
  const portFree = await isPortFree(port);
  const suggestedPort = portFree ? port : await findSuggestedFreePort(port + 1);
  push({
    id: "port-availability",
    name: `Host Port (${port})`,
    category: "network",
    status: portFree ? "PASS" : "WARN",
    value: portFree ? `${port} available` : `${port} in use (suggested: ${suggestedPort})`,
    reason: portFree
      ? `Port ${port} is free on 127.0.0.1.`
      : `Port ${port} is currently bound (expected if WARDEN is already running). Next free port: ${suggestedPort}.`,
    fix_command: portFree ? "" : `PORT=${suggestedPort} ./run.sh`,
    failure_mode_id: "FM-RUN-01",
  });

  // 6. Data Volume Writability & Antivirus Quarantine Smoke
  let writeOk = false;
  let writeErr = "";
  try {
    fs.mkdirSync(dataDir, { recursive: true });
    const probeFile = path.join(dataDir, `.warden-doctor-probe-${crypto.randomBytes(4).toString("hex")}`);
    const payload = "warden-write-check-ok";
    fs.writeFileSync(probeFile, payload, "utf8");
    const readBack = fs.readFileSync(probeFile, "utf8");
    fs.unlinkSync(probeFile);
    writeOk = readBack === payload;
    if (!writeOk) writeErr = "Probe file contents modified or quarantined immediately after write.";
  } catch (err) {
    writeErr = err instanceof Error ? err.message : String(err);
  }
  push({
    id: "volume-permissions",
    name: "Volume Permissions & AV Survival",
    category: "filesystem",
    status: writeOk ? "PASS" : "FAIL",
    value: writeOk ? `${dataDir} writable` : "write/read failed",
    reason: writeOk
      ? `Verified write, read-back, and unlink inside ${dataDir} (no permission or AV quarantine block).`
      : `Unable to write/verify probe file in ${dataDir}: ${writeErr}`,
    fix_command: writeOk ? "" : `mkdir -p "${dataDir}" && chmod 755 "${dataDir}" (or exclude from AV / use Docker named volume)`,
    failure_mode_id: "FM-RUN-04",
  });

  // 7. CRLF Line-Ending & Windows Long-Path Checks
  const crlfFiles = checkShellCrlf(rootDir);
  const winLongPathRisk = process.platform === "win32" && rootDir.length > 120;
  push({
    id: "line-endings-paths",
    name: "Shell Line Endings (LF) & Path Length",
    category: "filesystem",
    status: crlfFiles.length === 0 && !winLongPathRisk ? "PASS" : "WARN",
    value: crlfFiles.length === 0 ? "LF clean" : `CRLF in ${crlfFiles.join(", ")}`,
    reason:
      crlfFiles.length > 0
        ? `Windows CRLF line endings detected in ${crlfFiles.join(", ")} which can break bash/Docker scripts.`
        : winLongPathRisk
          ? `Deep Windows root path (${rootDir.length} chars) risks MAX_PATH 260-char errors in Python venvs.`
          : "All launcher and bootstrap shell scripts use Unix LF endings.",
    fix_command:
      crlfFiles.length > 0
        ? "git config core.autocrlf input && dos2unix run.sh scripts/*.sh tools/*.sh"
        : winLongPathRisk
          ? "Move repo to C:\\warden or enable Windows LongPathsEnabled in Registry."
          : "",
    failure_mode_id: "FM-RUN-11",
  });

  // 8. Proxy / Corporate CA Configuration Detection
  const proxyConfigured = Boolean(process.env.HTTPS_PROXY || process.env.HTTP_PROXY || process.env.https_proxy || process.env.http_proxy);
  const caConfigured = Boolean(process.env.NODE_EXTRA_CA_CERTS || process.env.SSL_CERT_FILE || process.env.REQUESTS_CA_BUNDLE);
  push({
    id: "proxy-ca-env",
    name: "Proxy & Corporate CA Environment",
    category: "network",
    status: "PASS",
    value: `${proxyConfigured ? "Proxy set" : "Direct"} · ${caConfigured ? "Custom CA set" : "System CA"}`,
    reason: proxyConfigured
      ? "Standard HTTP(S)_PROXY variables detected and forwarded automatically to Docker and scanners."
      : "No proxy override set; using direct system TLS trust store.",
    fix_command: "",
    failure_mode_id: "FM-INST-07",
  });

  // 9. Outbound Registry Reachability & Clock Skew Check (optional in offline/unit-test mode)
  let remoteDateHeader = null;
  if (!skipNetwork) {
    const targets = [
      { id: "net-npm", name: "Outbound npm Registry", url: "https://registry.npmjs.org/-/ping" },
      { id: "net-pypi", name: "Outbound PyPI", url: "https://pypi.org/simple/" },
      { id: "net-hf", name: "Outbound Hugging Face Hub", url: "https://huggingface.co" },
    ];
    const results = await Promise.all(targets.map((t) => probeEndpoint(t.url, 2200)));
    for (let i = 0; i < targets.length; i++) {
      const t = targets[i];
      const r = results[i];
      if (!remoteDateHeader && r.dateHeader) remoteDateHeader = r.dateHeader;
      push({
        id: t.id,
        name: t.name,
        category: "network",
        status: r.ok ? "PASS" : "WARN",
        value: r.ok ? `HTTP ${r.status} (${r.latency_ms}ms)` : "unreachable",
        reason: r.ok
          ? `Reachable (${t.url}).`
          : `Could not reach ${t.url} (${r.error || `HTTP ${r.status}`}). Offline mode works with bundled Docker image.`,
        fix_command: r.ok
          ? ""
          : "Set HTTPS_PROXY & NODE_EXTRA_CA_CERTS for corporate networks, or load offline/warden-image.tar.",
        failure_mode_id: "FM-INST-03",
        latency_ms: r.latency_ms,
      });
    }
  }

  // 10. Clock Skew Check (TLS & Ed25519/OIDC JWT validity)
  let clockStatus = "PASS";
  let clockValue = new Date().toISOString();
  let clockReason = "Host system clock is valid UTC.";
  let clockFix = "";
  if (remoteDateHeader) {
    const remoteMs = Date.parse(remoteDateHeader);
    if (!Number.isNaN(remoteMs)) {
      const skewSec = Math.round(Math.abs(Date.now() - remoteMs) / 1000);
      clockValue = `skew ${skewSec}s vs upstream HTTPS Date`;
      if (skewSec > 120) {
        clockStatus = "WARN";
        clockReason = `Host clock differs from upstream HTTPS Date header by ${skewSec}s (> 120s risks TLS/JWT/scope failures).`;
        clockFix = process.platform === "win32" ? "w32tm /resync" : "sudo timedatectl set-ntp true";
      } else {
        clockReason = `Clock skew within tolerance (${skewSec}s <= 120s).`;
      }
    }
  } else if (Date.now() < Date.parse("2024-01-01T00:00:00Z")) {
    clockStatus = "FAIL";
    clockReason = "Host clock appears set before 2024; TLS certificates and signed scopes will fail.";
    clockFix = process.platform === "win32" ? "w32tm /resync" : "sudo timedatectl set-ntp true";
  }
  push({
    id: "clock-skew",
    name: "System Clock & Skew",
    category: "host",
    status: clockStatus,
    value: clockValue,
    reason: clockReason,
    fix_command: clockFix,
    failure_mode_id: "FM-RUN-10",
  });

  // 11. Pinned Tool Manifest Check (verifies canonical @cdxgen/cdxgen package & floors)
  const manifestPath = path.join(rootDir, "tools", "pinned-tools.json");
  const manifestExists = fs.existsSync(manifestPath);
  let manifestDetail = "Missing tools/pinned-tools.json";
  let manifestOk = false;
  if (manifestExists) {
    try {
      const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      const cdx = (manifest.tools || []).find((t) => t.name === "cdxgen");
      manifestOk = Boolean(cdx && cdx.package === "@cdxgen/cdxgen");
      manifestDetail = manifestOk
        ? `${manifest.tools.length} tools pinned (canonical @cdxgen/cdxgen >= ${cdx.min_version})`
        : "Pinned manifest does not enforce canonical @cdxgen/cdxgen package";
    } catch {
      manifestDetail = "tools/pinned-tools.json is invalid JSON";
    }
  }
  push({
    id: "pinned-manifest",
    name: "Pinned External Tool Manifest",
    category: "supply-chain",
    status: manifestOk ? "PASS" : "FAIL",
    value: manifestOk ? "verified" : "invalid",
    reason: manifestDetail,
    fix_command: manifestOk ? "" : "Restore tools/pinned-tools.json from the WARDEN release archive.",
    failure_mode_id: "FM-INST-04",
  });

  const failCount = checks.filter((c) => c.status === "FAIL").length;
  const warnCount = checks.filter((c) => c.status === "WARN").length;
  const overall_status = failCount > 0 ? "fail" : warnCount > 0 ? "warn" : "pass";

  return {
    generated_at: startedAt,
    overall_status,
    pass_count: checks.filter((c) => c.status === "PASS").length,
    warn_count: warnCount,
    fail_count: failCount,
    suggested_port: suggestedPort,
    host: {
      os: process.platform,
      arch: process.arch,
      node_version: process.version,
      wsl2,
      free_ram_mb: freeRamMb,
      total_ram_mb: totalRamMb,
      free_disk_mb: freeDiskMb,
    },
    checks,
  };
}
