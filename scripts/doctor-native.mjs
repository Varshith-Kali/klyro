import {engineReadiness,profileArgument} from './release-profiles.mjs';
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runWardenDoctor } from "../server/doctor.ts";
import { supportsNode } from "../server/node-runtime.mjs";

const rootDir = process.cwd();
const args = process.argv.slice(2);
const supportedNode = supportsNode();
if (!supportedNode) {
  const pinnedNode = process.platform === "win32"
    ? path.join(rootDir, ".tools", "node-v24.24.0", "node-v24.24.0-win-x64", "node.exe")
    : path.join(rootDir, ".tools", "node-v24.24.0", "bin", "node");
  if (pinnedNode !== process.execPath && fs.existsSync(pinnedNode)) {
    const child = spawnSync(pinnedNode, ["--import", "tsx", fileURLToPath(import.meta.url), ...args], { stdio: "inherit", env: process.env });
    if (child.error) throw child.error;
    process.exit(child.status ?? 1);
  }
}
const port = Number(args.find((arg) => arg.startsWith("--port="))?.slice(7) || process.env.PORT || "3000");
const outputArg = args.find((arg) => arg.startsWith("--out="))?.slice(6);
const report = await runWardenDoctor({ rootDir, port, mode: "native" });
if (outputArg) {
  const outputPath = path.resolve(rootDir, outputArg);
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
}

console.log(`Native doctor: ${report.overall_status.toUpperCase()} | Node ${report.host.node_version} | free disk ${report.host.free_disk_mb ?? "unknown"} MiB`);
for (const check of report.checks) {
  if (check.category === "engine") {
    console.log(`[${check.status}] ${check.name}: ${check.value}${check.reason ? ` — ${check.reason}` : ""}`);
  }
  if (check.category === "runtime" && check.status !== "PASS") console.log(`[${check.status}] ${check.name}: ${check.value} — ${check.reason} Fix: ${check.fix_command}`);
}
const profile=profileArgument(args);
const gate=engineReadiness(report.checks,profile);
console.log(JSON.stringify({profile,scope:'ENGINE_HEALTH_ONLY',...gate}));
if(!gate.passed||report.fail_count>0)process.exitCode=1;
