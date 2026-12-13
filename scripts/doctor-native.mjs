import fs from "node:fs";
import path from "node:path";
import { runWardenDoctor } from "../server/doctor.ts";

const rootDir = process.cwd();
const args = process.argv.slice(2);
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
}
const engines = report.checks.filter((check) => check.category === "engine");
const passed = engines.length === 8 && engines.every((check) => check.status === "PASS");
console.log(`Engine gate: ${passed ? "PASS" : "FAIL"} (${engines.filter((check) => check.status === "PASS").length}/8 available)`);
if (!passed) process.exitCode = 1;
