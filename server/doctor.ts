import {
  findSuggestedFreePort,
  isPortFree,
  runWardenDoctor as runWardenDoctorRaw,
} from "./doctor-core.mjs";
import { probeExternalTools } from "./scanner.ts";

export type DoctorStatus = "PASS" | "WARN" | "FAIL";

export interface DoctorCheckItem {
  id: string;
  name: string;
  category: string;
  status: DoctorStatus;
  value: string;
  reason: string;
  fix_command: string;
  failure_mode_id: string;
  latency_ms: number;
}

export interface DoctorReport {
  generated_at: string;
  overall_status: "pass" | "warn" | "fail";
  pass_count: number;
  warn_count: number;
  fail_count: number;
  suggested_port: number;
  host: {
    os: string;
    arch: string;
    node_version: string;
    wsl2: boolean;
    free_ram_mb: number;
    total_ram_mb: number;
    free_disk_mb: number | null;
  };
  checks: DoctorCheckItem[];
}

export async function runWardenDoctor(options?: {
  rootDir?: string;
  dataDir?: string;
  port?: number;
  mode?: "auto" | "container" | "native";
  skipNetwork?: boolean;
}): Promise<DoctorReport> {
  const input = options || {};
  const report = (await runWardenDoctorRaw(input)) as DoctorReport;
  const engines = await probeExternalTools(input.rootDir || process.cwd());
  const engineChecks: DoctorCheckItem[] = engines.map((engine) => ({
    id: `engine-${engine.tool === "warden-native-static" ? "native" : engine.tool}`,
    name: `Engine: ${engine.tool === "warden-native-static" ? "native" : engine.tool}`,
    category: "engine",
    status: engine.status === "available" ? "PASS" : "WARN",
    value: `${engine.version || "unknown"} (probe ${engine.probe_latency_ms} ms)`,
    reason: engine.reason || "",
    fix_command: engine.fix_command || "",
    failure_mode_id: engine.status === "available" ? "" : `FM-TOOL-${engine.tool.toUpperCase()}`,
    latency_ms: engine.probe_latency_ms,
  }));
  report.checks.push(...engineChecks);
  report.pass_count += engineChecks.filter((check) => check.status === "PASS").length;
  report.warn_count += engineChecks.filter((check) => check.status === "WARN").length;
  if (report.fail_count > 0) report.overall_status = "fail";
  else if (report.warn_count > 0) report.overall_status = "warn";
  else report.overall_status = "pass";
  return report;
}

export { isPortFree, findSuggestedFreePort };
