import {runBoundedProcess} from "./bounded-process.ts";
import {
  findSuggestedFreePort,
  isPortFree,
  runWardenDoctor as runWardenDoctorRaw,
} from "./doctor-core.mjs";
import { probeExternalTools } from "./scanner.ts";
import fs from "node:fs";
import path from "node:path";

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
  const probeEnvironment=Object.fromEntries(["PATH","Path","SystemRoot","WINDIR","TEMP","TMP","USERPROFILE"].filter(name=>process.env[name]).map(name=>[name,process.env[name]]));
  const garakPython=path.join(input.rootDir || process.cwd(),".venvs","venv-redteam",process.platform==="win32"?"Scripts/python.exe":"bin/python");
  if(fs.existsSync(garakPython)){
    const started=performance.now();
    let installed="unverified";
    let advisories:string[]=[];
    try{
      // Read installed distribution metadata without importing any audited package.
      const probe=await runBoundedProcess(garakPython,["-I","-c","import json; from importlib.metadata import version; print(json.dumps([version('garak'), version('pillow'), version('transformers')]))"],{env:probeEnvironment,timeoutMs:5000,maxBytes:4096});
      if(probe.code!==0)throw Error("Garak package metadata probe failed");
      const [garak,pillow,transformers]=JSON.parse(probe.stdout);
      if(![garak,pillow,transformers].every(value=>typeof value==="string"&&/^\d+\.\d+\.\d+$/.test(value)))throw Error("Unrecognized package version metadata");
      installed=`Garak ${garak} · Pillow ${pillow} · Transformers ${transformers}`;
      const [pillowMajor,pillowMinor,pillowPatch]=pillow.split(".").map(Number);
      const [transformersMajor,transformersMinor]=transformers.split(".").map(Number);
      if(pillowMajor<13||(pillowMajor===13&&pillowMinor===0&&pillowPatch===0))advisories.push("Pillow CVE-2026-137940");
      if(transformersMajor<5||(transformersMajor===5&&transformersMinor<25))advisories.push("Transformers CVE-2026-145808");
    }catch{
      // The runtime may still respond to --version with missing or unrecognized metadata.
    }
    if(advisories.length||installed==="unverified"){
      report.checks.push({
        id:"garak-dependency-advisories",name:"Garak dependency security",category:"runtime",status:"WARN",value:installed,
        reason:advisories.length?`Release blockers include ${advisories.join(" and ")}. Check the locked dependency audit for release status.`:"The installed Garak, Pillow and Transformers versions could not be verified.",
        fix_command:"bun run audit:python",failure_mode_id:"FM-GARAK-DEPENDENCY-SECURITY",latency_ms:performance.now()-started,
      });
      report.warn_count++;
    }
  }
  const scannerConfig = path.join(input.rootDir || process.cwd(), ".venvs", "venv-scan", "pyvenv.cfg");
  if (fs.existsSync(scannerConfig)) {
    const config = fs.readFileSync(scannerConfig, "utf8");
    const version = config.match(/^(?:version|version_info)\s*=\s*(\d+\.\d+(?:\.\d+)?)/m)?.[1];
    if (version && !version.startsWith("3.11.")) {
      report.checks.push({ id: "scanner-python-support", name: "Scanner Python compatibility", category: "runtime", status: "WARN", value: version,
        reason: "The shared scanner lock targets Python 3.11; ModelScan 0.8.8 does not support Python 3.13. Executable availability does not establish runtime support.",
        fix_command: "pwsh -File tools/bootstrap_tools.ps1 -RebuildScanEnvironment", failure_mode_id: "FM-SCANNER-PYTHON", latency_ms: 0 });
      report.warn_count++;
    }
  }
  const scannerPython=path.join(path.dirname(scannerConfig),process.platform==="win32"?"Scripts/python.exe":"bin/python");
  if(fs.existsSync(scannerPython)){
    const sourceStarted=performance.now();let sourceAvailable=false,sourceValue="unavailable",sourceReason="";
    try{
      const probe=await runBoundedProcess(scannerPython,[path.join(input.rootDir||process.cwd(),"tools/torch_source_probe.py")],{env:probeEnvironment,timeoutMs:5000,maxBytes:8192});
      const data=JSON.parse(probe.stdout);sourceAvailable=probe.code===0&&data.status==="AVAILABLE_ANALYSIS_SOURCE"&&!data.framework_imported;
      sourceValue=data.version?`${data.version}; source_sha256=${data.source_sha256}`:"unavailable";sourceReason=data.reason||"Readable hash-locked scanner-side source; not the target's runtime attestation";
    }catch(error){sourceReason=error instanceof Error?error.message:"Source probe failed";}
    report.checks.push({id:"modelaudit-torch-source",name:"ModelAudit Torch analysis source",category:"runtime",status:sourceAvailable?"PASS":"FAIL",value:sourceValue,reason:sourceReason,fix_command:sourceAvailable?"":"pwsh -File tools/bootstrap_tools.ps1 -ScanOnly",failure_mode_id:sourceAvailable?"":"FM-MODELAUDIT-TORCH-SOURCE",latency_ms:performance.now()-sourceStarted});
    if(sourceAvailable)report.pass_count++;else report.fail_count++;
    const started=performance.now();let available=false,version="unavailable";
    try{const result=await runBoundedProcess(scannerPython,["-c","import ijson;print(ijson.__version__)"],{env:probeEnvironment,timeoutMs:5000,maxBytes:4096});version=result.stdout.trim();available=result.code===0&&version==="3.6.0";}catch{available=false;}
    report.checks.push({id:"scanner-streaming-json",name:"Streaming tokenizer parser",category:"runtime",status:available?"PASS":"FAIL",value:version,reason:available?"Bounded original-file tokenizer traversal; no model loading":"Pinned ijson dependency missing or incompatible; tokenizer coverage is incomplete",fix_command:available?"":"pwsh -File tools/bootstrap_tools.ps1 -RebuildScanEnvironment",failure_mode_id:available?"":"FM-TOKENIZER-PARSER",latency_ms:performance.now()-started});
    if(available)report.pass_count++;else report.fail_count++;
  }
  report.pass_count += engineChecks.filter((check) => check.status === "PASS").length;
  report.warn_count += engineChecks.filter((check) => check.status === "WARN").length;
  if (report.fail_count > 0) report.overall_status = "fail";
  else if (report.warn_count > 0) report.overall_status = "warn";
  else report.overall_status = "pass";
  return report;
}

export { isPortFree, findSuggestedFreePort };
