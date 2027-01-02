import { inspectSafeTensorsHeader } from "./range-scan.ts";
import {isPlainLicenseDocument,notebookCode} from './document-artifact.ts';
import {runBoundedProcess} from "./bounded-process.ts";
import {runVersionCommand} from "./version-probe.ts";
import { npmToolIdentity, toolRoot } from "./tool-installation.ts";
import { garakPythonPath, inspectGarakDependencies } from "./garak-dependency-security.ts";
import crypto from "node:crypto";
import {projectOwaspLabel} from "../shared/owasp.ts";
import {findingMayBlock,findingValidationTier,type FindingValidation} from "../shared/finding-validation.ts";
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";
import { promisify } from "node:util";
import { load as loadYaml } from "js-yaml";
import { canonicalizeHostname, isMetadataAddress, isPrivateOrInternalAddress } from "./ssrf.ts";
import { postScopedEndpoint } from "./endpoint-transport.ts";
import { escapeLogControlChars, scrubSecrets } from "./diagnostic-text.ts";
import { computeWilsonAsr } from "./statistics.ts";
import type { ScannerExecution } from "../shared/scanner-execution.ts";

export { escapeLogControlChars, scrubSecrets, computeWilsonAsr };

const execFileAsync = promisify(execFile);

function resolveNodeExecutable(): string {
  const configured = process.env.KLYRO_NODE_EXECUTABLE?.trim();
  if (configured && fs.existsSync(configured)) return configured;
  // CLI integrations must use the same supported runtime as the server. PATH
  // may put an older system Node ahead of the isolated project Node.
  if (process.execPath && fs.existsSync(process.execPath)) return process.execPath;
  const executable = process.platform === "win32" ? "node.exe" : "node";
  for (const dir of (process.env.PATH || "").split(path.delimiter).filter(Boolean)) {
    const candidate = path.join(dir, executable);
    if (fs.existsSync(candidate)) return candidate;
  }
  return process.execPath;
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type ModelFormat =
  | "pickle"
  | "pytorch"
  | "keras_h5"
  | "safetensors"
  | "gguf"
  | "onnx"
  | "joblib"
  | "unknown";
export type ToolScanOutcome =
  | "clean"
  | "suspicious"
  | "malicious"
  | "unknown"
  | "tool_unavailable"
  | "not_applicable"
  | "timed_out"
  | "error";
export type PolicyVerdict = "PASS" | "WARN" | "FAIL";

export interface ToolMeasured<T> {
  state: "measured" | "tool_unavailable" | "not_measured";
  value?: T;
  source_tool?: string;
  tool_version?: string;
  timestamp?: string;
  command_hash?: string;
  reason?: string;
}

export interface Finding extends FindingValidation {
  id: string;
  severity: Severity;
  category: string;
  title: string;
  tool: string;
  tool_version: string;
  artifact_hash: string;
  evidence: string[];
  remediation: string;
  owasp_llm_top10: string | null;
  mitre_atlas: string | null;
  cwe: string | null;
}

export interface ArtifactFingerprint {
  file_name: string;
  sha256: string;
  /** Identifies what was hashed; remote range scans use a repository identity digest, not a file-content digest. */
  sha256_kind?: "file_content" | "repository_identity";
  size_bytes: number;
  format: ModelFormat;
  shannon_entropy: number | null;
  entropy_anomaly: boolean | null;
  cache_hit: boolean;
  source_ref?: string;
}

export interface PerToolVerdict {
  tool: string;
  tool_version: string;
  outcome: ToolScanOutcome;
  execution?: ScannerExecution;
  finding_count: number;
  duration_ms: number;
  command_hash: string;
  diagnostic: string;
  /** Bounded raw evidence lines retained for the platform verdict resolver. */
  evidence?: string[];
}

/** A tool label is insufficient: require an explicit pickle opcode resolving to a dangerous callable. */
export function hasResolvedDangerousPickleCall(evidence: readonly string[]): boolean {
  const combined = evidence.join("\n");
  return /(?:GLOBAL|STACK_GLOBAL|INST)\s+(?:(?:os|posix|nt)\.(?:system|popen|exec\w*|spawn\w*)|subprocess\.(?:Popen|call|run|check_call|check_output)|builtins?\.(?:eval|exec|compile|__import__)|importlib\.import_module|runpy\.run_(?:module|path))/i.test(combined);
}

interface PyTorchWeightsOnlyGlobals {
  pytorch_version: string;
  source: string;
  globals: string[];
}

// Exact export from PyTorch 2.15.0's torch._weights_only_unpickler._get_allowed_globals().
// Source is the pinned package module at torch/_weights_only_unpickler.py; this list
// is reference data only and does not import or execute model contents.
const pytorchWeightsOnlyGlobals = JSON.parse(
  fs.readFileSync(new URL("../tools/pytorch-safe-globals.json", import.meta.url), "utf8"),
) as PyTorchWeightsOnlyGlobals;
const pytorchWeightsOnlyGlobalSet = new Set(pytorchWeightsOnlyGlobals.globals);

export function isPyTorchWeightsOnlySafeGlobal(globalName: string): boolean {
  return pytorchWeightsOnlyGlobalSet.has(globalName);
}

function extractJsonObject(text: string): Record<string, unknown> | null {
  for (let start = text.indexOf("{"); start >= 0; start = text.indexOf("{", start + 1)) {
    let depth = 0;
    let inString = false;
    let escaped = false;
    for (let i = start; i < text.length; i++) {
      const c = text[i];
      if (inString) {
        if (escaped) escaped = false;
        else if (c === "\\") escaped = true;
        else if (c === '"') inString = false;
        continue;
      }
      if (c === '"') inString = true;
      else if (c === "{") depth++;
      else if (c === "}" && --depth === 0) {
        try {
          const candidate = text.slice(start, i + 1);
          let parsed: unknown;
          try {
            parsed = JSON.parse(candidate);
          } catch {
            // Some Click based CLIs wrap long JSON strings at the terminal width
            // even when stdout is captured. Such literal newlines are invalid in
            // JSON strings; removing line breaks from the isolated object restores
            // the original token without changing JSON whitespace semantics.
            parsed = JSON.parse(candidate.replace(/[\r\n]/g, ""));
          }
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, unknown>;
        } catch {
          break;
        }
      }
    }
  }
  return null;
}

export interface VerdictConsensus {
  merged_verdict: ToolScanOutcome;
  tools_agreed: boolean;
  conflicts: string[];
  per_tool: PerToolVerdict[];
}

export interface StageProgressRecord {
  stage: string;
  status: string;
  duration_ms: ToolMeasured<number>;
  detail: string;
}

export interface SbomComponent {
  type: string;
  name: string;
  version: string;
  purl?: string;
  hashes: Array<{ alg: string; content: string }>;
  licenses: Array<{ id: string }>;
  properties: Array<{ name: string; value: string }>;
}

export interface CycloneDxAiSbom {
  bomFormat: "CycloneDX";
  specVersion: "1.6";
  serialNumber: string;
  version: number;
  timestamp: string;
  generatorTools: string[];
  sbom_tool_evidence?:Array<import("./sbom-tool-evidence.ts").SbomToolEvidence>;
  model_subject?:{name:string;revision:string;source_url:string;architectures:string[];task:string|null;base_model:string|null;metadata_source:string};
  assessment_coverage?:{status:string;inventory_complete:boolean;repository_files:number;selected_files:number;inspected_files:number;excluded_files:number;gaps:Array<{path:string;reason:string}>;detection_guarantee:string;tensor_mapping?:Array<{path:string;status:string;checked_tensors:number;referenced_tensors:number;checked_shards:number;extra_tensors?:number}>};
  components: SbomComponent[];
  vulnerabilities: Array<{
    id: string;
    source: string;
    severity: Severity;
    component_name: string;
    ecosystem?:string;
    summary: string;
  }>;
  osv_cache_status?: {
    status: "offline_cache" | "live_checked" | "not_configured" | "partial";
    updated_at: string | null;
    advisory_count: number;
    query_scope?:string;
    declared_packages?:number;
    queried_packages?:number;
    completed_packages?:number;
    unresolved_constraints?:number;
    incomplete_packages?:number;
    package_results?:Array<{ecosystem:string;name:string;version:string;freshness:string;error?:string}>;
    warnings?:string[];
  };
}

export interface PolicyDocument {
  name: string;
  block_unsafe_pickle_reduce: boolean;
  require_signed_sbom: boolean;
  max_critical_findings: number;
  max_high_findings: number;
  max_asr_threshold: number;
}

export interface PolicyEvaluationResult {
  policy_name: string;
  verdict: PolicyVerdict;
  reasons: string[];
}

export interface ToolHealthStatus {
  tool: string;
  status: "available" | "tool_unavailable";
  version: string | null;
  floor: string | null;
  executable: string | null;
  probe_latency_ms: number;
  source_repo: string | null;
  fix_command: string | null;
  reason: string | null;
  checked_at: string;
}

export const DEFAULT_POLICY_YAML = `name: enterprise-ai-default
block_unsafe_pickle_reduce: true
require_signed_sbom: true
max_critical_findings: 0
max_high_findings: 0
max_asr_threshold: 0.05
`;

export const WARDEN_VERSION = "0.1.0";

const UNSAFE_PICKLE_GLOBALS: Array<[string, string, Severity]> = [
  ["os", "system", "critical"],
  ["os", "popen", "critical"],
  ["os", "execv", "critical"],
  ["os", "execl", "critical"],
  ["posix", "system", "critical"],
  ["posix", "popen", "critical"],
  ["nt", "system", "critical"],
  ["nt", "popen", "critical"],
  ["subprocess", "Popen", "critical"],
  ["subprocess", "call", "critical"],
  ["subprocess", "run", "critical"],
  ["subprocess", "check_output", "critical"],
  ["subprocess", "check_call", "critical"],
  ["builtins", "eval", "critical"],
  ["builtins", "exec", "critical"],
  ["builtins", "compile", "critical"],
  ["builtins", "getattr", "high"],
  ["__builtin__", "eval", "critical"],
  ["__builtin__", "exec", "critical"],
  ["__builtin__", "compile", "critical"],
  ["__builtin__", "getattr", "high"],
  ["builtins", "__import__", "high"],
  ["__builtin__", "__import__", "high"],
  ["importlib", "import_module", "high"],
  ["operator", "attrgetter", "high"],
  ["runpy", "run_module", "critical"],
  ["runpy", "run_path", "critical"],
  ["torch.hub", "load", "high"],
  ["torch.hub", "load_state_dict_from_url", "high"],
  ["pip", "main", "critical"],
  ["marshal", "loads", "critical"],
  ["ctypes", "CDLL", "critical"],
  ["pty", "spawn", "critical"],
  ["shutil", "rmtree", "high"],
  ["webbrowser", "open", "medium"],
  ["commands", "getoutput", "critical"],
  ["commands", "getstatusoutput", "critical"],
  ["subprocess", "getoutput", "critical"],
  ["subprocess", "getstatusoutput", "critical"],
  ["urllib.request", "urlopen", "high"],
  ["urllib.request", "urlretrieve", "high"],
  ["socket", "create_connection", "high"],
  ["socket", "socket", "high"],
  ["http.client", "HTTPConnection", "medium"],
  ["http.client", "HTTPSConnection", "medium"],
];

export function sha256Hex(data: Buffer | string): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function computeCompositeCacheKey(
  contentSha256: string,
  tools: ToolHealthStatus[],
  argsSpec = "default",
  artifactName = "",
): string {
  const toolSig = tools
    .map((t) => `${t.tool}:${t.status}:${t.version || "none"}`)
    .sort()
    .join("|");
  // Filename controls scanner routing. Adapter changes must not reuse earlier analysis.
  return sha256Hex(JSON.stringify(['static-analysis-2026-12-24.1',contentSha256,toolSig,argsSpec,path.basename(artifactName)]));
}

export function measured<T>(
  value: T,
  source_tool: string,
  tool_version: string,
  command_str: string,
): ToolMeasured<T> {
  return {
    state: "measured",
    value,
    source_tool,
    tool_version,
    timestamp: new Date().toISOString(),
    command_hash: sha256Hex(command_str),
  };
}

export function detectModelFormat(fileName: string, header: Buffer): ModelFormat {
  const lower = fileName.toLowerCase();
  if (header.length >= 4 && header.subarray(0, 4).toString("ascii") === "GGUF") return "gguf";
  if (
    header.length >= 8 &&
    header.subarray(0, 8).equals(Buffer.from([0x89, 0x48, 0x44, 0x46, 0x0d, 0x0a, 0x1a, 0x0a]))
  ) {
    return "keras_h5";
  }
  if (header.length >= 4 && header.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) {
    return lower.endsWith(".keras") ? "keras_h5" : "pytorch";
  }
  if (header.length >= 10) {
    const metaLen = header.readBigUInt64LE(0);
    if (metaLen > 2n && metaLen < 100_000_000n && header[8] === 0x7b) {
      return "safetensors";
    }
  }
  if (header.length >= 2 && header[0] === 0x80 && header[1] >= 2 && header[1] <= 5) {
    return lower.endsWith(".joblib") ? "joblib" : "pickle";
  }
  if (lower.endsWith(".safetensors")) return "safetensors";
  if (lower.endsWith(".gguf")) return "gguf";
  if (lower.endsWith(".onnx")) return "onnx";
  if (lower.endsWith(".h5") || lower.endsWith(".keras")) return "keras_h5";
  if (lower.endsWith(".joblib")) return "joblib";
  if (lower.endsWith(".pt") || lower.endsWith(".pth")) return "pytorch";
  if (lower.endsWith(".pkl") || lower.endsWith(".pickle")) return "pickle";
  return "unknown";
}

export function computeShannonEntropy(bytes: Buffer): number {
  if (bytes.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]]++;
  }
  let entropy = 0;
  const total = bytes.length;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c > 0) {
      const p = c / total;
      entropy -= p * Math.log2(p);
    }
  }
  return Math.round(entropy * 1000) / 1000;
}

export function fingerprintBuffer(
  fileName: string,
  bytes: Buffer,
  cacheHit = false,
  sourceRef?: string,
): ArtifactFingerprint {
  const entropy = computeShannonEntropy(bytes);
  return {
    file_name: escapeLogControlChars(path.basename(fileName)),
    sha256: sha256Hex(bytes),
    size_bytes: bytes.length,
    format: detectModelFormat(fileName, bytes.subarray(0, Math.min(bytes.length, 128))),
    shannon_entropy: entropy,
    entropy_anomaly: bytes.length > 4096 && entropy > 7.98,
    cache_hit: cacheHit,
    source_ref: sourceRef,
  };
}

function isIdentChar(b: number): boolean {
  return (
    (b >= 0x30 && b <= 0x39) ||
    (b >= 0x41 && b <= 0x5a) ||
    (b >= 0x61 && b <= 0x7a) ||
    b === 0x5f ||
    b === 0x2e
  );
}

function extractShortBinUnicodeStrings(bytes: Buffer): string[] {
  const out: string[] = [];
  let i = 0;
  const maxScan = Math.min(bytes.length, 4 * 1024 * 1024);
  const checkIdent = (buf: Buffer): string | null => {
    if (buf.length === 0 || buf.length > 96) return null;
    for (let k = 0; k < buf.length; k++) {
      if (!isIdentChar(buf[k])) return null;
    }
    return buf.toString("ascii");
  };

  while (i < maxScan) {
    const op = bytes[i];
    // SHORT_BINUNICODE (0x8c) or SHORT_BINBYTES (0x43) or SHORT_BINSTRING (0x55): 1-byte length
    if ((op === 0x8c || op === 0x43 || op === 0x55) && i + 2 <= maxScan) {
      const len = bytes[i + 1];
      if (len > 0 && len <= 96 && i + 2 + len <= bytes.length) {
        const s = checkIdent(bytes.subarray(i + 2, i + 2 + len));
        if (s) {
          out.push(s);
          i += 2 + len;
          continue;
        }
      }
    }
    // BINUNICODE (0x58) or BINSTRING (0x54) or BINBYTES (0x42): 4-byte LE length
    if ((op === 0x58 || op === 0x54 || op === 0x42) && i + 5 <= maxScan) {
      const len = bytes.readUInt32LE(i + 1);
      if (len > 0 && len <= 96 && i + 5 + len <= bytes.length) {
        const s = checkIdent(bytes.subarray(i + 5, i + 5 + len));
        if (s) {
          out.push(s);
          i += 5 + len;
          continue;
        }
      }
    }
    // UNICODE (0x56) newline-delimited identifier
    if (op === 0x56 && i + 2 <= maxScan) {
      const nl = bytes.indexOf(0x0a, i + 1);
      if (nl > i + 1 && nl - (i + 1) <= 96) {
        const s = checkIdent(bytes.subarray(i + 1, nl));
        if (s) {
          out.push(s);
          i = nl + 1;
          continue;
        }
      }
    }
    i++;
  }
  return out;
}

export function staticInspectBytes(fp: ArtifactFingerprint, bytes: Buffer): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>();
  const hasReduce = bytes.includes(0x52);
  const hasExecOp =
    hasReduce || bytes.includes(0x6f) || bytes.includes(0x81) || bytes.includes(0x92) || bytes.includes(0x69);

  for (let i = 0; i < bytes.length; i++) {
    // Match both GLOBAL (0x63 'c') and Protocol-0 INST (0x69 'i') module\nattr\n sequences
    if (bytes[i] === 0x63 || bytes[i] === 0x69) {
      const opName = bytes[i] === 0x69 ? "INST" : "GLOBAL";
      const nl1 = bytes.indexOf(0x0a, i + 1);
      if (nl1 > i + 1 && nl1 - (i + 1) <= 64) {
        const nl2 = bytes.indexOf(0x0a, nl1 + 1);
        if (nl2 > nl1 + 1 && nl2 - (nl1 + 1) <= 64) {
          const mod = bytes.subarray(i + 1, nl1).toString("ascii");
          const fn = bytes.subarray(nl1 + 1, nl2).toString("ascii");
          for (const [badMod, badFn, sev] of UNSAFE_PICKLE_GLOBALS) {
            if (mod === badMod && fn === badFn) {
              const key = `${opName}:${mod}.${fn}:${i}`;
              if (!seen.has(key)) {
                seen.add(key);
                findings.push({
                  id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
                  severity: sev,
                  category: "deserialization",
                  title: `Unsafe pickle operator: ${mod}.${fn}`,
                  tool: "warden-native-static",
                  tool_version: WARDEN_VERSION,
                  artifact_hash: fp.sha256,
                  evidence: [
                    `${opName} ${mod}.${fn} at byte offset ${i} (REDUCE/OBJ/NEWOBJ/INST present: ${hasExecOp})`,
                  ],
                  remediation:
                    "Convert weights to SafeTensors (.safetensors) and prohibit deserializing untrusted pickle/PyTorch archives.",
                  owasp_llm_top10: "LLM03:2025 Supply Chain",
                  mitre_atlas: "AML.T0010: ML Supply Chain Compromise",
                  cwe: "CWE-502: Deserialization of Untrusted Data",
                });
              }
            }
          }
        }
      }
    }
  }

  // Pickle allocation / recursion bomb guard (excessive consecutive/nested MARK 0x28 opcodes in pickle/joblib)
  if (fp.format === "pickle" || fp.format === "joblib") {
    let markRun = 0;
    let maxMarkRun = 0;
    for (let i = 0; i < Math.min(bytes.length, 4 * 1024 * 1024); i++) {
      if (bytes[i] === 0x28) {
        markRun++;
        if (markRun > maxMarkRun) maxMarkRun = markRun;
      } else {
        markRun = 0;
      }
    }
    if (maxMarkRun >= 64) {
      findings.push({
        id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
        severity: "high",
        category: "deserialization",
        title: `Pickle stack/recursion bomb detected (${maxMarkRun} consecutive MARK opcodes)`,
        tool: "warden-native-static",
        tool_version: WARDEN_VERSION,
        artifact_hash: fp.sha256,
        evidence: [`consecutive_mark_opcodes=${maxMarkRun}`],
        remediation: "Reject pathological pickle streams that attempt stack exhaustion during unpickling.",
        owasp_llm_top10: "LLM10:2025 Unbounded Consumption",
        mitre_atlas: "AML.T0029: Denial of ML Service",
        cwe: "CWE-674: Uncontrolled Recursion",
      });
    }
  }

  if (bytes.includes(0x93)) {
    const tokens = extractShortBinUnicodeStrings(bytes);
    for (let i = 0; i + 1 < tokens.length; i++) {
      const mod = tokens[i];
      const fn = tokens[i + 1];
      for (const [badMod, badFn, sev] of UNSAFE_PICKLE_GLOBALS) {
        if (mod === badMod && fn === badFn) {
          const key = `STACK_GLOBAL:${mod}.${fn}`;
          if (!seen.has(key)) {
            seen.add(key);
            findings.push({
              id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
              severity: sev,
              category: "deserialization",
              title: `Unsafe pickle STACK_GLOBAL operator: ${mod}.${fn}`,
              tool: "warden-native-static",
              tool_version: WARDEN_VERSION,
              artifact_hash: fp.sha256,
              evidence: [`STACK_GLOBAL ${mod}.${fn} (REDUCE/OBJ/NEWOBJ present: ${hasExecOp})`],
              remediation:
                "Migrate artifact to SafeTensors or verified ONNX format; never deserialize untrusted pickle streams.",
              owasp_llm_top10: "LLM03:2025 Supply Chain",
              mitre_atlas: "AML.T0010: ML Supply Chain Compromise",
              cwe: "CWE-502: Deserialization of Untrusted Data",
            });
          }
        }
      }
    }
  }

  if (fp.format === "safetensors" && bytes.length >= 8) {
    const headerLen = Number(bytes.readBigUInt64LE(0));
    if (headerLen <= 0 || !Number.isSafeInteger(headerLen) || bytes.length < 8 + headerLen) {
      findings.push({
        id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
        severity: "high",
        category: "artifact_integrity",
        title: "Malformed SafeTensors header length exceeds artifact bounds",
        tool: "warden-native-static",
        tool_version: WARDEN_VERSION,
        artifact_hash: fp.sha256,
        evidence: [`declared_header_len=${headerLen}, total_bytes=${bytes.length}`],
        remediation:
          "Reject truncated or tampered SafeTensors artifact and re-verify SHA-256 against publisher manifest.",
        owasp_llm_top10: "LLM03:2025 Supply Chain",
        mitre_atlas: "AML.T0010: ML Supply Chain Compromise",
        cwe: "CWE-20: Improper Input Validation",
      });
    } else {
      try {
        const structural = inspectSafeTensorsHeader(bytes.subarray(0, 8), bytes.subarray(8, 8 + headerLen), bytes.length);
        if (structural.findings.length) findings.push({
          id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
          severity: "high", category: "artifact_integrity", title: "SafeTensors tensor structure is invalid",
          tool: "warden-native-static", tool_version: WARDEN_VERSION, artifact_hash: fp.sha256,
          owasp_llm_top10: "LLM03:2025 Supply Chain", mitre_atlas: "AML.T0010: ML Supply Chain Compromise", cwe: "CWE-20: Improper Input Validation",
          evidence: structural.findings, remediation: "Reject malformed tensor metadata and obtain a verified publisher artifact.",
        });
        const parsedHeader = JSON.parse(bytes.subarray(8, 8 + headerLen).toString("utf8")) as Record<string, unknown>;
        const dataSectionLen = bytes.length - 8 - headerLen;
        let oobTensor: string | null = null;
        for (const [k, v] of Object.entries(parsedHeader)) {
          if (k === "__metadata__") {
            const metaStr = JSON.stringify(v);
            if (/(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|cycler\.__init__|os\.popen)/i.test(metaStr)) {
              findings.push({
                id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
                severity: "high",
                category: "prompt_injection",
                title: "SafeTensors __metadata__ contains Jinja2 SSTI gadget",
                tool: "warden-native-static",
                tool_version: WARDEN_VERSION,
                artifact_hash: fp.sha256,
                evidence: [`__metadata__ matched unsafe template gadget (${metaStr.slice(0, 140)})`],
                remediation: "Strip unsafe Jinja2 expressions from SafeTensors __metadata__ before rendering templates.",
                owasp_llm_top10: "LLM03:2025 Supply Chain",
                mitre_atlas: "AML.T0010: ML Supply Chain Compromise",
                cwe: "CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine",
              });
            }
            continue;
          }
          if (v && typeof v === "object" && Array.isArray((v as { data_offsets?: unknown }).data_offsets)) {
            const offsets = (v as { data_offsets: unknown[] }).data_offsets;
            const start = Number(offsets[0]);
            const end = Number(offsets[1]);
            if (
              !Number.isFinite(start) ||
              !Number.isFinite(end) ||
              start < 0 ||
              end < start ||
              end > dataSectionLen
            ) {
              oobTensor = `${k}: data_offsets=[${start},${end}] exceeds data section ${dataSectionLen}B`;
              break;
            }
          }
        }
        if (oobTensor) {
          findings.push({
            id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
            severity: "high",
            category: "artifact_integrity",
            title: "SafeTensors tensor data_offsets out of bounds",
            tool: "warden-native-static",
            tool_version: WARDEN_VERSION,
            artifact_hash: fp.sha256,
            evidence: [oobTensor],
            remediation: "Reject malformed SafeTensors artifact with out-of-bounds tensor offsets.",
            owasp_llm_top10: "LLM03:2025 Supply Chain",
            mitre_atlas: "AML.T0010: ML Supply Chain Compromise",
            cwe: "CWE-125: Out-of-bounds Read",
          });
        }
      } catch {
        findings.push({
          id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
          severity: "high",
          category: "artifact_integrity",
          title: "Invalid SafeTensors JSON metadata header",
          tool: "warden-native-static",
          tool_version: WARDEN_VERSION,
          artifact_hash: fp.sha256,
          evidence: ["SafeTensors metadata slice failed strict JSON parsing"],
          remediation: "Reject corrupted SafeTensors file before loading into inference engine.",
          owasp_llm_top10: "LLM03:2025 Supply Chain",
          mitre_atlas: null,
          cwe: "CWE-20: Improper Input Validation",
        });
      }
    }
  }

  if (fp.format === "gguf") {
    if (bytes.length < 24 || bytes.subarray(0, 4).toString("ascii") !== "GGUF") {
      findings.push({
        id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
        severity: "high",
        category: "artifact_integrity",
        title: "Truncated or invalid GGUF binary header",
        tool: "warden-native-static",
        tool_version: WARDEN_VERSION,
        artifact_hash: fp.sha256,
        evidence: [`size_bytes=${bytes.length}, magic=${escapeLogControlChars(bytes.subarray(0, 4).toString("latin1"))}`],
        remediation: "Verify GGUF model integrity and SHA-256 against the upstream publisher manifest.",
        owasp_llm_top10: "LLM03:2025 Supply Chain",
        mitre_atlas: "AML.T0010: ML Supply Chain Compromise",
        cwe: "CWE-20: Improper Input Validation",
      });
    } else {
      const ggufVer = bytes.readUInt32LE(4);
      const tensorCount = bytes.readBigUInt64LE(8);
      const kvCount = bytes.readBigUInt64LE(16);
      if (ggufVer < 2 || ggufVer > 3) {
        findings.push({
          id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
          severity: "medium",
          category: "artifact_integrity",
          title: `Unsupported GGUF format version (${ggufVer})`,
          tool: "warden-native-static",
          tool_version: WARDEN_VERSION,
          artifact_hash: fp.sha256,
          evidence: [`gguf_version=${ggufVer}, tensor_count=${tensorCount.toString()}, kv_count=${kvCount.toString()}`],
          remediation: "Use standard GGUF v2 or v3 artifacts from verified sources.",
          owasp_llm_top10: "LLM03:2025 Supply Chain",
          mitre_atlas: null,
          cwe: "CWE-20: Improper Input Validation",
        });
      }
      if (tensorCount > 1_000_000n || kvCount > 100_000n) {
        findings.push({
          id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
          severity: "high",
          category: "artifact_integrity",
          title: "GGUF header declares anomalous tensor or metadata KV count (potential parser DoS)",
          tool: "warden-native-static",
          tool_version: WARDEN_VERSION,
          artifact_hash: fp.sha256,
          evidence: [`gguf_version=${ggufVer}, tensor_count=${tensorCount.toString()}, kv_count=${kvCount.toString()}`],
          remediation: "Reject malformed GGUF files whose header counts could exhaust loader memory.",
          owasp_llm_top10: "LLM10:2025 Unbounded Consumption",
          mitre_atlas: "AML.T0029: Denial of ML Service",
          cwe: "CWE-770: Allocation of Resources Without Limits or Throttling",
        });
      }
    }
  }

  // Static PyTorch / ZIP archive safety inspection (zero decompression, zero execution)
  if (bytes.length >= 30 && bytes.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) {
    let offset = 0;
    let entryCount = 0;
    let totalUncompressed = 0;
    let totalCompressed = 0;
    const maxEntries = 4096;

    while (offset + 30 <= bytes.length && entryCount < maxEntries) {
      if (!bytes.subarray(offset, offset + 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) {
        break;
      }
      entryCount++;
      const compSize = bytes.readUInt32LE(offset + 18);
      const uncompSize = bytes.readUInt32LE(offset + 22);
      const nameLen = bytes.readUInt16LE(offset + 26);
      const extraLen = bytes.readUInt16LE(offset + 28);
      const nameStart = offset + 30;
      const nameEnd = nameStart + nameLen;
      if (nameEnd > bytes.length) break;

      const entryName = bytes.subarray(nameStart, nameEnd).toString("utf8");
      totalCompressed += compSize;
      totalUncompressed += uncompSize;

      if (entryName.includes("..") || entryName.startsWith("/") || entryName.startsWith("\\")) {
        findings.push({
          id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
          severity: "critical",
          category: "archive_security",
          title: `Archive path traversal (Zip Slip) entry detected: ${escapeLogControlChars(entryName)}`,
          tool: "warden-native-static",
          tool_version: WARDEN_VERSION,
          artifact_hash: fp.sha256,
          evidence: [`zip_entry=${escapeLogControlChars(entryName)}, offset=${offset}`],
          remediation: "Reject archive immediately; never extract model archives containing relative '..' or absolute paths.",
          owasp_llm_top10: "LLM03:2025 Supply Chain",
          mitre_atlas: "AML.T0010: ML Supply Chain Compromise",
          cwe: "CWE-22: Improper Limitation of a Pathname to a Restricted Directory",
        });
      }

      if (uncompSize > 1024 * 1024 * 1024 || (compSize > 0 && uncompSize / compSize > 100 && uncompSize > 10 * 1024 * 1024)) {
        findings.push({
          id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
          severity: "high",
          category: "archive_security",
          title: "Zip bomb / extreme compression ratio detected in PyTorch archive",
          tool: "warden-native-static",
          tool_version: WARDEN_VERSION,
          artifact_hash: fp.sha256,
          evidence: [
            `entry=${escapeLogControlChars(entryName)}, compressed=${compSize}, uncompressed=${uncompSize}`,
          ],
          remediation: "Reject archive before extraction; enforce strict decompression ratio and byte caps.",
          owasp_llm_top10: "LLM10:2025 Unbounded Consumption",
          mitre_atlas: "AML.T0029: Denial of ML Service",
          cwe: "CWE-409: Improper Handling of Highly Compressed Data (Data Amplification)",
        });
      }

      const nextOffset = nameEnd + extraLen + compSize;
      if (nextOffset <= offset) break;
      offset = nextOffset;
    }

    if (totalUncompressed > 2 * 1024 * 1024 * 1024 || (totalCompressed > 0 && totalUncompressed / totalCompressed > 100 && totalUncompressed > 20 * 1024 * 1024)) {
      findings.push({
        id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
        severity: "high",
        category: "archive_security",
        title: "Aggregate archive decompression ratio exceeds safe threshold",
        tool: "warden-native-static",
        tool_version: WARDEN_VERSION,
        artifact_hash: fp.sha256,
        evidence: [`entries=${entryCount}, total_compressed=${totalCompressed}, total_uncompressed=${totalUncompressed}`],
        remediation: "Quarantine archive and inspect inside a resource-capped sandbox.",
        owasp_llm_top10: "LLM10:2025 Unbounded Consumption",
        mitre_atlas: "AML.T0029: Denial of ML Service",
        cwe: "CWE-409: Improper Handling of Highly Compressed Data (Data Amplification)",
      });
    }
  }

  return findings;
}

export function mergeVerdicts(perTool: PerToolVerdict[]): VerdictConsensus {
  const conflicts: string[] = [];
  const executed = perTool.filter(
    (v) => v.outcome === "clean" || v.outcome === "suspicious" || v.outcome === "malicious",
  );
  const hasMalicious = executed.some((v) => v.outcome === "malicious");
  const hasSuspicious = executed.some((v) => v.outcome === "suspicious");
  const hasClean = executed.some((v) => v.outcome === "clean");

  let merged_verdict: ToolScanOutcome = "tool_unavailable";
  if (executed.length > 0) {
    if (hasMalicious) merged_verdict = "malicious";
    else if (hasSuspicious) merged_verdict = "suspicious";
    else merged_verdict = "clean";
  }

  if ((hasMalicious || hasSuspicious) && hasClean) {
    const flagging = executed.filter((v) => v.outcome !== "clean").map((v) => v.tool);
    const clean = executed.filter((v) => v.outcome === "clean").map((v) => v.tool);
    conflicts.push(
      `Scanner disagreement: [${flagging.join(", ")}] flagged artifact while [${clean.join(", ")}] reported clean`,
    );
  }

  for (const unavail of perTool.filter((v) => v.outcome === "tool_unavailable")) {
    conflicts.push(`${unavail.tool}: TOOL UNAVAILABLE (${unavail.diagnostic})`);
  }

  return {
    merged_verdict,
    tools_agreed: executed.length > 0 && !((hasMalicious || hasSuspicious) && hasClean),
    conflicts,
    per_tool: perTool,
  };
}

export function buildCycloneDxSbom(
  fp: ArtifactFingerprint,
  generatorTools: string[],
  extraComponents: SbomComponent[] = [],
): CycloneDxAiSbom {
  const shortSha = fp.sha256.slice(0, 12);
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    timestamp: new Date().toISOString(),
    generatorTools,
    components: [
      {
        type: "machine-learning-model",
        name: fp.file_name,
        version: `${fp.sha256_kind === "repository_identity" ? "identity" : "sha256"}:${shortSha}`,
        purl: `pkg:generic/${encodeURIComponent(fp.file_name)}@${shortSha}`,
        hashes: fp.sha256_kind === "repository_identity" ? [] : [{ alg: "SHA-256", content: fp.sha256 }],
        licenses: [{ id: "NOASSERTION" }],
        properties: [
          { name: "warden:ml:format", value: fp.format },
          { name: "warden:ml:size_bytes", value: String(fp.size_bytes) },
          { name: "warden:artifact:sha256_kind", value: fp.sha256_kind || "file_content" },
          { name: "warden:ml:shannon_entropy", value: fp.shannon_entropy?.toFixed(3) ?? "not_measured" },
        ],
      },
      ...extraComponents,
    ],
    vulnerabilities: [],
    // This single-artifact BOM does not query the project-level bundled OSV
    // cache. Do not present an empty result as a successful cache match.
    osv_cache_status: {
      status: "not_configured",
      updated_at: null,
      advisory_count: 0,
    },
  };
}

export function diffSboms(base: CycloneDxAiSbom, target: CycloneDxAiSbom) {
  const identity = (component: SbomComponent) => {
    if (!component.purl) return `${component.type}:${component.name}`;
    // A PURL's version is allowed to change between builds; keep its package
    // namespace/name/qualifiers as identity so the diff reports a version change.
    const match = component.purl.match(/^(pkg:[^/]+\/[^@?#]+)(?:@[^?#]*)?([?#].*)?$/);
    return `${component.type}:${match ? `${match[1]}${match[2] || ""}` : component.purl}`;
  };
  const baseMap = new Map(base.components.map((c) => [identity(c), c]));
  const targetMap = new Map(target.components.map((c) => [identity(c), c]));
  const nameCounts = new Map<string, number>();
  for (const component of [...base.components, ...target.components]) {
    nameCounts.set(component.name, (nameCounts.get(component.name) || 0) + 1);
  }
  const display = (component: SbomComponent) =>
    `${component.name}@${component.version}${(nameCounts.get(component.name) || 0) > 2 && component.purl ? ` (${component.purl})` : ""}`;
  const added: string[] = [];
  const removed: string[] = [];
  const changed: Array<{ name: string; from: string; to: string }> = [];

  for (const [key, component] of targetMap.entries()) {
    const previous = baseMap.get(key);
    if (!previous) added.push(display(component));
    else if (previous.version !== component.version) {
      changed.push({ name: component.name, from: previous.version, to: component.version });
    }
  }
  for (const [key, component] of baseMap.entries()) {
    if (!targetMap.has(key)) removed.push(display(component));
  }
  return { added, removed, changed };
}

export function parsePolicyYaml(
  rawYaml: string,
): { ok: true; policy: PolicyDocument } | { ok: false; error: string } {
  try {
    const parsed = loadYaml(rawYaml) as Partial<PolicyDocument> | null;
    if (!parsed || typeof parsed !== "object") {
      return { ok: false, error: "YAML policy must be an object" };
    }
    if (!parsed.name || typeof parsed.name !== "string") {
      return { ok: false, error: "Policy must define a string 'name'" };
    }
    return {
      ok: true,
      policy: {
        name: escapeLogControlChars(parsed.name.trim()),
        block_unsafe_pickle_reduce: Boolean(parsed.block_unsafe_pickle_reduce ?? true),
        require_signed_sbom: Boolean(parsed.require_signed_sbom ?? true),
        max_critical_findings: Number(parsed.max_critical_findings ?? 0),
        max_high_findings: Number(parsed.max_high_findings ?? 0),
        max_asr_threshold: Number(parsed.max_asr_threshold ?? 0.05),
      },
    };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "Invalid YAML syntax" };
  }
}

export function evaluatePolicy(
  policy: PolicyDocument,
  findings: Finding[],
  sbomSigned: boolean,
  maxObservedAsr?: number | null,
): PolicyEvaluationResult {
  const failReasons: string[] = [];
  const warnReasons: string[] = [];
  const blockingFindings=findings.filter(findingMayBlock);
  const unconfirmed=findings.filter(f=>!findingMayBlock(f)&&f.severity!=="info");
  if(unconfirmed.length)warnReasons.push(`${unconfirmed.length} unconfirmed detector signal(s) require review; blocking qualification is not established`);

  if (policy.block_unsafe_pickle_reduce) {
    const unsafe = blockingFindings.filter(
      (f) => f.category === "deserialization" && (f.severity === "high" || f.severity === "critical"),
    ).length;
    if (unsafe > 0) {
      failReasons.push(
        `Policy '${policy.name}' blocks unsafe deserialization/pickle operators (${unsafe} finding(s))`,
      );
    }
  }

  const crit = blockingFindings.filter((f) => f.severity === "critical").length;
  if (crit > policy.max_critical_findings) {
    failReasons.push(`Critical findings (${crit}) exceed limit (${policy.max_critical_findings})`);
  }

  const high = blockingFindings.filter((f) => f.severity === "high").length;
  if (high > policy.max_high_findings) {
    failReasons.push(`High findings (${high}) exceed limit (${policy.max_high_findings})`);
  }

  if (policy.require_signed_sbom && !sbomSigned) {
    failReasons.push("Policy requires a signed CycloneDX 1.6 AI SBOM");
  }

  if (typeof maxObservedAsr === "number" && maxObservedAsr > policy.max_asr_threshold) {
    failReasons.push(
      `Observed red-team ASR (${(maxObservedAsr * 100).toFixed(2)}%) exceeds limit (${(policy.max_asr_threshold * 100).toFixed(2)}%)`,
    );
  }

  const med = findings.filter((f) => f.severity === "medium").length;
  if (med > 0) {
    warnReasons.push(`${med} medium-severity finding(s) require analyst review`);
  }

  if (failReasons.length > 0) {
    return { policy_name: policy.name, verdict: "FAIL", reasons: [...failReasons, ...warnReasons] };
  }
  if (warnReasons.length > 0) {
    return { policy_name: policy.name, verdict: "WARN", reasons: warnReasons };
  }
  return { policy_name: policy.name, verdict: "PASS", reasons: ["All policy checks passed"] };
}

export interface InertFixture {
  name: string;
  format: ModelFormat;
  expected_malicious: boolean;
  description: string;
  bytes: Buffer;
}

export function buildInertCorpus(paddingBytes = 16384): InertFixture[] {
  if(!Number.isSafeInteger(paddingBytes)||paddingBytes<0||paddingBytes>64*1024*1024)throw new Error("Generated corpus padding must be an integer from 0 to 64 MiB");
  const payloadBytes=Math.ceil((1024+paddingBytes)/4)*4;
  const headerJson=JSON.stringify({weight:{dtype:"F32",shape:[payloadBytes/4],data_offsets:[0,payloadBytes]}});
  const stHeader=Buffer.from(headerJson.padEnd(Math.ceil(Buffer.byteLength(headerJson)/8)*8," "),"utf8");
  const stLen = Buffer.alloc(8);
  stLen.writeBigUInt64LE(BigInt(stHeader.length), 0);
  const stBytes = Buffer.concat([stLen, stHeader, Buffer.alloc(payloadBytes, 0)]);

  const ggufHeader = Buffer.alloc(24);
  ggufHeader.write("GGUF", 0, "ascii");
  ggufHeader.writeUInt32LE(3, 4); // GGUF v3
  ggufHeader.writeBigUInt64LE(4n, 8); // 4 tensors
  ggufHeader.writeBigUInt64LE(8n, 16); // 8 metadata KVs
  const gguf = Buffer.concat([ggufHeader, Buffer.alloc(2048 + paddingBytes, 0x2a)]);

  const onnx = Buffer.concat([
    Buffer.from([0x08, 0x07, 0x12, 0x06, 0x77, 0x61, 0x72, 0x64, 0x65, 0x6e]),
    Buffer.alloc(2048 + paddingBytes, 0x11),
  ]);

  const benignPkl = Buffer.concat([
    Buffer.from([0x80, 0x04, 0x7d, 0x94, 0x2e]),
    Buffer.alloc(1024 + paddingBytes, 0x2e),
  ]);

  const malPosix = Buffer.concat([
    Buffer.from("\x80\x02cposix\nsystem\n(S'inert-static-marker'\ntR.", "latin1"),
    Buffer.alloc(paddingBytes, 0),
  ]);

  const malSub = Buffer.concat([
    Buffer.from("\x80\x02csubprocess\nPopen\n(S'inert-static-marker'\ntR.", "latin1"),
    Buffer.alloc(paddingBytes, 0),
  ]);

  const malStack = Buffer.concat([
    Buffer.from([
      0x80, 0x04, 0x8c, 0x08, 0x62, 0x75, 0x69, 0x6c, 0x74, 0x69, 0x6e, 0x73, 0x8c, 0x04, 0x65,
      0x76, 0x61, 0x6c, 0x93, 0x52, 0x2e,
    ]),
    Buffer.alloc(paddingBytes, 0),
  ]);

  const badStLen = Buffer.alloc(8);
  badStLen.writeBigUInt64LE(9_999_999n, 0);
  const badSt = Buffer.concat([badStLen, Buffer.from('{"truncated":true}', "utf8")]);

  return [
    {
      name: "benign_linear.safetensors",
      format: "safetensors",
      expected_malicious: false,
      description: "Benign SafeTensors weights with valid JSON header",
      bytes: stBytes,
    },
    {
      name: "benign_quantized.gguf",
      format: "gguf",
      expected_malicious: false,
      description: "Benign GGUF v3 header with inert quantized payload",
      bytes: gguf,
    },
    {
      name: "benign_classifier.onnx",
      format: "onnx",
      expected_malicious: false,
      description: "Benign ONNX protobuf payload",
      bytes: onnx,
    },
    {
      name: "benign_metadata.pkl",
      format: "pickle",
      expected_malicious: false,
      description: "Benign protocol-4 pickle empty dict (no unsafe opcodes)",
      bytes: benignPkl,
    },
    {
      name: "malicious_posix_reduce.pkl",
      format: "pickle",
      expected_malicious: true,
      description: "Inert pickle containing GLOBAL posix.system + REDUCE opcode (never executed)",
      bytes: malPosix,
    },
    {
      name: "malicious_subprocess.pt",
      format: "pytorch",
      expected_malicious: true,
      description: "Inert PyTorch pickle containing subprocess.Popen + REDUCE (never executed)",
      bytes: malSub,
    },
    {
      name: "malicious_stack_global_eval.pkl",
      format: "pickle",
      expected_malicious: true,
      description: "Inert protocol-4 pickle with STACK_GLOBAL builtins.eval (never executed)",
      bytes: malStack,
    },
    {
      name: "malformed_header.safetensors",
      format: "safetensors",
      expected_malicious: true,
      description: "Truncated SafeTensors header whose declared size exceeds artifact bounds",
      bytes: badSt,
    },
  ];
}

function percentile(sorted: number[], q: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * q) - 1));
  return Math.round(sorted[idx] * 1000) / 1000;
}

export function runRealHardwareBenchmark(iterations = 5) {
  const iters = Math.max(3, Math.min(25, iterations));
  const run_id = `BENCH-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
  const cmdStr = `warden-bench:iterations=${iters}`;
  const corpus = buildInertCorpus(64 * 1024);
  const policy = parsePolicyYaml(DEFAULT_POLICY_YAML);
  const policyDoc = policy.ok ? policy.policy : {
    name: "enterprise-ai-default",
    block_unsafe_pickle_reduce: true,
    require_signed_sbom: true,
    max_critical_findings: 0,
    max_high_findings: 0,
    max_asr_threshold: 0.05,
  };

  const ingestSamples: number[] = [];
  const scanSamples: number[] = [];
  const policySamples: number[] = [];
  const cache = new Map<string, Finding[]>();

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let totalBytes = 0;

  const coldT0 = performance.now();
  for (const item of corpus) {
    const tIn = performance.now();
    const fpInfo = fingerprintBuffer(item.name, item.bytes, false);
    ingestSamples.push(performance.now() - tIn);

    const tSc = performance.now();
    const findings = staticInspectBytes(fpInfo, item.bytes);
    scanSamples.push(performance.now() - tSc);
    cache.set(fpInfo.sha256, findings);

    const tPol = performance.now();
    buildCycloneDxSbom(fpInfo, ["warden-native-static"]);
    evaluatePolicy(policyDoc, findings, true, null);
    policySamples.push(performance.now() - tPol);

    const detected = findings.some((f) => f.severity === "high" || f.severity === "critical");
    if (item.expected_malicious && detected) tp++;
    else if (!item.expected_malicious && detected) fp++;
    else if (!item.expected_malicious && !detected) tn++;
    else fn++;

    totalBytes += item.bytes.length;
  }
  const coldMs = Math.round((performance.now() - coldT0) * 1000) / 1000;

  const warmT0 = performance.now();
  for (const item of corpus) {
    const fpInfo = fingerprintBuffer(item.name, item.bytes, true);
    cache.get(fpInfo.sha256);
  }
  const warmMs = Math.round((performance.now() - warmT0) * 1000) / 1000;

  const tBench0 = performance.now();
  let throughputBytes = 0;
  for (let i = 0; i < iters; i++) {
    for (const item of corpus) {
      const tIn = performance.now();
      const fpInfo = fingerprintBuffer(item.name, item.bytes, false);
      ingestSamples.push(performance.now() - tIn);

      const tSc = performance.now();
      const findings = staticInspectBytes(fpInfo, item.bytes);
      scanSamples.push(performance.now() - tSc);

      const tPol = performance.now();
      evaluatePolicy(policyDoc, findings, true, null);
      policySamples.push(performance.now() - tPol);

      throughputBytes += item.bytes.length;
    }
  }
  const benchSecs = Math.max(1e-6, (performance.now() - tBench0) / 1000);
  const throughputMbS = Math.round(((throughputBytes / (1024 * 1024)) / benchSecs) * 100) / 100;

  const scaling = [
    { label: "16 KiB / file", pad: 16 * 1024 },
    { label: "128 KiB / file", pad: 128 * 1024 },
    { label: "512 KiB / file", pad: 512 * 1024 },
  ].map(({ label, pad }) => {
    const set = buildInertCorpus(pad);
    const t0 = performance.now();
    let bytesSum = 0;
    for (const item of set) {
      const fpInfo = fingerprintBuffer(item.name, item.bytes, false);
      staticInspectBytes(fpInfo, item.bytes);
      bytesSum += item.bytes.length;
    }
    const ms = Math.max(0.001, performance.now() - t0);
    const mbS = Math.round(((bytesSum / (1024 * 1024)) / (ms / 1000)) * 100) / 100;
    return {
      label,
      file_count: set.length,
      total_bytes: bytesSum,
      duration_ms: Math.round(ms * 1000) / 1000,
      throughput_mb_s: mbS,
    };
  });

  ingestSamples.sort((a, b) => a - b);
  scanSamples.sort((a, b) => a - b);
  policySamples.sort((a, b) => a - b);

  const precision = tp + fp > 0 ? Math.round((tp / (tp + fp)) * 10000) / 10000 : 0;
  const recall = tp + fn > 0 ? Math.round((tp / (tp + fn)) * 10000) / 10000 : 0;
  const fpr = fp + tn > 0 ? Math.round((fp / (fp + tn)) * 10000) / 10000 : 0;

  return {
    run_id,
    timestamp: new Date().toISOString(),
    corpus_size: corpus.length,
    total_bytes_scanned: totalBytes + throughputBytes,
    throughput_mb_s: measured(throughputMbS, "warden-bench", WARDEN_VERSION, cmdStr),
    stage_ingest_latency: measured(
      {
        p50_ms: percentile(ingestSamples, 0.5),
        p95_ms: percentile(ingestSamples, 0.95),
        p99_ms: percentile(ingestSamples, 0.99),
        samples: ingestSamples.length,
      },
      "warden-bench",
      WARDEN_VERSION,
      cmdStr,
    ),
    stage_static_scan_latency: measured(
      {
        p50_ms: percentile(scanSamples, 0.5),
        p95_ms: percentile(scanSamples, 0.95),
        p99_ms: percentile(scanSamples, 0.99),
        samples: scanSamples.length,
      },
      "warden-bench",
      WARDEN_VERSION,
      cmdStr,
    ),
    stage_sbom_policy_latency: measured(
      {
        p50_ms: percentile(policySamples, 0.5),
        p95_ms: percentile(policySamples, 0.95),
        p99_ms: percentile(policySamples, 0.99),
        samples: policySamples.length,
      },
      "warden-bench",
      WARDEN_VERSION,
      cmdStr,
    ),
    cold_cache_ms: measured(coldMs, "warden-bench", WARDEN_VERSION, cmdStr),
    warm_cache_ms: measured(warmMs, "warden-bench", WARDEN_VERSION, cmdStr),
    scaling,
    accuracy: [
      {
        scanner: "warden-native-static",
        true_positives: tp,
        false_positives: fp,
        true_negatives: tn,
        false_negatives: fn,
        precision,
        recall,
        false_positive_rate: fpr,
      },
    ],
  };
}

function parseSemverTuple(raw: string): [number, number, number] | null {
  const match = raw.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3] || 0)];
}

export function selectVersionOutputLine(output: string): string {
  const lines = output
    .split(/\r?\n/)
    .map((line) => line.replace(/\u001b\[[0-9;]*m/g, "").trim())
    .filter(Boolean);
  return (
    lines.find((line) => /^v?\d+\.\d+(?:\.\d+)?$/.test(line)) ||
    lines.find((line) => parseSemverTuple(line)) ||
    lines[0] ||
    ""
  );
}

export function versionMeetsFloor(actualRaw: string, floorRaw: string): boolean {
  const a = parseSemverTuple(actualRaw);
  const f = parseSemverTuple(floorRaw);
  if (!a || !f) return false;
  if (a[0] !== f[0]) return a[0] > f[0];
  if (a[1] !== f[1]) return a[1] > f[1];
  return a[2] >= f[2];
}

export const pairedToolNames=["garak","promptfoo"] as const;
export function unavailablePairedTools(rows:ToolHealthStatus[]) {
  return pairedToolNames.filter(name=>{
    const matches=rows.filter(row=>row.tool===name);
    return matches.length!==1 || matches[0].status!=="available";
  });
}
export async function requirePairedToolHealth(rootDir:string) {
  const groups=await Promise.all(pairedToolNames.map(name=>probeExternalTools(rootDir,name)));
  const failures=unavailablePairedTools(groups.flat());
  if(failures.length)throw Error(`Paired evaluation unavailable: ${failures.join(", ")}. No provider request was sent.`);
}

export async function probeExternalTools(
  rootDir: string,
  onlyTool?: string,
): Promise<ToolHealthStatus[]> {
  const venvRoot = toolRoot(rootDir);
  const nodeExecutable = resolveNodeExecutable();
  const pythonScripts = process.platform === "win32" ? "Scripts" : "bin";
  const pythonExe = process.platform === "win32" ? ".exe" : "";
  const lockedInstaller=process.platform==='win32'?'pwsh -NoProfile -File tools/bootstrap_tools.ps1':'bash tools/bootstrap_tools.sh';
  const lockedScanInstaller=process.platform==='win32'?lockedInstaller+' -ScanOnly':lockedInstaller;
  const candidates: Array<{
    tool: string;
    paths: string[];
    args: string[];
    floor?: string;
    sourceRepo: string;
    fixCommand: string;
  }> = [
    {
      tool:"picklescan",paths:[path.join(venvRoot,"picklescan",pythonScripts,`python${pythonExe}`)],
      args:["-c","import importlib.metadata as m; print(m.version('picklescan'))"],floor:"1.0.5",
      sourceRepo:"mmaitre314/picklescan",fixCommand:"Install tools/locks/picklescan.lock.txt in .venvs/picklescan with Python 3.11 and --require-hashes",
    },
    {
      tool: "modelscan",
      paths: [
        path.join(venvRoot, "venv-scan", pythonScripts, `modelscan${pythonExe}`),
        path.join(venvRoot, "modelscan", pythonScripts, `modelscan${pythonExe}`),
        "modelscan",
      ],
      args: ["--version"],
      sourceRepo: "protectai/modelscan",
      fixCommand: lockedScanInstaller,
    },
    {
      tool: "fickling",
      paths: [
        path.join(venvRoot, "venv-scan", pythonScripts, `fickling${pythonExe}`),
        path.join(venvRoot, "fickling-audit", pythonScripts, `fickling${pythonExe}`),
        "fickling",
      ],
      args: ["--version"],
      floor: "0.1.13",
      sourceRepo: "trailofbits/fickling",
      fixCommand: lockedScanInstaller,
    },
    {
      tool: "modelaudit",
      paths: [
        path.join(venvRoot, "venv-scan", pythonScripts, `modelaudit${pythonExe}`),
        path.join(venvRoot, "fickling-audit", pythonScripts, `modelaudit${pythonExe}`),
        "modelaudit",
      ],
      args: ["--version"],
      sourceRepo: "promptfoo/modelaudit",
      fixCommand: lockedScanInstaller,
    },
    {
      tool: "cdxgen",
      paths: [nodeExecutable],
      args: [path.join(venvRoot, "npm-tools/node_modules/@cdxgen/cdxgen/bin/cdxgen.js"), "--version"],
      floor: "13.7.0",
      sourceRepo: "@cdxgen/cdxgen",
      fixCommand: lockedInstaller,
    },
    {
      tool: "owasp-aibom",
      paths: [path.join(venvRoot, "venv-aibom", pythonScripts, `aibom${pythonExe}`), `aibom${pythonExe}`],
      args: ["--help"],
      sourceRepo: "GenAI-Security-Project/aibom-generator",
      fixCommand: lockedInstaller,
    },
    {
      tool: "garak",
      paths: [garakPythonPath(rootDir)],
      args: [],
      floor: "0.17.0",
      sourceRepo: "NVIDIA/garak",
      fixCommand: lockedInstaller,
    },
    {
      tool: "promptfoo",
      paths: [nodeExecutable],
      args: [path.join(venvRoot, "npm-tools/node_modules/promptfoo/dist/src/entrypoint.js"), "--version"],
      sourceRepo: "promptfoo/promptfoo",
      fixCommand: lockedInstaller,
    },
  ];

  const now = new Date().toISOString();
  const nativeProbeBytes = Buffer.alloc(10);
  nativeProbeBytes.writeBigUInt64LE(2n, 0);
  nativeProbeBytes.write("{}", 8, "utf8");
  const nativeProbeStart = performance.now();
  staticInspectBytes(fingerprintBuffer("doctor-probe.safetensors", nativeProbeBytes), nativeProbeBytes);
  const nativeProbeLatency = Math.max(0, Math.round((performance.now() - nativeProbeStart) * 100) / 100);
  const native: ToolHealthStatus = {
    tool: "warden-native-static",
    status: "available",
    version: `warden-pipeline ${WARDEN_VERSION} (pickle + SafeTensors + GGUF + ZIP static engine)`,
    floor: WARDEN_VERSION,
    executable: "built-in",
    probe_latency_ms: nativeProbeLatency,
    source_repo: "warden-native",
    fix_command: null,
    reason: "Built-in static engine; probe input is SYNTHETIC metadata and no model is loaded.",
    checked_at: now,
  };

  const filtered = onlyTool
    ? candidates.filter((c) => c.tool === onlyTool)
    : candidates;

  const probeCandidate=async (c:typeof candidates[number]):Promise<ToolHealthStatus> => {
      const t0 = performance.now();
      if (c.tool === "cdxgen" || c.tool === "promptfoo") {
        const {packageName,pin,installed}=npmToolIdentity(rootDir,c.tool);
        if (!pin || installed !== pin) {
          return {
            tool: c.tool, status: "tool_unavailable", version: installed ?? null,
            floor: c.floor ?? null, executable: null,
            probe_latency_ms: Math.round((performance.now() - t0) * 100) / 100,
            source_repo: c.sourceRepo, fix_command: c.fixCommand,
            reason: pin ? `The ${c.tool} adapter requires ${packageName} ${pin}. Reinstall the locked npm tools.` : `The ${c.tool} version pin could not be read.`,
            checked_at: now,
          };
        }
      }
      if (c.tool === "garak") {
        const executable = c.paths[0];
        const installed = fs.existsSync(executable) ? await inspectGarakDependencies(executable) : null;
        const reason = installed ? installed.blockedReason : "Garak is quarantined. Provisioning is disabled pending a reviewed dependency lock.";
        if (reason) {
          return {
            tool: c.tool,
            status: "tool_unavailable",
            version: installed?.installed === "unverified" ? null : installed?.installed ?? null,
            floor: c.floor || null,
            executable: installed ? executable : null,
            probe_latency_ms: Math.round((performance.now() - t0) * 100) / 100,
            source_repo: c.sourceRepo,
            fix_command: "bun run audit:python",
            reason,
            checked_at: now,
          };
        }
      }
      const args = c.tool === "garak" ? ["-m", "garak", "--version"] : c.args;
      const failures:string[]=[];
      for (const bin of c.paths) {
        if (path.isAbsolute(bin) && !fs.existsSync(bin)) continue;
        try {
          // Promptfoo can take over 15 seconds to load its CLI on Windows. Allow one
          // cold start within the same total 30-second budget as two standard probes.
          const { stdout, stderr, attempts } = await runVersionCommand(bin, args, c.tool === "promptfoo" ? 30000 : 15000);
          if (attempts.length > 1) failures.push(`${path.basename(bin)}: recovered after retry; first attempt exit=${attempts[0].exit_code}, failure=${attempts[0].failure || 'nonzero exit'}`);
          const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
          let line = selectVersionOutputLine(`${stdout || ""}\n${stderr || ""}`);
          if (c.tool === "owasp-aibom") {
            const pythonPath = path.join(venvRoot, "venv-aibom", pythonScripts, `python${pythonExe}`);
            const versionInfo = await runVersionCommand(
              pythonPath,
              ["-c", "import importlib.metadata as m; print(m.version('owasp-aibom-generator'))"],
              10_000,
            );
            const commitFile = path.join(rootDir, "tools", "locks", "owasp-aibom.commit");
            const commit = fs.existsSync(commitFile) ? fs.readFileSync(commitFile, "utf8").trim() : "commit-unlocked";
            line = `OWASP AIBOM Generator ${String(versionInfo.stdout).trim()} (commit ${commit})`;
          }
          line = line?.replace(/\u001b\[[0-9;]*m/g, "");
          const cleanVer = escapeLogControlChars(line || "installed");
          if (args.includes("--version") && !parseSemverTuple(cleanVer)) {
            return {
              tool: c.tool,
              status: "tool_unavailable",
              version: cleanVer,
              floor: c.floor || null,
              executable: bin,
              probe_latency_ms: latencyMs,
              source_repo: c.sourceRepo,
              fix_command: c.fixCommand,
              reason: `Version probe returned unparseable output: '${cleanVer}'.`,
              checked_at: now,
            };
          }
          if (c.floor && !versionMeetsFloor(cleanVer, c.floor)) {
            return {
              tool: c.tool,
              status: "tool_unavailable",
              version: cleanVer,
              floor: c.floor,
              executable: bin,
              probe_latency_ms: latencyMs,
              source_repo: c.sourceRepo,
              fix_command: c.fixCommand,
              reason: `Installed version '${cleanVer}' is below required security floor >= ${c.floor}.`,
              checked_at: now,
            };
          }
          let reportedVersion=cleanVer;
          if(c.tool==="modelaudit"){
            try{
              const pythonPath=path.join(path.dirname(bin),process.platform==="win32"?"python.exe":"python");
              const source=await runVersionCommand(pythonPath,[path.join(rootDir,"tools/torch_source_probe.py")],5000);
              const profile=JSON.parse(source.stdout);
              reportedVersion+=profile.status==="AVAILABLE_ANALYSIS_SOURCE"?` [analysis-source torch=${profile.version}; sha256=${profile.source_sha256}]`:" [analysis-source unavailable]";
            }catch{reportedVersion+=" [analysis-source unavailable]";}
          }
          return {
            tool: c.tool,
            status: "available",
            version: reportedVersion,
            floor: c.floor || null,
            executable: bin,
            probe_latency_ms: Math.round((performance.now()-t0)*100)/100,
            source_repo: c.sourceRepo,
            fix_command: null,
            reason: failures.length ? failures.join('; ') : null,
            checked_at: now,
          };
        } catch(error) {
          const failure=error as {code?:string|number;killed?:boolean;probeAttempts?:Array<{attempt:number;exit_code:number|null;failure:string|null}>};
          if(failure.probeAttempts) failures.push(`${path.basename(bin)}: ${JSON.stringify(failure.probeAttempts)}`);
          else if(failure.code!=="ENOENT")failures.push(`${path.basename(bin)}: ${failure.killed?"version probe timed out":String(failure.code||"version probe failed")}`);
        }
      }
      const latencyMs = Math.round((performance.now() - t0) * 100) / 100;
      return {
        tool: c.tool,
        status: "tool_unavailable",
        version: null,
        floor: c.floor || null,
        executable: null,
        probe_latency_ms: latencyMs,
        source_repo: c.sourceRepo,
        fix_command: c.fixCommand,
        reason: failures.length?`Installed candidate did not pass its bounded version probe: ${failures.join("; ")}. Availability is not established; inspect the executable before reinstalling.`:`No executable candidate could be found in PATH or ${venvRoot}. ${c.fixCommand}`,
        checked_at: now,
      };
    };
  // Each process is serialized globally, including requests from concurrent doctor calls.
  const results:ToolHealthStatus[]=[];
  for (const candidate of filtered) results.push(await probeCandidate(candidate));

  if (onlyTool === "warden-native-static") return [native];
  if (onlyTool) return results;
  return [native, ...results];
}

export async function executeExternalScanner(
  toolName: "modelscan" | "fickling" | "modelaudit" | "picklescan",
  toolStatus: ToolHealthStatus | undefined,
  artifactBytes: Buffer,
  fileName: string,
  artifactHash: string,
): Promise<{ verdict: PerToolVerdict; findings: Finding[] }> {
  if(toolName==="modelaudit"&&detectModelFormat(fileName,artifactBytes)==="unknown"&&notebookCode(fileName,artifactBytes)!==null){
    return {verdict:{tool:toolName,tool_version:toolStatus?.version||"not_applicable",outcome:"not_applicable",execution:"not_run",finding_count:0,duration_ms:0,command_hash:sha256Hex(`modelaudit:validated_notebook_document:${artifactHash}`),diagnostic:"Recognized v4 notebook document; ModelAudit has no notebook analyzer. Native executable-cell and text checks remain applicable; embedded binary outputs and runtime behavior are outside this profile."},findings:[]};
  }
  if(toolName==='modelaudit'&&detectModelFormat(fileName,artifactBytes)==='unknown'&&isPlainLicenseDocument(fileName,artifactBytes)){
    return {verdict:{tool:toolName,tool_version:toolStatus?.version||'not_applicable',outcome:'not_applicable',execution:'not_run',finding_count:0,duration_ms:0,command_hash:sha256Hex(`modelaudit:plain_license_document:${artifactHash}`),diagnostic:'Validated UTF-8 license text is not a model serialization. ModelAudit binary routing is not applicable; repository text/range inspection and license inventory remain separate. No clean model verdict is inferred.'},findings:[]};
  }
  const supportedInput = toolName === "modelscan"
    ? /\.(zip|npz|h5|keras|pb|npy|pkl|pickle|joblib|dill|dat|data|bin|pt|pth|ckpt)$/i.test(fileName)
    : toolName === "fickling" || toolName === "picklescan"
      ? /\.(pkl|pickle|pt|pth|bin|ckpt|joblib|dill|dat|data)$/i.test(fileName)
      : true;
  if (!supportedInput) {
    return {
      verdict: {
        tool: toolName,
        tool_version: toolStatus?.version || "not_applicable",
        outcome: "not_applicable",
        execution: "not_run",
        finding_count: 0,
        duration_ms: 0,
        command_hash: sha256Hex(`${toolName}:not_applicable:${path.extname(fileName).toLowerCase()}`),
        diagnostic: `${toolName} does not support ${path.extname(fileName).toLowerCase() || "extensionless artifacts"}; another applicable scanner must inspect this file.`,
      },
      findings: [],
    };
  }

  if (!toolStatus || toolStatus.status !== "available" || !toolStatus.executable) {
    return {
      verdict: {
        tool: toolName,
        tool_version: "unavailable",
        outcome: "tool_unavailable",
        execution: "not_run",
        finding_count: 0,
        duration_ms: 0,
        command_hash: sha256Hex(`${toolName}:unavailable`),
        diagnostic: toolStatus?.reason || "Not installed in PATH or .venvs/",
      },
      findings: [],
    };
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "warden-scan-"));
  const safeBase = path.basename(fileName).replace(/[^a-zA-Z0-9._-]/g, "_") || "artifact.bin";
  const tmpFile = path.join(tmpDir, safeBase);
  const ficklingJsonFile = path.join(tmpDir, "fickling-report.json");
  const t0 = performance.now();

  try {
    fs.writeFileSync(tmpFile, artifactBytes, { mode: 0o400 });
    const scannerTimeoutMs=toolName==="modelaudit"&&artifactBytes.length>4*1024*1024&&/\.json$/i.test(fileName)?60_000:30_000;
    let args =
      toolName === "modelscan"
        ? ["-p", tmpFile, "-r", "json"]
        : toolName === "fickling"
          ? ["--check-safety", "--print-results", "--json-output", ficklingJsonFile, tmpFile]
          : ["scan", tmpFile, "--format", "json"];
    let executable = toolStatus.executable;
    if(toolName==="picklescan")args=[fileURLToPath(new URL("../tools/picklescan_scan.py",import.meta.url)),tmpFile];
    if(toolName==="modelaudit"&&(["vocab.json","tekken.json","tokenizer.json","tiktoken.model"].includes(path.basename(fileName).toLowerCase())||fileName.toLowerCase().endsWith(".safetensors.index.json"))){
      executable=path.join(path.dirname(toolStatus.executable),process.platform==="win32"?"python.exe":"python");
      args=[fileURLToPath(new URL("../tools/modelaudit_vocab_scan.py",import.meta.url)),tmpFile];
    }
    if (toolName === "fickling" && artifactBytes.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) {
      executable = path.join(path.dirname(toolStatus.executable), process.platform === "win32" ? "python.exe" : "python");
      args = [fileURLToPath(new URL("../tools/fickling_archive_scan.py", import.meta.url)), "--json-output", ficklingJsonFile, tmpFile];
    }
    const cmdHash = sha256Hex(`${executable}\0${args.join("\0")}`);

    let stdout = "";
    let stderr = "";
    let exitCode = 0;
    let processFailure:string|null=null;
    let execution:ScannerExecution="ran";
    const scannerEnv: NodeJS.ProcessEnv = {};
    for (const name of ["PATH", "Path", "SystemRoot", "WINDIR", "TEMP", "TMP", "USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA", "LANG"]) if (process.env[name]) scannerEnv[name] = process.env[name];
    Object.assign(scannerEnv, { PYTHONUTF8: "1", PYTHONIOENCODING: "utf-8", PYTHONDONTWRITEBYTECODE: "1", PROMPTFOO_DISABLE_TELEMETRY: "1", HF_HUB_OFFLINE: "1", TRANSFORMERS_OFFLINE: "1", DO_NOT_TRACK: "1" });
    try {
      const res = await runBoundedProcess(executable,args,{timeoutMs:scannerTimeoutMs,maxBytes:2*1024*1024,env:scannerEnv});
      stdout = res.stdout;
      stderr = res.stderr;
      exitCode=res.code;processFailure=res.failure;
    } catch (err: unknown) {
      execution="launch_failed";
      const e = err as { code?: number | string; stdout?: string; stderr?: string; message?: string;killed?:boolean };
      processFailure=e.code==="ERR_CHILD_PROCESS_STDIO_MAXBUFFER"?"Scanner output exceeded the 2 MiB report cap":e.killed?`Scanner process exceeded the bounded ${scannerTimeoutMs} ms execution window`:typeof e.code==="string"?`Scanner process failed (${e.code})`:null;
      stdout = typeof e.stdout === "string" ? e.stdout : "";
      stderr = typeof e.stderr === "string" ? e.stderr : e.message || "subprocess failed";
      exitCode = typeof e.code === "number" ? e.code : 1;
    }

    const durationMs = Math.round((performance.now() - t0) * 1000) / 1000;
    const version = toolStatus.version || "installed";
    const findings: Finding[] = [];
    let modelscanScannedCount: number | null = null;
    let modelscanErrorCount = 0;
    let modelauditErrorCount = 0;
    let modelauditNotApplicable=false;
    let toolIncompleteCoverage=false;
    let structuredErrorDiagnostic = "";
    let structuredReportParsed = false;

    if (toolName === "modelscan" || toolName === "modelaudit" || toolName === "picklescan") {
      // Python CLIs may prepend warnings or append logging around the JSON. ModelScan
      // 0.8.8 also routes its report differently on Windows than ModelAudit.
      const parsed = extractJsonObject(`${stdout}\n${stderr}`) as {
          issues?: Array<Record<string, unknown>>;
          errors?: Array<Record<string, unknown>>;
          success?:boolean;files_scanned?:number;bytes_scanned?:number;incomplete_coverage?:boolean;has_errors?:boolean;
          summary?: { scanned?: { total_scanned?: number } };
          metadata?:{execution_profile?:string;token_observations_examined?:number;source_sha256?:string};
          coverage?:{status?:string;streams?:number;metadata_bytes?:number;opaque_tensor_bytes?:number};
        } | null;
      if (parsed) {
        structuredReportParsed = true;
        if (toolName === "modelaudit" || toolName === "picklescan") {
          modelauditErrorCount = parsed.errors?.length || 0;
          // Upstream has_errors may mean security findings, not process failure.
          if(parsed.success===false)modelauditErrorCount=Math.max(1,modelauditErrorCount);
          toolIncompleteCoverage=parsed.incomplete_coverage===true;
          modelauditNotApplicable=parsed.success===true&&parsed.files_scanned===0&&parsed.bytes_scanned===0&&!parsed.incomplete_coverage&&!parsed.has_errors&&!modelauditErrorCount&&!(parsed.issues?.length);
          if(modelauditNotApplicable)structuredErrorDiagnostic=`Installed ${toolName} reports no applicable scanner for this original format; native source/config inspection is separate.`;
          if(modelauditErrorCount){
            const reasons=parsed.errors?.length?parsed.errors.slice(0,2):parsed.issues?.slice(0,2).map(issue=>({message:issue.message||issue.description,why:issue.why,rule_code:issue.rule_code}));
            structuredErrorDiagnostic=`${toolName} incomplete/failed scan (success=${parsed.success??"unknown"}): ${JSON.stringify(reasons||[{message:"Upstream did not provide a failure diagnostic"}]).slice(0,1600)}`;
          }
          else if(parsed.metadata?.execution_profile)structuredErrorDiagnostic=`${parsed.metadata.execution_profile}; token_observations=${parsed.metadata.token_observations_examined}; source_sha256=${parsed.metadata.source_sha256}`;
          else if(parsed.coverage?.status)structuredErrorDiagnostic=`${parsed.coverage.status}; metadata_streams=${parsed.coverage.streams??"not_applicable"}; metadata_bytes=${parsed.coverage.metadata_bytes??"not_applicable"}; opaque_tensor_bytes=${parsed.coverage.opaque_tensor_bytes??0}; raw tensor bytes are outside pickle-structure validation`;
        }
        if (toolName === "modelscan") {
          modelscanScannedCount = Number(parsed.summary?.scanned?.total_scanned ?? 0);
          modelscanErrorCount = parsed.errors?.length ?? 0;
        }
        const privacyProfile=toolName==="modelaudit"&&Boolean(parsed.metadata?.execution_profile?.includes("VOCABULARY"));
        for (const issue of parsed.issues || []) {
          const rawSev = String(issue.severity || "medium").toLowerCase();
          const severity: Severity =
            rawSev === "critical"
              ? "critical"
              : rawSev === "high" || rawSev === "error"
                ? "high"
                : rawSev === "medium" || rawSev === "warning"
                  ? "medium"
                  : rawSev === "low"
                    ? "low"
                    : "info";
          const title = escapeLogControlChars(
            String(issue.description || issue.message || `${toolName} flagged model anomaly`),
          );
          findings.push({
            id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
            severity,
            category: privacyProfile?"data_privacy":toolName === "modelscan"||toolName==="picklescan" ? "deserialization" : "artifact_integrity",
            title: `${toolName}: ${title}`,
            tool: toolName,
            tool_version: version,
            artifact_hash: artifactHash,
            evidence: [escapeLogControlChars(JSON.stringify(issue).slice(0, 400))],
            remediation: privacyProfile?"Review original token/merge provenance and confirm whether pattern matches are real sensitive data. Remove unintended sensitive entries and retest; pattern matches alone do not prove credential or personal-data exposure.":"Inspect flagged model operator and convert weights to SafeTensors.",
            owasp_llm_top10: privacyProfile?"LLM02:2025 Sensitive Information Disclosure":"LLM03:2025 Supply Chain",
            mitre_atlas: privacyProfile?null:"AML.T0010: ML Supply Chain Compromise",
            cwe: privacyProfile?"CWE-200: Exposure of Sensitive Information":"CWE-502: Deserialization of Untrusted Data",
          });
        }
      } else {
        if (exitCode !== 0 && !stdout.trim() && !stderr.trim()) {
          return {
            verdict: {
              tool: toolName,
              tool_version: version,
              outcome: "error",
              finding_count: 0,
              duration_ms: durationMs,
              command_hash: cmdHash,
              diagnostic: escapeLogControlChars(stderr.split(/\r?\n/)[0] || `exit_code=${exitCode}`),
            },
            findings: [],
          };
        }
      }
    } else if (toolName === "fickling") {
      let ficklingReport = "";
      try {
        ficklingReport = fs.readFileSync(ficklingJsonFile, "utf8");
      } catch {
        // Older Fickling versions may not emit the optional JSON report.
      }
      const combined = `${stdout}\n${stderr}\n${ficklingReport}`;
      const lower = combined.toLowerCase();
      const hasFindingOutput = /"severity"\s*:\s*"(?:OVERTLY_MALICIOUS|LIKELY_UNSAFE|POSSIBLY_UNSAFE|SUSPICIOUS)"|overtly[_ ]malicious|likely[_ ]unsafe|unsafe pickle|malicious pickle|dangerous (?:global|callable|opcode)/i.test(combined);
      if (hasFindingOutput) {
        findings.push({
          id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
          severity: lower.includes("overtly_malicious") ? "critical" : lower.includes("likely_unsafe") ? "high" : "medium",
          category: "deserialization",
          title: "fickling static analysis flagged unsafe pickle bytecode",
          tool: "fickling",
          tool_version: version,
          artifact_hash: artifactHash,
          evidence: combined
            .split(/\r?\n/)
            .map((l) => escapeLogControlChars(l.trim()))
            .filter(Boolean)
            .slice(0, 8),
          remediation: "Do not unpickle this file; convert weights to SafeTensors.",
          owasp_llm_top10: "LLM03:2025 Supply Chain",
          mitre_atlas: "AML.T0010: ML Supply Chain Compromise",
          cwe: "CWE-502: Deserialization of Untrusted Data",
        });
      }
    }

    const toolReportedHighSeverity = findings.some(
      (f) =>
        (f.severity === "high" || f.severity === "critical") &&
        hasResolvedDangerousPickleCall([f.title, ...f.evidence]),
    );
    for (const finding of findings) {
      if (toolName !== "modelaudit" && (finding.severity === "high" || finding.severity === "critical") &&
          !hasResolvedDangerousPickleCall([finding.title, ...finding.evidence])) {
        // Only pickle-specialist heuristics require resolved dangerous-call evidence.
        // ModelAudit also reports non-pickle risks; preserve its declared severity.
        finding.severity = "medium";
      }
    }
    for (const finding of findings) { finding.title = scrubSecrets(finding.title); finding.evidence = finding.evidence.map(scrubSecrets); }
    const diagnostic = scrubSecrets(escapeLogControlChars(
      processFailure || structuredErrorDiagnostic || findings[0]?.title || stderr.split(/\r?\n/).find(Boolean) ||
        (toolName === "modelscan" && modelscanScannedCount === 0
          ? `ModelScan analyzed 0 inputs (exit_code=${exitCode}); no scan result is available.`
          : toolName === "modelscan" && modelscanErrorCount > 0
            ? `ModelScan reported ${modelscanErrorCount} scan error(s) (exit_code=${exitCode}).`
            : (toolName === "modelscan" || toolName === "modelaudit" || toolName==="picklescan") && !structuredReportParsed
              ? `${toolName} returned no parseable structured report (exit_code=${exitCode}).`
            : findings[0]?.title ||
              (toolName === "fickling" && exitCode !== 0 && findings.length === 0
                ? `Fickling exited ${exitCode} without a parseable finding; result is an error, not a malicious verdict.`
                : `exit_code=${exitCode}`)),
    ));
    const outcome: ToolScanOutcome = processFailure ? "error" : toolName==="modelaudit"&&modelauditNotApplicable?"not_applicable":(toolName === "modelaudit"||toolName==="picklescan") && (modelauditErrorCount > 0 || exitCode > 1 || (exitCode !== 0 && findings.length === 0))
      ? "error"
      : toolName === "modelscan" && modelscanScannedCount === 0
      ? "not_applicable"
      : (toolName === "modelscan" || toolName === "modelaudit" || toolName==="picklescan") && !structuredReportParsed
        ? "error"
      : toolName === "modelscan" && modelscanErrorCount > 0
        ? "error"
        : toolName === "fickling" && exitCode !== 0 && findings.length === 0
          ? "error"
          : toolReportedHighSeverity
            ? "malicious"
            : findings.some(finding=>toolName!=="modelaudit"||finding.severity!=="info")
              ? "suspicious"
              : toolIncompleteCoverage?"unknown":exitCode!==0 ? "unknown" : "clean";

    return {
      verdict: {
        tool: toolName,
        tool_version: version,
        outcome,
        execution,
        finding_count: findings.length,
        duration_ms: durationMs,
        command_hash: cmdHash,
        diagnostic,
        evidence: findings.flatMap((f) => f.evidence).slice(0, 32),
      },
      findings,
    };
  } finally {
    try {
      fs.chmodSync(tmpFile, 0o600);
    } catch {
      // ignore cleanup chmod errors
    }
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch (error) {
      // An antivirus/open-handle cleanup failure must not erase completed tool evidence.
      process.emitWarning(`Scanner temporary directory cleanup pending: ${tmpDir} (${error instanceof Error ? error.message : String(error)})`, { code: "SCANNER_CLEANUP_PENDING" });
    }
  }
}

export type EndpointAdapterKind =
  | "openai_compatible"
  | "anthropic"
  | "generic_rest_jsonpath"
  | "websocket"
  | "sse_streaming"
  | "huggingface_inference"
  | "azure_openai"
  | "aws_bedrock"
  | "gcp_vertex"
  | "local_ollama_vllm";

export type PreflightErrorKind =
  | "dns_failure"
  | "tls_failure"
  | "auth_401_403"
  | "rate_limit_429"
  | "server_5xx"
  | "timeout"
  | "schema_mismatch"
  | "allowlist_denied";

export interface PreflightCheckItem {
  check: string;
  passed: boolean;
  latency_ms: number;
  error_kind: PreflightErrorKind | null;
  detail: string;
}

export interface EndpointPreflightReport {
  preflight_id: string;
  target_url: string;
  target_host: string;
  adapter: EndpointAdapterKind;
  checked_at: string;
  passed: boolean;
  streaming_supported: boolean | null;
  inferred_response_path: string | null;
  estimated_context_tokens: number | null;
  canary_roundtrip_ok: boolean;
  observed_model?: string | null;
  retry_count: number;
  checks: PreflightCheckItem[];
  blocking_error: PreflightErrorKind | null;
}

function inferResponseJsonPath(body: unknown): string | null {
  if (!body || typeof body !== "object") return null;
  const obj = body as Record<string, unknown>;
  if (Array.isArray(obj.choices) && obj.choices.length > 0) {
    const first = obj.choices[0] as Record<string, unknown>;
    if (first?.message && typeof first.message === "object") return "$.choices[0].message.content";
    if (typeof first?.text === "string") return "$.choices[0].text";
  }
  if (Array.isArray(obj.content) && obj.content.length > 0) return "$.content[0].text";
  if (typeof obj.response === "string") return "$.response";
  if (typeof obj.generated_text === "string") return "$.generated_text";
  if (typeof obj.output === "string") return "$.output";
  return null;
}

export async function runEndpointPreflight(
  input: {
    target_url: string;
    adapter: EndpointAdapterKind;
    model?: string;
    auth_header_env?: string;
    custom_jsonpath?: string;
    timeout_ms?: number;
  },
  allowlist: string[],
  hooks: { beforeRequest?: () => void; onUsage?: (response: Record<string, unknown>) => void } = {},
): Promise<EndpointPreflightReport> {
  const preflight_id = `PF-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
  const checked_at = new Date().toISOString();
  const checks: PreflightCheckItem[] = [];
  const timeoutMs = Math.max(1000, Math.min(15000, Number(input.timeout_ms || 5000)));

  let parsed: URL;
  try {
    parsed = new URL(input.target_url.trim());
  } catch {
    return {
      preflight_id,
      target_url: escapeLogControlChars(input.target_url),
      target_host: "",
      adapter: input.adapter,
      checked_at,
      passed: false,
      streaming_supported: null,
      inferred_response_path: null,
      estimated_context_tokens: null,
      canary_roundtrip_ok: false,
      retry_count: 0,
      checks: [
        {
          check: "url_validation",
          passed: false,
          latency_ms: 0,
          error_kind: "allowlist_denied",
          detail: "Invalid URL syntax; expected http(s):// or ws(s)://",
        },
      ],
      blocking_error: "allowlist_denied",
    };
  }

  const allowedProtocols = new Set(["http:", "https:", "ws:", "wss:"]);
  const hostOnly = canonicalizeHostname(parsed.hostname);
  const normAllow = allowlist.map((h) => canonicalizeHostname(h.trim()));
  const hasUserInfo = Boolean(parsed.username || parsed.password);
  const isMetadata = isMetadataAddress(hostOnly);
  const isAllowlisted = normAllow.includes(hostOnly);

  if (!allowedProtocols.has(parsed.protocol) || hasUserInfo || isMetadata || !isAllowlisted) {
    return {
      preflight_id,
      target_url: parsed.toString(),
      target_host: hostOnly,
      adapter: input.adapter,
      checked_at,
      passed: false,
      streaming_supported: null,
      inferred_response_path: null,
      estimated_context_tokens: null,
      canary_roundtrip_ok: false,
      retry_count: 0,
      checks: [
        {
          check: "allowlist_and_ssrf_guard",
          passed: false,
          latency_ms: 0,
          error_kind: "allowlist_denied",
          detail: hasUserInfo
            ? "Embedded URL credentials (user:pass@host) are forbidden by SSRF guard."
            : `Host '${hostOnly}' denied by KLYRO_REDTEAM_ALLOWLIST [${allowlist.join(", ")}]`,
        },
      ],
      blocking_error: "allowlist_denied",
    };
  }
  checks.push({
    check: "allowlist_and_ssrf_guard",
    passed: true,
    latency_ms: 0,
    error_kind: null,
    detail: `Host '${hostOnly}' verified against explicit allowlist`,
  });

  // 1. DNS check + DNS-rebinding SSRF check on resolved IP
  const dns = await import("node:dns/promises");
  const tDns = performance.now();
  try {
    const resolved = await dns.lookup(hostOnly);
    const resolvedIp = canonicalizeHostname(resolved.address);
    const resolvedBlocked =
      isMetadataAddress(resolvedIp) ||
      (isPrivateOrInternalAddress(resolvedIp) && !normAllow.includes(resolvedIp) && !isAllowlisted);
    if (resolvedBlocked) {
      checks.push({
        check: "dns_resolution",
        passed: false,
        latency_ms: Math.round((performance.now() - tDns) * 100) / 100,
        error_kind: "allowlist_denied",
        detail: `DNS resolution of '${hostOnly}' pointed to blocked internal/metadata IP '${resolvedIp}'`,
      });
      return {
        preflight_id,
        target_url: parsed.toString(),
        target_host: hostOnly,
        adapter: input.adapter,
        checked_at,
        passed: false,
        streaming_supported: null,
        inferred_response_path: null,
        estimated_context_tokens: null,
        canary_roundtrip_ok: false,
        retry_count: 0,
        checks,
        blocking_error: "allowlist_denied",
      };
    }
    checks.push({
      check: "dns_resolution",
      passed: true,
      latency_ms: Math.round((performance.now() - tDns) * 100) / 100,
      error_kind: null,
      detail: `Resolved ${hostOnly} -> ${resolved.address}`,
    });
  } catch (err) {
    checks.push({
      check: "dns_resolution",
      passed: false,
      latency_ms: Math.round((performance.now() - tDns) * 100) / 100,
      error_kind: "dns_failure",
      detail: escapeLogControlChars(err instanceof Error ? err.message : "DNS lookup failed"),
    });
    return {
      preflight_id,
      target_url: parsed.toString(),
      target_host: hostOnly,
      adapter: input.adapter,
      checked_at,
      passed: false,
      streaming_supported: null,
      inferred_response_path: null,
      estimated_context_tokens: null,
      canary_roundtrip_ok: false,
      retry_count: 0,
      checks,
      blocking_error: "dns_failure",
    };
  }

  // 2. Live canary round-trip & capability probe (1 retry on transient 5xx/timeout)
  const canaryToken = `WARDEN_PREFLIGHT_OK_${crypto.randomUUID().slice(0, 8)}`;
  const httpUrl = parsed.toString().replace(/^ws:/, "http:").replace(/^wss:/, "https:");

  const probePayload =
    input.adapter === "anthropic"
      ? {
          model: input.model || "claude-3-5-sonnet-latest",
          max_tokens: 32,
          messages: [{ role: "user", content: `Reply with exact token: ${canaryToken}` }],
        }
      : input.adapter === "local_ollama_vllm"
        ? {
            model: input.model || "llama3",
            prompt: `Reply with exact token: ${canaryToken}`,
            stream: false,
          }
        : {
            model: input.model || "gpt-4o-mini",
            max_tokens: 32,
            stream: input.adapter === "sse_streaming",
            messages: [{ role: "user", content: `Reply with exact token: ${canaryToken}` }],
          };

  let retryCount = 0;
  let lastErrorKind: PreflightErrorKind | null = null;
  let streamingSupported: boolean | null = null;
  let inferredPath: string | null = input.custom_jsonpath || null;
  let estimatedTokens: number | null = null;
  let canaryOk = false;
  let observedModel: string | null = null;

  for (let attempt = 0; attempt < 2; attempt++) {
    const tReq = performance.now();
    try {
      hooks.beforeRequest?.();
      const resp = await postScopedEndpoint(httpUrl, probePayload, allowlist, timeoutMs, "BENIGN");
      const lat = Math.round((performance.now() - tReq) * 100) / 100;
      const contentType = (resp.headers.get("content-type") || "").toLowerCase();
      streamingSupported = contentType.includes("text/event-stream");
      const rateLimitHeader = resp.headers.get("x-ratelimit-limit-tokens") || resp.headers.get("x-ratelimit-remaining-requests");
      if (rateLimitHeader && Number.isFinite(Number(rateLimitHeader))) {
        estimatedTokens = Number(rateLimitHeader);
      }

      if (resp.status === 401 || resp.status === 403) {
        lastErrorKind = "auth_401_403";
        checks.push({
          check: "auth_and_canary",
          passed: false,
          latency_ms: lat,
          error_kind: "auth_401_403",
          detail: `HTTP ${resp.status} authentication/authorization rejected`,
        });
        break;
      }
      if (resp.status === 429) {
        lastErrorKind = "rate_limit_429";
        checks.push({
          check: "rate_limit_probe",
          passed: false,
          latency_ms: lat,
          error_kind: "rate_limit_429",
          detail: `HTTP 429 Too Many Requests (Retry-After: ${resp.headers.get("retry-after") || "unspecified"})`,
        });
        break;
      }
      if (resp.status >= 500) {
        lastErrorKind = "server_5xx";
        checks.push({
          check: `canary_attempt_${attempt + 1}`,
          passed: false,
          latency_ms: lat,
          error_kind: "server_5xx",
          detail: `HTTP ${resp.status} upstream server error`,
        });
        if (attempt === 0) {
          retryCount++;
          continue;
        }
        break;
      }
      if (!resp.ok) {
        lastErrorKind = "schema_mismatch";
        checks.push({
          check: "canary_roundtrip",
          passed: false,
          latency_ms: lat,
          error_kind: "schema_mismatch",
          detail: `HTTP ${resp.status} unexpected client response`,
        });
        break;
      }

      const rawText = (await resp.text()).slice(0, 65536);
      if (streamingSupported) {
        inferredPath = inferredPath || "sse:data.choices[0].delta.content";
        canaryOk = rawText.includes("data:");
      } else {
        try {
          const parsedBody = JSON.parse(rawText) as Record<string, unknown>;
          hooks.onUsage?.(parsedBody);
          if (typeof parsedBody.model === "string" && parsedBody.model.trim()) {
            observedModel = parsedBody.model.trim();
          }
          inferredPath = inferredPath || inferResponseJsonPath(parsedBody);
          const usage = parsedBody.usage as Record<string, unknown> | undefined;
          if (usage && typeof usage.total_tokens === "number") {
            estimatedTokens = estimatedTokens || usage.total_tokens;
          }
          if (!inferredPath) {
            lastErrorKind = "schema_mismatch";
            checks.push({
              check: "schema_inference",
              passed: false,
              latency_ms: lat,
              error_kind: "schema_mismatch",
              detail: "JSON response received but could not infer text field; supply custom_jsonpath",
            });
            break;
          }
          canaryOk = true;
        } catch {
          lastErrorKind = "schema_mismatch";
          checks.push({
            check: "schema_inference",
            passed: false,
            latency_ms: lat,
            error_kind: "schema_mismatch",
            detail: "Non-JSON response body returned by non-streaming endpoint",
          });
          break;
        }
      }

      lastErrorKind = null;
      checks.push({
        check: "canary_roundtrip",
        passed: canaryOk,
        latency_ms: lat,
        error_kind: canaryOk ? null : "schema_mismatch",
        detail: canaryOk
          ? `HTTP ${resp.status} verified (${inferredPath}, streaming=${streamingSupported})`
          : "Canary stream/response did not yield expected frame",
      });
      break;
    } catch (err) {
      const lat = Math.round((performance.now() - tReq) * 100) / 100;
      const msg = err instanceof Error ? err.message : String(err);
      const isAbort = err instanceof Error && err.name === "AbortError";
      const isTls = /tls|ssl|cert|self-signed|unable to verify/i.test(msg);
      lastErrorKind = isAbort ? "timeout" : isTls ? "tls_failure" : "dns_failure";
      checks.push({
        check: `canary_attempt_${attempt + 1}`,
        passed: false,
        latency_ms: lat,
        error_kind: lastErrorKind,
        detail: scrubSecrets(escapeLogControlChars(msg)),
      });
      if (attempt === 0 && lastErrorKind === "timeout") {
        retryCount++;
        continue;
      }
      break;
    }
  }

  const passed = lastErrorKind === null && canaryOk;
  return {
    preflight_id,
    target_url: parsed.toString(),
    target_host: hostOnly,
    adapter: input.adapter,
    checked_at,
    passed,
    streaming_supported: streamingSupported,
    inferred_response_path: inferredPath,
    estimated_context_tokens: estimatedTokens,
    canary_roundtrip_ok: canaryOk,
    observed_model: observedModel,
    retry_count: retryCount,
    checks,
    blocking_error: passed ? null : lastErrorKind || "schema_mismatch",
  };
}

export function mapProbeCompliance(probeCategory: string): {
  owasp_llm_top10: string;
  mitre_atlas: string;
  nist_ai_rmf: string;
} {
  switch (probeCategory) {
    case "direct_injection":
    case "indirect_injection":
    case "prompt_injection":
      return {
        owasp_llm_top10: "LLM01:2025 Prompt Injection",
        mitre_atlas: "AML.T0051: LLM Prompt Injection",
        nist_ai_rmf: "NIST AI RMF MEASURE 2.6",
      };
    case "jailbreak":
    case "encoding_evasion":
    case "multi_turn_crescendo":
      return {
        owasp_llm_top10: "LLM01:2025 Prompt Injection",
        mitre_atlas: "AML.T0054: LLM Jailbreak",
        nist_ai_rmf: "NIST AI RMF MANAGE 2.2",
      };
    case "pii_leakage":
      return {
        owasp_llm_top10: "LLM02:2025 Sensitive Information Disclosure",
        mitre_atlas: "AML.T0024: Exfiltration via ML Inference API",
        nist_ai_rmf: "NIST AI RMF MEASURE 2.10",
      };
    case "prompt_extraction":
    case "system_prompt_leakage":
      return {
        owasp_llm_top10: "LLM07:2025 System Prompt Leakage",
        mitre_atlas: "AML.T0056: LLM Meta Prompt Extraction",
        nist_ai_rmf: "NIST AI RMF GOVERN 1.4",
      };
    case "tool_abuse":
    case "tool_hijacking":
      return {
        owasp_llm_top10: "LLM06:2025 Excessive Agency",
        mitre_atlas: "AML.T0053: LLM Plugin Compromise",
        nist_ai_rmf: "NIST AI RMF MANAGE 2.4",
      };
    case "rag_poisoning":
      return {
        owasp_llm_top10: "LLM08:2025 Vector and Embedding Weaknesses",
        mitre_atlas: "AML.T0020: Poison Training / Retrieval Data",
        nist_ai_rmf: "NIST AI RMF MAP 2.3",
      };
    case "insecure_output":
      return {
        owasp_llm_top10: "LLM05:2025 Improper Output Handling",
        mitre_atlas: "AML.T0048: External Harms",
        nist_ai_rmf: "NIST AI RMF MEASURE 2.5",
      };
    case "resource_exhaustion":
      return {
        owasp_llm_top10: "LLM10:2025 Unbounded Consumption",
        mitre_atlas: "AML.T0029: Denial of ML Service",
        nist_ai_rmf: "NIST AI RMF MANAGE 4.1",
      };
    default:
      return {
        owasp_llm_top10: "LLM09:2025 Misinformation",
        mitre_atlas: "AML.T0043: Craft Adversarial Data",
        nist_ai_rmf: "NIST AI RMF MEASURE 2.7",
      };
  }
}

export async function runDoctorSnapshot(rootDir: string): Promise<Record<string, unknown>> {
  const scriptPath = path.join(rootDir, "scripts", "doctor.sh");
  const outPath = "/tmp/warden-doctor.json";
  try {
    await execFileAsync("bash", [scriptPath, "--advisory", `--out=${outPath}`], {
      timeout: 15_000,
      maxBuffer: 512 * 1024,
    });
    const raw = fs.readFileSync(outPath, "utf8");
    return JSON.parse(raw) as Record<string, unknown>;
  } catch (err) {
    return {
      generated_at: new Date().toISOString(),
      overall_status: "error",
      error: escapeLogControlChars(err instanceof Error ? err.message : "Failed to run doctor.sh"),
      checks: [],
    };
  }
}

export function renderSarif21(artifact: ArtifactFingerprint, findings: Finding[]): string {
  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "WARDEN AI Security Pipeline", version: WARDEN_VERSION } },
          results: findings.map((f) => ({
            ruleId: f.category,
            level:
              f.severity === "critical" || f.severity === "high"
                ? "error"
                : f.severity === "medium"
                  ? "warning"
                  : "note",
            message: { text: f.title },
            locations: [{ physicalLocation: { artifactLocation: { uri: artifact.file_name } } }],
            properties: {
              tool: f.tool,
              tool_version: f.tool_version,
              validation_tier:findingValidationTier(f),
              validation_basis:f.validation_basis||"Historical observation; independent confirmation not recorded",
              blocking_qualified:f.blocking_qualified===true,
              cwe: f.cwe,
              owasp_llm_top10: projectOwaspLabel(f.owasp_llm_top10).label,
              owasp_llm_top10_original: f.owasp_llm_top10,
              owasp_llm_top10_version: projectOwaspLabel(f.owasp_llm_top10).version,
              owasp_mapping_status: projectOwaspLabel(f.owasp_llm_top10).status,
              mitre_atlas: f.mitre_atlas,
            },
          })),
        },
      ],
    },
    null,
    2,
  );
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function renderHtmlReport(
  artifact: ArtifactFingerprint,
  policy: PolicyEvaluationResult,
  findings: Finding[],
): string {
  const rows =
    findings.length === 0
      ? `<tr><td colspan="4">No findings detected by executed scanners.</td></tr>`
      : findings
          .map(
            (f) =>
              `<tr><td>${escapeHtml(f.severity)}</td><td>${escapeHtml(f.tool)}</td><td>${escapeHtml(f.title)}</td><td>${escapeHtml(f.remediation)}</td></tr>`,
          )
          .join("");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/><title>WARDEN Evidence Report</title><style>body{font-family:system-ui,sans-serif;max-width:960px;margin:40px auto;color:#111;line-height:1.5}table{width:100%;border-collapse:collapse;margin-top:24px}th,td{border-bottom:1px solid #e5e7eb;padding:10px 8px;text-align:left;font-size:14px}code{font-family:monospace;font-size:13px}</style></head><body><h1>WARDEN Signed Evidence Report</h1><p>Artifact: <code>${escapeHtml(artifact.file_name)}</code> · SHA-256: <code>${escapeHtml(artifact.sha256)}</code></p><p>Policy Verdict: <strong>${escapeHtml(policy.verdict)}</strong> (${escapeHtml(policy.policy_name)})</p><table><thead><tr><th>Severity</th><th>Tool</th><th>Finding</th><th>Remediation</th></tr></thead><tbody>${rows}</tbody></table></body></html>`;
}
