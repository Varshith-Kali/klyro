import { performance } from "node:perf_hooks";
import {
  fingerprintBuffer,
  sha256Hex,
  WARDEN_VERSION,
  type ArtifactFingerprint,
  type PerToolVerdict,
} from "../scanner.ts";
import {
  loadRulesV2,
  mergeVerdictsV2,
  staticInspectBytesV2,
  type ExtendedFinding,
  type VerdictConsensusV2,
} from "../verdict.ts";

export const WARDEN_SCHEMA_VERSION = "1.0.0" as const;

export interface CanonicalScanOutput {
  schema_version: typeof WARDEN_SCHEMA_VERSION;
  rules_version: string;
  engine_id: string;
  artifact: ArtifactFingerprint;
  consensus: VerdictConsensusV2;
  findings: ExtendedFinding[];
}

export interface ScannerEngine {
  readonly engineId: string;
  isAvailable(): Promise<boolean>;
  scanBuffer(fileName: string, bytes: Buffer): Promise<CanonicalScanOutput>;
}

/**
 * Authoritative TypeScript Scanner Engine (Option b single source of truth).
 */
export class TypeScriptScannerEngine implements ScannerEngine {
  readonly engineId = "warden-ts-authoritative";

  async isAvailable(): Promise<boolean> {
    return true;
  }

  async scanBuffer(fileName: string, bytes: Buffer): Promise<CanonicalScanOutput> {
    const rules = loadRulesV2();
    const fp = fingerprintBuffer(fileName, bytes, false);
    const t0 = performance.now();
    const findings = staticInspectBytesV2(fp, bytes);
    const duration_ms = Math.round((performance.now() - t0) * 1000) / 1000;

    const outcome = findings.some((f) => f.severity === "high" || f.severity === "critical")
      ? "malicious"
      : findings.length > 0
        ? "suspicious"
        : "clean";

    const nativeVerdict: PerToolVerdict = {
      tool: "warden-native-static",
      tool_version: WARDEN_VERSION,
      outcome,
      finding_count: findings.length,
      duration_ms,
      command_hash: sha256Hex(`warden-native-static:${fp.sha256}`),
      diagnostic: "Static byte-level inspection (pickle, SafeTensors, GGUF, PyTorch ZIP)",
      evidence: findings.flatMap((finding) => finding.evidence).slice(0, 32),
    };

    const consensus = mergeVerdictsV2([nativeVerdict]);
    return {
      schema_version: WARDEN_SCHEMA_VERSION,
      rules_version: rules.rules_version,
      engine_id: this.engineId,
      artifact: fp,
      consensus,
      findings,
    };
  }
}

/**
 * Strict schema validator enforcing schemas/warden-v1.schema.json invariants without external AJV deps.
 */
export function validateCanonicalScanOutput(doc: unknown): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!doc || typeof doc !== "object") {
    return { valid: false, errors: ["Root document must be an object"] };
  }
  const o = doc as Record<string, unknown>;
  if (o.schema_version !== "1.0.0") errors.push("schema_version must equal '1.0.0'");
  if (typeof o.rules_version !== "string" || !o.rules_version) errors.push("rules_version must be non-empty string");

  const art = o.artifact as Record<string, unknown> | undefined;
  if (!art || typeof art !== "object") {
    errors.push("artifact object is required");
  } else {
    if (typeof art.file_name !== "string" || !art.file_name) errors.push("artifact.file_name required");
    if (typeof art.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(art.sha256)) {
      errors.push("artifact.sha256 must be 64-char lowercase hex");
    }
    if (typeof art.size_bytes !== "number" || art.size_bytes < 0) errors.push("artifact.size_bytes must be >= 0");
    const validFormats = new Set(["pickle", "pytorch", "keras_h5", "safetensors", "gguf", "onnx", "joblib", "unknown"]);
    if (typeof art.format !== "string" || !validFormats.has(art.format)) errors.push("artifact.format invalid");
    if (typeof art.shannon_entropy !== "number" || art.shannon_entropy < 0 || art.shannon_entropy > 8.01) {
      errors.push("artifact.shannon_entropy out of [0, 8]");
    }
  }

  const cons = o.consensus as Record<string, unknown> | undefined;
  const validOutcomes = new Set(["clean", "review", "suspicious", "malicious", "unknown", "tool_unavailable", "error"]);
  if (!cons || typeof cons !== "object") {
    errors.push("consensus object is required");
  } else {
    if (typeof cons.merged_verdict !== "string" || !validOutcomes.has(cons.merged_verdict)) {
      errors.push("consensus.merged_verdict invalid");
    }
    if (typeof cons.tools_agreed !== "boolean") errors.push("consensus.tools_agreed must be boolean");
    if (!Array.isArray(cons.conflicts)) errors.push("consensus.conflicts must be array");
    if (!Array.isArray(cons.per_tool)) errors.push("consensus.per_tool must be array");
  }

  const validSev = new Set(["info", "low", "medium", "high", "critical"]);
  if (!Array.isArray(o.findings)) {
    errors.push("findings must be array");
  } else {
    for (let i = 0; i < o.findings.length; i++) {
      const f = o.findings[i] as Record<string, unknown>;
      if (!f || typeof f !== "object") {
        errors.push(`findings[${i}] must be object`);
        continue;
      }
      if (typeof f.id !== "string" || f.id.length < 3) errors.push(`findings[${i}].id invalid`);
      if (typeof f.severity !== "string" || !validSev.has(f.severity)) errors.push(`findings[${i}].severity invalid`);
      if (typeof f.category !== "string" || !f.category) errors.push(`findings[${i}].category required`);
      if (typeof f.title !== "string" || !f.title) errors.push(`findings[${i}].title required`);
      if (typeof f.artifact_hash !== "string" || !/^[0-9a-f]{64}$/.test(f.artifact_hash)) {
        errors.push(`findings[${i}].artifact_hash invalid`);
      }
      if (!Array.isArray(f.evidence)) errors.push(`findings[${i}].evidence must be array`);
    }
  }

  return { valid: errors.length === 0, errors };
}
