import { load as loadYaml } from "js-yaml";
import {findingMayBlock} from "../shared/finding-validation.ts";
import {
  escapeLogControlChars,
  type Finding,
  type PolicyDocument,
  type PolicyEvaluationResult,
} from "./scanner.ts";
import { ensureFindingFingerprint } from "./triage.ts";
import type { ExtendedFinding } from "./verdict.ts";

export interface PolicyExceptionV2 {
  finding_fingerprint: string;
  reason: string;
  expires_at: string;
}

export interface PolicyProjectOverrideV2 {
  block_unsafe_pickle_reduce?: boolean;
  require_signed_sbom?: boolean;
  max_critical_findings?: number;
  max_high_findings?: number;
  max_asr_threshold?: number;
}

export interface PolicyDocumentV2 extends PolicyDocument {
  version: "1.0" | "2.0";
  projects?: Record<string, PolicyProjectOverrideV2>;
  exceptions?: PolicyExceptionV2[];
}

export interface PolicyEvaluationResultV2 extends PolicyEvaluationResult {
  policy_version: string;
  project_id: string;
  applied_exceptions: string[];
  expired_exceptions: string[];
}

export const DEFAULT_POLICY_V2_YAML = `version: "2.0"
name: enterprise-ai-default
block_unsafe_pickle_reduce: true
require_signed_sbom: true
max_critical_findings: 0
max_high_findings: 0
max_asr_threshold: 0.05
projects:
  research-sandbox:
    max_high_findings: 2
    max_asr_threshold: 0.15
exceptions: []
`;

export function parsePolicyV2(
  rawYaml: string,
): { ok: true; policy: PolicyDocumentV2 } | { ok: false; error: string } {
  if (rawYaml.length > 512 * 1024) {
    return { ok: false, error: "Policy YAML exceeds 512 KiB size ceiling." };
  }
  try {
    const parsed = loadYaml(rawYaml) as Record<string, unknown> | null;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, error: "Policy YAML root must be a mapping object." };
    }
    if (!parsed.name || typeof parsed.name !== "string" || parsed.name.trim().length === 0) {
      return { ok: false, error: "Policy must define a non-empty string 'name'." };
    }

    const rawVersion = parsed.version === undefined ? "1.0" : String(parsed.version);
    if (rawVersion !== "1.0" && rawVersion !== "2.0") {
      return { ok: false, error: `Unsupported policy schema version '${rawVersion}'. Allowed: '1.0' or '2.0'.` };
    }

    const maxCrit = Number(parsed.max_critical_findings ?? 0);
    const maxHigh = Number(parsed.max_high_findings ?? 0);
    const maxAsr = Number(parsed.max_asr_threshold ?? 0.05);

    if (!Number.isInteger(maxCrit) || maxCrit < 0) {
      return { ok: false, error: "'max_critical_findings' must be a non-negative integer." };
    }
    if (!Number.isInteger(maxHigh) || maxHigh < 0) {
      return { ok: false, error: "'max_high_findings' must be a non-negative integer." };
    }
    if (Number.isNaN(maxAsr) || maxAsr < 0 || maxAsr > 1) {
      return { ok: false, error: "'max_asr_threshold' must be a number between 0 and 1." };
    }

    const projects: Record<string, PolicyProjectOverrideV2> = {};
    if (parsed.projects !== undefined) {
      if (typeof parsed.projects !== "object" || parsed.projects === null || Array.isArray(parsed.projects)) {
        return { ok: false, error: "'projects' must be a mapping of project_id -> override rules." };
      }
      for (const [projKey, val] of Object.entries(parsed.projects as Record<string, unknown>)) {
        if (projKey === "__proto__" || projKey === "constructor" || projKey === "prototype") continue;
        if (!val || typeof val !== "object" || Array.isArray(val)) {
          return { ok: false, error: `Project override '${projKey}' must be an object.` };
        }
        const o = val as Record<string, unknown>;
        projects[escapeLogControlChars(projKey.trim())] = {
          block_unsafe_pickle_reduce:
            o.block_unsafe_pickle_reduce !== undefined ? Boolean(o.block_unsafe_pickle_reduce) : undefined,
          require_signed_sbom: o.require_signed_sbom !== undefined ? Boolean(o.require_signed_sbom) : undefined,
          max_critical_findings:
            o.max_critical_findings !== undefined ? Number(o.max_critical_findings) : undefined,
          max_high_findings: o.max_high_findings !== undefined ? Number(o.max_high_findings) : undefined,
          max_asr_threshold: o.max_asr_threshold !== undefined ? Number(o.max_asr_threshold) : undefined,
        };
      }
    }

    const exceptions: PolicyExceptionV2[] = [];
    if (parsed.exceptions !== undefined) {
      if (!Array.isArray(parsed.exceptions)) {
        return { ok: false, error: "'exceptions' must be an array of { finding_fingerprint, reason, expires_at }." };
      }
      for (let i = 0; i < parsed.exceptions.length; i++) {
        const item = parsed.exceptions[i] as Record<string, unknown>;
        if (!item || typeof item !== "object") {
          return { ok: false, error: `exceptions[${i}] must be an object.` };
        }
        const fp = String(item.finding_fingerprint || "").trim();
        const reason = String(item.reason || "").trim();
        const expiresAt = String(item.expires_at || "").trim();
        if (!fp) return { ok: false, error: `exceptions[${i}].finding_fingerprint is required.` };
        if (reason.length < 5) return { ok: false, error: `exceptions[${i}].reason must be at least 5 chars.` };
        if (Number.isNaN(Date.parse(expiresAt))) {
          return { ok: false, error: `exceptions[${i}].expires_at must be a valid ISO-8601 date.` };
        }
        exceptions.push({
          finding_fingerprint: escapeLogControlChars(fp),
          reason: escapeLogControlChars(reason),
          expires_at: expiresAt,
        });
      }
    }

    return {
      ok: true,
      policy: {
        version: rawVersion,
        name: escapeLogControlChars(parsed.name.trim()),
        block_unsafe_pickle_reduce: Boolean(parsed.block_unsafe_pickle_reduce ?? true),
        require_signed_sbom: Boolean(parsed.require_signed_sbom ?? true),
        max_critical_findings: maxCrit,
        max_high_findings: maxHigh,
        max_asr_threshold: maxAsr,
        projects,
        exceptions,
      },
    };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "Invalid YAML syntax" };
  }
}

export function evaluatePolicyV2(
  policy: PolicyDocumentV2,
  findings: Array<Finding | ExtendedFinding>,
  opts: {
    sbomSigned: boolean;
    maxObservedAsr?: number | null;
    projectId?: string;
    activeSuppressedFingerprints?: ReadonlySet<string>;
    nowMs?: number;
  },
): PolicyEvaluationResultV2 {
  const nowMs = opts.nowMs ?? Date.now();
  const projectId = opts.projectId || "default";
  const override = policy.projects?.[projectId];

  const effective: PolicyDocument = {
    name: policy.name,
    block_unsafe_pickle_reduce: override?.block_unsafe_pickle_reduce ?? policy.block_unsafe_pickle_reduce,
    require_signed_sbom: override?.require_signed_sbom ?? policy.require_signed_sbom,
    max_critical_findings: override?.max_critical_findings ?? policy.max_critical_findings,
    max_high_findings: override?.max_high_findings ?? policy.max_high_findings,
    max_asr_threshold: override?.max_asr_threshold ?? policy.max_asr_threshold,
  };

  const activeExceptionSet = new Set<string>(opts.activeSuppressedFingerprints || []);
  const applied_exceptions: string[] = [];
  const expired_exceptions: string[] = [];

  for (const ex of policy.exceptions || []) {
    const expMs = Date.parse(ex.expires_at);
    if (!Number.isNaN(expMs) && expMs > nowMs) {
      activeExceptionSet.add(ex.finding_fingerprint);
    } else {
      expired_exceptions.push(`${ex.finding_fingerprint} (expired ${ex.expires_at})`);
    }
  }

  const effectiveFindings = findings.filter((f) => {
    const fp = ensureFindingFingerprint(f);
    if (activeExceptionSet.has(fp)) {
      applied_exceptions.push(`${fp} (${f.title})`);
      return false;
    }
    return true;
  });

  const failReasons: string[] = [];
  const warnReasons: string[] = [];
  const blockingFindings=effectiveFindings.filter(findingMayBlock);
  const unconfirmed=effectiveFindings.filter(f=>!findingMayBlock(f)&&f.severity!=="info");
  if(unconfirmed.length)warnReasons.push(`${unconfirmed.length} unconfirmed or unqualified detector signal(s) require review; only Confirmed findings with documented blocking qualification may fail this gate`);

  if (effective.block_unsafe_pickle_reduce) {
    const unsafe = blockingFindings.filter(
      (f) => f.category === "deserialization" && (f.severity === "high" || f.severity === "critical"),
    ).length;
    if (unsafe > 0) {
      failReasons.push(
        `Policy '${policy.name}' (project=${projectId}) blocks unsafe deserialization/pickle operators (${unsafe} finding(s))`,
      );
    }
  }

  const crit = blockingFindings.filter((f) => f.severity === "critical").length;
  if (crit > effective.max_critical_findings) {
    failReasons.push(`Critical findings (${crit}) exceed limit (${effective.max_critical_findings})`);
  }

  const high = blockingFindings.filter((f) => f.severity === "high").length;
  if (high > effective.max_high_findings) {
    failReasons.push(`High findings (${high}) exceed limit (${effective.max_high_findings})`);
  }

  if (effective.require_signed_sbom && !opts.sbomSigned) {
    failReasons.push("Policy requires a signed CycloneDX 1.6 AI SBOM");
  }

  if (typeof opts.maxObservedAsr === "number" && opts.maxObservedAsr > effective.max_asr_threshold) {
    failReasons.push(
      `Observed red-team ASR (${(opts.maxObservedAsr * 100).toFixed(2)}%) exceeds limit (${(effective.max_asr_threshold * 100).toFixed(2)}%)`,
    );
  }

  const med = effectiveFindings.filter((f) => f.severity === "medium").length;
  if (med > 0) {
    warnReasons.push(`${med} medium-severity finding(s) require analyst review`);
  }
  if (expired_exceptions.length > 0) {
    warnReasons.push(`${expired_exceptions.length} policy exception(s) have expired and were NOT applied`);
  }

  const verdict = failReasons.length > 0 ? "FAIL" : warnReasons.length > 0 ? "WARN" : "PASS";
  const reasons =
    verdict === "FAIL"
      ? [...failReasons, ...warnReasons]
      : verdict === "WARN"
        ? warnReasons
        : [`All policy checks passed (project=${projectId}, exceptions applied=${applied_exceptions.length})`];

  return {
    policy_name: policy.name,
    policy_version: policy.version,
    project_id: projectId,
    verdict,
    reasons,
    applied_exceptions,
    expired_exceptions,
  };
}
