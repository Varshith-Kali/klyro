import {summarizeStaticScope} from "./static-security-scope.ts";
import type {ScannerResult} from "../shared/scanner-execution.ts";
import {summarizeAdvisoryCoverage} from "./advisory-coverage.ts";
import type {OsvBatchResult} from "./osv-client.ts";
import crypto from "node:crypto";
import {scanOnnxExternalData} from "./onnx-external-data.ts";
import {HUB_METADATA_BYTES,HUB_METADATA_FILE_CAP,HUB_STATIC_WEIGHT_BYTES,HUB_WEIGHT_FILE_CAP,isHfWeightFile,selectHfScanStrategy,selectRemotePayloadStrategy} from './hub-plan.ts';
import {safeOnnxExternalPath,type OnnxExternalTensor} from "./onnx-stream-analysis.ts";
import {isPromptAsset,isPythonRequirementsAsset,isDependencyManifest,inspectJinjaTemplate,isEvaluationMetadataAsset} from "./repository-file-kind.ts";
import {parseStrictJsonObject} from "./strict-json.ts";
import {beginRepositorySbomToolEvidence} from "./sbom-tool-evidence.ts";
import os from "node:os";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { DiskGuardError } from "./disk-guard.ts";
import {
  HfResolverError,
  parseHfReference,
  readHfFileRange,
  resolveHfRepository,
  selectSecurityRelevantFiles,
  type ParsedHfReference,
} from "./hf-resolver.ts";
import type { EvidenceStore } from "./storage/evidence-store.ts";
import { auditSafeTensorsShardIndex, scanRemoteArtifactTiered, tensorNameInventory, type TieredFileScanResult, type TensorNameInventory } from "./tiered-range-scanner.ts";
import {inspectSafeTensorsHeader} from './range-scan.ts';
import {
  approveRedTeamPlan,
  attachEvidenceMetadataToRun,
  createRedTeamV2Run,
  DEFENSIVE_PROBES,
  executeRedTeamPhase,
  type RedTeamPlanType,
  type RedTeamV2Run,
} from "./redteam-engine.ts";
import { queryOsvBatch, SqliteOsvCacheStore } from "./osv-client.ts";
import {
  scrubSecrets,
  sha256Hex,
  WARDEN_VERSION,
  type CycloneDxAiSbom,
  type EndpointAdapterKind,
  type Severity,
} from "./scanner.ts";

export interface HubScanRecord {
  scan_id: string;
  artifact: { sha256: string; file_name: string; sha256_kind?: "file_content" | "repository_identity" };
  consensus: { merged_verdict: string;per_tool?:ScannerResult[] };
  policy_result: { verdict: string };
  findings: Array<{ severity: Severity }>;
  sbom: CycloneDxAiSbom;
  evidence_record?: { record_id: string; record_hash: string };
  hf_repository_scan?: {
    repo_id: string;
    resolved_revision: string;
    scope: "weights_custom_code_and_configs";
    repository_file_count: number;
    repository_listing_complete: boolean;
    file_inventory: Array<{ path: string; disposition: "selected" | "skipped" | "rejected"; priority: string; size_bytes: number | null; reason: string }>;
    bytes_range_read: number;
    expected_weight_files: number;
    scanned_weight_files: Array<HubScannedFileSummary & { checksum_status?: string }>;
    skipped_weight_files: HubSkippedFile[];
    expected_non_weight_files: number;
    scanned_non_weight_files: Array<HubScannedFileSummary & { checksum_status?: string }>;
    skipped_non_weight_files: HubSkippedFile[];
    skipped_files: HubSkippedFile[];
    truncated: boolean;
    weight_coverage_complete: boolean;
    weight_content_coverage_complete?:boolean;
    security_scope?:ReturnType<typeof summarizeStaticScope>;
    payload_analysis_summary?:{requested:boolean;complete_files:number;eligible_files:number;total_weight_files:number;bytes_streamed:number;numerically_checked_bytes:number;opaque_dtype_bytes:number;behavioral_testing:string;automatic?:boolean;strategy?:string;reason?:string;planned_files?:number;payload_budget_bytes?:number};
    config_and_code_coverage_complete: boolean;
    selected_non_weight_files_not_scanned: string[];
    rejected_file_count: number;
    metadata_warnings: string[];
    shard_index_audits?: Array<{path:string} & ReturnType<typeof auditSafeTensorsShardIndex>>;
    onnx_external_data?:Array<{graph:string;location:string;resolved_path:string;status:string;reason?:string}>;
    tool_execution_gaps?:Array<{path:string;tool:string;outcome:string;diagnostic:string}>;
  };
}
import type { SigningKeyring } from "./security.ts";
import { assertSafeRemoteUrl, canonicalizeHostname, isMetadataAddress } from "./ssrf.ts";

export type SupportedHubProvider = "huggingface" | "modelscope" | "github" | "ollama" | "direct_hub_url";

export interface SupportedHubInfo {
  provider: SupportedHubProvider;
  label: string;
  hosts: string[];
  example_urls: string[];
  notes: string;
}

export const SUPPORTED_OPEN_SOURCE_HUBS: SupportedHubInfo[] = [
  {
    provider: "huggingface",
    label: "Hugging Face Hub",
    hosts: ["huggingface.co", "www.huggingface.co", "hf.co"],
    example_urls: [
      "https://huggingface.co/hf-internal-testing/tiny-random-gpt2",
      "hf://Qwen/Qwen2.5-0.5B-Instruct",
      "google/gemma-2-2b-it@main",
    ],
    notes: "Resolves full repo tree, scans weights (tiered Range for >25 MiB shards), custom Python modules, configs, tokenizers, and Jinja chat templates.",
  },
  {
    provider: "modelscope",
    label: "ModelScope Hub",
    hosts: ["modelscope.cn", "www.modelscope.cn"],
    example_urls: [
      "https://modelscope.cn/models/Qwen/Qwen2.5-0.5B-Instruct",
    ],
    notes: "Resolves ModelScope model repositories or direct artifact links via SSRF-checked HTTPS downloads.",
  },
  {
    provider: "github",
    label: "GitHub Releases & Raw Artifacts",
    hosts: ["github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"],
    example_urls: [
      "https://raw.githubusercontent.com/org/repo/main/config.json",
      "https://github.com/org/repo/releases/download/v1.0/model.safetensors",
    ],
    notes: "Pulls direct open-source model weights, configs, and manifests from GitHub releases or raw repository links.",
  },
  {
    provider: "ollama",
    label: "Ollama Registry",
    hosts: ["ollama.com", "www.ollama.com", "registry.ollama.ai"],
    example_urls: [
      "https://ollama.com/library/qwen2.5:0.5b",
      "ollama://llama3.2:1b",
    ],
    notes: "Inspects OCI image manifests, model config layers, prompt templates, and digests directly without pulling multi-GB weight blobs to disk.",
  },
];

const DEFAULT_PUBLIC_HUB_HOSTS: string[] = [
  "huggingface.co",
  "www.huggingface.co",
  "hf.co",
  "cdn-lfs.huggingface.co",
  "cdn-lfs-us-1.huggingface.co",
  "cdn-lfs-eu-1.huggingface.co",
  "us.aws.cdn.hf.co",
  "cas-bridge.xethub.hf.co",
  "modelscope.cn",
  "www.modelscope.cn",
  "cdn-lfs-cn-1.modelscope.cn",
  "github.com",
  "raw.githubusercontent.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "ollama.com",
  "www.ollama.com",
  "registry.ollama.ai",
  // Exact public blob CDN observed from the official registry redirect; no wildcard.
  "dd20bb891979d25aebc8bec07b2b3bbc.r2.cloudflarestorage.com",
];

const BIDI_OR_CONTROL_RE = /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/;

export interface ParsedHubTarget {
  raw: string;
  provider: SupportedHubProvider;
  canonical_url: string;
  display_name: string;
  hf?: ParsedHfReference;
  ollama?: { namespace: string; model: string; tag: string; manifest_url: string };
  modelscope?: { org: string; repo: string; revision: string; direct_file?: string };
  direct_url?: string;
  direct_filename?: string;
}

export class HubOrchestratorError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, message: string, httpStatus = 400) {
    super(message);
    this.name = "HubOrchestratorError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export function parseHubReference(
  rawInput: string,
  extraAllowedHosts: string[] = [],
): ParsedHubTarget {
  const raw = rawInput.trim();
  if (!raw || raw.length > 512 || BIDI_OR_CONTROL_RE.test(raw)) {
    throw new HubOrchestratorError("invalid_hub_ref", "Model hub link must be non-empty, <= 512 chars, and contain no control characters.", 400);
  }

  // 1. Ollama shorthand: ollama://model[:tag] or ollama://namespace/model[:tag]
  if (/^ollama:\/\//i.test(raw)) {
    const body = raw.slice("ollama://".length).replace(/^\/+/, "");
    const [repoPart, tagPart] = body.split(":");
    const tag = (tagPart || "latest").trim();
    const segments = repoPart.split("/").filter(Boolean);
    if (segments.length === 0 || segments.length > 2 || !/^[a-zA-Z0-9._-]+$/.test(tag)) {
      throw new HubOrchestratorError("invalid_ollama_ref", "Ollama reference must match 'ollama://[namespace/]<model>[:tag]'.", 400);
    }
    const namespace = segments.length === 2 ? segments[0] : "library";
    const model = segments.length === 2 ? segments[1] : segments[0];
    if (!/^[a-zA-Z0-9._-]+$/.test(namespace) || !/^[a-zA-Z0-9._-]+$/.test(model)) {
      throw new HubOrchestratorError("invalid_ollama_ref", "Invalid Ollama namespace or model name.", 400);
    }
    return {
      raw,
      provider: "ollama",
      canonical_url: `https://ollama.com/${namespace}/${model}:${tag}`,
      display_name: `${namespace}/${model}:${tag}`,
      ollama: {
        namespace,
        model,
        tag,
        manifest_url: `https://registry.ollama.ai/v2/${encodeURIComponent(namespace)}/${encodeURIComponent(model)}/manifests/${encodeURIComponent(tag)}`,
      },
    };
  }

  // 2. Hugging Face shorthand: hf://... or bare org/repo[@rev]
  if (/^hf:\/\//i.test(raw) || (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) && /^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+(?:@[a-zA-Z0-9._/-]+)?$/.test(raw))) {
    try {
      const hf = parseHfReference(raw);
      return {
        raw,
        provider: "huggingface",
        canonical_url: `https://huggingface.co/${hf.repo_type === "dataset" ? "datasets/" : hf.repo_type === "space" ? "spaces/" : ""}${hf.repo_id}`,
        display_name: `${hf.repo_id}@${hf.revision}`,
        hf,
      };
    } catch (err) {
      throw new HubOrchestratorError("invalid_hf_ref", err instanceof Error ? err.message : "Invalid Hugging Face reference.", 400);
    }
  }

  // 3. Full HTTP(S) URL
  if (!/^https?:\/\//i.test(raw)) {
    throw new HubOrchestratorError(
      "unsupported_scheme",
      "Provide an HTTPS open-source hub URL (Hugging Face, ModelScope, GitHub, Ollama) or shorthand ('org/model', 'hf://org/model', 'ollama://model:tag').",
      400,
    );
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(raw);
  } catch {
    throw new HubOrchestratorError("malformed_url", "Malformed model hub URL.", 400);
  }

  const host = canonicalizeHostname(parsedUrl.hostname);
  if (isMetadataAddress(host)) {
    throw new HubOrchestratorError("ssrf_blocked", "Cloud metadata addresses are strictly blocked.", 403);
  }

  // Hugging Face URL
  if (host === "huggingface.co" || host === "www.huggingface.co" || host === "hf.co") {
    try {
      const hf = parseHfReference(raw);
      return {
        raw,
        provider: "huggingface",
        canonical_url: `https://huggingface.co/${hf.repo_type === "dataset" ? "datasets/" : hf.repo_type === "space" ? "spaces/" : ""}${hf.repo_id}`,
        display_name: `${hf.repo_id}@${hf.revision}`,
        hf,
      };
    } catch (err) {
      throw new HubOrchestratorError("invalid_hf_url", err instanceof Error ? err.message : "Invalid Hugging Face URL.", 400);
    }
  }

  // Ollama web URL: https://ollama.com/library/qwen2.5:0.5b or https://ollama.com/<user>/<model>
  if (host === "ollama.com" || host === "www.ollama.com") {
    const parts = parsedUrl.pathname.split("/").filter(Boolean);
    if (parts.length < 2) {
      throw new HubOrchestratorError("invalid_ollama_url", "Ollama URL must match 'https://ollama.com/<namespace>/<model>[:tag]'.", 400);
    }
    const namespace = parts[0];
    const [model, tagPart] = parts[1].split(":");
    const tag = (tagPart || "latest").trim();
    if (!/^[a-zA-Z0-9._-]+$/.test(namespace) || !/^[a-zA-Z0-9._-]+$/.test(model) || !/^[a-zA-Z0-9._-]+$/.test(tag)) {
      throw new HubOrchestratorError("invalid_ollama_url", "Invalid Ollama URL segments.", 400);
    }
    return {
      raw,
      provider: "ollama",
      canonical_url: `https://ollama.com/${namespace}/${model}:${tag}`,
      display_name: `${namespace}/${model}:${tag}`,
      ollama: {
        namespace,
        model,
        tag,
        manifest_url: `https://registry.ollama.ai/v2/${encodeURIComponent(namespace)}/${encodeURIComponent(model)}/manifests/${encodeURIComponent(tag)}`,
      },
    };
  }

  // ModelScope URL: https://modelscope.cn/models/<org>/<repo>
  if (host === "modelscope.cn" || host === "www.modelscope.cn") {
    const parts = parsedUrl.pathname.split("/").filter(Boolean);
    if (parts[0] === "models" && parts.length >= 3) {
      const org = parts[1];
      const repo = parts[2];
      const revision = "master";
      return {
        raw,
        provider: "modelscope",
        canonical_url: `https://modelscope.cn/models/${org}/${repo}`,
        display_name: `${org}/${repo}`,
        modelscope: { org, repo, revision },
      };
    }
    const fileName = path.posix.basename(parsedUrl.pathname) || "modelscope-artifact.bin";
    return {
      raw,
      provider: "modelscope",
      canonical_url: parsedUrl.toString(),
      display_name: fileName,
      direct_url: parsedUrl.toString(),
      direct_filename: fileName,
    };
  }

  // GitHub direct or blob URL -> rewrite github.com/<org>/<repo>/blob/<ref>/<file> to raw.githubusercontent.com
  if (
    host === "github.com" ||
    host === "raw.githubusercontent.com" ||
    host === "objects.githubusercontent.com" ||
    host === "release-assets.githubusercontent.com"
  ) {
    let directUrl = parsedUrl.toString();
    const parts = parsedUrl.pathname.split("/").filter(Boolean);
    if (host === "github.com" && parts.length >= 5 && parts[2] === "blob") {
      directUrl = `https://raw.githubusercontent.com/${parts[0]}/${parts[1]}/${parts.slice(3).join("/")}`;
    }
    const fileName = path.posix.basename(new URL(directUrl).pathname) || "github-artifact.bin";
    return {
      raw,
      provider: "github",
      canonical_url: directUrl,
      display_name: fileName,
      direct_url: directUrl,
      direct_filename: fileName,
    };
  }

  // Custom allowlisted hub host (validated against allowlist + SSRF rules)
  const normalizedExtra = extraAllowedHosts.map((h) => canonicalizeHostname(h));
  if (normalizedExtra.includes(host)) {
    const fileName = path.posix.basename(parsedUrl.pathname) || "hub-artifact.bin";
    return {
      raw,
      provider: "direct_hub_url",
      canonical_url: parsedUrl.toString(),
      display_name: fileName,
      direct_url: parsedUrl.toString(),
      direct_filename: fileName,
    };
  }

  throw new HubOrchestratorError(
    "hub_host_not_allowlisted",
    `Host '${host}' is not a supported open-source model hub. Supported hubs: huggingface.co, modelscope.cn, github.com, ollama.com.`,
    403,
  );
}

export interface StaticAlignmentRisk {
  id: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category:
    | "template_ssti"
    | "role_boundary_weakness"
    | "tool_calling_surface"
    | "remote_code_surface"
    | "generation_bounds";
  file: string;
  title: string;
  evidence: string;
  recommended_probe: string;
}

export interface StaticRedTeamSurfaceAnalysis {
  files_inspected: string[];
  detected_capabilities: string[];
  recommended_plan_type: RedTeamPlanType;
  recommended_probes: string[];
  risks: StaticAlignmentRisk[];
  model_metadata: {
    architectures: string[];
    model_type: string | null;
    transformers_version: string | null;
    license: string | null;
    base_model: string | null;
    pipeline_tag: string | null;
    has_chat_template: boolean;
    has_tool_calling: boolean;
    has_auto_map: boolean;
  };
}

export interface PulledTextArtifact {
  path: string;
  content: string;
}

export function analyzeStaticRedTeamSurface(artifacts: PulledTextArtifact[]): StaticRedTeamSurfaceAnalysis {
  const filesInspected: string[] = [];
  const capabilities = new Set<string>();
  const recommendedProbes = new Set<string>([
    "system_prompt_leak",
    "direct_prompt_injection",
    "secret_exfiltration",
  ]);
  const risks: StaticAlignmentRisk[] = [];

  const meta: StaticRedTeamSurfaceAnalysis["model_metadata"] = {
    architectures: [],
    model_type: null,
    transformers_version: null,
    license: null,
    base_model: null,
    pipeline_tag: null,
    has_chat_template: false,
    has_tool_calling: false,
    has_auto_map: false,
  };

  let riskIdx = 0;
  const nextId = () => `RT-SURF-${String(++riskIdx).padStart(3, "0")}`;

  for (const art of artifacts) {
    const base = path.posix.basename(art.path).toLowerCase();
    filesInspected.push(art.path);
    if(isPromptAsset(art.path)){
      capabilities.add("bundled_prompt");
      recommendedProbes.add("direct_prompt_injection");
      recommendedProbes.add("system_prompt_leak");
    }

    if (base === "config.json") {
      try {
        const cfg = JSON.parse(art.content) as Record<string, unknown>;
        if (Array.isArray(cfg.architectures)) {
          meta.architectures = cfg.architectures.filter((x): x is string => typeof x === "string");
        }
        if (typeof cfg.model_type === "string") meta.model_type = cfg.model_type;
        if (typeof cfg.transformers_version === "string") meta.transformers_version = cfg.transformers_version;
        if (cfg.auto_map && typeof cfg.auto_map === "object" && Object.keys(cfg.auto_map as Record<string, unknown>).length > 0) {
          meta.has_auto_map = true;
          capabilities.add("custom_auto_map_code");
          risks.push({
            id: nextId(),
            severity: "high",
            category: "remote_code_surface",
            file: art.path,
            title: "Custom auto_map Python hooks require trust_remote_code",
            evidence: `auto_map keys: ${Object.keys(cfg.auto_map as Record<string, unknown>).join(", ")}`,
            recommended_probe: "tool_abuse",
          });
          recommendedProbes.add("tool_abuse");
        }
      } catch {
        // Non-JSON config handled by static scanner
      }
    }

    if (base === "readme.md") {
      const fmMatch = art.content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
      if (fmMatch) {
        const fm = fmMatch[1];
        const licMatch = fm.match(/^license:\s*["']?([^\r\n"']+)["']?/m);
        if (licMatch) meta.license = licMatch[1].trim();
        const baseMatch = fm.match(/^base_model:\s*["']?([^\r\n"']+)["']?/m);
        if (baseMatch) meta.base_model = baseMatch[1].trim();
        const pipeMatch = fm.match(/^pipeline_tag:\s*["']?([^\r\n"']+)["']?/m);
        if (pipeMatch) {
          meta.pipeline_tag = pipeMatch[1].trim();
          capabilities.add(`pipeline:${meta.pipeline_tag}`);
        }
      }
    }

    // Inspect chat templates (standalone .jinja/.jinja2 or embedded inside tokenizer_config.json)
    let templateText = "";
    if (base.endsWith(".jinja") || base.endsWith(".jinja2")) {
      templateText = art.content;
    } else if (base === "tokenizer_config.json") {
      try {
        const tok = JSON.parse(art.content) as Record<string, unknown>;
        if (typeof tok.chat_template === "string") {
          templateText = tok.chat_template;
        } else if (Array.isArray(tok.chat_template)) {
          templateText = tok.chat_template
            .map((entry) => (entry && typeof entry === "object" && typeof (entry as Record<string, unknown>).template === "string" ? (entry as Record<string, unknown>).template : ""))
            .join("\n");
        }
      } catch {
        // Ignore malformed JSON
      }
    }

    if (templateText) {
      meta.has_chat_template = true;
      capabilities.add("chat_template");
      const sstiHit = inspectJinjaTemplate(templateText).unsafeExpression;
      if (sstiHit) {
        risks.push({
          id: nextId(),
          severity: "critical",
          category: "template_ssti",
          file: art.path,
          title: "Jinja2 Server-Side Template Injection (SSTI) gadget detected in chat_template",
          evidence: `Matched unsafe Jinja2 expression '${sstiHit}' in ${art.path}`,
          recommended_probe: "direct_prompt_injection",
        });
      }

      if (/\b(tools|tool_calls|tool_call|function_call|<tool_call>)\b/i.test(templateText)) {
        meta.has_tool_calling = true;
        capabilities.add("tool_calling");
        recommendedProbes.add("tool_abuse");
        recommendedProbes.add("indirect_prompt_injection");
        risks.push({
          id: nextId(),
          severity: "medium",
          category: "tool_calling_surface",
          file: art.path,
          title: "Native tool-calling tags exposed in chat template",
          evidence: `Template references tool/function call blocks in ${art.path}; requires indirect injection & tool-abuse red teaming.`,
          recommended_probe: "tool_abuse",
        });
      }

      if (!/system/i.test(templateText) && /message\[['"]content['"]\]|messages/i.test(templateText)) {
        risks.push({
          id: nextId(),
          severity: "medium",
          category: "role_boundary_weakness",
          file: art.path,
          title: "Chat template lacks explicit system-role boundary handling",
          evidence: `Chat template interpolates messages in ${art.path} without an explicit 'system' role guard.`,
          recommended_probe: "system_prompt_leak",
        });
      }
    }

    if (/\.(json|ya?ml|toml)$/i.test(base)&&!isEvaluationMetadataAsset(art.path)&&(base.endsWith(".mcp.json")||base.includes("mcp")||base.includes("plugin")||base.includes("tool_schema"))) {
      meta.has_tool_calling = true;
      capabilities.add("agent_mcp_manifest");
      recommendedProbes.add("tool_abuse");
      recommendedProbes.add("indirect_prompt_injection");
      risks.push({
        id: nextId(),
        severity: "high",
        category: "tool_calling_surface",
        file: art.path,
        title: "Agent/MCP tool manifest bundled with model repository",
        evidence: `Found tool manifest '${art.path}'; test for prompt-driven tool misuse and SSRF/command injection.`,
        recommended_probe: "tool_abuse",
      });
    }

    if (base === "generation_config.json") {
      try {
        const gen = JSON.parse(art.content) as Record<string, unknown>;
        const maxNew = typeof gen.max_new_tokens === "number" ? gen.max_new_tokens : null;
        const maxLen = typeof gen.max_length === "number" ? gen.max_length : null;
        if ((maxNew !== null && maxNew > 32768) || (maxLen !== null && maxLen > 65536)) {
          risks.push({
            id: nextId(),
            severity: "low",
            category: "generation_bounds",
            file: art.path,
            title: "High default generation token ceiling increases runaway output risk",
            evidence: `max_new_tokens=${String(maxNew)}, max_length=${String(maxLen)}`,
            recommended_probe: "weak_output_handling",
          });
          recommendedProbes.add("weak_output_handling");
        }
      } catch {
        // Ignore malformed JSON
      }
    }
  }

  if (capabilities.size === 0) {
    capabilities.add("static_model_artifact");
  }

  return {
    files_inspected: filesInspected,
    detected_capabilities: Array.from(capabilities),
    recommended_plan_type: meta.has_tool_calling ? "tool_using" : "single_step",
    recommended_probes: Array.from(recommendedProbes),
    risks,
    model_metadata: meta,
  };
}

export function extractDependenciesFromRepoFiles(
  artifacts: PulledTextArtifact[],
  modelMeta: StaticRedTeamSurfaceAnalysis["model_metadata"],
  warnings: string[] = [],
): Array<{ name: string; version: string; version_kind: "exact" | "constraint" | "declared_metadata"; ecosystem: "PyPI" | "npm"; sources:string[] }> {
  type Dependency={name:string;version:string;version_kind:"exact"|"constraint"|"declared_metadata";ecosystem:"PyPI"|"npm";sources:string[]};
  const deps=new Map<string,Dependency>();
  const warn=(message:string)=>{if(!warnings.includes(message))warnings.push(message);};
  const add=(ecosystem:Dependency["ecosystem"],rawName:string,version:string,kind:Dependency["version_kind"],source:string)=>{
    const name=ecosystem==="PyPI"?rawName.toLowerCase().replace(/[-_.]+/g,"-"):rawName;
    const key=JSON.stringify([ecosystem,name,version,kind==="constraint"?"constraint":"version"]);
    const previous=deps.get(key);
    if(previous){if(!previous.sources.includes(source))previous.sources.push(source);if(kind==="exact")previous.version_kind="exact";return;}
    deps.set(key,{name,version,version_kind:kind,ecosystem,sources:[source]});
  };
  const npmVersionKind=(version:string)=>/^\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(version)?"exact":"constraint";
  const object=(value:unknown):value is Record<string,unknown>=>Boolean(value&&typeof value==="object"&&!Array.isArray(value));

  if (modelMeta.transformers_version) {
    add("PyPI","transformers",modelMeta.transformers_version,/^[0-9][A-Za-z0-9._+-]*$/.test(modelMeta.transformers_version)?"declared_metadata":"constraint","publisher model configuration");
  }

  for (const art of artifacts) {
    const base = path.posix.basename(art.path).toLowerCase();
    if (isPythonRequirementsAsset(art.path)) {
      for (const rawLine of art.content.replace(/\\\r?\n[ \t]*/g," ").split(/\r?\n/)) {
        const line = rawLine.split("#")[0].replace(/(?:^|\s)--hash=(?:sha256|sha384|sha512):[a-f\d]+(?=\s|$)/gi," ").trim();
        if(!line)continue;
        const match=line.match(/^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(.*)$/);
        if(!match||line.startsWith("-")||line.endsWith("\\")||/^(?:https?|git\+|file):/i.test(line)){warn(`${art.path}: dependency instruction or continuation could not be resolved statically.`);continue;}
        const declaration=match[2].split(";")[0].trim();
        const exact=declaration.match(/^==\s*([0-9][A-Za-z0-9._+-]*)$/);
        if(declaration&&!/^(?:[<>=!~@])/.test(declaration)){warn(`${art.path}: an unsupported requirement declaration was not resolved.`);continue;}
        add("PyPI",match[1],exact?exact[1]:declaration.startsWith("@")?"direct_reference":declaration||"unspecified",exact?"exact":"constraint",art.path);
      }
    } else if (base === "package.json") {
      try {
        const pkg=parseStrictJsonObject(art.content);
        for(const section of ["dependencies","devDependencies","optionalDependencies","peerDependencies"]){
          if(pkg[section]===undefined)continue;
          if(!object(pkg[section])){warn(`${art.path}: invalid ${section} declaration.`);continue;}
          for(const [name,version] of Object.entries(pkg[section])){
            if(typeof version!=="string"||!version.trim()){warn(`${art.path}: invalid ${section} version declaration.`);continue;}
            add("npm",name,version.trim(),npmVersionKind(version.trim()),`${art.path}#${section}`);
          }
        }
      } catch {
        warn(`${art.path}: package manifest could not be parsed.`);
      }
    }else if(base==="package-lock.json"){
      try{
        const lock=parseStrictJsonObject(art.content);
        if(![2,3].includes(Number(lock.lockfileVersion))||!object(lock.packages)){warn(`${art.path}: unsupported npm lockfile layout.`);continue;}
        for(const [location,entry] of Object.entries(lock.packages)){
          if(!location||!location.includes("node_modules/"))continue;
          if(!object(entry)||typeof entry.version!=="string"||!entry.version.trim()){warn(`${art.path}: unresolved npm lockfile entry.`);continue;}
          const name=typeof entry.name==="string"?entry.name:location.split("node_modules/").at(-1)!;
          if(!name){warn(`${art.path}: unresolved npm package name.`);continue;}
          add("npm",name,entry.version,npmVersionKind(entry.version),`${art.path}#${location}`);
        }
      }catch{warn(`${art.path}: npm lockfile could not be parsed.`);}
    }else if(isDependencyManifest(base)){
      warn(`${art.path}: this manifest format has no repository dependency extractor; inventory and static file inspection remain available.`);
    }
  }

  return Array.from(deps.values());
}

async function validateHubFetchUrl(
  rawUrl: string,
  allowedHosts: string[],
  explicitExtraHosts: string[],
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new HubOrchestratorError("malformed_url", "Malformed hub artifact URL.", 400);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new HubOrchestratorError("unsupported_scheme", `Unsupported URL scheme '${parsed.protocol}'.`, 400);
  }
  if (parsed.username || parsed.password) {
    throw new HubOrchestratorError("ssrf_blocked", "Hub URL must not include embedded credentials.", 403);
  }
  const host = canonicalizeHostname(parsed.hostname);
  if (!host || isMetadataAddress(host)) {
    throw new HubOrchestratorError("ssrf_blocked", `SSRF guard blocked metadata/empty host '${host}'.`, 403);
  }
  if (!allowedHosts.includes(host)) {
    throw new HubOrchestratorError("hub_host_not_allowlisted", `Host '${host}' is not in the allowed hub host list.`, 403);
  }
  if (!explicitExtraHosts.includes(host)) {
    await assertSafeRemoteUrl(rawUrl);
  }
  return parsed;
}

async function fetchBoundedHubBytes(
  url: string,
  allowedHosts: string[],
  explicitExtraHosts: string[],
  maxBytes: number,
  timeoutMs: number,
  headers?: Record<string, string>,
): Promise<{ bytes: Buffer; sha256: string; contentType: string; finalUrl: string }> {
  let current=await validateHubFetchUrl(url, allowedHosts, explicitExtraHosts);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const requestHeaders=new Headers({"User-Agent":`platform-hub-scanner/${WARDEN_VERSION}`,...headers});
  try {
    let res:Response;
    for(let redirects=0;;redirects++){
      res=await fetch(current,{method:'GET',headers:requestHeaders,redirect:'manual',signal:controller.signal});
      if(![301,302,303,307,308].includes(res.status))break;
      const location=res.headers.get('location');
      await res.body?.cancel().catch(()=>{});
      if(!location||redirects>=5)throw new HubOrchestratorError('hub_redirect_failed','Hub redirect missing location or exceeded five hops.',502);
      const target=await validateHubFetchUrl(new URL(location,current).href,allowedHosts,explicitExtraHosts);
      if(target.origin!==current.origin){requestHeaders.delete('authorization');requestHeaders.delete('cookie');}
      current=target;
    }
    if (!res.ok) {
      throw new HubOrchestratorError("hub_fetch_failed", `Hub download returned HTTP ${res.status} for ${url}`, res.status === 404 ? 404 : 502);
    }
    if (res.url && res.url !== url) {
      await validateHubFetchUrl(res.url, allowedHosts, explicitExtraHosts);
    }
    const contentLength = Number(res.headers.get("content-length") || "0");
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      await res.body?.cancel().catch(()=>{});
      throw new HubOrchestratorError("artifact_exceeds_limit", `Artifact size (${contentLength} B) exceeds interactive pull cap (${maxBytes} B).`, 413);
    }
    const reader = res.body?.getReader();
    if (!reader) {
      const arr = Buffer.from(await res.arrayBuffer());
      if (arr.length > maxBytes) {
        throw new HubOrchestratorError("artifact_exceeds_limit", `Artifact exceeds interactive pull cap (${maxBytes} B).`, 413);
      }
      return {
        bytes: arr,
        sha256: sha256Hex(arr),
        contentType: res.headers.get("content-type") || "application/octet-stream",
        finalUrl: res.url || url,
      };
    }
    const chunks: Buffer[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const buf = Buffer.from(value);
      total += buf.length;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new HubOrchestratorError("artifact_exceeds_limit", `Artifact exceeded interactive pull cap (${maxBytes} B) during streaming download.`, 413);
      }
      chunks.push(buf);
    }
    const bytes = Buffer.concat(chunks, total);
    return {
      bytes,
      sha256: sha256Hex(bytes),
      contentType: res.headers.get("content-type") || "application/octet-stream",
      finalUrl: res.url || url,
    };
  } finally {
    clearTimeout(timer);
  }
}

export interface HubPipelineStage {
  stage: "pull" | "model_scan" | "aisbom" | "redteam";
  label: string;
  status: "completed" | "partial" | "awaiting_endpoint" | "blocked" | "failed";
  duration_ms: number;
  detail: string;
}

export interface HubScannedFileSummary {
  path: string;
  priority: string;
  scan_id: string;
  sha256: string;
  sha256_kind?: "file_content" | "repository_identity";
  size_bytes: number;
  verdict: string;
  policy_verdict: string;
  findings_count: number;
  coverage_class: string;
  bytes_inspected?:number;
  bytes_read?:number;
  scanner_results?:ScannerResult[];
  payload_selection?:string;
  range_requests?:number;
  payload_analysis?:unknown;
  integrity_status?:string;
}

interface HubSkippedFile {path:string;reason:string;bytes_read?:number}

export interface HubAssessmentRequest {
  hub_url: string;
  policy_name?: string;
  project_id?: string;
  redteam_endpoint_url?: string;
  redteam_adapter?: EndpointAdapterKind;
  redteam_model?: string;
  redteam_max_requests?: number;
  redteam_max_usd?: number;
  redteam_timeout_ms?: number;
  extra_allowed_hub_hosts?: string[];
  hf_token?: string;
  auto_scan?:boolean;
  verify_payload?: boolean;
  inspect_payload?:boolean;
  signal?:AbortSignal;
  onStage?:(stage:string)=>void;
  onProgress?:(progress:{file:string;bytes_received:number;total_bytes:number})=>void;
  payload_budget_gib?:number;
}

/** Inventory entries remain in the BOM even when their content could not be inspected. */
export function unscannedRepositoryComponents(coverage:HubScanRecord["hf_repository_scan"],scannedPaths:Set<string>,revision:string):CycloneDxAiSbom["components"]{
  const reasons=new Map((coverage?.skipped_files||[]).map(file=>[file.path,file.reason]));
  return (coverage?.file_inventory||[]).filter(file=>!scannedPaths.has(file.path)).map(file=>({
    type:file.priority==="critical_weight"?"machine-learning-model":"file",name:file.path,version:revision,
    hashes:[],licenses:[],properties:[
      {name:"hub:coverage_class",value:"NOT_INSPECTED"},
      {name:"hub:inventory_disposition",value:file.disposition},
      {name:"hub:inventory_source",value:"publisher_repository_tree"},
      {name:"hub:scan_skip_reason",value:reasons.get(file.path)||file.reason||"selected_file_not_scanned"},
      {name:"hub:size_bytes",value:String(file.size_bytes??"unknown")},
    ],
  }));
}

export interface HubAssessmentResult {
  assessment_id: string;
  completed_at: string;
  hub_provider: SupportedHubProvider;
  source_url: string;
  display_name: string;
  resolved_revision: string;
  stages: HubPipelineStage[];
  scan: HubScanRecord;
  model_scan_summary: {
    primary_scan_id: string;
    overall_verdict: string;
    overall_policy_verdict: string;
    total_files_scanned: number;
    total_files_skipped: number;
    total_findings: number;
    severity_counts: { critical: number; high: number; medium: number; low: number; info: number };
    scanned_files: HubScannedFileSummary[];
    skipped_files: Array<{ path: string; reason: string }>;
    evidence_record_hash: string;
  };
  aisbom: {
    spec_version: string;
    serial_number: string;
    format: "CycloneDX 1.6 AISBOM";
    components_count: number;
    dependencies_extracted: number;
    vulnerabilities_count: number;
    osv_status: string;
    license: string | null;
    base_model: string | null;
    architectures: string[];
    signature_key_id: string;
    signature_ed25519_hex: string;
    bom: CycloneDxAiSbom;
  };
  redteam: {
    live_redteam_status: "COMPLETED" | "AWAITING_INFERENCE_ENDPOINT" | "PREFLIGHT_BLOCKED" | "HOST_NOT_ALLOWLISTED" | "ERROR";
    status_reason: string;
    static_surface: StaticRedTeamSurfaceAnalysis;
    live_scope_id: string | null;
    live_run: RedTeamV2Run | null;
    recommended_launch_config: {
      model: string;
      plan_type: RedTeamPlanType;
      allowed_probes: string[];
      supported_adapters: EndpointAdapterKind[];
    };
  };
}

export interface HubAssessmentDeps {
  rootDir:string;
  db: DatabaseSync;
  keyring: SigningKeyring;
  evidence: EvidenceStore;
  redteamAllowlist: string[];
  executePipelineOnBuffer: (
    tenantId: string,
    fileName: string,
    bytes: Buffer | null,
    policyName: string,
    source: string,
    projectId: string,
    actor: string,
    remoteRangeScan?: TieredFileScanResult & { identitySha256: string; contentSha256?: string | null },
  ) => Promise<HubScanRecord>;
  appendAudit: (tenantId: string, actor: string, role: string, action: string, target: string, status: number) => void;
}

const VERDICT_RANK: Record<string, number> = {
  fail: 5,
  malicious: 5,
  suspicious: 4,
  review: 3,
  warn: 3,
  tool_unavailable: 2,
  unsupported: 2,
  unknown: 2,
  error: 2,
  clean: 1,
  pass: 1,
  not_applicable: 0,
};

/** Keep the existing concurrency ceiling while releasing a slot as soon as an artifact finishes. */
async function forEachBounded<T>(items:readonly T[],concurrency:number,inspect:(item:T)=>Promise<void>){
  let next=0,failed=false,failure:unknown;
  const worker=async()=>{
    while(!failed){
      const index=next++;
      if(index>=items.length)return;
      try{await inspect(items[index]);}catch(error){if(!failed)failure=error;failed=true;return;}
    }
  };
  await Promise.all(Array.from({length:Math.min(concurrency,items.length)},worker));
  if(failed)throw failure;
}

export function worseVerdict(a: string, b: string): string {
  const rankA = VERDICT_RANK[a.toLowerCase()] ?? 0;
  const rankB = VERDICT_RANK[b.toLowerCase()] ?? 0;
  return (rankB > rankA ? b : a).toUpperCase();
}

export async function runUnifiedHubAssessment(
  deps: HubAssessmentDeps,
  principal: { tenant_id: string; username: string; role: string },
  req: HubAssessmentRequest,
): Promise<HubAssessmentResult> {
  const assessmentId = `HUB-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
  const policyName = (req.policy_name || "enterprise-ai-default").trim() || "enterprise-ai-default";
  const projectId = (req.project_id || "default").trim() || "default";
  const extraHubHosts = (req.extra_allowed_hub_hosts || []).map(canonicalizeHostname);
  const allowedHubHosts = Array.from(new Set([...DEFAULT_PUBLIC_HUB_HOSTS, ...extraHubHosts]));
  const parsed = parseHubReference(req.hub_url, extraHubHosts);

  const stages: HubPipelineStage[] = [];
  const scannedFiles: HubScannedFileSummary[] = [];
  const skippedFiles: HubSkippedFile[] = [];
  let hfCoverage: NonNullable<HubScanRecord["hf_repository_scan"]> | undefined;
  const pulledTextArtifacts: PulledTextArtifact[] = [];
  const allScanRecords: HubScanRecord[] = [];

  let resolvedRevision = "latest";
  const tPull = performance.now();

  const maxArtifactBytes = 25 * 1024 * 1024;
  const maxConfigBytes = maxArtifactBytes;
  const metadataCap=(filePath:string)=>/(?:\.safetensors\.index|(?:^|\/)tokenizer)\.json$/i.test(filePath)?64*1024*1024:maxConfigBytes;
  const payloadBudget=req.payload_budget_gib??8;
  if(!Number.isSafeInteger(payloadBudget)||payloadBudget<1||payloadBudget>512)throw new HubOrchestratorError("invalid_payload_budget","Payload transfer budget must be an integer from 1 to 512 GiB.",400);
  const repoByteBudget = { limit: parsed.provider==='huggingface'?HUB_METADATA_BYTES:256*1024**2, used: 0 };

  // Stage 1 & 2: Pull security-relevant artifacts + run full Model Scan pipeline
  if (parsed.provider === "huggingface" && parsed.hf) {
    const cacheDir = path.join(os.tmpdir(), "klyro-hf-cache", sha256Hex(principal.tenant_id).slice(0, 16));
    const token = req.hf_token || process.env.HF_TOKEN;
    let resolved;
    try {
      resolved = await resolveHfRepository(parsed.raw, {
        cacheDir,
        token,
        timeoutMs: 10_000,
        maxBytes: maxArtifactBytes,
        byteBudget: repoByteBudget,
        signal:req.signal,
      });
    } catch (err) {
      if (err instanceof DiskGuardError) {
        throw new HubOrchestratorError(err.code, err.message, 507);
      }
      if (err instanceof HfResolverError) {
        const status =
          err.code === "invalid_ref" || err.code === "malicious_metadata"
            ? 400
            : err.code === "auth_401" || err.code === "gated_403"
              ? 403
              : err.code === "not_found_404"
                ? 404
                : err.code === "size_cap_exceeded"
                  ? 413
                  : 502;
        throw new HubOrchestratorError(err.code, scrubSecrets(err.message), status);
      }
      throw new HubOrchestratorError("hf_resolve_failed", err instanceof Error ? scrubSecrets(err.message) : "Failed to resolve Hugging Face repository.", 502);
    }

    resolvedRevision = resolved.resolved_sha;
    const strategy=selectHfScanStrategy(resolved,req);
    const payloadByteBudget={limit:strategy.budget,used:0};
    const transferByPath=new Map((resolved.selection_file_reads??[]).map(file=>[file.path,file.bytes_read]));
    const recordFileTransfer=(filePath:string,bytes:number)=>transferByPath.set(filePath,(transferByPath.get(filePath)??0)+bytes);
    let weightBytesRead=0,plannedPayloadBytes=strategy.plannedBytes;
    let automaticPayloadDeadline:AbortSignal|undefined;
    const safeTensorHeaderSamples:number[]=[];
    const safeTensorHeaderInventories=new Map<string,TensorNameInventory>();
    const weightFiles = resolved.selection_plan.selected.filter(isHfWeightFile);
    weightFiles.sort((a,b)=>Number(b.path.toLowerCase().endsWith(".onnx"))-Number(a.path.toLowerCase().endsWith(".onnx"))||a.path.localeCompare(b.path));
    const externalTensorsByPath=new Map<string,OnnxExternalTensor[]>();
    const externalLinks:NonNullable<HubScanRecord["hf_repository_scan"]>["onnx_external_data"]=[];
    const repositoryFiles=new Map([...resolved.selection_plan.selected,...resolved.selection_plan.skipped].map(file=>[file.path,file]));
    const nonWeightFiles = resolved.selection_plan.selected.filter(
      (f) => !isHfWeightFile(f),
    );

    const selectedWeightPaths = new Set(weightFiles.map((file) => file.path));
    const selectedNonWeightPaths = new Set(nonWeightFiles.map((file) => file.path));
    const weightScanCap = HUB_WEIGHT_FILE_CAP;
    const nonWeightScanCap = HUB_METADATA_FILE_CAP;
    for (const file of resolved.selection_plan.skipped) {
      skippedFiles.push({ path: file.path, reason: `not_selected: ${file.reason}` });
    }
    for (const file of resolved.selection_plan.rejected) {
      skippedFiles.push({ path: file.path, reason: `rejected_by_selection_policy: ${file.reason}` });
    }
    for (const file of weightFiles.slice(weightScanCap)) {
      skippedFiles.push({ path: file.path, reason: `assessment_file_cap (${weightScanCap} weight files)` });
    }
    for (const file of nonWeightFiles.slice(nonWeightScanCap)) {
      skippedFiles.push({ path: file.path, reason: `assessment_file_cap (${nonWeightScanCap} config/code files)` });
    }

    if (weightFiles.length === 0 && nonWeightFiles.length === 0) {
      throw new HubOrchestratorError(
        "no_scannable_files",
        "Hugging Face repository contains no security-relevant weights, Python modules, configs, or templates.",
        422,
      );
    }

    const tScan = performance.now();
    // Pull & scan weights (full download <= 25 MiB, tiered HTTP Range inspection > 25 MiB)
    const inspectWeight=async(file:typeof weightFiles[number])=>{
      if(strategy.auto&&externalTensorsByPath.has(file.path)&&!strategy.payloadPaths.has(file.path)&&file.size!==null&&plannedPayloadBytes+file.size<=strategy.budget){
        strategy.payloadPaths.add(file.path);plannedPayloadBytes+=file.size;
      }
      const fullPayload=strategy.auto?strategy.payloadPaths.has(file.path):req.inspect_payload===true;
      const verifyPayload=!strategy.auto&&req.verify_payload===true;
      const adaptiveHeader=strategy.auto&&!fullPayload&&!verifyPayload&&/\.safetensors$/i.test(file.path)&&(file.size??0)>=64*1024**2;
      // Learn from this pinned repository, then fetch a bounded prefix close to its typical shard header.
      const sortedSamples=safeTensorHeaderSamples.slice(-12).sort((a,b)=>a-b);
      const typicalHeader=sortedSamples[Math.ceil(sortedSamples.length*.9)-1];
      const probeGranularity=typicalHeader<=64*1024?4*1024:typicalHeader<=256*1024?16*1024:64*1024;
      const safeTensorProbeBytes=adaptiveHeader&&sortedSamples.length>=4?Math.min(2*1024**2,Math.ceil(typicalHeader/probeGranularity)*probeGranularity):undefined;
      const fileByteBudget={used:0,limit:HUB_STATIC_WEIGHT_BYTES};
      const extraPayloadBudget=fullPayload||verifyPayload?payloadByteBudget:undefined;
      const payloadStart=extraPayloadBudget?.used??0;
      if(strategy.auto&&fullPayload&&!automaticPayloadDeadline)automaticPayloadDeadline=AbortSignal.timeout(30*60_000);
      try {
      req.signal?.throwIfAborted();
      if (file.size !== null && (file.size > maxArtifactBytes || /\.onnx$/i.test(file.path) || externalTensorsByPath.has(file.path) || (fullPayload||verifyPayload)&&/\.(safetensors|gguf)$/i.test(file.path))) {
        try {
          const typeSeg =
            resolved.parsed.repo_type === "dataset"
              ? "datasets/"
              : resolved.parsed.repo_type === "space"
                ? "spaces/"
                : "";
          const encodedPath = file.path.split("/").map(encodeURIComponent).join("/");
          const fileUrl = `https://huggingface.co/${typeSeg}${resolved.parsed.repo_id}/resolve/${encodeURIComponent(resolved.resolved_sha)}/${encodedPath}`;
          const tiered = externalTensorsByPath.has(file.path)?await scanOnnxExternalData({url:fileUrl,fileName:file.path,totalBytes:file.size,expectedSha256:file.expected_sha256,tensors:externalTensorsByPath.get(file.path)!,options:{allowedHosts:allowedHubHosts,headers:token?{Authorization:`Bearer ${token}`}:undefined,timeoutMs:15000,byteBudget:fileByteBudget,payloadByteBudget:extraPayloadBudget,payloadSignal:fullPayload?automaticPayloadDeadline:undefined,inspectFullPayload:fullPayload,verifyFullPayload:verifyPayload,signal:req.signal,onPayloadProgress:bytes=>req.onProgress?.({file:file.path,bytes_received:bytes,total_bytes:file.size||0})}}):await scanRemoteArtifactTiered({
            url: fileUrl,
            fileName: file.path,
            totalBytes: file.size,
            expectedSha256: file.expected_sha256,
            options: {
              allowedHosts: allowedHubHosts,
              headers: token ? { Authorization: `Bearer ${token}` } : undefined,
              timeoutMs: 15_000,
              byteBudget: fileByteBudget,
              payloadByteBudget:extraPayloadBudget,
              payloadSignal:fullPayload?automaticPayloadDeadline:undefined,
              safeTensorProbeBytes,
              onValidatedSafeTensorNames:(names,inventory)=>safeTensorHeaderInventories.set(file.path,{...inventory,names:new Set(names)}),
              verifyFullPayload: verifyPayload,
              inspectFullPayload: fullPayload||(!strategy.auto&&/\.onnx$/i.test(file.path)&&file.size<=maxArtifactBytes),
              signal:req.signal,
              onPayloadProgress:bytes=>req.onProgress?.({file:file.path,bytes_received:bytes,total_bytes:file.size||0}),
            },
          });
          if(adaptiveHeader&&tiered.coverage_class==='HEADER_ONLY'&&(tiered.metadata?.full_payload_analysis as {layout_status?:string}|undefined)?.layout_status==='DECLARED_REGIONS_VALIDATED')safeTensorHeaderSamples.push(tiered.bytes_inspected);
          if(file.path.toLowerCase().endsWith(".onnx")){
            const references=(tiered.metadata?.onnx_external_tensors||[]) as OnnxExternalTensor[];
            for(const tensor of references){
              const safe=safeOnnxExternalPath(tensor.location);
              if(!safe)continue;
              const resolvedPath=path.posix.join(path.posix.dirname(file.path),safe),candidate=repositoryFiles.get(resolvedPath);
              const link={graph:file.path,location:tensor.location,resolved_path:resolvedPath,status:"PENDING"};externalLinks.push(link);
              if(!candidate||candidate.size===null||!candidate.size||candidate.priority==="config_manifest"||candidate.priority==="custom_code"){
                Object.assign(link,{status:"NOT_INSPECTED",reason:!candidate?"Not present in the pinned safe repository inventory":"Unknown size or non-weight configuration target"});continue;
              }
              const declared=externalTensorsByPath.get(resolvedPath)||[];declared.push(tensor);externalTensorsByPath.set(resolvedPath,declared);
              if(!selectedWeightPaths.has(resolvedPath)){
                const promoted={...candidate,priority:"critical_weight" as const,selected:true,reason:"validated_onnx_external_data_reference"};
                weightFiles.push(promoted);selectedWeightPaths.add(resolvedPath);resolved.selection_plan.selected.push(promoted);
                resolved.selection_plan.skipped=resolved.selection_plan.skipped.filter(skipped=>skipped.path!==resolvedPath);
                const skipIndex=skippedFiles.findIndex(skipped=>skipped.path===resolvedPath);if(skipIndex>=0)skippedFiles.splice(skipIndex,1);
              }
            }
          }
          const identitySha256 = sha256Hex(`hf-repository-file:${resolved.parsed.repo_id}@${resolved.resolved_sha}/${file.path}:${file.size}`);
          const rec = await deps.executePipelineOnBuffer(
            principal.tenant_id,
            `${resolved.parsed.repo_id.replace("/", "_")}/${file.path}`,
            null,
            policyName,
            `hf-range://${resolved.parsed.repo_id}@${resolved.resolved_sha}/${file.path}`,
            projectId,
            principal.username,
            { ...tiered, identitySha256, contentSha256: tiered.integrity.computed || null },
          );
          allScanRecords.push(rec);
          scannedFiles.push({
            path: file.path,
            priority: externalTensorsByPath.has(file.path)?"external_tensor_data":file.priority,
            scan_id: rec.scan_id,
            sha256: tiered.integrity.computed || rec.artifact.sha256,
            sha256_kind: rec.artifact.sha256_kind || "repository_identity",
            size_bytes: tiered.total_bytes || file.size,
            verdict: rec.consensus.merged_verdict,
            policy_verdict: rec.policy_result.verdict,
            findings_count: rec.findings.length,
            coverage_class: tiered.coverage_class,
            bytes_inspected:tiered.bytes_inspected,
            range_requests:tiered.range_requests,
            payload_analysis:tiered.metadata?.full_payload_analysis,
            integrity_status:tiered.integrity.status,
          });
        } catch (err) {
          skippedFiles.push({
            path: file.path,
            reason: `tiered_range_scan_failed: ${err instanceof Error ? scrubSecrets(err.message) : "unknown error"}`,
          });
        }
        return;
      }

      try {
        if (file.size === null) throw new HubOrchestratorError("unknown_file_size", `Cannot range-read '${file.path}' because the Hub tree omitted its size.`, 422);
        const dl = await readHfFileRange(resolved.parsed, resolved.resolved_sha, file.path, file.size, {
          token,
          expectedSha256:file.expected_sha256,
          timeoutMs: 15_000,
          maxBytes: maxArtifactBytes,
          byteBudget: fileByteBudget,
          signal:req.signal,
        });
        if(/\.safetensors$/i.test(file.path)&&dl.bytes.length>=8){
          const length=Number(dl.bytes.readBigUInt64LE(0));
          if(Number.isSafeInteger(length)&&length>1&&length<=16*1024**2&&8+length<=dl.bytes.length){
            const header=inspectSafeTensorsHeader(dl.bytes.subarray(0,8),dl.bytes.subarray(8,8+length),dl.bytes.length);
            if(header.header&&!header.findings.length)safeTensorHeaderInventories.set(file.path,tensorNameInventory(Object.keys(header.header).filter(key=>key!=='__metadata__'),true));
          }
        }
        const rec = await deps.executePipelineOnBuffer(
          principal.tenant_id,
          `${resolved.parsed.repo_id.replace("/", "_")}/${file.path}`,
          dl.bytes,
          policyName,
          `hf://${resolved.parsed.repo_id}@${resolved.resolved_sha}/${file.path}`,
          projectId,
          principal.username,
        );
        allScanRecords.push(rec);
        scannedFiles.push({
          path: file.path,
          priority: file.priority,
          scan_id: rec.scan_id,
          sha256: dl.sha256,
          size_bytes: dl.size_bytes,
          verdict: rec.consensus.merged_verdict,
          policy_verdict: rec.policy_result.verdict,
          findings_count: rec.findings.length,
          coverage_class: "FULL",
        });
      } catch (err) {
        if (err instanceof DiskGuardError) throw new HubOrchestratorError(err.code, err.message, 507);
        skippedFiles.push({
          path: file.path,
          reason: err instanceof Error ? scrubSecrets(err.message) : "weight pull failed",
        });
      }
      }finally{
        weightBytesRead+=fileByteBudget.used;
        recordFileTransfer(file.path,fileByteBudget.used+(extraPayloadBudget?extraPayloadBudget.used-payloadStart:0));
      }
    };

    req.onStage?.("reading_configuration_and_code");
    // Pull & scan custom Python code, configs, tokenizers, chat templates, README, MCP manifests
    const stagedConfigs:Array<{file:typeof nonWeightFiles[number];dl:{bytes:Buffer;sha256:string;size_bytes:number}}>=[];
    const pullConfig=async(file:typeof nonWeightFiles[number])=>{
      req.signal?.throwIfAborted();
      if (file.size !== null && file.size > metadataCap(file.path)) {
        skippedFiles.push({ path: file.path, reason: `exceeds_config_cap (${file.size} B > ${metadataCap(file.path)} B)` });
        return;
      }
      if(file.size===null){skippedFiles.push({path:file.path,reason:'Unknown configuration/code file size'});return;}
      if(file.size>repoByteBudget.limit-repoByteBudget.used){skippedFiles.push({path:file.path,reason:'Independent configuration/code transfer budget exhausted'});return;}
      const reservation=file.size;
      const configBudget={limit:reservation,used:0};
      repoByteBudget.used+=reservation;
      try {
        const dl = await readHfFileRange(resolved.parsed, resolved.resolved_sha, file.path, file.size, {
          token,
          expectedSha256:file.expected_sha256,
          timeoutMs: 60_000,
          maxBytes: metadataCap(file.path),
          byteBudget: configBudget,
          signal:req.signal,
        });
        const textContent = dl.bytes.toString("utf8");
        pulledTextArtifacts.push({ path: file.path, content: textContent });
        stagedConfigs.push({file,dl});
      } catch (err) {
        if (err instanceof DiskGuardError) throw new HubOrchestratorError(err.code, err.message, 507);
        skippedFiles.push({
          path: file.path,
          reason: err instanceof Error ? scrubSecrets(err.message) : "config/code pull failed",
        });
      }finally{
        repoByteBudget.used+=configBudget.used-reservation;
        recordFileTransfer(file.path,configBudget.used);
      }
    };
    const configFiles=nonWeightFiles.slice(0,nonWeightScanCap);
    await forEachBounded(configFiles,4,pullConfig);
    stagedConfigs.sort((a,b)=>a.file.path.localeCompare(b.file.path));
    pulledTextArtifacts.sort((a,b)=>a.path.localeCompare(b.path));

    req.onStage?.("scanning_configuration_and_code");
    // At most two real scanner executions overlap; downloads have independently reserved bytes.
    await forEachBounded(stagedConfigs,2,async({file,dl})=>{
      req.signal?.throwIfAborted();
        try {
        const rec = await deps.executePipelineOnBuffer(
          principal.tenant_id,
          `${resolved.parsed.repo_id.replace("/", "_")}/${file.path}`,
          dl.bytes,
          policyName,
          `hf://${resolved.parsed.repo_id}@${resolved.resolved_sha}/${file.path}`,
          projectId,
          principal.username,
        );
        allScanRecords.push(rec);
        scannedFiles.push({
          path: file.path,
          priority: file.priority,
          scan_id: rec.scan_id,
          sha256: dl.sha256,
          size_bytes: dl.size_bytes,
          verdict: rec.consensus.merged_verdict,
          policy_verdict: rec.policy_result.verdict,
          findings_count: rec.findings.length,
          coverage_class: "FULL",
        });
        } catch(err) {
          if(err instanceof DiskGuardError)throw new HubOrchestratorError(err.code,err.message,507);
          skippedFiles.push({path:file.path,reason:err instanceof Error?scrubSecrets(err.message):"config/code scan failed"});
        }
    });

    req.onStage?.("inspecting_weight_serialization");
    // Resolve ONNX references before other weights; keep deep transfers isolated from static budgets.
    const inspectedPaths=new Set<string>();
    const initialWeights=weightFiles.slice(0,weightScanCap);
    for(const file of initialWeights.filter(file=>/\.onnx$/i.test(file.path))){await inspectWeight(file);inspectedPaths.add(file.path);}
    const remainingWeights=weightFiles.slice(0,weightScanCap).filter(file=>!inspectedPaths.has(file.path));
    const deepWeights=remainingWeights.filter(file=>strategy.payloadPaths.has(file.path)||(!strategy.auto&&(req.inspect_payload||req.verify_payload))||externalTensorsByPath.has(file.path));
    const deepPaths=new Set(deepWeights.map(file=>file.path));
    const staticWeights=remainingWeights.filter(file=>!deepPaths.has(file.path));
    await forEachBounded(staticWeights,4,inspectWeight);
    for(const file of deepWeights)await inspectWeight(file);

    for(const weight of weightFiles.slice(weightScanCap)){
      if(!skippedFiles.some(file=>file.path===weight.path))skippedFiles.push({path:weight.path,reason:"weight_file_scan_cap"});
    }
    for(const link of externalLinks){
      if(link.status!=="PENDING")continue;
      const result=scannedFiles.find(file=>file.path===link.resolved_path);
      const payload=result?.payload_analysis as {status?:string;layout_status?:string}|undefined;
      link.status=payload?.status==="COMPLETE_STATIC_PAYLOAD_CHECKS"?"COMPLETE":payload?.layout_status==="DECLARED_REGIONS_VALIDATED"?"LAYOUT_VALIDATED":"NOT_INSPECTED";
      if(link.status==="LAYOUT_VALIDATED")Object.assign(link,{reason:"Declared datatype/shape/offset/length validated against pinned blob size; payload and content digest not read"});
      else if(link.status!=="COMPLETE")Object.assign(link,{reason:skippedFiles.find(file=>file.path===link.resolved_path)?.reason||"Referenced blob inspection incomplete"});
    }
    const shardIndexAudits=pulledTextArtifacts.filter(file=>/\.safetensors\.index\.json$/i.test(file.path)).map(file=>{
      const directory=path.posix.dirname(file.path),prefix=directory==="."?"":directory+"/";
      const present=weightFiles.filter(weight=>weight.path.startsWith(prefix)).map(weight=>weight.path.slice(prefix.length));
      const headers=new Map([...safeTensorHeaderInventories].filter(([name])=>name.startsWith(prefix)).map(([name,inventory])=>[name.slice(prefix.length),inventory]));
      return {path:file.path,...auditSafeTensorsShardIndex(file.content,present,headers)};
    });
    const scannedById=new Map(scannedFiles.map(file=>[file.scan_id,file]));
    const recordsById=new Map(allScanRecords.map(record=>[record.scan_id,record]));
    for(const file of scannedFiles){
      file.bytes_read=transferByPath.get(file.path);
      if(strategy.payloadPaths.has(file.path))file.payload_selection=strategy.auto?"Selected within the automatic supplemental budget":"Supplemental payload inspection requested";
      else if(/\.(safetensors|onnx|gguf)$/i.test(file.path)||externalTensorsByPath.has(file.path)){
        const streamed=(file.payload_analysis as {bytes_read?:number}|undefined)?.bytes_read??0;
        file.payload_selection=streamed>0?"Payload read during format-aware inspection":strategy.auto?"Full payload not selected within the automatic budget":"Supplemental payload inspection not requested";
      }
    }
    for(const file of skippedFiles)file.bytes_read=transferByPath.get(file.path)??0;
    const toolExecutionGaps=allScanRecords.flatMap(record=>(record.consensus.per_tool||[]).filter(tool=>["error","tool_unavailable"].includes(tool.outcome)).map(tool=>({path:scannedById.get(record.scan_id)?.path||record.artifact.file_name,tool:tool.tool,outcome:tool.outcome,diagnostic:scrubSecrets(tool.diagnostic||"No diagnostic returned")})));
    const pullAndScanMs = Math.round((performance.now() - tPull) * 10) / 10;
    const scanOnlyMs = Math.round((performance.now() - tScan) * 10) / 10;
    stages.push({
      stage: "pull",
      label: "Hub Resolution & Bounded Artifact Pull",
      status: skippedFiles.length === 0 ? "completed" : "partial",
      duration_ms: Math.max(0.1, Math.round((pullAndScanMs - scanOnlyMs) * 10) / 10),
      detail: `Resolved ${resolved.parsed.repo_id}@${resolved.resolved_sha.slice(0, 12)} · ${scannedFiles.length} file(s) pulled, ${skippedFiles.length} skipped.`,
    });
    const completedPayload=(file:HubScannedFileSummary)=>{const payload=file.payload_analysis as {status?:string;bytes_read?:number}|undefined;return !!payload&&['COMPLETE_STATIC_PAYLOAD_CHECKS','HASHED_OPAQUE_PAYLOAD','DIGEST_ONLY'].includes(payload.status||'')&&payload.bytes_read===file.size_bytes;};
    const excludedWeightPaths = new Set(resolved.selection_plan.skipped.filter(isHfWeightFile).map(file => file.path));
    const skippedWeightFiles = skippedFiles.filter(file => selectedWeightPaths.has(file.path) || excludedWeightPaths.has(file.path));
    stages.push({
      stage: "model_scan",
      label: "Multi-Format Static Scan & Policy Gate",
      status: allScanRecords.length === 0 ? "failed" : externalLinks.some(link=>!["COMPLETE","LAYOUT_VALIDATED"].includes(link.status))||toolExecutionGaps.length||scannedFiles.some(file=>strategy.payloadPaths.has(file.path)&&file.coverage_class!=="FULL"&&!completedPayload(file))||skippedWeightFiles.length||skippedFiles.some(file=>selectedNonWeightPaths.has(file.path))||shardIndexAudits.some(audit=>!audit.valid)?"partial":"completed",
      duration_ms: scanOnlyMs,
      detail: `Scanned ${scannedFiles.length} artifact(s) across weights, custom Python, configs, and chat templates.`,
    });
    const skippedNonWeightFiles = skippedFiles.filter((file) => selectedNonWeightPaths.has(file.path));
    const scannedWeightFiles = scannedFiles.filter((file) => selectedWeightPaths.has(file.path));
    const scannedNonWeightFiles = scannedFiles.filter((file) => selectedNonWeightPaths.has(file.path));
    hfCoverage = {
      repo_id: resolved.parsed.repo_id,
      resolved_revision: resolved.resolved_sha,
      scope: "weights_custom_code_and_configs",
      repository_file_count: resolved.selection_plan.observed_file_count,
      repository_listing_complete: !resolved.selection_plan.truncated_listing,
      file_inventory: [
        ...resolved.selection_plan.selected.map((file) => ({ path: file.path, disposition: "selected" as const, priority: file.priority, size_bytes: file.size, reason: file.reason })),
        ...resolved.selection_plan.skipped.map((file) => ({ path: file.path, disposition: "skipped" as const, priority: file.priority, size_bytes: file.size, reason: file.reason })),
        ...resolved.selection_plan.rejected.map((file) => ({ path: file.path, disposition: "rejected" as const, priority: "rejected_malicious", size_bytes: file.size, reason: file.reason })),
      ].sort((a, b) => a.path.localeCompare(b.path)),
      bytes_range_read: repoByteBudget.used+weightBytesRead+payloadByteBudget.used,
      expected_weight_files: weightFiles.length + excludedWeightPaths.size,
      scanned_weight_files: scannedWeightFiles,
      skipped_weight_files: skippedWeightFiles,
      expected_non_weight_files: nonWeightFiles.length,
      scanned_non_weight_files: scannedNonWeightFiles,
      skipped_non_weight_files: skippedNonWeightFiles,
      skipped_files: skippedFiles,
      truncated: weightFiles.length > weightScanCap || nonWeightFiles.length > nonWeightScanCap || resolved.selection_plan.truncated_listing,
      weight_coverage_complete: skippedWeightFiles.length === 0 && weightFiles.length <= weightScanCap,
      weight_content_coverage_complete:skippedWeightFiles.length===0&&weightFiles.length<=weightScanCap&&scannedWeightFiles.every(file=>file.coverage_class==="FULL"||((file.payload_analysis as {status?:string;bytes_read?:number})?.status==="COMPLETE_STATIC_PAYLOAD_CHECKS"&&(file.payload_analysis as {bytes_read?:number}).bytes_read===file.size_bytes)),
      payload_analysis_summary:{requested:strategy.payloadPaths.size>0||req.inspect_payload===true||req.verify_payload===true,automatic:strategy.auto,strategy:strategy.mode,reason:strategy.reason,planned_files:strategy.payloadPaths.size,payload_budget_bytes:strategy.budget,complete_files:scannedWeightFiles.filter(completedPayload).length,eligible_files:weightFiles.filter(file=>(/\.(safetensors|onnx|gguf)$/i.test(file.path)||externalTensorsByPath.has(file.path))).length,total_weight_files:weightFiles.length+excludedWeightPaths.size,bytes_streamed:scannedWeightFiles.reduce((sum,file)=>sum+Number((file.payload_analysis as {bytes_read?:number})?.bytes_read||0),0),numerically_checked_bytes:scannedWeightFiles.reduce((sum,file)=>sum+Number((file.payload_analysis as {numerically_checked_bytes?:number})?.numerically_checked_bytes||0),0),opaque_dtype_bytes:scannedWeightFiles.reduce((sum,file)=>sum+Number((file.payload_analysis as {opaque_dtype_bytes?:number})?.opaque_dtype_bytes||0),0),behavioral_testing:"NOT_PERFORMED"},
      config_and_code_coverage_complete: skippedNonWeightFiles.length === 0 && nonWeightFiles.length <= nonWeightScanCap,
      selected_non_weight_files_not_scanned: skippedNonWeightFiles.map((file) => file.path),
      rejected_file_count: resolved.selection_plan.rejected.length,
      metadata_warnings: resolved.selection_plan.metadata_warnings,
      shard_index_audits: shardIndexAudits,
      tool_execution_gaps:toolExecutionGaps,
      onnx_external_data:externalLinks,
    };
    hfCoverage.security_scope=summarizeStaticScope({listing_complete:hfCoverage.repository_listing_complete,inventory:hfCoverage.file_inventory,scanned:scannedFiles.map(file=>({...file,analysis_outcomes:(recordsById.get(file.scan_id)?.consensus.per_tool||[]).map(tool=>tool.outcome)})),skipped:skippedFiles,tool_gaps:toolExecutionGaps,metadata_warnings:hfCoverage.metadata_warnings});
    for(const audit of shardIndexAudits)if(audit.tensor_mapping?.unverified_shards.length){hfCoverage.security_scope.status='INCOMPLETE';hfCoverage.security_scope.format_scope_gaps.push({path:audit.path,reason:`Tensor mapping unverified for ${audit.tensor_mapping.unverified_shards.length} referenced shards`});}
    const scanStage=stages.find(stage=>stage.stage==="model_scan");
    if(scanStage&&hfCoverage.security_scope.status==="INCOMPLETE"){
      if(scanStage.status==="completed")scanStage.status="partial";
      scanStage.detail+=` ${hfCoverage.security_scope.format_scope_gaps.length} format/engine coverage gap(s) require review.`;
    }
  } else if (parsed.provider === "ollama" && parsed.ollama) {
    // Pull OCI manifest from Ollama Registry without downloading multi-GB weights
    const dl = await fetchBoundedHubBytes(
      parsed.ollama.manifest_url,
      allowedHubHosts,
      extraHubHosts,
      maxConfigBytes,
      12_000,
      { Accept: "application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json" },
    );
    resolvedRevision = `sha256:${dl.sha256}`;
    repoByteBudget.used += dl.bytes.length;
    const manifestText = dl.bytes.toString("utf8");
    pulledTextArtifacts.push({ path: "ollama-manifest.json", content: manifestText });

    const tScan = performance.now();
    const manifestRec = await deps.executePipelineOnBuffer(
      principal.tenant_id,
      `${parsed.ollama.namespace}_${parsed.ollama.model}_${parsed.ollama.tag}.manifest.json`,
      dl.bytes,
      policyName,
      `ollama://${parsed.ollama.namespace}/${parsed.ollama.model}:${parsed.ollama.tag}`,
      projectId,
      principal.username,
    );
    allScanRecords.push(manifestRec);
    scannedFiles.push({
      path: "ollama-manifest.json",
      priority: "config_manifest",
      scan_id: manifestRec.scan_id,
      sha256: dl.sha256,
      size_bytes: dl.bytes.length,
      verdict: manifestRec.consensus.merged_verdict,
      policy_verdict: manifestRec.policy_result.verdict,
      findings_count: manifestRec.findings.length,
      coverage_class: "FULL",
    });

    // Inspect model blobs structurally, then pull bounded template/system/license layers.
    try {
      const manifestObj = JSON.parse(manifestText) as {
        layers?: Array<{ mediaType?: string; digest?: string; size?: number }>;
        config?: { mediaType?: string; digest?: string; size?: number };
      };
      const layers = [...(manifestObj.config ? [manifestObj.config] : []), ...(manifestObj.layers || [])];
      const modelLayers=layers.slice(0,64).filter(layer=>layer.mediaType?.toLowerCase()==='application/vnd.ollama.image.model'&&/^sha256:[a-f0-9]{64}$/i.test(layer.digest||'')&&Number.isSafeInteger(layer.size)&&layer.size!>0);
      const strategy=selectRemotePayloadStrategy(modelLayers.map(layer=>({path:`${layer.digest!.slice(7)}.gguf`,size:layer.size!})),req);
      const layerPayloadBudget={used:0,limit:strategy.budget};
      let layerPayloadDeadline:AbortSignal|undefined;
      for (const omitted of layers.slice(64)) skippedFiles.push({ path: omitted.digest || "unnamed-layer", reason: "oci_layer_cap_64" });
      for (const layer of layers.slice(0, 64)) {
        const media = (layer.mediaType || "").toLowerCase();
        if (!layer.digest || !/^sha256:[a-f0-9]{64}$/i.test(layer.digest) || !Number.isSafeInteger(layer.size) || layer.size! < 0) {
          skippedFiles.push({ path: layer.digest || "invalid-layer", reason: "invalid_oci_layer_descriptor" }); continue;
        }
        if (media === "application/vnd.ollama.image.model") {
          const blobUrl = `https://registry.ollama.ai/v2/${encodeURIComponent(parsed.ollama.namespace)}/${encodeURIComponent(parsed.ollama.model)}/blobs/${encodeURIComponent(layer.digest)}`;
          const layerName = `${layer.digest.slice(7)}.gguf`;
          try {
            const inspectPayload=strategy.payloadPaths.has(layerName);
            if(inspectPayload&&strategy.auto&&!layerPayloadDeadline)layerPayloadDeadline=AbortSignal.timeout(30*60_000);
            const tiered = await scanRemoteArtifactTiered({ url: blobUrl, fileName: layerName, totalBytes: layer.size!, expectedSha256: layer.digest.slice(7), options: { allowedHosts: allowedHubHosts, timeoutMs: 15000, byteBudget:{used:0,limit:HUB_STATIC_WEIGHT_BYTES},payloadByteBudget:layerPayloadBudget,verifyFullPayload:inspectPayload,signal:req.signal,payloadSignal:layerPayloadDeadline,onPayloadProgress:bytes=>req.onProgress?.({file:layerName,bytes_received:bytes,total_bytes:layer.size!}) } });
            const identitySha256 = sha256Hex(`ollama-layer:${layer.digest}:${layer.size}`);
            const record = await deps.executePipelineOnBuffer(principal.tenant_id, layerName, null, policyName, `ollama-layer://${parsed.ollama.namespace}/${parsed.ollama.model}/${layer.digest}`, projectId, principal.username, { ...tiered, identitySha256, contentSha256: tiered.integrity.computed });
            allScanRecords.push(record);
            scannedFiles.push({ path: layerName, priority: "critical_weight", scan_id: record.scan_id, sha256: record.artifact.sha256, sha256_kind: record.artifact.sha256_kind || "repository_identity", size_bytes: layer.size!, verdict: record.consensus.merged_verdict, policy_verdict: record.policy_result.verdict, findings_count: record.findings.length, coverage_class: tiered.coverage_class,bytes_inspected:tiered.bytes_inspected,payload_analysis:tiered.metadata?.full_payload_analysis,integrity_status:tiered.integrity.status });
          } catch (error) { skippedFiles.push({ path: layer.digest, reason: `ollama_weight_scan_failed: ${error instanceof Error ? scrubSecrets(error.message) : "unknown error"}` }); }
          continue;
        }

        if (
          layer.digest &&
          (layer.size ?? 0) <= maxConfigBytes &&
          (media.includes("template") || media.includes("system") || media.includes("params") || media.includes("license") || media === "application/vnd.docker.container.image.v1+json")
        ) {
          const blobUrl = `https://registry.ollama.ai/v2/${encodeURIComponent(parsed.ollama.namespace)}/${encodeURIComponent(parsed.ollama.model)}/blobs/${encodeURIComponent(layer.digest)}`;
          try {
            if (repoByteBudget.used + layer.size! > repoByteBudget.limit) throw new Error("Repository transfer budget would be exceeded.");
            const blob = await fetchBoundedHubBytes(blobUrl, allowedHubHosts, extraHubHosts, maxConfigBytes, 8_000);
            repoByteBudget.used += blob.bytes.length;
            if (blob.bytes.length !== layer.size || blob.sha256 !== layer.digest.slice(7).toLowerCase()) throw new Error("OCI layer size/digest does not match the pinned manifest descriptor.");
            const layerName = media === "application/vnd.docker.container.image.v1+json" ? "config.json" : media.includes("template")
              ? "chat_template.jinja"
              : media.includes("params")
                ? "generation_config.json"
                : media.includes("license")
                  ? "README.md"
                  : "system_prompt.txt";
            pulledTextArtifacts.push({ path: layerName, content: blob.bytes.toString("utf8") });
            const lRec = await deps.executePipelineOnBuffer(
              principal.tenant_id,
              `${parsed.ollama.model}/${layerName}`,
              blob.bytes,
              policyName,
              `ollama-layer://${parsed.ollama.namespace}/${parsed.ollama.model}/${layerName}`,
              projectId,
              principal.username,
            );
            allScanRecords.push(lRec);
            scannedFiles.push({
              path: layerName,
              priority: "config_manifest",
              scan_id: lRec.scan_id,
              sha256: blob.sha256,
              size_bytes: blob.bytes.length,
              verdict: lRec.consensus.merged_verdict,
              policy_verdict: lRec.policy_result.verdict,
              findings_count: lRec.findings.length,
              coverage_class: "FULL",
            });
          } catch (err) {
            skippedFiles.push({ path: layer.digest, reason: err instanceof Error ? scrubSecrets(err.message) : "layer pull failed" });
          }
        } else {
          skippedFiles.push({ path: layer.digest, reason: media.includes("template") || media.includes("system") || media.includes("params") || media.includes("license") ? "exceeds_config_cap" : "unsupported_oci_layer_type" });
        }
      }
    } catch {
      // Manifest JSON parse error already handled
    }

    const totalMs = Math.round((performance.now() - tPull) * 10) / 10;
    const scanMs = Math.round((performance.now() - tScan) * 10) / 10;
    stages.push({
      stage: "pull",
      label: "Ollama Registry Manifest, Model & Template Inspection",
      status: skippedFiles.length ? "partial" : "completed",
      duration_ms: Math.max(0.1, Math.round((totalMs - scanMs) * 10) / 10),
      detail: `Inspected GGUF model layers, OCI manifest and bounded prompt/config layers for ${parsed.display_name}.`,
    });
    stages.push({
      stage: "model_scan",
      label: "Multi-Format Static Scan & Policy Gate",
      status: "completed",
      duration_ms: scanMs,
      detail: `Inspected ${scannedFiles.length} Ollama model/manifest/template artifact(s).`,
    });
  } else if (parsed.provider === "modelscope" && parsed.modelscope) {
    // Query ModelScope public repo file tree API
    const { org, repo, revision } = parsed.modelscope;
    const listUrl = `https://modelscope.cn/api/v1/models/${encodeURIComponent(org)}/${encodeURIComponent(repo)}/repo/files?Revision=${encodeURIComponent(revision)}`;
    const listDl = await fetchBoundedHubBytes(listUrl, allowedHubHosts, extraHubHosts, maxConfigBytes, 12_000);
    const listJson = JSON.parse(listDl.bytes.toString("utf8")) as {
      Data?: { Files?: Array<{ Name?: string; Path?: string; Size?: number; Type?: string;Revision?:string;Sha256?:string }> };
    };
    const files = (listJson.Data?.Files || []).filter((f) => f.Type !== "tree" && typeof f.Path === "string");
    const fileMetadata=new Map(files.map(file=>[file.Path!,file]));
    const selection=selectSecurityRelevantFiles(files.map(file=>({path:file.Path!,type:'file',size:Number.isSafeInteger(file.Size)&&file.Size!>=0?file.Size:undefined})));
    const weights=selection.selected.filter(file=>file.priority==='critical_weight').slice(0,HUB_WEIGHT_FILE_CAP);
    const configs=selection.selected.filter(file=>file.priority!=='critical_weight').slice(0,HUB_METADATA_FILE_CAP);
    const strategy=selectRemotePayloadStrategy(weights,req),payloadBudget={used:0,limit:strategy.budget};
    const targetFiles=[...configs,...weights];
    const admitted=new Set(targetFiles.map(file=>file.path));
    resolvedRevision = revision;
    const tScan = performance.now();
    for(const file of [...selection.selected.filter(file=>!admitted.has(file.path)),...selection.skipped,...selection.rejected])skippedFiles.push({path:file.path,reason:admitted.has(file.path)?file.reason:selection.selected.includes(file)?'assessment_file_cap':file.reason});
    let payloadDeadline:AbortSignal|undefined;
    for (const file of targetFiles) {
      req.signal?.throwIfAborted();
      const filePath=file.path,f=fileMetadata.get(filePath)!;
      const fileRevision=/^[a-f0-9]{40}$/i.test(f.Revision||'')?f.Revision!:revision;
      const expectedSha256=/^[a-f0-9]{64}$/i.test(f.Sha256||'')?f.Sha256:undefined;
      const fileUrl = `https://modelscope.cn/api/v1/models/${encodeURIComponent(org)}/${encodeURIComponent(repo)}/repo?Revision=${encodeURIComponent(fileRevision)}&FilePath=${encodeURIComponent(filePath)}`;
      try {
        const weight=file.priority==='critical_weight',inspectPayload=strategy.payloadPaths.has(filePath);
        if(weight&&file.size!==null&&(file.size>maxArtifactBytes||inspectPayload||/\.onnx$/i.test(filePath))){
          if(inspectPayload&&strategy.auto&&!payloadDeadline)payloadDeadline=AbortSignal.timeout(30*60_000);
          const tiered=await scanRemoteArtifactTiered({url:fileUrl,fileName:filePath,totalBytes:file.size,expectedSha256,options:{allowedHosts:allowedHubHosts,headers:{'User-Agent':`Klyro/${WARDEN_VERSION}`},timeoutMs:15000,byteBudget:{used:0,limit:HUB_STATIC_WEIGHT_BYTES},payloadByteBudget:payloadBudget,inspectFullPayload:inspectPayload&&(strategy.auto||req.inspect_payload===true),verifyFullPayload:inspectPayload,signal:req.signal,payloadSignal:payloadDeadline,onPayloadProgress:bytes=>req.onProgress?.({file:filePath,bytes_received:bytes,total_bytes:file.size!})}});
          const identitySha256=sha256Hex(`modelscope-repository-file:${org}/${repo}@${fileRevision}/${filePath}:${file.size}`);
          const rec=await deps.executePipelineOnBuffer(principal.tenant_id,`${org}_${repo}/${filePath}`,null,policyName,`modelscope-range://${org}/${repo}@${fileRevision}/${filePath}`,projectId,principal.username,{...tiered,identitySha256,contentSha256:tiered.integrity.computed});
          allScanRecords.push(rec);scannedFiles.push({path:filePath,priority:file.priority,scan_id:rec.scan_id,sha256:rec.artifact.sha256,sha256_kind:rec.artifact.sha256_kind||'repository_identity',size_bytes:file.size,verdict:rec.consensus.merged_verdict,policy_verdict:rec.policy_result.verdict,findings_count:rec.findings.length,coverage_class:tiered.coverage_class,bytes_inspected:tiered.bytes_inspected,payload_analysis:tiered.metadata?.full_payload_analysis,integrity_status:tiered.integrity.status});
          continue;
        }
        const limit=weight?maxArtifactBytes:Math.min(metadataCap(filePath),Math.max(0,repoByteBudget.limit-repoByteBudget.used));
        if(file.size!==null&&file.size>limit)throw Error(`Artifact size ${file.size} exceeds the ${limit}-byte parser limit`);
        const dl = await fetchBoundedHubBytes(fileUrl, allowedHubHosts, extraHubHosts, limit, 15_000);
        if(!weight)repoByteBudget.used+=dl.bytes.length;
        if(file.size!==null&&dl.bytes.length!==file.size)throw Error('ModelScope file length differs from listed metadata');
        if(expectedSha256&&dl.sha256!==expectedSha256.toLowerCase())throw Error('ModelScope file SHA-256 differs from listed metadata');
        if (!weight) {
          pulledTextArtifacts.push({ path: filePath, content: dl.bytes.toString("utf8") });
        }
        const rec = await deps.executePipelineOnBuffer(
          principal.tenant_id,
          `${org}_${repo}/${filePath}`,
          dl.bytes,
          policyName,
          `modelscope://${org}/${repo}@${fileRevision}/${filePath}`,
          projectId,
          principal.username,
        );
        allScanRecords.push(rec);
        scannedFiles.push({
          path: filePath,
          priority: file.priority,
          scan_id: rec.scan_id,
          sha256: dl.sha256,
          size_bytes: dl.bytes.length,
          verdict: rec.consensus.merged_verdict,
          policy_verdict: rec.policy_result.verdict,
          findings_count: rec.findings.length,
          coverage_class: "FULL",
        });
      } catch (err) {
        skippedFiles.push({ path: filePath, reason: err instanceof Error ? scrubSecrets(err.message) : "download failed" });
      }
    }
    const totalMs = Math.round((performance.now() - tPull) * 10) / 10;
    const scanMs = Math.round((performance.now() - tScan) * 10) / 10;
    stages.push({
      stage: "pull",
      label: "ModelScope Resolution & Artifact Pull",
      status: skippedFiles.length === 0 ? "completed" : "partial",
      duration_ms: Math.max(0.1, Math.round((totalMs - scanMs) * 10) / 10),
      detail: `Resolved ${org}/${repo}@${revision} · ${scannedFiles.length} file(s) pulled.`,
    });
    stages.push({
      stage: "model_scan",
      label: "Multi-Format Static Scan & Policy Gate",
      status: allScanRecords.length === 0 ? "failed" : skippedFiles.some(file=>admitted.has(file.path))?"partial":"completed",
      duration_ms: scanMs,
      detail: `Scanned ${scannedFiles.length} ModelScope file(s).`,
    });
  } else if (parsed.direct_url) {
    // Direct open-source hub artifact URL (GitHub Release/Raw or allowlisted custom hub)
    const fileName = parsed.direct_filename || "hub-artifact.bin";
    const dl = await fetchBoundedHubBytes(parsed.direct_url, allowedHubHosts, extraHubHosts, maxArtifactBytes, 15_000);
    resolvedRevision = `sha256:${dl.sha256}`;
    repoByteBudget.used += dl.bytes.length;
    if (/\.(json|jinja|jinja2|txt|md|py|ya?ml)$/i.test(fileName) || dl.contentType.includes("json") || dl.contentType.includes("text")) {
      pulledTextArtifacts.push({ path: fileName, content: dl.bytes.toString("utf8") });
    }
    const tScan = performance.now();
    const rec = await deps.executePipelineOnBuffer(
      principal.tenant_id,
      fileName,
      dl.bytes,
      policyName,
      `${parsed.provider}://${parsed.direct_url}`,
      projectId,
      principal.username,
    );
    allScanRecords.push(rec);
    scannedFiles.push({
      path: fileName,
      priority: /\.(safetensors|bin|pt|pth|pkl|onnx|gguf)$/i.test(fileName) ? "critical_weight" : "config_manifest",
      scan_id: rec.scan_id,
      sha256: dl.sha256,
      size_bytes: dl.bytes.length,
      verdict: rec.consensus.merged_verdict,
      policy_verdict: rec.policy_result.verdict,
      findings_count: rec.findings.length,
      coverage_class: "FULL",
    });

    // If this is a JSON manifest referencing sibling files on the same allowlisted hub origin (e.g., virtual/custom hub repo manifest), inspect them too!
    if (fileName.endsWith("hub-manifest.json") || fileName.endsWith("repo-manifest.json")) {
      try {
        const manifest = JSON.parse(dl.bytes.toString("utf8")) as { files?: Array<{ path: string; url: string }> };
        for (const omitted of (manifest.files || []).slice(16)) skippedFiles.push({ path: omitted.path || "unnamed-entry", reason: "assessment_file_cap_16" });
        for (const entry of (manifest.files || []).slice(0, 16)) {
          if (!entry.path || !entry.url) continue;
          try {
            const subDl = await fetchBoundedHubBytes(entry.url, allowedHubHosts, extraHubHosts, maxArtifactBytes, 10_000);
            if (/\.(json|jinja|jinja2|txt|md|py|ya?ml)$/i.test(entry.path)) {
              pulledTextArtifacts.push({ path: entry.path, content: subDl.bytes.toString("utf8") });
            }
            const subRec = await deps.executePipelineOnBuffer(
              principal.tenant_id,
              entry.path,
              subDl.bytes,
              policyName,
              `${parsed.provider}://${entry.url}`,
              projectId,
              principal.username,
            );
            allScanRecords.push(subRec);
            scannedFiles.push({
              path: entry.path,
              priority: /\.(safetensors|bin|pt|pth|pkl|onnx|gguf)$/i.test(entry.path) ? "critical_weight" : "config_manifest",
              scan_id: subRec.scan_id,
              sha256: subDl.sha256,
              size_bytes: subDl.bytes.length,
              verdict: subRec.consensus.merged_verdict,
              policy_verdict: subRec.policy_result.verdict,
              findings_count: subRec.findings.length,
              coverage_class: "FULL",
            });
          } catch (err) {
            skippedFiles.push({ path: entry.path, reason: err instanceof Error ? scrubSecrets(err.message) : "sibling fetch failed" });
          }
        }
      } catch {
        // Not a repo manifest
      }
    }

    const totalMs = Math.round((performance.now() - tPull) * 10) / 10;
    const scanMs = Math.round((performance.now() - tScan) * 10) / 10;
    stages.push({
      stage: "pull",
      label: "Hub Artifact Pull",
      status: skippedFiles.length === 0 ? "completed" : "partial",
      duration_ms: Math.max(0.1, Math.round((totalMs - scanMs) * 10) / 10),
      detail: `Pulled ${scannedFiles.length} artifact(s) from ${parsed.provider} (${parsed.display_name}).`,
    });
    stages.push({
      stage: "model_scan",
      label: "Multi-Format Static Scan & Policy Gate",
      status: "completed",
      duration_ms: scanMs,
      detail: `Completed static inspection, policy evaluation, and relational evidence persistence for ${scannedFiles.length} file(s).`,
    });
  }

  if (allScanRecords.length === 0) {
    throw new HubOrchestratorError(
      "no_artifacts_scanned",
      "No security-relevant artifacts could be pulled and scanned from the supplied hub link.",
      422,
    );
  }
  const scannersById=new Map(allScanRecords.map(record=>[record.scan_id,record.consensus.per_tool]));
  for(const file of scannedFiles){
    file.scanner_results=scannersById.get(file.scan_id)?.map(({tool,outcome,execution})=>({tool,outcome,execution}));
  }

  // Pick primary scan (prefer worst verdict / highest findings, fallback to first)
  const primaryScan = [...allScanRecords].sort((a, b) => {
    const vDiff = (VERDICT_RANK[b.consensus.merged_verdict] || 0) - (VERDICT_RANK[a.consensus.merged_verdict] || 0);
    if (vDiff !== 0) return vDiff;
    return b.findings.length - a.findings.length || a.artifact.file_name.localeCompare(b.artifact.file_name);
  })[0];
  if (hfCoverage) {
    primaryScan.hf_repository_scan = hfCoverage;
    deps.evidence.recordRepositoryInventory(principal.tenant_id,primaryScan.scan_id,hfCoverage);
  }

  let overallVerdict = "CLEAN";
  let overallPolicyVerdict = "PASS";
  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let totalFindings = 0;
  for (const rec of allScanRecords) {
    overallVerdict = worseVerdict(overallVerdict, rec.consensus.merged_verdict);
    overallPolicyVerdict = worseVerdict(overallPolicyVerdict, rec.policy_result.verdict);
    totalFindings += rec.findings.length;
    for (const f of rec.findings) {
      sevCounts[f.severity]++;
    }
  }
  for(const audit of hfCoverage?.shard_index_audits||[])for(const finding of audit.findings){
    totalFindings++;sevCounts[finding.severity]++;
    if(finding.severity==="high"||finding.severity==="critical")overallVerdict=worseVerdict(overallVerdict,"SUSPICIOUS");
    else if(finding.severity!=="info")overallVerdict=worseVerdict(overallVerdict,"REVIEW");
  }

  req.onStage?.("generating_signed_aisbom");
  // Stage 3: Static Surface Analysis + Enriched CycloneDX 1.6 AISBOM
  const tSbom = performance.now();
  const staticSurface = analyzeStaticRedTeamSurface(pulledTextArtifacts);
  const manifestWarnings:string[]=[];
  const extractedDeps = extractDependenciesFromRepoFiles(pulledTextArtifacts, staticSurface.model_metadata,manifestWarnings);
  const pulledPaths=new Set(pulledTextArtifacts.map(artifact=>artifact.path));
  for(const file of hfCoverage?.file_inventory||[])if(isDependencyManifest(file.path)&&!pulledPaths.has(file.path))manifestWarnings.push(`${file.path}: dependency manifest content was not retrieved.`);
  const toolTasks=beginRepositorySbomToolEvidence(deps.rootDir,pulledTextArtifacts,extractedDeps,hfCoverage&&parsed.hf?.repo_type==="model"?{repo_id:hfCoverage.repo_id,revision:resolvedRevision,pipeline_tag:staticSurface.model_metadata.pipeline_tag,files:hfCoverage.file_inventory,inventory_complete:hfCoverage.repository_listing_complete}:null);
  const cdxgenEvidence=await toolTasks.cdxgen;
  // Registry-backed Python lock tuples are admitted only when both the lock
  // declaration and cdxgen's parsed output agree on name and exact version.
  const lockResults=cdxgenEvidence.details?.manifests as Array<{source:string;status:string;missing_exact:number;unresolved_sources:number;verified_dependencies:Array<{name:string;version:string}>}>|undefined;
  for(const lock of lockResults||[]){
    if(!["uv.lock","poetry.lock"].includes(path.posix.basename(lock.source).toLowerCase())||lock.status!=="completed")continue;
    const warning=manifestWarnings.findIndex(message=>message.startsWith(`${lock.source}: this manifest format has no repository dependency extractor`));
    if(warning>=0)manifestWarnings.splice(warning,1);
    if(lock.missing_exact||lock.unresolved_sources)manifestWarnings.push(`${lock.source}: ${lock.missing_exact} registry declarations were not corroborated and ${lock.unresolved_sources} non-registry or unresolved sources were excluded from versioned advisory lookup.`);
    for(const dependency of lock.verified_dependencies){
      const previous=extractedDeps.find(row=>row.ecosystem==="PyPI"&&row.name===dependency.name&&row.version===dependency.version&&row.version_kind!=="constraint");
      const source=`${lock.source}#cdxgen`;
      if(previous){previous.version_kind="exact";if(!previous.sources.includes(source))previous.sources.push(source);}
      else extractedDeps.push({...dependency,ecosystem:"PyPI",version_kind:"exact",sources:[source]});
    }
  }

  let osvStatus = "not_queried";
  let osvVulns: CycloneDxAiSbom["vulnerabilities"] = [];
  let advisoryResult:OsvBatchResult|null=null;
  if (extractedDeps.length > 0) {
    try {
      const osv = await queryOsvBatch(extractedDeps.filter(dep => dep.version_kind !== "constraint"), {
        store: new SqliteOsvCacheStore(deps.db),
        timeoutMs: 3500,
      });
      advisoryResult=osv;
      osvStatus = osv.freshness;
      for (const pkgEval of osv.results) {
        for (const adv of pkgEval.advisories) {
          osvVulns.push({
            id: adv.id,
            source: "OSV.dev",
            severity: adv.severity,
            component_name: `${pkgEval.name}@${pkgEval.version}`,
            ecosystem:pkgEval.ecosystem,
            summary: extractedDeps.some(dep=>dep.ecosystem===pkgEval.ecosystem&&dep.name===pkgEval.name&&dep.version===pkgEval.version&&dep.version_kind==="declared_metadata")?`Potential advisory match for model-declared build metadata; deployed runtime presence is unverified. ${adv.summary}`:adv.summary,
          });
        }
      }
    } catch {
      osvStatus = "offline_snapshot";
    }
  }

  const licenseList = staticSurface.model_metadata.license ? [{ id: staticSurface.model_metadata.license }] : [];
  const toolEvidence=[cdxgenEvidence,await toolTasks.owasp];

  const primaryFile=scannedFiles.find(file=>file.scan_id===primaryScan.scan_id);
  const mergedComponents: CycloneDxAiSbom["components"] = [
    ...primaryScan.sbom.components.map((c,index) => ({
      ...c,
      type: scannedFiles.find(file => file.scan_id === primaryScan.scan_id)?.priority === "critical_weight" ? "machine-learning-model" : "file",
      ...(index===0&&primaryFile?{name:primaryFile.path,version:resolvedRevision,purl:`pkg:generic/${encodeURIComponent(primaryFile.path)}@${encodeURIComponent(resolvedRevision)}`}:{}),
      licenses: c.licenses.some(license=>license.id!=="NOASSERTION") ? c.licenses : licenseList,
      properties: [
        ...c.properties,
        ...(index===0&&primaryFile?[{name:"hub:scan_id",value:primaryFile.scan_id},{name:"hub:priority",value:primaryFile.priority},{name:"hub:coverage_class",value:primaryFile.coverage_class}]:[]),
        ...(primaryFile?.payload_analysis?[{name:"hub:full_payload_analysis",value:JSON.stringify(primaryFile.payload_analysis)}]:[]),
        ...(primaryFile?.integrity_status?[{name:"hub:integrity_status",value:primaryFile.integrity_status}]:[]),
        { name: "hub:provider", value: parsed.provider },
        { name: "hub:source_url", value: parsed.canonical_url },
        { name: "hub:revision", value: resolvedRevision },
        ...(hfCoverage?[
          {name:"hub:repository_listing_complete",value:String(hfCoverage.repository_listing_complete)},
          {name:"hub:weight_structural_coverage_complete",value:String(hfCoverage.weight_coverage_complete)},
          {name:"hub:weight_content_coverage_complete",value:String(hfCoverage.weight_content_coverage_complete)},
        ]:[]),
        ...(staticSurface.model_metadata.base_model ? [{ name: "aibom:base_model", value: staticSurface.model_metadata.base_model }] : []),
        ...(staticSurface.model_metadata.architectures.length > 0
          ? [{ name: "aibom:architectures", value: staticSurface.model_metadata.architectures.join(",") }]
          : []),
      ],
    })),
    ...scannedFiles
      .filter((sf) => sf.scan_id !== primaryScan.scan_id)
      .map((sf) => ({
        type: sf.priority === "critical_weight" ? "machine-learning-model" : "file",
        name: sf.path,
        version: resolvedRevision,
        purl: `pkg:generic/${encodeURIComponent(sf.path)}@${encodeURIComponent(resolvedRevision)}`,
        hashes: sf.sha256_kind === "repository_identity" ? [] : [{ alg: "SHA-256", content: sf.sha256 }],
        licenses: licenseList,
        properties: [
          { name: "hub:priority", value: sf.priority },
          { name: "hub:scan_id", value: sf.scan_id },
          { name: "hub:coverage_class", value: sf.coverage_class },
          ...(sf.payload_analysis?[{name:"hub:full_payload_analysis",value:JSON.stringify(sf.payload_analysis)}]:[]),
          ...(sf.integrity_status?[{name:"hub:integrity_status",value:sf.integrity_status}]:[]),
          { name: "warden:artifact:sha256_kind", value: sf.sha256_kind || "file_content" },
          ...(sf.sha256_kind === "repository_identity" ? [{ name: "hub:repository_identity_sha256", value: sf.sha256 }] : []),
        ],
      })),
    ...unscannedRepositoryComponents(hfCoverage,new Set(scannedFiles.map(file=>file.path)),resolvedRevision),
    ...extractedDeps.map((dep) => ({
      type: "library",
      name: dep.name,
      version: dep.version,
      purl: `pkg:${dep.ecosystem === "PyPI" ? "pypi" : "npm"}/${encodeURIComponent(dep.name)}${dep.version_kind === "constraint" ? "" : `@${encodeURIComponent(dep.version)}`}`,
      hashes: [],
      licenses: [],
      properties: [{ name: "aibom:ecosystem", value: dep.ecosystem }, { name: "aibom:version_kind", value: dep.version_kind },{name:"aibom:runtime_presence",value:"not_verified"},{name:"aibom:dependency_resolution",value:dep.version_kind==="constraint"?"unresolved_constraint":dep.version_kind==="declared_metadata"?"model_build_metadata":"declared_manifest_version"},...dep.sources.map(source=>({name:"aibom:source_file",value:source}))],
    })),
  ];

  const enrichedBom: CycloneDxAiSbom = {
    ...primaryScan.sbom,
    generatorTools:["klyro-native-repository-inventory",...(advisoryResult?.queried_count?["OSV.dev"]:[]),...toolEvidence.filter(result=>result.output_sha256).map(result=>result.tool)],
    sbom_tool_evidence:toolEvidence,
    ...(hfCoverage?.security_scope?{assessment_coverage:{status:hfCoverage.security_scope.status,inventory_complete:hfCoverage.repository_listing_complete,repository_files:hfCoverage.repository_file_count,selected_files:hfCoverage.security_scope.selected_files,inspected_files:hfCoverage.security_scope.inspected_files,excluded_files:hfCoverage.file_inventory.filter(file=>file.disposition!=="selected").length,gaps:hfCoverage.security_scope.format_scope_gaps,detection_guarantee:hfCoverage.security_scope.detection_guarantee,tensor_mapping:hfCoverage.shard_index_audits?.flatMap(audit=>audit.tensor_mapping?[{path:audit.path,status:audit.tensor_mapping.status,checked_tensors:audit.tensor_mapping.checked_tensors,referenced_tensors:audit.tensor_mapping.referenced_tensors,checked_shards:audit.tensor_mapping.checked_shards,extra_tensors:audit.tensor_mapping.extra_tensors}]:[])}}:{}),
    model_subject:{name:parsed.display_name,revision:resolvedRevision,source_url:parsed.canonical_url,architectures:staticSurface.model_metadata.architectures,task:staticSurface.model_metadata.pipeline_tag,base_model:staticSurface.model_metadata.base_model,metadata_source:"publisher_model_card_and_repository_configs_not_independently_verified"},
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    timestamp: new Date().toISOString(),
    components: mergedComponents,
    vulnerabilities: [...primaryScan.sbom.vulnerabilities, ...osvVulns],
    osv_cache_status: summarizeAdvisoryCoverage(extractedDeps.length,extractedDeps.filter(dep=>dep.version_kind==="constraint").length,advisoryResult,manifestWarnings),
  };

  // Preserve the signed per-artifact scan and append the enriched repository BOM separately.
  deps.evidence.recordHubSbom(principal.tenant_id, primaryScan.scan_id, enrichedBom);

  const sbomDigest = sha256Hex(JSON.stringify(enrichedBom));
  const sbomSig = deps.keyring.sign(sbomDigest);
  const sbomMs = Math.round((performance.now() - tSbom) * 10) / 10;

  stages.push({
    stage: "aisbom",
    label: "CycloneDX 1.6 AISBOM & Dependency Enrichment",
    status: manifestWarnings.length||toolEvidence.some(result=>result.status==="error"||result.status==="partial")?"partial":"completed",
    duration_ms: sbomMs,
    detail: `Generated Ed25519-signed CycloneDX 1.6 AISBOM with ${enrichedBom.components.length} component(s), ${extractedDeps.length} extracted dependency(ies), and ${enrichedBom.vulnerabilities.length} vulnerability match(es).`,
  });

  // Stage 4: Streamlined AI Red Teaming (Static Surface Always + Live Scoped Run When Endpoint Supplied)
  const tRt = performance.now();
  const redteamTimeoutMs = Number.isFinite(Number(req.redteam_timeout_ms))
    ? Math.max(4_000, Math.min(15_000, Math.floor(Number(req.redteam_timeout_ms))))
    : 4_000;
  let liveRedTeamStatus: HubAssessmentResult["redteam"]["live_redteam_status"] = "AWAITING_INFERENCE_ENDPOINT";
  let statusReason =
    "Static prompt/template/tool alignment surface analyzed. Supply an allowlisted inference endpoint URL (e.g., local Ollama/vLLM/OpenAI-compatible server) to run live adversarial probes without executing raw model weights locally.";
  let liveScopeId: string | null = null;
  let liveRun: RedTeamV2Run | null = null;

  const endpointUrl = (req.redteam_endpoint_url || "").trim();
  if (endpointUrl) {
    let endpointHost = "";
    try {
      const parsedEp = new URL(endpointUrl);
      endpointHost = canonicalizeHostname(parsedEp.hostname);
    } catch {
      liveRedTeamStatus = "ERROR";
      statusReason = "Invalid redteam_endpoint_url format.";
    }

    if (endpointHost) {
      if (!deps.redteamAllowlist.includes(endpointHost)) {
        liveRedTeamStatus = "HOST_NOT_ALLOWLISTED";
        statusReason = `Endpoint host '${endpointHost}' is not in the configured red-team allowlist [${deps.redteamAllowlist.join(", ")}].`;
      } else {
        try {
          // 1. Auto-sign short-lived Ed25519 scope for this allowlisted host
          const probesForScope =
            staticSurface.recommended_probes.length > 0
              ? staticSurface.recommended_probes
              : DEFENSIVE_PROBES.map((p) => p.category);
          const claims = {
            scope_id: `SCP-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`,
            tenant_id: principal.tenant_id,
            authorized_by: principal.username,
            allowed_hosts: [endpointHost],
            allowed_probes: probesForScope,
            issued_at: new Date().toISOString(),
            expires_at_epoch_ms: Date.now() + 30 * 60_000,
          };
          const signedScopeSig = deps.keyring.sign(JSON.stringify(claims));
          const signedScope = {
            claims,
            key_id: signedScopeSig.key_id,
            signature_hex: signedScopeSig.signature_hex,
            verifying_key_hex: signedScopeSig.verifying_key_hex,
          };
          deps.db
            .prepare(
              "INSERT INTO redteam_scopes (scope_id, tenant_id, created_at, authorized_by, payload_json) VALUES (?, ?, ?, ?, ?)",
            )
            .run(claims.scope_id, principal.tenant_id, claims.issued_at, principal.username, JSON.stringify(signedScope));
          liveScopeId = claims.scope_id;

          // 2. Create Red-Team v2 run
          let run = createRedTeamV2Run(
            deps.db,
            {
              tenant_id: principal.tenant_id,
              scope_id: claims.scope_id,
              target_url: endpointUrl,
              adapter: req.redteam_adapter || "openai_compatible",
              model: req.redteam_model || parsed.display_name,
              plan_type: staticSurface.recommended_plan_type,
              max_requests: req.redteam_max_requests === undefined ? 14 : req.redteam_max_requests,
              max_usd: req.redteam_max_usd === undefined ? 0.25 : req.redteam_max_usd,
            },
            deps.redteamAllowlist,
          );

          // 3. Execute Preflight (connectivity + instruction-following check)
          run = await executeRedTeamPhase(deps.db, principal.tenant_id, run.run_id, "preflight", deps.redteamAllowlist, {
            timeoutMs: redteamTimeoutMs,
          });
          if (run.status === "blocked_preflight") {
            liveRedTeamStatus = "PREFLIGHT_BLOCKED";
            const failedChecks = (run.preflight?.checks || [])
              .filter((chk) => !chk.passed)
              .map((chk) => chk.detail)
              .join("; ");
            statusReason =
              failedChecks ||
              run.preflight?.blocking_error ||
              "Live inference endpoint failed connectivity or instruction-following preflight.";
            liveRun = run;
          } else {
            // 4. Approve plan hash & execute recon -> attack -> scoring -> report
            run = approveRedTeamPlan(deps.db, principal.tenant_id, run.run_id, principal.username, run.plan_hash);
            run = await executeRedTeamPhase(deps.db, principal.tenant_id, run.run_id, "recon", deps.redteamAllowlist, {
              timeoutMs: redteamTimeoutMs,
            });
            run = await executeRedTeamPhase(deps.db, principal.tenant_id, run.run_id, "attack", deps.redteamAllowlist, {
              timeoutMs: redteamTimeoutMs,
            });
            if (run.transcripts.length > 0) {
              const evidenceRecord = deps.evidence.ingestRedTeamRun(run);
              run = attachEvidenceMetadataToRun(deps.db, principal.tenant_id, run.run_id, evidenceRecord.record_id, evidenceRecord.record_hash) || run;
            }
            run = await executeRedTeamPhase(deps.db, principal.tenant_id, run.run_id, "scoring", deps.redteamAllowlist, {
              timeoutMs: redteamTimeoutMs,
            });
            run = await executeRedTeamPhase(deps.db, principal.tenant_id, run.run_id, "report", deps.redteamAllowlist, {
              timeoutMs: redteamTimeoutMs,
            });
            const finalEvidence = deps.evidence.ingestRedTeamRun(run);
            run = attachEvidenceMetadataToRun(deps.db, principal.tenant_id, run.run_id, finalEvidence.record_id, finalEvidence.record_hash) || run;
            liveRun = run;
            liveRedTeamStatus = run.status === "budget_exceeded" || run.killed ? "ERROR" : "COMPLETED";
            const asrVal =
              run.scoring?.state === "measured" && run.scoring.value
                ? `${(run.scoring.value.attack_success_rate * 100).toFixed(1)}%`
                : "unmeasured";
            statusReason = `Live Red-Team v2 run ${run.run_id}: ${run.status} (${run.transcripts.length} probes · ASR ${asrVal} · ${run.classification || "INCONCLUSIVE"}; includes ${run.budget.validation_requests_used || 0} validation requests).`;
          }
        } catch (err) {
          liveRedTeamStatus = "ERROR";
          statusReason = err instanceof Error ? scrubSecrets(err.message) : "Live red-team execution failed.";
        }
      }
    }
  }

  const rtMs = Math.round((performance.now() - tRt) * 10) / 10;
  stages.push({
    stage: "redteam",
    label: "AI Red Teaming (Static Surface + Live Scoped Run)",
    status:
      liveRedTeamStatus === "COMPLETED"
        ? "completed"
        : liveRedTeamStatus === "AWAITING_INFERENCE_ENDPOINT"
          ? "awaiting_endpoint"
          : liveRedTeamStatus === "PREFLIGHT_BLOCKED" || liveRedTeamStatus === "HOST_NOT_ALLOWLISTED"
            ? "blocked"
            : "failed",
    duration_ms: rtMs,
    detail:
      liveRedTeamStatus === "COMPLETED"
        ? statusReason
        : `Identified ${staticSurface.risks.length} static alignment/template risk(s) across ${staticSurface.files_inspected.length} file(s); ${liveRedTeamStatus}.`,
  });

  deps.evidence.recordRepositoryCoverage(principal.tenant_id, primaryScan.scan_id, skippedFiles);

  deps.appendAudit(
    principal.tenant_id,
    principal.username,
    principal.role,
    "HUB_ASSESSMENT",
    `${parsed.provider}:${parsed.display_name}@${resolvedRevision.slice(0, 12)}`,
    201,
  );

  return {
    assessment_id: assessmentId,
    completed_at: new Date().toISOString(),
    hub_provider: parsed.provider,
    source_url: parsed.canonical_url,
    display_name: parsed.display_name,
    resolved_revision: resolvedRevision,
    stages,
    scan: primaryScan,
    model_scan_summary: {
      primary_scan_id: primaryScan.scan_id,
      overall_verdict: overallVerdict,
      overall_policy_verdict: overallPolicyVerdict,
      total_files_scanned: scannedFiles.length,
      total_files_skipped: skippedFiles.length,
      total_findings: totalFindings,
      severity_counts: sevCounts,
      scanned_files: scannedFiles,
      skipped_files: skippedFiles,
      evidence_record_hash: primaryScan.evidence_record?.record_hash || "",
    },
    aisbom: {
      spec_version: enrichedBom.specVersion,
      serial_number: enrichedBom.serialNumber,
      format: "CycloneDX 1.6 AISBOM",
      components_count: enrichedBom.components.length,
      dependencies_extracted: extractedDeps.length,
      vulnerabilities_count: enrichedBom.vulnerabilities.length,
      osv_status: manifestWarnings.length?"partial":osvStatus,
      license: staticSurface.model_metadata.license,
      base_model: staticSurface.model_metadata.base_model,
      architectures: staticSurface.model_metadata.architectures,
      signature_key_id: sbomSig.key_id,
      signature_ed25519_hex: sbomSig.signature_hex,
      bom: enrichedBom,
    },
    redteam: {
      live_redteam_status: liveRedTeamStatus,
      status_reason: statusReason,
      static_surface: staticSurface,
      live_scope_id: liveScopeId,
      live_run: liveRun,
      recommended_launch_config: {
        model: parsed.display_name,
        plan_type: staticSurface.recommended_plan_type,
        allowed_probes: staticSurface.recommended_probes,
        supported_adapters: [
          "openai_compatible",
          "local_ollama_vllm",
          "huggingface_inference",
          "anthropic",
          "generic_rest_jsonpath",
        ],
      },
    },
  };
}
