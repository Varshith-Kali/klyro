import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { platformScratchDir, reserveScratchBytes } from "./disk-guard.ts";
import { readHttpRange } from "./range-scan.ts";
import {isPromptAsset,isLicenseAsset,isDependencyManifest,isPublisherDocumentationAsset,isDeploymentScript} from "./repository-file-kind.ts";
import { canonicalizeHostname, isMetadataAddress, isPrivateOrInternalAddress } from "./ssrf.ts";
import { escapeLogControlChars, scrubSecrets, sha256Hex } from "./scanner.ts";

export type HfRepoType = "model" | "dataset" | "space";

export interface ParsedHfReference {
  raw: string;
  repo_type: HfRepoType;
  repo_id: string;
  revision: string;
  specific_file: string | null;
}

export interface HfRepoFileEntry {
  path: string;
  type?: "file" | "directory" | "symlink";
  size?: number;
  oid?: string;
  lfs?: { oid?: string; size?: number; pointerSize?: number } | null;
}

export type HfFilePriority = "critical_weight" | "custom_code" | "config_manifest" | "ignored_asset" | "rejected_malicious";

export interface SelectedHfFile {
  expected_sha256?: string;
  path: string;
  priority: HfFilePriority;
  selected: boolean;
  reason: string;
  size: number | null;
}

export interface HfFileSelectionPlan {
  selected: SelectedHfFile[];
  skipped: SelectedHfFile[];
  rejected: SelectedHfFile[];
  observed_file_count: number;
  metadata_warnings: string[];
  truncated_listing: boolean;
}

export type HfErrorCode =
  | "invalid_ref"
  | "auth_401"
  | "gated_403"
  | "not_found_404"
  | "deleted_410"
  | "rate_limited_429"
  | "server_5xx"
  | "timeout"
  | "dns_error"
  | "tls_error"
  | "ssrf_redirect_blocked"
  | "size_cap_exceeded"
  | "checksum_mismatch"
  | "lfs_pointer_unresolved"
  | "offline_cache_miss"
  | "malicious_metadata"
  | "network_error";

export class HfResolverError extends Error {
  public readonly code: HfErrorCode;
  public readonly httpStatus: number | null;
  public readonly retryAfterMs: number | null;

  constructor(code: HfErrorCode, message: string, httpStatus: number | null = null, retryAfterMs: number | null = null) {
    super(scrubSecrets(escapeLogControlChars(message)));
    this.name = "HfResolverError";
    this.code = code;
    this.httpStatus = httpStatus;
    this.retryAfterMs = retryAfterMs;
  }
}

export const HF_MAX_REPO_FILES = 10_000;
const WEIGHT_EXTENSIONS = new Set([
  ".pkl",
  ".pickle",
  ".dill",
  ".dat",
  ".data",
  ".zip",
  ".pt2",
  ".torchscript",
  ".mar",
  ".bin",
  ".pt",
  ".pth",
  ".ckpt",
  ".ot",
  ".safetensors",
  ".gguf",
  ".ggml",
  ".onnx",
  ".h5",
  ".hdf5",
  ".keras",
  ".tflite",
  ".msgpack",
  ".mlmodel",
  ".joblib",
  ".npy",
  ".npz",
  ".pb",
]);

const CONFIG_EXACT_NAMES = new Set([
  "config.json",
  "tokenizer_config.json",
  "tokenizer.json",
  "tiktoken.model",
  "usage_policy",
  "dtypes.json",
  // Tokenizer vocabularies and merge rules directly affect tokenization and
  // can carry malformed or adversarial content; account for them explicitly.
  "vocab.json",
  "vocab.txt",
  "merges.txt",
  "added_tokens.json",
  "special_tokens_map.json",
  "generation_config.json",
  "preprocessor_config.json",
  "adapter_config.json",
  "requirements.txt",
  "pyproject.toml",
  "poetry.lock",
  "uv.lock",
  "environment.yml",
  "conda.yaml",
  "readme.md",
  "model_index.json",
  "pytorch_model.bin.index.json",
  "model.safetensors.index.json",
  "flax_model.msgpack.index.json",
  "tf_model.h5.index.json",
  "dockerfile",
  "docker-compose.yml",
  "docker-compose.yaml",
  "compose.yaml",
  "app.py",
  // Agent, MCP, tool, function-schema & plugin manifests (Part 1.1)
  "mcp.json",
  "mcp_config.json",
  "mcp-config.json",
  "claude_desktop_config.json",
  "cursor_mcp.json",
  "tools.json",
  "tool_schema.json",
  "tool_schemas.json",
  "functions.json",
  "function_schema.json",
  "ai-plugin.json",
  "plugin.json",
  "agent.json",
  "agent.yaml",
  "agent.yml",
  "agent_config.json",
  "agent_config.yaml",
  "agent_config.yml",
  "langgraph.json",
  "crew.yaml",
  "autogen_config.json",
  "chat_template.jinja",
  "chat_template.json",
]);

/**
 * Documented catalog of security-relevant repository file patterns by category (Part 1.1).
 */
export const SECURITY_RELEVANT_FILE_PATTERNS: ReadonlyArray<{
  category: string;
  priority: HfFilePriority;
  patterns: string[];
  security_rationale: string;
}> = [
  {
    category: "model_weights",
    priority: "critical_weight",
    patterns: [
      "*.dill", "*.dat", "*.data", "*.zip", "*.pt2", "*.torchscript", "*.mar",
      "*.pkl", "*.pickle", "*.bin", "*.pt", "*.pth", "*.ckpt", "*.ot", "*.safetensors",
      "*.gguf", "*.ggml", "*.onnx", "*.h5", "*.hdf5", "*.keras", "*.tflite",
      "*.msgpack", "*.mlmodel", "*.joblib", "*.npy", "*.npz", "*.pb",
    ],
    security_rationale: "Deserialization gadgets, graph ops, header/offset corruption, metadata SSTI, polyglots",
  },
  {
    category: "custom_code_and_auto_map",
    priority: "custom_code",
    patterns: [
      "config.json:auto_map -> *.py", "modeling_*.py", "configuration_*.py",
      "tokenization_*.py", "processing_*.py", "image_processing_*.py",
      "feature_extraction_*.py", "modular_*.py", "custom_tokenizer*.py",
      "app.py", "handler.py", "setup.py", "root *.py",
    ],
    security_rationale: "Arbitrary Python execution under trust_remote_code=True or inference handler load",
  },
  {
    category: "agent_mcp_tool_plugin_manifests",
    priority: "config_manifest",
    patterns: [
      "mcp.json", "mcp_config.json", "mcp-config.json", "*.mcp.json", "*_mcp.json",
      "claude_desktop_config.json", "tools.json", "*tool*schema*.json",
      "functions.json", "*function*schema*.json", "ai-plugin.json", "plugin.json",
      "agent.json", "agent.yaml", "agent_config.*", "langgraph.json", "crew.yaml",
    ],
    security_rationale: "Command execution declarations, autoApprove escalation, and tool-description prompt injection",
  },
  {
    category: "tokenizer_and_templates",
    priority: "config_manifest",
    patterns: [
      "tokenizer_config.json", "tokenizer.json", "added_tokens.json",
      "special_tokens_map.json", "tokenizer.model", "spiece.model",
      "sentencepiece.bpe.model", "chat_template.jinja", "*.jinja", "*.jinja2",
    ],
    security_rationale: "Jinja2 chat_template SSTI gadgets, tokenizer hijacking, and invisible prompt overrides",
  },
  {
    category: "supply_chain_and_infra",
    priority: "config_manifest",
    patterns: [
      "requirements/*.txt", "requirements/*.in", "requirements.in",
      "*.index.json", "config.json", "adapter_config.json", "requirements.txt",
      "pyproject.toml", "poetry.lock", "uv.lock", "package.json", "package-lock.json",
      "yarn.lock", "pnpm-lock.yaml", "environment.yml", "conda.yaml",
      "Dockerfile", "*.dockerfile", "docker-compose.yml", "README.md", "*.ipynb",
    ],
    security_rationale: "Vulnerable dependencies, privileged container configs, notebook shell execution, shard verification",
  },
];

const IGNORED_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".svg",
  ".ico",
  ".mp4",
  ".webm",
  ".mov",
  ".mp3",
  ".wav",
  ".pdf",
  ".pptx",
  ".docx",
  ".ttf",
  ".woff",
  ".woff2",
  ".css",
  ".map",
  ".DS_Store",
]);

const BIDI_OR_CONTROL_RE = /[\u0000-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069]/;
const MIXED_SCRIPT_CYRILLIC_RE = /[A-Za-z].*[\u0400-\u04FF]|[\u0400-\u04FF].*[A-Za-z]/;

function isValidRepoSegment(seg: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(seg) && seg !== "." && seg !== "..";
}

function isValidRevision(rev: string): boolean {
  return /^[A-Za-z0-9._/-]{1,128}$/.test(rev) && !rev.includes("..") && !rev.startsWith("/") && !rev.endsWith("/");
}

/**
 * Parse Hugging Face references across all supported forms:
 * - org/name, org/name@rev
 * - hf://org/name, hf://datasets/org/name@sha, hf://spaces/org/name
 * - https://huggingface.co/org/name
 * - https://huggingface.co/org/name/tree/<branch_or_tag>
 * - https://huggingface.co/org/name/commit/<sha>
 * - https://huggingface.co/org/name/blob/<rev>/<file>
 * - https://huggingface.co/datasets/org/name
 * - https://huggingface.co/spaces/org/name
 */
export function parseHfReference(input: string, defaultRevision = "main"): ParsedHfReference {
  const raw = input.trim();
  if (!raw || raw.length > 512 || BIDI_OR_CONTROL_RE.test(raw)) {
    throw new HfResolverError("invalid_ref", "Empty, oversized, or control-character Hugging Face reference.");
  }

  let repoType: HfRepoType = "model";
  let repoId = "";
  let revision = defaultRevision;
  let specificFile: string | null = null;

  if (/^https?:\/\//i.test(raw)) {
    let url: URL;
    try {
      url = new URL(raw);
    } catch {
      throw new HfResolverError("invalid_ref", "Malformed Hugging Face URL.");
    }
    const host = url.hostname.toLowerCase();
    if (host !== "huggingface.co" && host !== "www.huggingface.co" && host !== "hf.co") {
      throw new HfResolverError("invalid_ref", `Unsupported Hugging Face host '${host}'.`);
    }
    const parts = url.pathname.split("/").filter(Boolean);
    let idx = 0;
    if (parts[0] === "datasets") {
      repoType = "dataset";
      idx = 1;
    } else if (parts[0] === "spaces") {
      repoType = "space";
      idx = 1;
    }
    if (parts.length - idx < 2) {
      throw new HfResolverError("invalid_ref", "Hugging Face URL must include namespace/repo.");
    }
    const org = decodeURIComponent(parts[idx]);
    const name = decodeURIComponent(parts[idx + 1]);
    if (!isValidRepoSegment(org) || !isValidRepoSegment(name)) {
      throw new HfResolverError("invalid_ref", "Invalid repository namespace or name.");
    }
    repoId = `${org}/${name}`;

    const mode = parts[idx + 2];
    if (mode === "tree" || mode === "commit") {
      const rev = decodeURIComponent(parts.slice(idx + 3).join("/"));
      if (!rev || !isValidRevision(rev)) {
        throw new HfResolverError("invalid_ref", "Invalid revision in Hugging Face URL.");
      }
      revision = rev;
    } else if (mode === "blob" || mode === "resolve") {
      const rev = decodeURIComponent(parts[idx + 3] || "");
      const file = parts.slice(idx + 4).map(decodeURIComponent).join("/");
      if (!rev || !isValidRevision(rev)) {
        throw new HfResolverError("invalid_ref", "Invalid revision in Hugging Face file URL.");
      }
      revision = rev;
      specificFile = file || null;
    }
  } else {
    let body = raw;
    if (/^hf:\/\//i.test(body)) {
      body = body.slice(5);
    } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(body)) {
      throw new HfResolverError("invalid_ref", "Unsupported URI scheme for Hugging Face reference.");
    }

    const atIdx = body.lastIndexOf("@");
    if (atIdx !== -1) {
      revision = body.slice(atIdx + 1);
      body = body.slice(0, atIdx);
      if (!isValidRevision(revision)) {
        throw new HfResolverError("invalid_ref", "Invalid @revision specifier.");
      }
    }

    const parts = body.split("/").filter(Boolean);
    let idx = 0;
    if (parts[0] === "datasets") {
      repoType = "dataset";
      idx = 1;
    } else if (parts[0] === "spaces") {
      repoType = "space";
      idx = 1;
    } else if (parts[0] === "models") {
      repoType = "model";
      idx = 1;
    }

    if (parts.length - idx < 2) {
      throw new HfResolverError("invalid_ref", "Hugging Face reference must be 'org/repo' (or prefixed with datasets/ or spaces/).");
    }
    const org = parts[idx];
    const name = parts[idx + 1];
    if (!isValidRepoSegment(org) || !isValidRepoSegment(name)) {
      throw new HfResolverError("invalid_ref", "Invalid repository org/name characters.");
    }
    repoId = `${org}/${name}`;
    if (parts.length - idx > 2) {
      specificFile = parts.slice(idx + 2).join("/");
    }
  }

  return {
    raw,
    repo_type: repoType,
    repo_id: repoId,
    revision,
    specific_file: specificFile,
  };
}

/**
 * Inspects a repo file path for traversal, absolute paths, null bytes, bidi overrides,
 * mixed-script homoglyphs, or symlink entries.
 */
export function inspectRepoPathSafety(entry: HfRepoFileEntry): { safe: boolean; reason?: string } {
  const p = entry.path;
  if (!p || p.length > 512) return { safe: false, reason: "empty_or_oversized_path" };
  if (BIDI_OR_CONTROL_RE.test(p)) return { safe: false, reason: "control_or_bidi_unicode_in_path" };
  if (MIXED_SCRIPT_CYRILLIC_RE.test(p)) return { safe: false, reason: "homoglyph_mixed_script_filename" };
  if (p.startsWith("/") || p.startsWith("\\") || /^[A-Za-z]:/.test(p)) {
    return { safe: false, reason: "absolute_path_in_repo" };
  }
  const normalizedSegments = p.replace(/\\/g, "/").split("/");
  if (normalizedSegments.some((s) => s === ".." || s === ".")) {
    return { safe: false, reason: "path_traversal_segment" };
  }
  if (entry.type === "symlink") {
    return { safe: false, reason: "symlink_entry_rejected" };
  }
  return { safe: true };
}

/**
 * Extracts custom Python module filenames referenced in `config.json` `auto_map`
 * (e.g., `"AutoModelForCausalLM": "modeling_custom.CustomModel"` -> `modeling_custom.py`).
 */
export function extractAutoMapPythonFiles(configJson?: Record<string, unknown> | null): Set<string> {
  const files = new Set<string>();
  if (!configJson || typeof configJson !== "object") return files;
  const autoMap = configJson.auto_map;
  if (!autoMap || typeof autoMap !== "object") return files;
  for (const val of Object.values(autoMap as Record<string, unknown>)) {
    const candidates = Array.isArray(val) ? val : [val];
    for (const c of candidates) {
      if (typeof c !== "string") continue;
      // Handle both "modeling_foo.ClassName" and "org/repo--modeling_foo.ClassName"
      const localPart = c.includes("--") ? c.split("--").pop() || "" : c;
      const mod = localPart.split(".")[0]?.trim();
      if (mod && /^[A-Za-z_][A-Za-z0-9_]*$/.test(mod)) {
        files.add(`${mod}.py`);
      }
    }
  }
  return files;
}

/**
 * Security-focused selective file picker for Hugging Face repositories.
 * Prioritizes weights, custom executable Python code (`modeling_*.py`, `configuration_*.py`,
 * `tokenization_*.py`, `processing_*.py`, `auto_map` targets), configs/tokenizers/shard indexes/
 * requirements/model cards, while skipping irrelevant media/docs and rejecting malicious paths.
 */
export function selectSecurityRelevantFiles(
  entries: HfRepoFileEntry[],
  configJson?: Record<string, unknown> | null,
  maxFiles = HF_MAX_REPO_FILES,
): HfFileSelectionPlan {
  const selected: SelectedHfFile[] = [];
  const skipped: SelectedHfFile[] = [];
  const rejected: SelectedHfFile[] = [];
  const metadataWarnings: string[] = [];

  let truncatedListing = false;
  const files = entries.filter((entry) => entry.type !== "directory");
  let working = files;
  if (files.length > maxFiles) {
    truncatedListing = true;
    metadataWarnings.push(`absurd_file_count:${files.length}_capped_at_${maxFiles}`);
    working = files.slice(0, maxFiles);
    for (const entry of files.slice(maxFiles)) {
      skipped.push({
        path: entry.path,
        priority: "ignored_asset",
        selected: false,
        reason: "selection_file_count_cap",
        size: entry.size ?? null,
      });
    }
  }

  // TensorFlow permits arbitrary bundle prefixes. Match by full path so a
  // checkpoint in one directory cannot make another directory look complete.
  const shardPrefixes = new Set(working.flatMap(({path: file}) =>
    /\.data-\d{5}-of-\d{5}$/i.test(file) ? [file.slice(0,file.lastIndexOf("."))] : []));
  const bundles = new Map<string, { indexes: number; total: number; shards: Set<number>; invalid: boolean }>();
  const autoMapFiles = extractAutoMapPythonFiles(configJson);

  for (const entry of working) {
    if (entry.type === "directory") continue;

    const safety = inspectRepoPathSafety(entry);
    if (!safety.safe) {
      rejected.push({
        path: entry.path,
        priority: "rejected_malicious",
        selected: false,
        reason: safety.reason || "unsafe_path",
        size: entry.size ?? null,
      });
      metadataWarnings.push(`rejected_path:${safety.reason}`);
      continue;
    }

    const base = path.posix.basename(entry.path);
    const lowerBase = base.toLowerCase();
    const ext = path.posix.extname(lowerBase);
    const lowerFull = entry.path.toLowerCase();

    // TensorFlow checkpoint bundles require a dedicated index and shard parser.
    const checkpoint = /\.(index|data-(\d{5})-of-(\d{5}))$/.exec(lowerBase);
    const knownBundle = /(?:\.ckpt(?:-\d+)?|^ckpt-\d+|^variables)\.(?:index|meta)$/.test(lowerBase);
    if (knownBundle && ext === ".meta") {
      skipped.push({ path: entry.path, priority: "critical_weight", selected: false,
        reason: "TensorFlow MetaGraph inspection is unsupported", size: entry.size ?? null });
      continue;
    }
    if (checkpoint && (checkpoint[1] !== "index" || knownBundle || shardPrefixes.has(entry.path.slice(0,-6)))) {
      // Retain the exact repository path. A same-named shard in a different
      // directory cannot complete this bundle. Never allocate by declared total.
      const prefix = entry.path.slice(0, -checkpoint[1].length - 1);
      const bundle = bundles.get(prefix) ?? { indexes: 0, total: 0, shards: new Set<number>(), invalid: false };
      if (checkpoint[1] === "index") bundle.indexes++;
      else {
        const shard = Number(checkpoint[2]), total = Number(checkpoint[3]);
        if (shard >= total || bundle.shards.has(shard) || (bundle.total && bundle.total !== total)) bundle.invalid = true;
        bundle.total = total;
        bundle.shards.add(shard);
      }
      bundles.set(prefix, bundle);
      skipped.push({
        path: entry.path,
        priority: "critical_weight",
        selected: false,
        reason: "TensorFlow checkpoint index and shard inspection is unsupported",
        size: entry.size ?? null,
      });
      continue;
    }

    // 1. Weights & serialized model files (highest priority)
    if (WEIGHT_EXTENSIONS.has(ext) || lowerBase.endsWith(".index.json")) {
      selected.push({
        path: entry.path,
        priority: lowerBase.endsWith(".index.json") ? "config_manifest" : "critical_weight",
        selected: true,
        reason: lowerBase.endsWith(".index.json") ? "sharded_weight_index" : `model_weight_format(${ext})`,
        expected_sha256: entry.lfs?.oid?.replace(/^sha256:/, "").match(/^[a-f0-9]{64}$/i)?.[0],
        size: entry.size ?? null,
      });
      continue;
    }

    // 2. Custom executable Python code (auto_map, modeling_*, configuration_*, tokenization_*, processing_*, custom_tokenizer*, or root .py scripts)
    if (ext === ".py") {
      const isAutoMap = autoMapFiles.has(base);
      const isCustomHfCode =
        /^(modeling_|configuration_|tokenization_|processing_|image_processing_|feature_extraction_|modular_|custom_tokenizer)/.test(lowerBase) ||
        lowerBase === "app.py" ||
        lowerBase === "setup.py" ||
        lowerBase === "handler.py" ||
        !entry.path.includes("/");
      if (isAutoMap || isCustomHfCode) {
        selected.push({
          path: entry.path,
          priority: "custom_code",
          selected: true,
          reason: isAutoMap ? "config_auto_map_python" : "custom_hf_python_module",
          size: entry.size ?? null,
        });
        continue;
      }
      // Skip test/docs Python scripts buried in docs/ or tests/ unless auto_map referenced them
      if (/^(docs|tests|examples|benchmarks)\//.test(lowerFull)) {
        skipped.push({
          path: entry.path,
          priority: "ignored_asset",
          selected: false,
          reason: "non_runtime_test_or_doc_python",
          size: entry.size ?? null,
        });
        continue;
      }
      selected.push({
        path: entry.path,
        priority: "custom_code",
        selected: true,
        reason: "python_source_in_repo",
        size: entry.size ?? null,
      });
      continue;
    }

    if(isDeploymentScript(entry.path)){
      selected.push({path:entry.path,priority:"custom_code",selected:true,reason:"repository_deployment_script",size:entry.size??null});
      continue;
    }

    // 3. Configs, tokenizers, MCP/agent/tool/plugin manifests, Jinja templates, dependency manifests, model cards, Dockerfiles, notebooks
    const isAgentOrPluginManifest =
      lowerBase.endsWith(".mcp.json") ||
      lowerBase.endsWith("_mcp.json") ||
      /(^|[/_-])(mcp|agent|plugin|tool_schema|tools_schema|function_schema|functions_schema)[a-z0-9_-]*\.(json|ya?ml)$/.test(lowerFull) ||
      lowerFull.endsWith("/.well-known/ai-plugin.json") ||
      lowerFull === ".well-known/ai-plugin.json" ||
      lowerBase === "openapi.json" ||
      lowerBase === "openapi.yaml" ||
      lowerBase === "openapi.yml";

    if (
      CONFIG_EXACT_NAMES.has(lowerBase) ||
      isPromptAsset(entry.path) || isLicenseAsset(entry.path) ||
      isPublisherDocumentationAsset(entry.path) ||
      isAgentOrPluginManifest ||
      isDependencyManifest(lowerFull) ||
      lowerBase.endsWith(".dockerfile") ||
      lowerBase === "package.json" ||
      lowerBase === "package-lock.json" ||
      lowerBase === "yarn.lock" ||
      lowerBase === "pnpm-lock.yaml" ||
      [".json", ".yaml", ".yml", ".toml"].includes(ext) ||
      ext === ".jinja" ||
      ext === ".jinja2" ||
      ext === ".ipynb"
    ) {
      // Keep deployment instructions alongside the root model card.
      if (lowerBase === "readme.md" && entry.path.includes("/") && !/(?:^|\/)(?:inference|deploy|deployment|serving)\/readme\.md$/.test(lowerFull)) {
        skipped.push({
          path: entry.path,
          priority: "ignored_asset",
          selected: false,
          reason: "nested_subdoc_readme",
          size: entry.size ?? null,
        });
        continue;
      }
      selected.push({
        path: entry.path,
        priority: "config_manifest",
        selected: true,
        reason: isPublisherDocumentationAsset(entry.path) ? 'publisher_deployment_or_tooling_documentation' : isAgentOrPluginManifest
          ? "agent_mcp_tool_or_plugin_manifest"
          : ext === ".jinja" || ext === ".jinja2"
            ? "tokenizer_jinja_template"
            : "config_tokenizer_or_manifest",
        size: entry.size ?? null,
      });
      continue;
    }

    // 4. Skip images, media, fonts, large docs, git attributes, licenses, etc.
    if (
      IGNORED_EXTENSIONS.has(ext) ||
      lowerBase === ".gitattributes" ||
      lowerBase === ".gitignore" ||
      lowerBase === "license" ||
      lowerBase === "license.txt" ||
      lowerBase === "notice" ||
      /^(docs|assets|images|figures|screenshots|media)\//.test(lowerFull) ||
      ext === ".md" ||
      ext === ".rst" ||
      ext === ".txt"
    ) {
      skipped.push({
        path: entry.path,
        priority: "ignored_asset",
        selected: false,
        reason: "non_security_asset_or_doc",
        size: entry.size ?? null,
      });
      continue;
    }

    // Default: skip unrecognized non-model auxiliary files (e.g. .vocab/.merges only if small? keep tokenizer.model / spiece.model)
    if (lowerBase === "tokenizer.model" || lowerBase === "spiece.model" || lowerBase === "sentencepiece.bpe.model") {
      selected.push({
        path: entry.path,
        priority: "config_manifest",
        selected: true,
        reason: "sentencepiece_tokenizer_model",
        size: entry.size ?? null,
      });
      continue;
    }

    skipped.push({
      path: entry.path,
      priority: "ignored_asset",
      selected: false,
      reason: "unprioritized_auxiliary_file",
      size: entry.size ?? null,
    });
  }

  for (const [prefix, bundle] of bundles) {
    if (bundle.indexes !== 1) metadataWarnings.push(`checkpoint_index_count:${bundle.indexes}:${prefix}`);
    if (bundle.invalid) metadataWarnings.push(`checkpoint_inconsistent_shards:${prefix}`);
    else if (!bundle.total || bundle.shards.size !== bundle.total)
      metadataWarnings.push(`checkpoint_incomplete_shards:${bundle.shards.size}/${bundle.total || "unknown"}:${prefix}`);
  }

  // Deterministic security-priority ordering: weights -> custom code -> configs
  const priorityOrder: Record<HfFilePriority, number> = {
    critical_weight: 0,
    custom_code: 1,
    config_manifest: 2,
    ignored_asset: 3,
    rejected_malicious: 4,
  };
  selected.sort((a, b) => {
    const pa = priorityOrder[a.priority] - priorityOrder[b.priority];
    return pa !== 0 ? pa : a.path.localeCompare(b.path);
  });

  return {
    selected,
    skipped,
    rejected,
    observed_file_count: files.length,
    metadata_warnings: metadataWarnings,
    truncated_listing: truncatedListing,
  };
}

export interface HfLfsPointerInfo {
  is_pointer: boolean;
  oid_sha256: string | null;
  size: number | null;
}

export function parseGitLfsPointer(buf: Buffer): HfLfsPointerInfo {
  if (buf.length === 0 || buf.length > 1024) {
    return { is_pointer: false, oid_sha256: null, size: null };
  }
  const text = buf.toString("utf8");
  if (!text.startsWith("version https://git-lfs.github.com/spec/v1")) {
    return { is_pointer: false, oid_sha256: null, size: null };
  }
  const oidMatch = text.match(/oid sha256:([0-9a-f]{64})/i);
  const sizeMatch = text.match(/size (\d+)/i);
  return {
    is_pointer: true,
    oid_sha256: oidMatch ? oidMatch[1].toLowerCase() : null,
    size: sizeMatch ? Number(sizeMatch[1]) : null,
  };
}

export interface ShardedRepoIntegrity {
  valid: boolean;
  referenced_shards: string[];
  present_shards: string[];
  missing_shards: string[];
  extra_shards: string[];
  mismatched_hashes: Array<{ shard: string; expected: string; actual: string }>;
}

export function verifyShardedSet(
  indexJsonText: string,
  presentFiles: Array<{ path: string; sha256?: string }>,
  expectedHashes: Record<string, string> = {},
): ShardedRepoIntegrity {
  const parsed = JSON.parse(indexJsonText) as { weight_map?: Record<string, string> };
  const weightMap = parsed?.weight_map && typeof parsed.weight_map === "object" ? parsed.weight_map : {};
  const referenced = Array.from(new Set(Object.values(weightMap).filter((v): v is string => typeof v === "string"))).sort();
  const refSet = new Set(referenced);

  const presentByBase = new Map<string, { path: string; sha256?: string }>();
  for (const f of presentFiles) {
    presentByBase.set(path.posix.basename(f.path), f);
  }

  const presentShards: string[] = [];
  const missingShards: string[] = [];
  const mismatchedHashes: Array<{ shard: string; expected: string; actual: string }> = [];

  for (const r of referenced) {
    const base = path.posix.basename(r);
    const hit = presentByBase.get(base);
    if (!hit) {
      missingShards.push(r);
    } else {
      presentShards.push(r);
      const exp = expectedHashes[base] || expectedHashes[r];
      if (exp && hit.sha256 && exp.toLowerCase() !== hit.sha256.toLowerCase()) {
        mismatchedHashes.push({ shard: r, expected: exp.toLowerCase(), actual: hit.sha256.toLowerCase() });
      }
    }
  }

  // Detect extra unindexed weight shards matching typical shard naming
  const extraShards = presentFiles
    .map((f) => path.posix.basename(f.path))
    .filter((b) => /\d+-of-\d+\.(safetensors|bin|pt)$/.test(b) && !refSet.has(b))
    .sort();

  return {
    valid: missingShards.length === 0 && extraShards.length === 0 && mismatchedHashes.length === 0,
    referenced_shards: referenced,
    present_shards: presentShards,
    missing_shards: missingShards,
    extra_shards: extraShards,
    mismatched_hashes: mismatchedHashes,
  };
}

export interface HfClientOptions {
  baseUrl?: string;
  allowedHosts?: string[];
  token?: string;
  cacheDir?: string;
  offlineMode?: boolean;
  timeoutMs?: number;
  maxBytes?: number;
  maxRetries?: number;
  retryBaseMs?: number;
  allowLoopbackForTests?: boolean;
  byteBudget?: { limit: number; used: number };
  signal?:AbortSignal;
}

const DEFAULT_HF_HOSTS = [
  "huggingface.co",
  "www.huggingface.co",
  "hf.co",
  "cdn-lfs.huggingface.co",
  "cdn-lfs-us-1.huggingface.co",
  "cdn-lfs-eu-1.huggingface.co",
  "us.aws.cdn.hf.co",
  "cas-bridge.xethub.hf.co",
];

function assertRedirectAllowed(targetUrl: string, allowedHosts: string[]): URL {
  let u: URL;
  try {
    u = new URL(targetUrl);
  } catch {
    throw new HfResolverError("ssrf_redirect_blocked", "Malformed redirect Location header.");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new HfResolverError("ssrf_redirect_blocked", `Blocked non-HTTP redirect scheme '${u.protocol}'.`);
  }
  if (u.username || u.password) {
    throw new HfResolverError("ssrf_redirect_blocked", "Blocked redirect containing embedded URL credentials.");
  }
  const host = canonicalizeHostname(u.hostname);
  const allowNorm = allowedHosts.map((h) => canonicalizeHostname(h));
  if (isMetadataAddress(host) || (isPrivateOrInternalAddress(host) && !allowNorm.includes(host))) {
    throw new HfResolverError("ssrf_redirect_blocked", `SSRF guard blocked redirect to private/metadata host '${host}'.`);
  }
  if (!allowNorm.includes(host)) {
    throw new HfResolverError("ssrf_redirect_blocked", `SSRF guard blocked redirect to disallowed host '${host}'.`);
  }
  return u;
}

function nextTreePageUrl(linkHeader: string | null, currentUrl: string, allowedHosts: string[]): string | null {
  if (!linkHeader) return null;
  for (const match of linkHeader.matchAll(/<([^>]+)>\s*;\s*rel\s*=\s*"?([^";,]+)"?/gi)) {
    if (match[2].trim().split(/\s+/).includes("next")) {
      return assertRedirectAllowed(new URL(match[1], currentUrl).toString(), allowedHosts).toString();
    }
  }
  return null;
}

async function fetchWithGuardAndRetry(
  initialUrl: string,
  opts: HfClientOptions,
  extraHeaders: Record<string, string> = {},
): Promise<Response> {
  const allowedHosts = opts.allowedHosts ? [...opts.allowedHosts] : [...DEFAULT_HF_HOSTS];
  const initialHost = new URL(initialUrl).hostname.toLowerCase();
  if (!allowedHosts.map((h) => h.toLowerCase()).includes(initialHost)) {
    allowedHosts.push(initialHost);
  }

  const maxRetries = opts.maxRetries ?? 2;
  const retryBaseMs = opts.retryBaseMs ?? 50;
  const timeoutMs = opts.timeoutMs ?? 8_000;

  let attempt = 0;
  while (true) {
    let currentUrl = initialUrl;
    let redirects = 0;
    const headers: Record<string, string> = { ...extraHeaders };
    if (opts.token) {
      headers.Authorization = `Bearer ${opts.token}`;
    }

    try {
      while (true) {
        opts.signal?.throwIfAborted();
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        let resp: Response;
        try {
          resp = await fetch(currentUrl, {
            method: "GET",
            headers,
            redirect: "manual",
            signal: opts.signal?AbortSignal.any([opts.signal,controller.signal]):controller.signal,
          });
        } finally {
          clearTimeout(timer);
        }

        if (resp.status >= 300 && resp.status < 400) {
          const loc = resp.headers.get("location");
          if (!loc) {
            throw new HfResolverError("network_error", `HTTP ${resp.status} redirect without Location header.`, resp.status);
          }
          if (++redirects > 5) {
            throw new HfResolverError("ssrf_redirect_blocked", "Too many HTTP redirects (> 5).", resp.status);
          }
          const resolved = new URL(loc, currentUrl).toString();
          const checked = assertRedirectAllowed(resolved, allowedHosts);
          // Strip Authorization when redirecting across distinct origins
          if (checked.origin !== new URL(currentUrl).origin) {
            delete headers.Authorization;
          }
          currentUrl = checked.toString();
          continue;
        }

        if (resp.status === 429) {
          const retryHeader = resp.headers.get("retry-after");
          const retryAfterMs = retryHeader && /^\d+$/.test(retryHeader) ? Math.min(2000, Number(retryHeader) * 1000) : retryBaseMs * (attempt + 1);
          if (attempt < maxRetries) {
            attempt++;
            await new Promise((r) => setTimeout(r, retryAfterMs));
            break; // retry outer loop
          }
          throw new HfResolverError("rate_limited_429", "Hugging Face API rate limit exceeded (HTTP 429).", 429, retryAfterMs);
        }

        if (resp.status >= 500) {
          if (attempt < maxRetries) {
            attempt++;
            await new Promise((r) => setTimeout(r, retryBaseMs * attempt));
            break;
          }
          throw new HfResolverError("server_5xx", `Hugging Face upstream server error (HTTP ${resp.status}).`, resp.status);
        }

        if (resp.status === 401) {
          throw new HfResolverError("auth_401", "Authentication required or invalid token (HTTP 401).", 401);
        }
        if (resp.status === 403) {
          throw new HfResolverError("gated_403", "Access forbidden or gated repository requires accepted terms/token (HTTP 403).", 403);
        }
        if (resp.status === 404) {
          throw new HfResolverError("not_found_404", "Hugging Face repository or file not found (HTTP 404).", 404);
        }
        if (resp.status === 410) {
          throw new HfResolverError("deleted_410", "Hugging Face repository has been deleted (HTTP 410).", 410);
        }

        return resp;
      }
    } catch (err) {
      if (err instanceof HfResolverError) throw err;
      if (err instanceof Error && err.name === "AbortError") {
        throw new HfResolverError("timeout", `Hugging Face request timed out after ${timeoutMs}ms.`);
      }
      const msg = err instanceof Error ? err.message : String(err);
      const causeCode = (err as { cause?: { code?: string } })?.cause?.code || "";
      if (/ENOTFOUND|EAI_AGAIN/i.test(msg) || /ENOTFOUND|EAI_AGAIN/i.test(causeCode)) {
        throw new HfResolverError("dns_error", `DNS resolution failed for Hugging Face endpoint (${causeCode || "ENOTFOUND"}).`);
      }
      if (/CERT|TLS|SELF_SIGNED|UNABLE_TO_VERIFY/i.test(msg) || /CERT|TLS/i.test(causeCode)) {
        throw new HfResolverError("tls_error", `TLS verification failed (${causeCode || "TLS_ERROR"}).`);
      }
      throw new HfResolverError("network_error", `Network error contacting Hugging Face: ${msg}`);
    }
  }
}

export interface ResolvedHfRepo {
  parsed: ParsedHfReference;
  resolved_sha: string;
  gated: boolean | string;
  private_repo: boolean;
  selection_plan: HfFileSelectionPlan;
  selection_file_reads?: Array<{path:string;bytes_read:number}>;
  from_cache: boolean;
}

function verifiedRevision(requested:string,observed:unknown):string{
  if(typeof observed!=="string"||!/^[a-f\d]{40}$/i.test(observed)||(/^[a-f\d]{40}$/i.test(requested)&&observed.toLowerCase()!==requested.toLowerCase()))throw new HfResolverError("malicious_metadata","Publisher did not resolve the requested repository revision to the expected full commit SHA.");
  return observed.toLowerCase();
}

export async function resolveHfRepository(refInput: string, opts: HfClientOptions = {}): Promise<ResolvedHfRepo> {
  const parsed = parseHfReference(refInput);
  const baseUrl = (opts.baseUrl || "https://huggingface.co").replace(/\/+$/, "");
  const cacheKey = sha256Hex(`${parsed.repo_type}:${parsed.repo_id}:${parsed.revision}`);
  const cacheMetaPath = opts.cacheDir ? path.join(opts.cacheDir, `meta-${cacheKey}.json`) : null;

  if (opts.offlineMode) {
    if (cacheMetaPath && fs.existsSync(cacheMetaPath)) {
      const cached = JSON.parse(fs.readFileSync(cacheMetaPath, "utf8")) as ResolvedHfRepo;
      return { ...cached, resolved_sha:verifiedRevision(parsed.revision,cached.resolved_sha), selection_file_reads:[], from_cache: true };
    }
    throw new HfResolverError("offline_cache_miss", `Offline mode enabled and no cached metadata for ${parsed.repo_id}@${parsed.revision}.`);
  }

  const apiPrefix =
    parsed.repo_type === "dataset"
      ? `${baseUrl}/api/datasets/${parsed.repo_id}`
      : parsed.repo_type === "space"
        ? `${baseUrl}/api/spaces/${parsed.repo_id}`
        : `${baseUrl}/api/models/${parsed.repo_id}`;

  const metaUrl = `${apiPrefix}/revision/${encodeURIComponent(parsed.revision)}`;
  const metaResp = await fetchWithGuardAndRetry(metaUrl, opts);
  const meta = (await metaResp.json()) as {
    sha?: string;
    gated?: boolean | string;
    private?: boolean;
    siblings?: Array<{ rfilename: string; size?: number; lfs?: { oid?: string; size?: number } }>;
  };

  const resolvedSha=verifiedRevision(parsed.revision,meta.sha);

  // Fetch full tree listing if available, fallback to siblings
  let entries: HfRepoFileEntry[] = [];
  let treeListingTruncated = false;
  let siblingFallback=false;
  try {
    let treeUrl: string | null = `${apiPrefix}/tree/${encodeURIComponent(resolvedSha)}?recursive=true&limit=1000`;
    const allowedTreeHosts = [...new Set([...DEFAULT_HF_HOSTS, ...(opts.allowedHosts || []), new URL(baseUrl).hostname])];
    while (treeUrl) {
      const treeResp = await fetchWithGuardAndRetry(treeUrl, { ...opts, allowedHosts: allowedTreeHosts });
      const treeJson = (await treeResp.json()) as HfRepoFileEntry[];
      if (!Array.isArray(treeJson)) throw new HfResolverError("network_error", "Hugging Face tree page was not a file list.");

      const remaining = HF_MAX_REPO_FILES - entries.length;
      entries.push(...treeJson.slice(0, remaining));
      const nextUrl = nextTreePageUrl(treeResp.headers.get("link"), treeUrl, allowedTreeHosts);
      if (treeJson.length > remaining || (entries.length >= HF_MAX_REPO_FILES && nextUrl)) {
        treeListingTruncated = true;
        break;
      }
      treeUrl = nextUrl;
    }
  } catch (err) {
    // Only fall back to siblings if tree endpoint is 404; rethrow security/auth/network errors
    if (entries.length > 0) throw err;
    if (err instanceof HfResolverError && err.code === "not_found_404" && Array.isArray(meta.siblings)) {
      entries = meta.siblings.map((s) => ({ path: s.rfilename, type: "file", size: s.size, lfs: s.lfs }));
      siblingFallback=true;

    } else {
      throw err;
    }
  }

  // Fetch config.json if present to resolve auto_map custom Python files
  let configJson: Record<string, unknown> | null = null;
  let configResolutionWarning:string|null=null;
  const selectionFileReads:NonNullable<ResolvedHfRepo["selection_file_reads"]>=[];
  const configEntry = entries.find((e) => e.path === "config.json" && inspectRepoPathSafety(e).safe);
  if (configEntry && Number.isSafeInteger(configEntry.size) && Number(configEntry.size) > 0) {
    const budget=opts.byteBudget??{limit:1024*1024,used:0};
    const before=budget.used;
    try {
      const lfsSha = configEntry.lfs?.oid?.replace(/^sha256:/, "").match(/^[a-f0-9]{64}$/i)?.[0];
      const cfg = await readHfFileRange(parsed, resolvedSha, "config.json", Number(configEntry.size), {
        ...opts,
        byteBudget: budget,
        maxBytes: 1024 * 1024,
        expectedSha256: lfsSha,
      });
      configJson = JSON.parse(cfg.bytes.toString("utf8")) as Record<string, unknown>;
    } catch {
      configJson = null;
      configResolutionWarning="auto_map_not_resolved: root config could not be verified or parsed; declared runtime references may be incomplete";
    } finally {
      selectionFileReads.push({path:configEntry.path,bytes_read:budget.used-before});
    }
  }

  const selectionPlan = selectSecurityRelevantFiles(entries, configJson);
  if(configResolutionWarning)selectionPlan.metadata_warnings.push(configResolutionWarning);
  const digestByPath=new Map(entries.map(entry=>[entry.path,entry.lfs?.oid?.replace(/^sha256:/, "").match(/^[a-f0-9]{64}$/i)?.[0]]));
  for(const file of [...selectionPlan.selected,...selectionPlan.skipped])if(digestByPath.get(file.path))file.expected_sha256=digestByPath.get(file.path);

  if (treeListingTruncated) {
    selectionPlan.truncated_listing = true;
    selectionPlan.metadata_warnings.push(`tree_listing_capped_at_${HF_MAX_REPO_FILES}_files`);
  }
  if(siblingFallback){selectionPlan.truncated_listing=true;selectionPlan.metadata_warnings.push("tree_listing_unavailable: publisher sibling metadata may omit files");}
  const result: ResolvedHfRepo = {
    parsed,
    resolved_sha: resolvedSha,
    gated: meta.gated ?? false,
    private_repo: Boolean(meta.private),
    selection_plan: selectionPlan,
    selection_file_reads: selectionFileReads,
    from_cache: false,
  };

  if (cacheMetaPath && opts.cacheDir) {
    fs.mkdirSync(opts.cacheDir, { recursive: true });
    fs.writeFileSync(cacheMetaPath, JSON.stringify(result, null, 2), "utf8");
  }

  return result;
}

export interface DownloadedHfFile {
  repo_id: string;
  resolved_sha: string;
  file_path: string;
  sha256: string;
  size_bytes: number;
  bytes: Buffer;
  resumed: boolean;
  from_cache: boolean;
  lfs_pointer_detected: boolean;
  checksum_status: "sha256_verified" | "sha256_computed_only";
}

/** Read a complete small Hub file using one bounded HTTP Range request, never a file download. */
export async function readHfFileRange(
  parsed: ParsedHfReference,
  resolvedSha: string,
  filePath: string,
  fileSize: number,
  opts: HfClientOptions & { expectedSha256?: string } = {},
): Promise<DownloadedHfFile> {
  const maxBytes = opts.maxBytes ?? 25 * 1024 * 1024;
  if(fileSize===0){
    const empty=await downloadHfFileImpl(parsed,resolvedSha,filePath,{...opts,cacheDir:undefined,maxBytes:0,rejectUnresolvedLfsPointer:true});
    if(empty.size_bytes!==0)throw new HfResolverError('network_error','Hub reported an empty file but returned content.');
    return empty;
  }
  if (!Number.isSafeInteger(fileSize) || fileSize <= 0 || fileSize > maxBytes) {
    throw new HfResolverError("size_cap_exceeded", `Range-read file size ${fileSize} is outside the permitted 1..${maxBytes} byte range.`);
  }
  const typePrefix = parsed.repo_type === "model" ? "" : `${parsed.repo_type}s/`;
  const repoPath = parsed.repo_id.split("/").map(encodeURIComponent).join("/");
  const file = filePath.split("/").map(encodeURIComponent).join("/");
  const baseUrl = (opts.baseUrl || "https://huggingface.co").replace(/\/$/, "");
  const url = `${baseUrl}/${typePrefix}${repoPath}/resolve/${encodeURIComponent(resolvedSha)}/${file}`;
  let ranged;
  try {
    ranged = await readHttpRange(url, 0, fileSize - 1, {
      allowedHosts: [...new Set([...DEFAULT_HF_HOSTS, ...(opts.allowedHosts || []), new URL(baseUrl).hostname])],
      maxBytes,
      timeoutMs: opts.timeoutMs,
      max429Retries: opts.maxRetries,
      retryBaseMs: opts.retryBaseMs,
      headers: opts.token ? { Authorization: `Bearer ${opts.token}` } : undefined,
      allowLoopbackForTests: opts.allowLoopbackForTests,
      byteBudget: opts.byteBudget,
      signal:opts.signal,
    });
  } catch (error) {
    throw new HfResolverError("network_error", error instanceof Error ? scrubSecrets(error.message) : "Hub range read failed.");
  }
  if (ranged.total_bytes !== fileSize) throw new HfResolverError("network_error", `Hub metadata size ${fileSize} does not match range response size ${ranged.total_bytes}.`);
  const pointer = parseGitLfsPointer(ranged.bytes);
  if (pointer.is_pointer) throw new HfResolverError("malicious_metadata", "Hub returned an unresolved Git LFS pointer instead of the model file.");
  const digest = sha256Hex(ranged.bytes);
  if (opts.expectedSha256 && digest !== opts.expectedSha256.toLowerCase()) {
    throw new HfResolverError("malicious_metadata", "Hub file SHA-256 does not match the pinned repository metadata.");
  }
  return {
    repo_id: parsed.repo_id,
    resolved_sha: resolvedSha,
    file_path: filePath,
    sha256: digest,
    size_bytes: ranged.bytes.length,
    bytes: ranged.bytes,
    resumed: false,
    from_cache: false,
    lfs_pointer_detected: false,
    checksum_status: opts.expectedSha256 ? "sha256_verified" : "sha256_computed_only",
  };
}

/**
 * Streaming Hugging Face file download with:
 * - Hard size cap (`maxBytes`) enforced during stream read (aborts before OOM)
 * - Automatic HTTP Range resume on mid-stream interruption
 * - Git-LFS pointer detection (flags unresolved stubs instead of silently scanning pointer text as model weights)
 * - SHA-256 / ETag verification
 * - Revision-keyed local cache (reuses on same SHA, invalidates automatically on new SHA)
 */
async function downloadHfFileImpl(
  parsed: ParsedHfReference,
  resolvedSha: string,
  filePath: string,
  opts: HfClientOptions & { expectedSha256?: string; rejectUnresolvedLfsPointer?: boolean } = {},
): Promise<DownloadedHfFile> {
  const safety = inspectRepoPathSafety({ path: filePath, type: "file" });
  if (!safety.safe) {
    throw new HfResolverError("malicious_metadata", `Blocked unsafe file path '${filePath}' (${safety.reason}).`);
  }

  const maxBytes = opts.maxBytes ?? 50 * 1024 * 1024;
  const cacheBlobPath = opts.cacheDir
    ? path.join(opts.cacheDir, "blobs", sha256Hex(`${parsed.repo_type}:${parsed.repo_id}:${resolvedSha}:${filePath}`))
    : null;

  if (cacheBlobPath && fs.existsSync(cacheBlobPath)) {
    const cacheStat = fs.statSync(cacheBlobPath);
    if (cacheStat.isFile() && cacheStat.size <= maxBytes) {
      const bytes = fs.readFileSync(cacheBlobPath);
      const actualSha = sha256Hex(bytes);
      const ptr = parseGitLfsPointer(bytes);
      if ((!opts.expectedSha256 || actualSha === opts.expectedSha256.toLowerCase()) && !(ptr.is_pointer && opts.rejectUnresolvedLfsPointer)) {
        return {
          repo_id: parsed.repo_id,
          resolved_sha: resolvedSha,
          file_path: filePath,
          sha256: actualSha,
          size_bytes: bytes.length,
          bytes,
          resumed: false,
          from_cache: true,
          lfs_pointer_detected: ptr.is_pointer,
          checksum_status: opts.expectedSha256 ? "sha256_verified" : "sha256_computed_only",
        };
      }
    }
  }

  if (opts.offlineMode) {
    throw new HfResolverError("offline_cache_miss", `Offline mode enabled and blob not cached: ${filePath}@${resolvedSha}`);
  }

  const baseUrl = (opts.baseUrl || "https://huggingface.co").replace(/\/+$/, "");
  const typeSeg = parsed.repo_type === "dataset" ? "datasets/" : parsed.repo_type === "space" ? "spaces/" : "";
  const encodedPath = filePath.split("/").map(encodeURIComponent).join("/");
  const fileUrl = `${baseUrl}/${typeSeg}${parsed.repo_id}/resolve/${encodeURIComponent(resolvedSha)}/${encodedPath}`;

  const chunks: Buffer[] = [];
  let downloaded = 0;
  let expectedTotal: number | null = null;
  let resumed = false;
  let etagHash: string | null = null;

  for (let resumeAttempt = 0; resumeAttempt < 3; resumeAttempt++) {
    const rangeHeaders: Record<string, string> = downloaded > 0 ? { Range: `bytes=${downloaded}-` } : {};
    const resp = await fetchWithGuardAndRetry(fileUrl, opts, rangeHeaders);

    if (downloaded > 0 && resp.status === 206) {
      resumed = true;
    } else if (downloaded > 0 && resp.status === 200) {
      // Server ignored Range header; reset cleanly
      chunks.length = 0;
      downloaded = 0;
    }

    const contentLenHeader = resp.headers.get("content-length");
    if (contentLenHeader && /^\d+$/.test(contentLenHeader)) {
      const len = Number(contentLenHeader);
      if (downloaded === 0) expectedTotal = len;
      if (downloaded + len > maxBytes) {
        throw new HfResolverError("size_cap_exceeded", `File '${filePath}' size (${downloaded + len} bytes) exceeds cap (${maxBytes} bytes).`);
      }
    }

    const xLinkedEtag = resp.headers.get("x-linked-etag") || resp.headers.get("etag");
    const responseHost = resp.url ? canonicalizeHostname(new URL(resp.url).hostname) : "";
    // Hugging Face Xet CDN ETags are Xet object hashes, not SHA-256 digests of
    // the downloaded bytes. Keep strict ETag checks for ordinary LFS/files,
    // but never mislabel an opaque Xet object hash as a byte checksum.
    const opaqueXetEtag = /(^|\.)xethub\.hf\.co$/i.test(responseHost) || /(^|\.)cdn\.hf\.co$/i.test(responseHost);
    if (xLinkedEtag && !opaqueXetEtag) {
      const clean = xLinkedEtag.replace(/^W\//i, "").replace(/^"+|"+$/g, "").toLowerCase();
      if (/^[0-9a-f]{64}$/.test(clean)) etagHash = clean;
    }

    if (!resp.body) {
      const buf = Buffer.from(await resp.arrayBuffer());
      if (downloaded + buf.length > maxBytes) {
        throw new HfResolverError("size_cap_exceeded", `File '${filePath}' exceeded maxBytes cap (${maxBytes}).`);
      }
      chunks.push(buf);
      downloaded += buf.length;
      break;
    }

    const reader = resp.body.getReader();
    let streamInterrupted = false;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.from(value);
        downloaded += buf.length;
        if (downloaded > maxBytes) {
          await reader.cancel();
          throw new HfResolverError("size_cap_exceeded", `Streamed file '${filePath}' exceeded cap (${maxBytes} bytes).`);
        }
        chunks.push(buf);
      }
    } catch (err) {
      if (err instanceof HfResolverError) throw err;
      streamInterrupted = true;
    }

    if (!streamInterrupted && (expectedTotal === null || downloaded >= expectedTotal)) {
      break;
    }
    if (resumeAttempt === 2 && expectedTotal !== null && downloaded < expectedTotal) {
      throw new HfResolverError("network_error", `Truncated stream after resume retries (${downloaded}/${expectedTotal} bytes).`);
    }
  }

  const finalBytes = Buffer.concat(chunks);
  const actualSha = sha256Hex(finalBytes);
  const ptr = parseGitLfsPointer(finalBytes);

  if (ptr.is_pointer && opts.rejectUnresolvedLfsPointer) {
    throw new HfResolverError(
      "lfs_pointer_unresolved",
      `Downloaded Git-LFS pointer stub instead of actual model blob for '${filePath}' (pointer oid=${ptr.oid_sha256}).`,
    );
  }

  const expected = opts.expectedSha256?.toLowerCase() || (!ptr.is_pointer ? etagHash : null);
  if (expected && actualSha !== expected) {
    throw new HfResolverError(
      "checksum_mismatch",
      `Checksum mismatch for '${filePath}': expected ${expected}, got ${actualSha}.`,
    );
  }

  if (cacheBlobPath && opts.cacheDir) {
    fs.mkdirSync(path.dirname(cacheBlobPath), { recursive: true });
    fs.writeFileSync(cacheBlobPath, finalBytes);
  }

  return {
    repo_id: parsed.repo_id,
    resolved_sha: resolvedSha,
    file_path: filePath,
    sha256: actualSha,
    size_bytes: finalBytes.length,
    bytes: finalBytes,
    resumed,
    from_cache: false,
    lfs_pointer_detected: ptr.is_pointer,
    checksum_status: expected ? "sha256_verified" : "sha256_computed_only",
  };
}

/** Disk-capacity-guarded wrapper around the bounded Hub file downloader. */
export async function downloadHfFile(
  parsed: ParsedHfReference,
  resolvedSha: string,
  filePath: string,
  opts: HfClientOptions & { expectedSha256?: string; rejectUnresolvedLfsPointer?: boolean } = {},
): Promise<DownloadedHfFile> {
  if (!opts.cacheDir) return downloadHfFileImpl(parsed, resolvedSha, filePath, opts);
  const quotaRoot = platformScratchDir();
  const maxBytes = opts.maxBytes ?? 50 * 1024 * 1024;
  const cacheBlobPath = path.join(
    opts.cacheDir,
    "blobs",
    sha256Hex(`${parsed.repo_type}:${parsed.repo_id}:${resolvedSha}:${filePath}`),
  );
  try {
    const stat = fs.statSync(cacheBlobPath);
    if (stat.isFile() && stat.size <= maxBytes) {
      const cached = fs.readFileSync(cacheBlobPath);
      const hashMatches = !opts.expectedSha256 || sha256Hex(cached) === opts.expectedSha256.toLowerCase();
      const pointerAllowed = !opts.rejectUnresolvedLfsPointer || !parseGitLfsPointer(cached).is_pointer;
      if (hashMatches && pointerAllowed) return downloadHfFileImpl(parsed, resolvedSha, filePath, opts);
    }
  } catch { /* Cache miss; reserve scratch before reading a network body. */ }
  const release = reserveScratchBytes(quotaRoot, maxBytes);
  try {
    return await downloadHfFileImpl(parsed, resolvedSha, filePath, opts);
  } finally {
    release();
  }
}
