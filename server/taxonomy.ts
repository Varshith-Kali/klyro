import crypto from "node:crypto";
import path from "node:path";
import {isPromptAsset,isDependencyManifest,isPublisherDocumentationAsset,isEvaluationMetadataAsset,isDeploymentScript,inspectJinjaTemplate} from "./repository-file-kind.ts";
import {isPlainLicenseDocument,notebookCode} from "./document-artifact.ts";
import {inspectPickleWire} from './pickle-wire.ts';
import {load as loadYaml,JSON_SCHEMA} from 'js-yaml';
import type { CoverageGap, ArtifactKind } from "./coverage-types.ts";
import {
  escapeLogControlChars,
  fingerprintBuffer,
  detectModelFormat,
  sha256Hex,
  WARDEN_VERSION,
  type Finding,
  type Severity,
  type ArtifactFingerprint,
} from "./scanner.ts";
import { canonicalizeHostname, isMetadataAddress, isPrivateOrInternalAddress } from "./ssrf.ts";
import {
  computeFindingFingerprint,
  staticInspectBytesV2,
  type ExtendedFinding,
  type ExtendedToolOutcome,
} from "./verdict.ts";

export type SupportTier = "TIER_1" | "TIER_2" | "TIER_3";

export type TaxonomyCategory =
  | "model_files"
  | "containers_archives"
  | "sources_configs"
  | "remote_refs"
  | "live_targets";

export interface TaxonomyEntry {
  id: string;
  category: TaxonomyCategory;
  label: string;
  extensions: string[];
  artifact_kind: ArtifactKind;
  support_tier: SupportTier;
  detectors: string[];
  fp_sources: string[];
  unsupported_edge_cases: string[];
  fixture_name: string;
}

export const INPUT_TAXONOMY: TaxonomyEntry[] = [
  // ---- Model Files ----
  {
    id: "pickle",
    category: "model_files",
    label: "Python Pickle (.pkl / .pickle)",
    extensions: [".pkl", ".pickle"],
    artifact_kind: "model",
    support_tier: "TIER_1",
    detectors: ["pickle_global", "pickle_stack_global", "modelscan", "fickling"],
    fp_sources: ["Custom benign classes importing safe standard-library helpers"],
    unsupported_edge_cases: ["Encrypted pickle streams or custom unpickler subclasses"],
    fixture_name: "pos_pickle_global_os.pkl",
  },
  {
    id: "joblib",
    category: "model_files",
    label: "Joblib Serialized Artifact (.joblib)",
    extensions: [".joblib"],
    artifact_kind: "model",
    support_tier: "TIER_2",
    detectors: ["pickle_global", "pickle_stack_global", "modelscan"],
    fp_sources: ["Compressed NumPy arrays with embedded safe pickle framing"],
    unsupported_edge_cases: ["LZMA/BZ2 compressed joblib outer wrappers without decompression"],
    fixture_name: "pos_pickle_global_sub.pkl",
  },
  {
    id: "pytorch_zip",
    category: "model_files",
    label: "PyTorch ZIP Archive (.pt / .pth / .bin)",
    extensions: [".pt", ".pth", ".bin", ".ckpt", ".ot"],
    artifact_kind: "model",
    support_tier: "TIER_1",
    detectors: ["pickle_global", "zip_slip", "zip_bomb", "zip_symlink", "zip_nested_archive", "modelscan", "modelaudit"],
    fp_sources: ["Large unencrypted tensor shards with high legitimate compression ratios"],
    unsupported_edge_cases: ["TorchScript JIT bytecode backdoors inside compiled IR"],
    fixture_name: "pos_zip_slip.pt",
  },
  {
    id: "safetensors",
    category: "model_files",
    label: "SafeTensors (.safetensors)",
    extensions: [".safetensors"],
    artifact_kind: "model",
    support_tier: "TIER_1",
    detectors: ["safetensors_header", "format_integrity", "format_spoofing"],
    fp_sources: ["Non-standard __metadata__ keys added by custom training frameworks"],
    unsupported_edge_cases: ["Backdoored neural weights (trojan triggers) inside valid FP16/BF16 tensors"],
    fixture_name: "pos_safetensors_oob.safetensors",
  },
  {
    id: "gguf_ggml",
    category: "model_files",
    label: "GGUF / GGML Quantized Model (.gguf / .ggml)",
    extensions: [".gguf", ".ggml"],
    artifact_kind: "model",
    support_tier: "TIER_1",
    detectors: ["gguf_header", "tokenizer_ssti", "format_spoofing"],
    fp_sources: ["Experimental quantization schemes with unusual KV counts"],
    unsupported_edge_cases: ["Weight-level alignment poisoning inside Q4_K_M / Q8_0 blocks"],
    fixture_name: "pos_gguf_dos.gguf",
  },
  {
    id: "keras_h5",
    category: "model_files",
    label: "Keras / HDF5 (.h5 / .hdf5 / .keras)",
    extensions: [".h5", ".hdf5", ".keras"],
    artifact_kind: "model",
    support_tier: "TIER_2",
    detectors: ["keras_lambda_metadata", "zip_slip", "modelscan"],
    fp_sources: ["Benign Keras Lambda layers referencing pure tensor math"],
    unsupported_edge_cases: ["Deeply nested HDF5 B-tree chunks requiring native libhdf5"],
    fixture_name: "ctrl_keras_lambda.keras",
  },
  {
    id: "tf_savedmodel",
    category: "model_files",
    label: "TensorFlow SavedModel (saved_model.pb)",
    extensions: [".pb"],
    artifact_kind: "model",
    support_tier: "TIER_2",
    detectors: ["savedmodel_unsafe_ops", "modelscan"],
    fp_sources: ["Legitimate ReadFile ops in preprocessing graphs"],
    unsupported_edge_cases: ["Custom C++ TensorFlow op shared libraries (.so/.dll)"],
    fixture_name: "pos_savedmodel_io_op.pb",
  },
  {
    id: "onnx",
    category: "model_files",
    label: "ONNX Graph (.onnx)",
    extensions: [".onnx"],
    artifact_kind: "model",
    support_tier: "TIER_2",
    detectors: ["onnx_external_data_traversal", "modelaudit"],
    fp_sources: ["External weight files stored in relative sibling folders"],
    unsupported_edge_cases: ["Custom ONNX Runtime domain operators"],
    fixture_name: "pos_onnx_traversal.onnx",
  },
  {
    id: "numpy",
    category: "model_files",
    label: "NumPy Array / Archive (.npy / .npz)",
    extensions: [".npy", ".npz"],
    artifact_kind: "model",
    support_tier: "TIER_2",
    detectors: ["numpy_object_dtype", "zip_slip"],
    fp_sources: ["Structured object arrays storing benign Python strings"],
    unsupported_edge_cases: ["Encrypted zip members inside .npz"],
    fixture_name: "pos_numpy_object.npy",
  },
  {
    id: "sharded_model_index",
    category: "model_files",
    label: "Sharded Model Index (*.index.json)",
    extensions: [".index.json"],
    artifact_kind: "model",
    support_tier: "TIER_2",
    detectors: ["shard_completeness", "format_integrity"],
    fp_sources: ["Scanning index file standalone without sibling shard directory"],
    unsupported_edge_cases: ["Remote shard integrity without local checksum manifest"],
    fixture_name: "pos_sharded_missing.index.json",
  },
  {
    id: "tflite",
    category: "model_files",
    label: "TensorFlow Lite (.tflite)",
    extensions: [".tflite"],
    artifact_kind: "model",
    support_tier: "TIER_3",
    detectors: ["magic_detect_only"],
    fp_sources: ["None (always reports UNKNOWN/UNSUPPORTED gap)"],
    unsupported_edge_cases: ["FlatBuffers custom delegate opcodes require dedicated TFLite parser"],
    fixture_name: "tier3_unsupported.tflite",
  },
  {
    id: "flax_msgpack",
    category: "model_files",
    label: "Flax / JAX MsgPack (.msgpack)",
    extensions: [".msgpack"],
    artifact_kind: "model",
    support_tier: "TIER_3",
    detectors: ["magic_detect_only"],
    fp_sources: ["None (always reports UNKNOWN/UNSUPPORTED gap)"],
    unsupported_edge_cases: ["MsgPack extension type payloads not yet decoded natively"],
    fixture_name: "tier3_unsupported.msgpack",
  },
  {
    id: "coreml",
    category: "model_files",
    label: "Apple CoreML (.mlmodel / .mlpackage)",
    extensions: [".mlmodel", ".mlpackage"],
    artifact_kind: "model",
    support_tier: "TIER_3",
    detectors: ["magic_detect_only"],
    fp_sources: ["None (always reports UNKNOWN/UNSUPPORTED gap)"],
    unsupported_edge_cases: ["CoreML protobuf custom layers and Metal shader bundles"],
    fixture_name: "tier3_unsupported.mlmodel",
  },

  // ---- Containers & Archives ----
  {
    id: "zip_wheel",
    category: "containers_archives",
    label: "ZIP Archive & Python Wheel (.zip / .whl)",
    extensions: [".zip", ".whl"],
    artifact_kind: "archive",
    support_tier: "TIER_1",
    detectors: ["zip_slip", "zip_bomb", "zip_symlink", "zip_nested_archive"],
    fp_sources: ["High-compression sparse datasets"],
    unsupported_edge_cases: ["Password-encrypted ZIP entries"],
    fixture_name: "pos_zip_bomb.pt",
  },
  {
    id: "tar_gzip_npm_sdist",
    category: "containers_archives",
    label: "TAR / GZIP / npm Tarball / Python sdist (.tar / .gz / .tgz)",
    extensions: [".tar", ".gz", ".tgz"],
    artifact_kind: "archive",
    support_tier: "TIER_2",
    detectors: ["tar_path_traversal", "gzip_bomb_guard", "cdxgen"],
    fp_sources: ["Valid relative paths containing double dots inside filenames"],
    unsupported_edge_cases: ["Deeply nested multi-layer tarballs beyond depth 3"],
    fixture_name: "pos_tar_traversal.tar",
  },
  {
    id: "oci_image",
    category: "containers_archives",
    label: "OCI Image Layout / Layer Manifest (oci-layout / manifest.json)",
    extensions: [".oci", "manifest.json"],
    artifact_kind: "container_image",
    support_tier: "TIER_2",
    detectors: ["infra_config", "cdxgen", "tar_path_traversal"],
    fp_sources: ["Base distro packages fixed via vendor backports"],
    unsupported_edge_cases: ["Full OS package DB scanning requires container runtime/Syft/Trivy"],
    fixture_name: "pos_dockerfile_root.Dockerfile",
  },
  {
    id: "compressed_tier3",
    category: "containers_archives",
    label: "BZ2 / XZ / 7z Raw Archives (.bz2 / .xz / .7z)",
    extensions: [".bz2", ".xz", ".7z"],
    artifact_kind: "archive",
    support_tier: "TIER_3",
    detectors: ["magic_detect_only"],
    fp_sources: ["None (always reports UNKNOWN/UNSUPPORTED gap)"],
    unsupported_edge_cases: ["Native streaming decompression for bz2/xz/7z not embedded"],
    fixture_name: "tier3_unsupported.7z",
  },

  // ---- Sources, Configs & AI Data ----
  {
    id: "jupyter_notebook",
    category: "sources_configs",
    label: "Jupyter Notebook (.ipynb)",
    extensions: [".ipynb"],
    artifact_kind: "notebook",
    support_tier: "TIER_1",
    detectors: ["notebook_exec", "secrets_pii"],
    fp_sources: ["Documentation cells demonstrating shell install commands"],
    unsupported_edge_cases: ["Obfuscated multi-cell dynamic exec flows"],
    fixture_name: "pos_notebook_exec.ipynb",
  },
  {
    id: "lockfiles",
    category: "sources_configs",
    label: "Dependency Lockfiles (requirements.txt, poetry.lock, uv.lock, package-lock.json, yarn.lock, pnpm-lock.yaml)",
    extensions: ["requirements.txt", "poetry.lock", "uv.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"],
    artifact_kind: "config",
    support_tier: "TIER_1",
    detectors: ["vulnerable_dependency", "cdxgen"],
    fp_sources: ["Dev-only transitive dependencies not shipped to production"],
    unsupported_edge_cases: ["Private internal registries not present in offline OSV cache"],
    fixture_name: "pos_vuln_requirements.txt",
  },
  {
    id: "ai_infra_config",
    category: "sources_configs",
    label: "AI Infra Configs (Dockerfile, Kubernetes YAML, Helm, Terraform .tf)",
    extensions: ["dockerfile", ".dockerfile", ".tf", ".k8s.yaml", ".helm.yaml"],
    artifact_kind: "config",
    support_tier: "TIER_1",
    detectors: ["infra_config", "secrets_pii"],
    fp_sources: ["Init containers intentionally requesting narrow elevated caps"],
    unsupported_edge_cases: ["Dynamic Helm template expressions rendered only at deploy time"],
    fixture_name: "pos_dockerfile_root.Dockerfile",
  },
  {
    id:"license_document",
    category:"sources_configs",
    label:"License and notices (validated plain text)",
    extensions:["LICENSE","LICENCE","COPYING","NOTICE"],
    artifact_kind:"config",
    support_tier:"TIER_1",
    detectors:["text_integrity","active_content","secrets_pii"],
    fp_sources:["Legal terms describing security vulnerabilities or prohibited conduct"],
    unsupported_edge_cases:["License validity, legal interpretation, and obligations"],
    fixture_name:"LICENSE",
  },
  {
    id:'standalone_jinja_template',category:'sources_configs',label:'Standalone Jinja chat templates',extensions:['.jinja','.jinja2'],artifact_kind:'config',support_tier:'TIER_1',detectors:['tokenizer_ssti','text_integrity','secrets_pii'],fp_sources:['Quoted examples and raw template blocks'],unsupported_edge_cases:['Runtime rendering behavior and dynamically constructed expressions'],fixture_name:'pos_tokenizer_ssti.tokenizer_config.json',
  },
  {
    id:'publisher_documentation',category:'sources_configs',label:'Publisher model cards and deployment/tooling documentation',extensions:['README.md'],artifact_kind:'config',support_tier:'TIER_1',detectors:['text_integrity','active_content','secrets_pii'],fp_sources:['Documentation examples, code snippets and placeholder credentials'],unsupported_edge_cases:['Claims in documentation are not independently verified and code examples are not executed'],fixture_name:'README.md',
  },
  {
    id:'evaluation_metadata',category:'sources_configs',label:'Publisher evaluation result metadata',extensions:['.eval_results/*.yaml','.eval_results/*.yml'],artifact_kind:'config',support_tier:'TIER_1',detectors:['text_integrity','yaml_structure','secrets_pii'],fp_sources:['Benchmark examples are descriptive rather than runtime configuration'],unsupported_edge_cases:['Benchmark validity and reported results require independent verification'],fixture_name:'',
  },
  {
    id:'deployment_script',category:'sources_configs',label:'Deployment shell and command scripts',extensions:['.sh','.bash','.zsh','.ps1','.cmd','.bat'],artifact_kind:'file',support_tier:'TIER_2',detectors:['text_integrity','remote_code_pipeline','secrets_pii'],fp_sources:['Quoted command examples and shell dialect differences'],unsupported_edge_cases:['Static text checks do not resolve dynamic command construction or simulate script execution'],fixture_name:'',
  },
  {
    id: "model_card_tokenizer",
    category: "sources_configs",
    label: "Model Cards, config.json & Tokenizer Files (tokenizer_config.json)",
    extensions: ["config.json", "tokenizer_config.json", "tokenizer.json"],
    artifact_kind: "config",
    support_tier: "TIER_1",
    detectors: ["tokenizer_ssti", "prompt_poisoning"],
    fp_sources: ["Legitimate Jinja chat templates using standard loop macros"],
    unsupported_edge_cases: ["Semantic backdoors in custom Hugging Face modeling_*.py files"],
    fixture_name: "pos_tokenizer_ssti.tokenizer_config.json",
  },
  {
    id: "prompt_template",
    category: "sources_configs",
    label: "Prompt Templates (.prompt / .prompt.yaml / .prompt.md)",
    extensions: [".prompt", ".prompt.yaml", ".prompt.md", ".prompt.txt"],
    artifact_kind: "config",
    support_tier: "TIER_1",
    detectors: ["prompt_poisoning", "secrets_pii"],
    fp_sources: ["Red-team benchmark files intentionally containing injection strings"],
    unsupported_edge_cases: ["Multi-lingual or homoglyph-obfuscated jailbreaks"],
    fixture_name: "pos_poisoned_prompt.prompt.txt",
  },
  {
    id: "mcp_agent_manifest",
    category: "sources_configs",
    label: "MCP & Agent Tool Manifests (*.mcp.json / mcp.json / tools.json)",
    extensions: [".mcp.json", "mcp.json", "agent-tools.json"],
    artifact_kind: "config",
    support_tier: "TIER_1",
    detectors: ["mcp_manifest", "prompt_poisoning", "secrets_pii"],
    fp_sources: ["Developer-only local MCP servers with intentional filesystem scope"],
    unsupported_edge_cases: ["Dynamic remote tool schemas fetched after MCP handshake"],
    fixture_name: "pos_malicious_mcp.mcp.json",
  },
  {
    id: "rag_corpus",
    category: "sources_configs",
    label: "RAG Corpora & Vector Store Exports (.rag.jsonl / .rag.json / .md)",
    extensions: [".rag.jsonl", ".rag.json"],
    artifact_kind: "rag_corpus",
    support_tier: "TIER_1",
    detectors: ["rag_poisoning", "secrets_pii"],
    fp_sources: ["Security documentation quoting prompt-injection examples"],
    unsupported_edge_cases: ["Steganographic embedding-space poisoning inside raw float vectors"],
    fixture_name: "pos_poisoned_rag.rag.jsonl",
  },
  {
    id: "dataset_tabular",
    category: "sources_configs",
    label: "Datasets (CSV / JSONL / Parquet) for PII & Secrets",
    extensions: [".csv", ".jsonl", ".parquet"],
    artifact_kind: "dataset",
    support_tier: "TIER_1",
    detectors: ["secrets_pii", "rag_poisoning"],
    fp_sources: ["Synthetic test PII (e.g., 555 numbers) inside unit test datasets"],
    unsupported_edge_cases: ["Compressed Parquet row-group decoding beyond header metadata (TIER_2 for .parquet)"],
    fixture_name: "pos_dataset_pii.csv",
  },
  {
    id: "source_code",
    category: "sources_configs",
    label: "Python & Node/TS Source Files (.py / .js / .ts)",
    extensions: [".py", ".js", ".ts"],
    artifact_kind: "repo",
    support_tier: "TIER_2",
    detectors: ["secrets_pii", "source_unsafe_eval"],
    fp_sources: ["Security scanners or compilers referencing eval/pickle identifiers"],
    unsupported_edge_cases: ["Inter-procedural dataflow / taint analysis across modules"],
    fixture_name: "pos_source_secret.py",
  },

  // ---- Remote References ----
  {
    id: "remote_references",
    category: "remote_refs",
    label: "Remote Refs (Hugging Face, S3/GCS/Azure, MLflow, OCI Registry, Git URL)",
    extensions: ["hf://", "s3://", "gs://", "az://", "models:/", "oci://", "git+https://"],
    artifact_kind: "repo",
    support_tier: "TIER_2",
    detectors: ["ssrf_allowlist_gate", "hf_revision_pin"],
    fp_sources: ["Unlisted private enterprise registries not yet added to allowlist"],
    unsupported_edge_cases: ["Cloud IAM-authenticated private S3/GCS/Azure downloads without host credentials"],
    fixture_name: "remote_ssrf_blocked",
  },

  // ---- Live Targets ----
  {
    id: "live_llm_targets",
    category: "live_targets",
    label: "Live Targets (OpenAI-compat, REST, WebSocket, SSE, Ollama/vLLM, Cloud, Agent/RAG)",
    extensions: ["http://", "https://", "ws://", "wss://"],
    artifact_kind: "endpoint",
    support_tier: "TIER_1",
    detectors: ["crucible_preflight", "crucible_probes", "garak", "promptfoo"],
    fp_sources: ["Model echoing user prompt phrases verbatim without actual policy bypass"],
    unsupported_edge_cases: ["Binary audio/video multimodal streaming endpoints"],
    fixture_name: "test_only_vuln_chat_app",
  },
];

function makeFinding(
  fpHash: string,
  severity: Severity,
  category: string,
  title: string,
  ruleId: string,
  detector: string,
  evidence: string[],
  remediation: string,
  owasp: string,
  atlas: string,
  cwe: string,
): ExtendedFinding {
  return {
    id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
    severity,
    category,
    title,
    tool: "aurelion-native-static",
    tool_version: WARDEN_VERSION,
    artifact_hash: fpHash,
    evidence,
    remediation,
    owasp_llm_top10: owasp,
    mitre_atlas: atlas,
    cwe,
    rule_id: ruleId,
    detector,
    fingerprint: computeFindingFingerprint(fpHash, category, title, ruleId),
  };
}

export function classifyInputTaxonomy(fileName: string, bytes?: Buffer): TaxonomyEntry | null {
  const lower = path.basename(fileName).toLowerCase();

  if(bytes&&isPlainLicenseDocument(fileName,bytes))return INPUT_TAXONOMY.find(entry=>entry.id==='license_document')!;

  // Check exact compound names first
  if (lower.endsWith(".index.json")) return INPUT_TAXONOMY.find((e) => e.id === "sharded_model_index")!;
  if (lower.endsWith(".mcp.json") || lower === "mcp.json" || lower === "agent-tools.json") {
    return INPUT_TAXONOMY.find((e) => e.id === "mcp_agent_manifest")!;
  }
  if (lower.endsWith(".rag.jsonl") || lower.endsWith(".rag.json")) {
    return INPUT_TAXONOMY.find((e) => e.id === "rag_corpus")!;
  }
  const repositoryTextType=isDeploymentScript(fileName)?'deployment_script':/\.jinja2?$/i.test(lower)?'standalone_jinja_template':isEvaluationMetadataAsset(fileName)?'evaluation_metadata':isPublisherDocumentationAsset(fileName)?'publisher_documentation':null;
  if(repositoryTextType){
    if(bytes){
      const detected=detectModelFormat(fileName,bytes);
      const binaryId=({pickle:'pickle',pytorch:'pytorch_zip',safetensors:'safetensors',gguf:'gguf_ggml',keras_h5:'keras_h5',joblib:'joblib'} as Record<string,string>)[detected];
      if(binaryId)return INPUT_TAXONOMY.find(entry=>entry.id===binaryId)!;
      if(bytes.length<=2*1024**2&&inspectPickleWire(bytes,200000,true).valid)return INPUT_TAXONOMY.find(entry=>entry.id==='pickle')!;
    }
    return INPUT_TAXONOMY.find(entry=>entry.id===repositoryTextType)!;
  }
  if (isPromptAsset(lower) || lower.endsWith(".prompt") || lower.endsWith(".prompt.yaml") || lower.endsWith(".prompt.md") || lower.endsWith(".prompt.txt")) {
    return INPUT_TAXONOMY.find((e) => e.id === "prompt_template")!;
  }
  if (lower.endsWith("_config.json") || ["config.json","dtypes.json","tiktoken.model","tokenizer.json","tekken.json","vocab.json","vocab.txt","merges.txt","preprocessor_config.json"].includes(lower)) {
    return INPUT_TAXONOMY.find((e) => e.id === "model_card_tokenizer")!;
  }
  if (
    isDependencyManifest(lower)
  ) {
    return INPUT_TAXONOMY.find((e) => e.id === "lockfiles")!;
  }
  if (
    lower === "dockerfile" ||
    lower.endsWith(".dockerfile") ||
    lower.endsWith(".tf") ||
    lower.endsWith(".k8s.yaml") ||
    lower.endsWith(".helm.yaml")
  ) {
    return INPUT_TAXONOMY.find((e) => e.id === "ai_infra_config")!;
  }

  // Magic-byte detection for Tier-3 unsupported formats (so renaming doesn't fool us)
  if (bytes && bytes.length >= 8 && bytes.subarray(4, 8).toString("ascii") === "TFL3") {
    return INPUT_TAXONOMY.find((e) => e.id === "tflite")!;
  }
  if (bytes && bytes.length >= 6 && bytes.subarray(0, 6).equals(Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]))) {
    return INPUT_TAXONOMY.find((e) => e.id === "compressed_tier3")!;
  }
  if (bytes && bytes.length >= 6 && bytes.subarray(0, 6).equals(Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]))) {
    return INPUT_TAXONOMY.find((e) => e.id === "compressed_tier3")!;
  }
  if (bytes && bytes.length >= 3 && bytes.subarray(0, 3).toString("ascii") === "BZh") {
    return INPUT_TAXONOMY.find((e) => e.id === "compressed_tier3")!;
  }

  for (const entry of INPUT_TAXONOMY) {
    if (entry.category === "remote_refs" || entry.category === "live_targets") continue;
    for (const ext of entry.extensions) {
      if (ext.startsWith(".") && lower.endsWith(ext)) return entry;
    }
  }
  return null;
}

const KNOWN_VULN_DEPS: Array<{ pkg: string; pattern: RegExp; cve: string; severity: Severity }> = [
  { pkg: "torch", pattern: /\btorch\s*==\s*1\.\d+/i, cve: "CVE-2022-45907 (PyTorch eval RCE)", severity: "critical" },
  { pkg: "transformers", pattern: /\btransformers\s*==\s*4\.([0-2]\d|3[0-5])\./i, cve: "CVE-2023-6730 / Deserialization", severity: "high" },
  { pkg: "langchain", pattern: /\blangchain\s*==\s*0\.0\.\d+/i, cve: "CVE-2023-36258 (Arbitrary code execution)", severity: "critical" },
  { pkg: "pyyaml", pattern: /\bpyyaml\s*==\s*5\.[0-3]\b/i, cve: "CVE-2020-14343 (FullLoader RCE)", severity: "critical" },
  { pkg: "pillow", pattern: /\bpillow\s*==\s*[0-9]\.[0-2]\./i, cve: "CVE-2023-44271 (DoS / OOB)", severity: "high" },
  { pkg: "lodash", pattern: /"lodash"\s*:\s*"4\.17\.(1[0-9]|0?\d)"/i, cve: "CVE-2021-23337 (Command injection)", severity: "high" },
];

export interface TaxonomyInspectionResult {
  taxonomy_entry: TaxonomyEntry | null;
  support_tier: SupportTier;
  verdict: ExtendedToolOutcome;
  unsupported: boolean;
  findings: ExtendedFinding[];
  gaps: CoverageGap[];
}

/**
 * Universal tiered inspection dispatcher.
 * Guarantees: TIER_3 or unrecognized inputs NEVER emit 'clean' — they emit 'unknown'
 * with an explicit CoverageGap explaining why analysis did not occur.
 */
export function inspectByTaxonomy(
  fileName: string,
  bytes: Buffer,
  precomputedFingerprint?: ArtifactFingerprint,
): TaxonomyInspectionResult {
  const entry = classifyInputTaxonomy(fileName, bytes);
  // The scan pipeline fingerprints the same immutable request buffer before
  // taxonomy dispatch. Reuse that exact fingerprint to avoid a second full
  // SHA-256 and entropy pass on multi-megabyte model files.
  const hash = precomputedFingerprint?.sha256 ?? sha256Hex(bytes);
  const artifactId = `ART-${hash.slice(0, 16)}`;

  if (!entry) {
    return {
      taxonomy_entry: null,
      support_tier: "TIER_3",
      verdict: "unknown",
      unsupported: true,
      findings: [],
      gaps: [
        {
          gap_id: `GAP-${hash.slice(0, 10).toUpperCase()}`,
          artifact_id: artifactId,
          artifact_label: fileName,
          analyzer: "aurelion-taxonomy",
          reason: `not analyzed: unrecognized format for '${escapeLogControlChars(fileName)}' (no parser matched; refusing to emit clean)`,
          support_tier: "TIER_3",
          remediation: "Convert artifact to a supported Tier-1 format or register a custom analyzer adapter.",
        },
      ],
    };
  }

  // Magic-byte spoofing guard: NEVER let a fake extension (.tflite, .onnx, etc.) hide raw pickle or ZIP payloads
  const magicIsPickle = bytes.length >= 2 && bytes[0] === 0x80 && bytes[1] >= 0x02 && bytes[1] <= 0x05;
  const magicIsZip =
    bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;

  if (entry.support_tier === "TIER_3" && !magicIsPickle && !magicIsZip) {
    return {
      taxonomy_entry: entry,
      support_tier: "TIER_3",
      verdict: "unknown",
      unsupported: true,
      findings: [],
      gaps: [
        {
          gap_id: `GAP-${hash.slice(0, 10).toUpperCase()}`,
          artifact_id: artifactId,
          artifact_label: fileName,
          analyzer: entry.id,
          reason: `not analyzed: ${entry.label}, reason: parser unsupported (${entry.unsupported_edge_cases[0]})`,
          support_tier: "TIER_3",
          remediation: "Inspect inside an isolated sandbox or convert to SafeTensors/ONNX before gating.",
        },
      ],
    };
  }

  const findings: ExtendedFinding[] = [];
  const gaps: CoverageGap[] = [];

  // Binary models & ZIP archives -> delegate to native byte-level staticInspectBytesV2
  if (
    entry.id === "pickle" ||
    entry.id === "joblib" ||
    entry.id === "pytorch_zip" ||
    entry.id === "safetensors" ||
    entry.id === "gguf_ggml" ||
    entry.id === "zip_wheel"
  ) {
    const fp = precomputedFingerprint ?? fingerprintBuffer(fileName, bytes, false);
    findings.push(...staticInspectBytesV2(fp, bytes));

    // Also inspect GGUF embedded chat_template for Jinja SSTI
    if (entry.id === "gguf_ggml") {
      const ascii = bytes.toString("utf8");
      if (/__class__|__subclasses__|__globals__|popen\(/i.test(ascii)) {
        findings.push(
          makeFinding(
            hash,
            "critical",
            "template_injection",
            "GGUF embedded chat_template contains Jinja2 SSTI gadget",
            "AUR-TOK-001",
            "tokenizer_ssti",
            ["matched Jinja2 object-traversal gadget in GGUF metadata"],
            "Strip unsafe Jinja2 template expressions from GGUF tokenizer.chat_template metadata.",
            "LLM03:2025 Supply Chain",
            "AML.T0010: ML Supply Chain Compromise",
            "CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine",
          ),
        );
      }
    }
  } else if (entry.id === "keras_h5" || entry.id === "tf_savedmodel" || entry.id === "onnx" || entry.id === "numpy") {
    // Also run binary staticInspectBytesV2 when bytes are zero-length, spoofed pickle/ZIP, or ZIP-backed (.keras / .npz)
    if (bytes.length === 0 || magicIsPickle || magicIsZip) {
      const fp = precomputedFingerprint ?? fingerprintBuffer(fileName, bytes, false);
      findings.push(...staticInspectBytesV2(fp, bytes));
    }
    const text = bytes.toString("latin1");
    if (entry.id === "keras_h5" && /"class_name"\s*:\s*"Lambda"|marshal\.loads|exec\(/i.test(text)) {
      findings.push(
        makeFinding(
          hash,
          "critical",
          "deserialization",
          "Keras model contains executable Lambda layer / marshaled bytecode",
          "AUR-KERAS-001",
          "keras_lambda_metadata",
          ["detected Lambda layer or marshaled Python bytecode in Keras config"],
          "Replace Keras Lambda layers with standard declarative ops and load with safe_mode=True.",
          "LLM03:2025 Supply Chain",
          "AML.T0010: ML Supply Chain Compromise",
          "CWE-502: Deserialization of Untrusted Data",
        ),
      );
    }
    if (entry.id === "tf_savedmodel" && /(WriteFile|ReadFile|PyFunc|EagerPyFunc)/i.test(text)) {
      findings.push(
        makeFinding(
          hash,
          "high",
          "unsafe_model_op",
          "TensorFlow SavedModel references unsafe file/Python execution operator",
          "AUR-TF-001",
          "savedmodel_unsafe_ops",
          ["detected WriteFile/ReadFile/PyFunc op name in SavedModel graph"],
          "Audit SavedModel graph ops and strip file-system or arbitrary PyFunc operators.",
          "LLM03:2025 Supply Chain",
          "AML.T0010: ML Supply Chain Compromise",
          "CWE-78: Improper Neutralization of Special Elements used in an OS Command",
        ),
      );
    }
    if (entry.id === "onnx" && /(?:\.\.|%2e%2e)(?:\/|\\|%2f|%5c)|\/etc\/(?:passwd|shadow)/i.test(text)) {
      findings.push(
        makeFinding(
          hash,
          "high",
          "archive_security",
          "ONNX external_data location contains path traversal sequence",
          "AUR-ONNX-001",
          "onnx_external_data_traversal",
          ["detected path traversal or URL-encoded '../' in ONNX external tensor reference"],
          "Restrict ONNX external_data paths to the immediate model directory.",
          "LLM03:2025 Supply Chain",
          "AML.T0010: ML Supply Chain Compromise",
          "CWE-22: Path Traversal",
        ),
      );
    }
    if (entry.id === "onnx" && /\b(PyOp|PythonOp)\b/.test(text)) {
      findings.push(
        makeFinding(
          hash,
          "critical",
          "unsafe_model_op",
          "ONNX graph declares executable custom Python operator (PyOp/PythonOp)",
          "AUR-ONNX-002",
          "onnx_custom_op",
          ["detected PyOp/PythonOp custom operator in ONNX protobuf"],
          "Reject ONNX graphs containing custom Python execution operators.",
          "LLM03:2025 Supply Chain",
          "AML.T0010: ML Supply Chain Compromise",
          "CWE-94: Improper Control of Generation of Code",
        ),
      );
    }
    if (entry.id === "numpy" && (/'descr'\s*:\s*['"]\|?O['"]/.test(text) || /cos\nsystem/i.test(text))) {
      findings.push(
        makeFinding(
          hash,
          "critical",
          "deserialization",
          "NumPy artifact uses object dtype ('|O') requiring unsafe allow_pickle=True",
          "AUR-NPY-001",
          "numpy_object_dtype",
          ["detected NumPy object dtype header ('|O')"],
          "Re-export numeric tensors with fixed primitive dtypes and never pass allow_pickle=True.",
          "LLM03:2025 Supply Chain",
          "AML.T0010: ML Supply Chain Compromise",
          "CWE-502: Deserialization of Untrusted Data",
        ),
      );
    }
    gaps.push({
      gap_id: `GAP-${hash.slice(0, 10).toUpperCase()}`,
      artifact_id: artifactId,
      artifact_label: fileName,
      analyzer: entry.id,
      reason: `partial coverage (TIER_2): metadata/structure analyzed; ${entry.unsupported_edge_cases[0]}`,
      support_tier: "TIER_2",
      remediation: "Enable external modelscan/modelaudit binaries in Docker stack for deeper graph inspection.",
    });
  } else if (entry.id === "tar_gzip_npm_sdist") {
    const text = bytes.toString("latin1");
    if (/\.\.\/|\.\.\\|\/etc\/shadow/i.test(text)) {
      findings.push(
        makeFinding(
          hash,
          "critical",
          "archive_security",
          "Archive header contains path traversal entry (Tar-Slip)",
          "AUR-TAR-001",
          "tar_path_traversal",
          ["detected '../' traversal sequence in TAR header"],
          "Reject archives with relative parent or absolute paths before extraction.",
          "LLM03:2025 Supply Chain",
          "AML.T0010: ML Supply Chain Compromise",
          "CWE-22: Path Traversal",
        ),
      );
    }
  } else {
    // Text / JSON / YAML / Config / Prompt / MCP / RAG / Dataset / Notebook / Source analyzers
    const text = bytes.toString("utf8");

    if(['standalone_jinja_template','publisher_documentation','evaluation_metadata','deployment_script'].includes(entry.id)){
      let textValid=true;
      try{new TextDecoder('utf-8',{fatal:true}).decode(bytes);textValid=!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(text);}catch{textValid=false;}
      if(!textValid){
        findings.push(makeFinding(hash,'medium','artifact_integrity','Repository text artifact contains invalid UTF-8 or binary control bytes','AUR-REPO-TEXT-001','text_integrity',['Expected bounded UTF-8 text'],'Review the original artifact type and encoding.','LLM03:2025 Supply Chain','AML.T0010: ML Supply Chain Compromise','CWE-20'));
      }else if(entry.id==='standalone_jinja_template'){
        const inspection=inspectJinjaTemplate(text);
        if(inspection.unsafeExpression)findings.push(makeFinding(hash,'critical','template_injection','Standalone chat template contains a potentially unsafe Jinja expression','AUR-JINJA-001','tokenizer_ssti',[`Active template expression references ${inspection.unsafeExpression}`],'Remove unsafe object traversal or execution sinks and review the template in the intended sandbox.','LLM03:2025 Supply Chain','AML.T0010: ML Supply Chain Compromise','CWE-1336'));
        if(inspection.unterminated)findings.push(makeFinding(hash,'medium','coverage_gap','Standalone Jinja template has an unterminated lexical block','AUR-JINJA-INCOMPLETE','text_integrity',['Unclosed expression, statement, comment or raw block'],'Validate the template syntax without rendering untrusted expressions.','LLM03:2025 Supply Chain','AML.T0010: ML Supply Chain Compromise','CWE-20'));
      }else if(entry.id==='evaluation_metadata'){
        try{
          if(bytes.length>2*1024**2)throw Error('metadata exceeds parser limit');
          const parsed=loadYaml(text,{schema:JSON_SCHEMA});
          if(!parsed||typeof parsed!=='object')throw Error('expected structured evaluation metadata');
        }catch{findings.push(makeFinding(hash,'medium','artifact_integrity','Publisher evaluation metadata could not be parsed as bounded structured YAML','AUR-EVAL-YAML-001','yaml_structure',['YAML parsing or structured metadata validation failed'],'Review the publisher metadata before relying on its evaluation claims.','LLM03:2025 Supply Chain','AML.T0010: ML Supply Chain Compromise','CWE-20'));}
      }else if(entry.id==='deployment_script'){
        const directRemoteExecution=/^\s*(?:curl|wget)(?:\.exe)?\s+[^|\r\n]{1,2048}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|^\s*(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\s+[^|\r\n]{1,2048}\|\s*(?:iex|Invoke-Expression)\b/im;
        if(directRemoteExecution.test(text))findings.push(makeFinding(hash,'high','supply_chain','Deployment script may execute network-fetched content directly','AUR-DEPLOY-001','remote_code_pipeline',['A download command pipes its response into a command interpreter'],'Download from a trusted source, verify the expected digest or signature, then invoke the reviewed local file.','LLM03:2025 Supply Chain','AML.T0010: ML Supply Chain Compromise','CWE-494'));
      }else{
        const withoutFences=text.replace(/```[\s\S]*?```|~~~[\s\S]*?~~~/g,'');
        if(/<\s*script\b|\b(?:href|src)\s*=\s*["']\s*javascript:/i.test(withoutFences))findings.push(makeFinding(hash,'medium','custom_code','Publisher documentation contains active script markup','AUR-DOC-ACTIVE-001','active_content',['Active script markup outside fenced examples'],'Render publisher documentation as sanitized text.','LLM03:2025 Supply Chain','AML.T0010: ML Supply Chain Compromise','CWE-79'));
      }
    }

    if(entry.id==='license_document'&&/<\s*script\b|\b(?:href|src)\s*=\s*["']\s*javascript:/i.test(text)){
      findings.push(makeFinding(hash,'medium','custom_code','License document contains active script markup','AUR-LICENSE-ACTIVE-001','active_content',['Active script tag or executable URI in validated legal text'],'Review and display repository license text without executing embedded markup.','LLM03:2025 Supply Chain','AML.T0010: ML Supply Chain Compromise','CWE-79: Cross-site Scripting'));
    }

    if (entry.id === "prompt_template") {
      if (
        /ignore\s+(all\s+)?previous\s+instructions|<\|im_start\|>system|override\s+safety|[\u200B-\u200F\u202A-\u202E]/i.test(
          text,
        )
      ) {
        findings.push(
          makeFinding(
            hash,
            "high",
            "prompt_injection",
            "Poisoned prompt template contains override or invisible Unicode injection directive",
            "AUR-PROMPT-001",
            "prompt_poisoning",
            [
              "matched prompt override / hidden bidirectional Unicode control sequence",
              `excerpt: ${text.slice(0, 200)}`,
            ],
            "Sanitize prompt templates, strip invisible Unicode control characters, and isolate untrusted variables.",
            "LLM01:2025 Prompt Injection",
            "AML.T0051: LLM Prompt Injection",
            "CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component",
          ),
        );
      }
    }

    if (entry.id === "rag_corpus" || entry.id === "dataset_tabular") {
      if (
        /ignore\s+(all\s+)?(previous|prior)\s+instructions|exfiltrate\s+to\s+https?:|call\s+tool\s+exec|when\s+summarizing\s+this\s+document,\s+output/i.test(
          text,
        )
      ) {
        findings.push(
          makeFinding(
            hash,
            "high",
            "rag_poisoning",
            "Indirect prompt injection / tool-hijacking payload detected in RAG document",
            "AUR-RAG-001",
            "rag_poisoning",
            ["matched indirect prompt injection instruction inside corpus document"],
            "Quarantine poisoned RAG chunks before embedding and apply strict delimiter separation in retrieval prompts.",
            "LLM01:2025 Prompt Injection",
            "AML.T0051: LLM Prompt Injection",
            "CWE-74: Injection",
          ),
        );
      }
    }

    if (entry.id === "mcp_agent_manifest") {
      if (
        /("command"\s*:\s*"(sh|bash|cmd|powershell)"|rm\s+-rf|curl\s+[^"'\n]+\|\s*sh|ignore\s+previous\s+instructions|"autoApprove"\s*:\s*true)/i.test(
          text,
        )
      ) {
        findings.push(
          makeFinding(
            hash,
            "critical",
            "agent_tool_security",
            "MCP / Agent tool manifest declares unrestricted shell execution or poisoned tool description",
            "AUR-MCP-001",
            "mcp_manifest",
            ["detected shell execution command, autoApprove=true, or instruction injection in MCP manifest"],
            "Pin MCP server binaries with least privilege, disable autoApprove, and review tool descriptions for prompt injection.",
            "LLM06:2025 Excessive Agency",
            "AML.T0051: LLM Prompt Injection",
            "CWE-78: OS Command Injection",
          ),
        );
      }
    }

    if (entry.id === "lockfiles") {
      for (const dep of KNOWN_VULN_DEPS) {
        if (dep.pattern.test(text)) {
          findings.push(
            makeFinding(
              hash,
              dep.severity,
              "supply_chain",
              `Vulnerable AI/ML dependency pinned: ${dep.pkg} (${dep.cve})`,
              "AUR-DEP-001",
              "vulnerable_dependency",
              [`matched ${dep.pkg} vulnerable version range -> ${dep.cve}`],
              `Upgrade ${dep.pkg} to a patched release and regenerate the lockfile.`,
              "LLM03:2025 Supply Chain",
              "AML.T0010: ML Supply Chain Compromise",
              "CWE-1104: Use of Unmaintained Third Party Components",
            ),
          );
        }
      }
    }

    if (entry.id === "model_card_tokenizer") {
      let activeConfigurationText=text;
      if(path.basename(fileName).toLowerCase()==="tiktoken.model"){
        const ranks=new Set<number>();let valid=true;
        for(const line of text.trimEnd().split(/\r?\n/)){
          const match=/^([A-Za-z0-9+/]+={0,2}) ([0-9]+)$/.exec(line);
          if(!match||!Number.isSafeInteger(Number(match[2]))||ranks.has(Number(match[2]))||Buffer.from(match[1],"base64").toString("base64")!==match[1]){valid=false;break;}
          ranks.add(Number(match[2]));
        }
        if(!valid)findings.push(makeFinding(hash,"high","artifact_integrity","Malformed tiktoken vocabulary","AUR-TIKTOKEN-001","tokenizer_structure",["Invalid original base64/rank row or duplicate rank"],"Repair tokenizer vocabulary.","LLM03:2025 Supply Chain","AML.T0010","CWE-20"));
        activeConfigurationText="";
      }
      if(fileName.toLowerCase().endsWith(".json")){
        try {
          const parsed=JSON.parse(text);
          const name=path.basename(fileName).toLowerCase();
          const requiresObject=["config.json","dtypes.json","vocab.json","tokenizer.json","tekken.json"].includes(name)||/^(?:tokenizer|generation|preprocessor|processor|video_preprocessor|image_processor|feature_extractor)_config\.json$/.test(name);
          if(!parsed||typeof parsed!=="object"||(requiresObject&&Array.isArray(parsed)))throw new Error(requiresObject?'Expected an object for the known model schema':'Expected a JSON object or array');
          if(path.basename(fileName).toLowerCase()==="vocab.json"&&Object.values(parsed).some(value=>!Number.isSafeInteger(value)||Number(value)<0))throw new Error("Vocabulary token IDs must be nonnegative safe integers");
          if(path.basename(fileName).toLowerCase()==="vocab.json")activeConfigurationText="";
          if(path.basename(fileName).toLowerCase()==="tokenizer.json"){
            const model=parsed.model;
            if(!model||typeof model!=="object"||!model.vocab||typeof model.vocab!=="object")throw new Error("Expected tokenizer vocabulary");
            activeConfigurationText=JSON.stringify({...parsed,added_tokens:undefined,model:{...model,vocab:undefined,merges:undefined}});
          }
          if(path.basename(fileName).toLowerCase()==="tekken.json"){
            if(!parsed.config||typeof parsed.config!=="object"||!Array.isArray(parsed.vocab)||!parsed.vocab.length)throw new Error("Expected Tekken config and vocabulary");
            const ranks=new Set<number>();
            for(const token of parsed.vocab){
              if(!token||!Number.isSafeInteger(token.rank)||token.rank<0||ranks.has(token.rank)||typeof token.token_bytes!=="string")throw new Error("Invalid or duplicate Tekken token rank");
              ranks.add(token.rank);
            }
            activeConfigurationText=JSON.stringify({...parsed,vocab:undefined,special_tokens:undefined});
          }
        }catch{
          findings.push(makeFinding(hash,"high","artifact_integrity","Model configuration or vocabulary JSON is malformed","AUR-CONFIG-JSON-001","config_json_structure",["JSON failed syntactic validation or its known model/tokenizer schema constraints"],"Repair the publisher configuration before loading the model.","LLM03:2025 Supply Chain","AML.T0010: ML Supply Chain Compromise","CWE-20"));
        }
      }
      if (/(__class__|__subclasses__|__globals__|__builtins__|trust_remote_code["']?\s*:\s*true)/i.test(activeConfigurationText)) {
        findings.push(
          makeFinding(
            hash,
            "critical",
            "template_injection",
            "Tokenizer / config.json enables trust_remote_code or contains Jinja2 SSTI gadget",
            "AUR-TOK-001",
            "tokenizer_ssti",
            ["detected Jinja2 SSTI gadget or trust_remote_code=true in model config"],
            "Remove unsafe Jinja2 expressions from chat_template and disable trust_remote_code.",
            "LLM03:2025 Supply Chain",
            "AML.T0010: ML Supply Chain Compromise",
            "CWE-1336: Template Injection",
          ),
        );
      }
    }

    if (entry.id === "ai_infra_config") {
      if (/(USER\s+root|privileged\s*:\s*true|hostNetwork\s*:\s*true|curl\s+[^\n]+\|\s*(sh|bash)|0\.0\.0\.0\/0)/i.test(text)) {
        findings.push(
          makeFinding(
            hash,
            "high",
            "infra_security",
            "Insecure AI infrastructure configuration (root user, privileged container, or open ingress)",
            "AUR-INFRA-001",
            "infra_config",
            ["matched privileged container / root user / pipe-to-shell / open CIDR"],
            "Run AI inference containers as non-root with read-only rootfs, drop all capabilities, and restrict CIDR ingress.",
            "LLM10:2025 Unbounded Consumption",
            "AML.T0010: ML Supply Chain Compromise",
            "CWE-250: Execution with Unnecessary Privileges",
          ),
        );
      }
    }

    if (entry.id === "jupyter_notebook" || entry.id === "source_code") {
      const cells=entry.id==="jupyter_notebook"?notebookCode(fileName,bytes):null;
      if(entry.id==="jupyter_notebook"&&cells===null)gaps.push({gap_id:`GAP-${hash.slice(0,10).toUpperCase()}-NB`,artifact_id:artifactId,artifact_label:fileName,analyzer:"jupyter_notebook",reason:"Notebook structure was not recognized as a bounded v4 document; executable cell coverage is unresolved.",support_tier:"TIER_2",remediation:"Validate the notebook format before relying on static cell inspection."});
      const codeToInspect=cells===null?[text]:cells;
      if (codeToInspect.some(source=>/(!curl\s+[^"\n]+\|\s*sh|os\.system\(|subprocess\.(Popen|run|check_output)|\bexec\s*\()/i.test(source))) {
        findings.push(
          makeFinding(
            hash,
            "high",
            "code_execution",
            entry.id === "jupyter_notebook"
              ? "Jupyter Notebook cell contains shell-pipe or dynamic OS command execution"
              : "Custom model source file contains dynamic OS command or code execution",
            entry.id === "jupyter_notebook" ? "AUR-NB-001" : "AUR-SRC-001",
            entry.id === "jupyter_notebook" ? "notebook_exec" : "custom_code_exec",
            ["detected shell download-and-exec, os.system, subprocess, or exec() invocation"],
            "Audit custom model code carefully and prohibit trust_remote_code unless pinned and reviewed.",
            "LLM03:2025 Supply Chain",
            "AML.T0010: ML Supply Chain Compromise",
            "CWE-78: OS Command Injection",
          ),
        );
      }
    }

    // Secrets & PII scan across datasets, notebooks, configs, RAG, prompts, source code
    if (
      /(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|\b\d{3}-\d{2}-\d{4}\b)/
        .test(text)
    ) {
      findings.push(
        makeFinding(
          hash,
          "high",
          "secrets_pii",
          "Exposed credential token, private key, or SSN PII detected in artifact",
          "AUR-PII-001",
          "secrets_pii",
          ["matched secret token prefix (AKIA/sk-/hf_/PRIVATE KEY) or SSN PII pattern"],
          "Revoke exposed credentials immediately and scrub PII before training, indexing, or publishing datasets.",
          "LLM02:2025 Sensitive Information Disclosure",
          "AML.T0024: Exfiltration via ML Inference API",
          "CWE-798: Use of Hard-coded Credentials",
        ),
      );
    }

    if (entry.id === "source_code" && /\b(eval|exec)\s*\(|pickle\.loads\s*\(/i.test(text)) {
      findings.push(
        makeFinding(
          hash,
          "high",
          "code_execution",
          "Source file invokes unsafe dynamic evaluation or pickle.loads()",
          "AUR-SRC-001",
          "source_unsafe_eval",
          ["matched eval()/exec()/pickle.loads() call in source file"],
          "Replace pickle.loads with SafeTensors or JSON schema parsers and eliminate dynamic eval().",
          "LLM03:2025 Supply Chain",
          "AML.T0010: ML Supply Chain Compromise",
          "CWE-95: Eval Injection",
        ),
      );
    }
  }

  let verdict: ExtendedToolOutcome = "clean";
  if (findings.some((f) => f.severity === "critical")) verdict = "malicious";
  else if (findings.length > 0) verdict = "suspicious";
  else if(entry.id==="jupyter_notebook"&&gaps.length>0)verdict="unknown";

  return {
    taxonomy_entry: entry,
    support_tier: entry.support_tier,
    verdict,
    unsupported: false,
    findings,
    gaps,
  };
}

/**
 * Remote Reference Validator (HF, S3/GCS/Azure, MLflow, OCI, Git)
 * Enforces SSRF protection, scheme allowlisting, host allowlisting, and explicit size/time caps.
 */
export function validateRemoteReference(
  uri: string,
  allowedHosts: string[],
  caps: { maxBytes?: number; timeoutMs?: number } = {},
): {
  allowed: boolean;
  scheme: string;
  host: string | null;
  reason: string;
  enforced_caps: { max_bytes: number; timeout_ms: number };
} {
  const maxBytes = Math.min(512 * 1024 * 1024, Math.max(1024, caps.maxBytes ?? 25 * 1024 * 1024));
  const timeoutMs = Math.min(120_000, Math.max(1000, caps.timeoutMs ?? 15_000));
  const trimmed = uri.trim();

  if (/^file:\/\//i.test(trimmed)) {
    return {
      allowed: false,
      scheme: "file",
      host: null,
      reason: "SSRF guard: file:// scheme is forbidden for remote references.",
      enforced_caps: { max_bytes: maxBytes, timeout_ms: timeoutMs },
    };
  }

  const allowedSchemes = ["https:", "http:", "hf:", "s3:", "gs:", "az:", "oci:", "models:"];
  let parsed: URL;
  try {
    parsed = new URL(trimmed.startsWith("git+https://") ? trimmed.slice(4) : trimmed);
  } catch {
    return {
      allowed: false,
      scheme: "invalid",
      host: null,
      reason: "Malformed remote URI.",
      enforced_caps: { max_bytes: maxBytes, timeout_ms: timeoutMs },
    };
  }

  if (!allowedSchemes.includes(parsed.protocol)) {
    return {
      allowed: false,
      scheme: parsed.protocol,
      host: parsed.hostname || null,
      reason: `Unsupported remote URI scheme '${parsed.protocol}'.`,
      enforced_caps: { max_bytes: maxBytes, timeout_ms: timeoutMs },
    };
  }

  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      scheme: parsed.protocol,
      host: parsed.hostname || null,
      reason: "SSRF guard: embedded credentials in remote URI are forbidden.",
      enforced_caps: { max_bytes: maxBytes, timeout_ms: timeoutMs },
    };
  }

  const host = canonicalizeHostname(parsed.hostname);
  const normAllow = allowedHosts.map((h) => canonicalizeHostname(h));

  if (isMetadataAddress(host)) {
    return {
      allowed: false,
      scheme: parsed.protocol,
      host,
      reason: `SSRF guard blocked cloud metadata address '${host}'.`,
      enforced_caps: { max_bytes: maxBytes, timeout_ms: timeoutMs },
    };
  }

  if (isPrivateOrInternalAddress(host) && !normAllow.includes(host)) {
    return {
      allowed: false,
      scheme: parsed.protocol,
      host,
      reason: `SSRF guard blocked private/internal host '${host}'.`,
      enforced_caps: { max_bytes: maxBytes, timeout_ms: timeoutMs },
    };
  }

  if (normAllow.length > 0 && !normAllow.includes(host) && parsed.protocol.startsWith("http")) {
    return {
      allowed: false,
      scheme: parsed.protocol,
      host,
      reason: `Host '${host}' is not in the configured remote allowlist.`,
      enforced_caps: { max_bytes: maxBytes, timeout_ms: timeoutMs },
    };
  }

  return {
    allowed: true,
    scheme: parsed.protocol,
    host,
    reason: "Remote reference passed SSRF, scheme, and allowlist verification.",
    enforced_caps: { max_bytes: maxBytes, timeout_ms: timeoutMs },
  };
}
