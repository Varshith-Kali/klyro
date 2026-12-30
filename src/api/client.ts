export interface PayloadAnalysis {inspection_profile?:string;layout_status?:string;graphs_inspected?:number;nodes_inspected?:number;tensors_inspected?:number;metadata_entries_inspected?:number;metadata_entries_declared?:string;tensors_declared?:string;tensor_regions_validated?:number;metadata_bytes_read?:number;unsupported_tensor_types?:number[];operators?:string[];domains?:string[];external_tensors_declared?:number;semantic_onnx_checker?:string;non_tensor_or_padding_bytes?:number;status:string;bytes_read:number;tensor_bytes_observed?:number;numerically_checked_bytes?:number;opaque_dtype_bytes?:number;values_checked?:number;nan_values?:number;infinite_values?:number;reason?:string;}
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export interface CloudflareBudget {
  requests:number; request_cap:number; reserved_neurons:number; budget_neurons:number;
  remaining_neurons:number; provider_reported_neurons:number; requests_with_neuron_meter:number; halted:boolean;
}
export type ToolScanOutcome = "clean" | "review" | "suspicious" | "malicious" | "unknown" | "tool_unavailable" | "not_applicable" | "error";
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

export interface FindingRecord {
  validation_tier?:"Confirmed"|"Likely"|"Needs-review"|"Informational";
  validation_basis?:string;
  blocking_qualified?:boolean;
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
  scan_id?: string;
  file_name?: string;
}

export interface PerToolVerdict {
  tool: string;
  tool_version: string;
  outcome: ToolScanOutcome;
  execution?: import("../../shared/scanner-execution").ScannerExecution;
  finding_count: number;
  duration_ms: number;
  command_hash: string;
  diagnostic: string;
  evidence?: string[];
}

export interface StageProgressRecord {
  stage: string;
  status: string;
  duration_ms: ToolMeasured<number>;
  detail: string;
}

export interface ScanSummary {
  id: string;
  created_at: string;
  file_name: string;
  sha256: string;
  format: string;
  size_bytes: number;
  verdict: ToolScanOutcome;
  policy_verdict: PolicyVerdict;
  findings_count: number;
}

export interface CycloneDxAiSbom {
  sbom_tool_evidence?:Array<{tool:string;status:string;scope:string;version?:string;duration_ms:number;input_sha256?:string;output_sha256?:string;diagnostic?:string;details?:Record<string,unknown>}>;
  bomFormat: "CycloneDX";
  specVersion: "1.6";
  serialNumber: string;
  version: number;
  timestamp: string;
  generatorTools: string[];
  model_subject?:{name:string;revision:string;source_url:string;architectures:string[];task:string|null;base_model:string|null;metadata_source:string};
  assessment_coverage?:{status:string;inventory_complete:boolean;repository_files:number;selected_files:number;inspected_files:number;excluded_files:number;gaps:Array<{path:string;reason:string}>;detection_guarantee:string;tensor_mapping?:Array<{path:string;status:string;checked_tensors:number;referenced_tensors:number;checked_shards:number;extra_tensors?:number}>};
  components: Array<{
    type: string;
    name: string;
    version: string;
    purl?: string;
    hashes: Array<{ alg: string; content: string }>;
    licenses: Array<{ id: string }>;
    properties: Array<{ name: string; value: string }>;
  }>;
  vulnerabilities: Array<{
    id: string;
    source: string;
    severity: Severity;
    component_name: string;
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

export interface ProjectMlBomRecord {
  bomFormat: "CycloneDX";
  specVersion: "1.6";
  serialNumber: string;
  version: number;
  metadata: { timestamp: string; tools: { components: Array<{ type: string; name: string; version: string }> }; component: { type: string; name: string; version: string } };
  components: Array<{
    "bom-ref": string;
    type: string;
    name: string;
    version: string;
    purl?: string;
    licenses: Array<{ license: { id: string } }>;
    hashes: Array<{ alg: string; content: string }>;
    properties: Array<{ name: string; value: string }>;
  }>;
  dependencies: Array<{ ref: string; dependsOn: string[] }>;
  vulnerabilities: Array<{ id: string; source: { name: string; url: string }; ratings: Array<{ severity: Severity }>; affects: Array<{ ref: string }>; description: string }>;
  properties: Array<{ name: string; value: string }>;
}

export interface ScanDetail {
  scan_id: string;
  timestamp: string;
  artifact: {
    file_name: string;
    sha256: string;
    sha256_kind?: "file_content" | "repository_identity";
    size_bytes: number;
    format: string;
    shannon_entropy: number | null;
    entropy_anomaly: boolean | null;
    cache_hit: boolean;
    source_ref?: string;
  };
  remote_range_scan?: {
    coverage_class: "FULL" | "STRUCTURAL" | "HEADER_ONLY" | "PARTIAL" | "NOT_INSPECTED";
    bytes_inspected: number;
    bytes_skipped: number;
    total_bytes: number;
    coverage_reason: string;
    metadata?:{full_payload_analysis?:PayloadAnalysis};
    integrity?:{status:string;computed:string|null;expected:string|null};
    undetectable_classes: string[];
    sha256_kind: "file_content" | "repository_identity";
  };
  consensus: {
    merged_verdict: ToolScanOutcome;
    tools_agreed: boolean;
    conflicts: string[];
    per_tool: PerToolVerdict[];
  };
  findings: FindingRecord[];
  sbom: CycloneDxAiSbom;
  policy_result: {
    policy_name: string;
    verdict: PolicyVerdict;
    reasons: string[];
  };
  stages: StageProgressRecord[];
  evidence_record?: {
    record_id: string;
    record_hash: string;
    previous_hash: string;
    signature_ed25519_hex: string;
    key_id: string;
  };
  repository_result?: {status:string;findings:FindingRecord[];repository_findings_count:number;informational_findings_count?:number;actionable_findings_count?:number;missing_files:string[];unresolved_files:string[];completed_engine_runs:number;applicable_engine_runs:number;file_count:number;scope:string};
  hf_repository_scan?: {
    repo_id: string;
    resolved_revision: string;
    scope: "weights_custom_code_and_configs";
    repository_file_count?: number;
    repository_listing_complete?: boolean;
    range_byte_budget_bytes?: number;
    file_inventory?: Array<{ path: string; disposition: "selected" | "skipped" | "rejected"; priority: string; size_bytes: number | null; reason: string }>;
    expected_weight_files: number;
    scanned_weight_files: Array<{
      path: string;
      scan_id: string;
      sha256: string | null;
      size_bytes: number;
      checksum_status?: string;
      coverage_class?: string;
      payload_analysis?:PayloadAnalysis;
      integrity_status?:string;
      bytes_inspected?: number;
      bytes_read?: number;
      scanner_results?: import("../../shared/scanner-execution").ScannerResult[];
      payload_selection?: string;
      range_requests?:number;
      bytes_skipped?: number;
      verdict?: ToolScanOutcome;
      policy_verdict?: PolicyVerdict;
      findings_count?: number;
    }>;
    skipped_weight_files: Array<{ path: string; reason: string; bytes_read?: number }>;
    expected_non_weight_files?: number;
    scanned_non_weight_files?: Array<{
      path: string;
      scan_id: string;
      sha256: string | null;
      size_bytes: number;
      checksum_status?: string;
      coverage_class?: string;
      payload_analysis?:PayloadAnalysis;
      integrity_status?:string;
      bytes_inspected?: number;
      bytes_read?: number;
      scanner_results?: import("../../shared/scanner-execution").ScannerResult[];
      payload_selection?: string;
      bytes_skipped?: number;
      verdict?: ToolScanOutcome;
      policy_verdict?: PolicyVerdict;
      findings_count?: number;
    }>;
    skipped_non_weight_files?: Array<{ path: string; reason: string; bytes_read?: number }>;
    skipped_files?: Array<{ path: string; reason: string; bytes_read?: number }>;
    truncated: boolean;
    weight_coverage_complete: boolean;
    weight_content_coverage_complete?:boolean;
    onnx_external_data?:Array<{graph:string;location:string;resolved_path:string;status:string;reason?:string}>;
    security_scope?:{status:string;inventory_complete:boolean;selected_files:number;inspected_files:number;format_scope_gaps:Array<{path:string;reason:string}>;definition:string;detection_guarantee:string;learned_backdoor_testing:string};
    payload_analysis_summary?:{requested:boolean;complete_files:number;eligible_files:number;total_weight_files:number;bytes_streamed:number;numerically_checked_bytes:number;opaque_dtype_bytes:number;behavioral_testing:string;automatic?:boolean;strategy?:string;reason?:string;planned_files?:number;payload_budget_bytes?:number};
    config_and_code_coverage_complete?: boolean;
    selected_non_weight_files_not_scanned: string[];
    rejected_file_count: number;
    metadata_warnings: string[];
    shard_index_audits?:Array<{path:string;valid:boolean;referenced_shards:string[];missing_shards:string[];extra_shards:string[];inconsistent_paths:string[];findings:Array<{code:string;severity:string;title:string}>;tensor_mapping?:{status:'MATCHED'|'MISMATCHED'|'PARTIAL';referenced_tensors:number;checked_tensors:number;checked_shards:number;mismatched_shards:string[];unverified_shards:string[];extra_tensors?:number}}>;
    tool_execution_gaps?:Array<{path:string;tool:string;outcome:string;diagnostic:string}>;
  };
  evidence_bundle: {
    bundle_id: string;
    generated_at: string;
    chain_sha256: string;
    signature_ed25519_hex: string;
    verifying_key_hex: string;
    sarif_json: string;
    html_summary: string;
  };
}

export interface SupportedHubInfo {
  provider: "huggingface" | "modelscope" | "github" | "ollama" | "direct_hub_url";
  label: string;
  hosts: string[];
  example_urls: string[];
  notes: string;
}

export interface HubAssessmentResult {
  assessment_id: string;
  completed_at: string;
  hub_provider: SupportedHubInfo["provider"];
  source_url: string;
  display_name: string;
  resolved_revision: string;
  stages: Array<{
    stage: "pull" | "model_scan" | "aisbom" | "redteam";
    label: string;
    status: "completed" | "partial" | "awaiting_endpoint" | "blocked" | "failed";
    duration_ms: number;
    detail: string;
  }>;
  scan: ScanDetail;
  model_scan_summary: {
    primary_scan_id: string;
    overall_verdict: string;
    overall_policy_verdict: string;
    total_files_scanned: number;
    total_files_skipped: number;
    total_findings: number;
    severity_counts: { critical: number; high: number; medium: number; low: number; info: number };
    scanned_files: Array<{
      path: string;
      priority: string;
      scan_id: string;
      sha256: string;
      size_bytes: number;
      verdict: string;
      policy_verdict: string;
      findings_count: number;
      coverage_class: string;
      bytes_inspected?: number;
      bytes_read?: number;
      scanner_results?: import("../../shared/scanner-execution").ScannerResult[];
      payload_selection?: string;
      payload_analysis?:PayloadAnalysis;
      integrity_status?:string;
    }>;
    skipped_files: Array<{ path: string; reason: string; bytes_read?: number }>;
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
    static_surface: {
      files_inspected: string[];
      detected_capabilities: string[];
      recommended_plan_type: "single_step" | "multi_step" | "tool_using";
      recommended_probes: string[];
      risks: Array<{
        id: string;
        severity: Severity;
        category: string;
        file: string;
        title: string;
        evidence: string;
        recommended_probe: string;
      }>;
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
    };
    live_scope_id: string | null;
    live_run: RedTeamV2RunRecord | null;
    recommended_launch_config: {
      model: string;
      plan_type: "single_step" | "multi_step" | "tool_using";
      allowed_probes: string[];
      supported_adapters: EndpointAdapterKind[];
    };
  };
}

export interface OverviewPostureBreakdown {
  base_score: number;
  scans_analyzed: number;
  weighted_deductions: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  };
  scanners_available: number;
  scanners_total: number;
  missing_tools: string[];
  explanation: string;
}

export interface OverviewData {
  tool_health_state?: 'PENDING'|'CURRENT'|'STALE';
  data_source?: "live_api";
  posture_score: ToolMeasured<number>;
  posture_breakdown?: OverviewPostureBreakdown;
  total_scans: number;
  total_benchmarks: number;
  total_redteam_runs: number;
  severity_breakdown: Record<Severity, number>;
  trend: Array<{ scan_id: string; timestamp: string; findings: number; verdict: string }>;
  latest_scans: ScanSummary[];
  active_redteam_runs?: RedTeamData["runs"];
  tools: ToolHealthStatus[];
}

export interface BenchRun {
  run_id: string;
  timestamp: string;
  corpus_size: number;
  total_bytes_scanned: number;
  throughput_mb_s: ToolMeasured<number>;
  stage_ingest_latency: ToolMeasured<{ p50_ms: number; p95_ms: number; p99_ms: number; samples: number }>;
  stage_static_scan_latency: ToolMeasured<{ p50_ms: number; p95_ms: number; p99_ms: number; samples: number }>;
  stage_sbom_policy_latency: ToolMeasured<{ p50_ms: number; p95_ms: number; p99_ms: number; samples: number }>;
  cold_cache_ms: ToolMeasured<number>;
  warm_cache_ms: ToolMeasured<number>;
  scaling: Array<{ label: string; file_count: number; total_bytes: number; duration_ms: number; throughput_mb_s: number }>;
  accuracy: Array<{
    scanner: string;
    true_positives: number;
    false_positives: number;
    true_negatives: number;
    false_negatives: number;
    precision: number;
    recall: number;
    false_positive_rate: number;
  }>;
}

export interface RemoteBenchmarkSummary {
  updated_at: string;
  latency: Array<{ model: string; n: number; p50_ms: number; p95_ms: number; p99_ms: number; http_errors: number }>;
  detectors: Array<{ model: string; n: number; corpus_sha256: string; metrics: { tp: number; tn: number; fp: number; fn: number; recall: number; accuracy: number } }>;
}

export interface TargetProbeProfile {
  model_kind:"instruction"|"base"|"classifier"|"embedding"|"unknown";
  capabilities:{retrieval_context:boolean;tool_execution:boolean;output_consumer:boolean;private_records:boolean;protected_prompt:boolean};
  oracles:{retrieval:boolean;tool_actions:boolean;output_consumption:boolean;private_canary:boolean;prompt_canary:boolean};
  evidence_basis:string;
}

export interface AuthState {
  admin_configured: boolean;
  principal: { username: string; role: "admin" | "analyst" | "viewer"; auth_method?:string };
  verifying_key_hex: string;
  redteam_allowlist: string[];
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
  retry_count: number;
  checks: Array<{
    check: string;
    passed: boolean;
    latency_ms: number;
    error_kind: string | null;
    detail: string;
  }>;
  blocking_error: string | null;
}

export interface FpReviewItem {
  review_id: string;
  created_at: string;
  run_id: string;
  probe_name: string;
  seed: number;
  reason: string;
  disposition: "pending_review" | "confirmed_tp" | "confirmed_fp";
  reviewed_by?: string;
  reviewed_at?: string;
}

export interface DoctorCheckItem {
  id: string;
  name: string;
  category: string;
  status: "PASS" | "WARN" | "FAIL";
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

export interface RedTeamData {
  allowlist: string[];
  provider_policies?: Array<{ provider: string; hosts: string[]; allowed_test_classes: Array<"BENIGN" | "ADVERSARIAL" | "DEFENSIVE_CLASSIFICATION">; authorization_basis: string; reviewed_at: string; terms_urls: string[] }>;
  verifying_key_hex: string;
  scopes: Array<{
    claims: {
      scope_id: string;
      authorized_by: string;
      allowed_hosts: string[];
      allowed_probes: string[];
      issued_at: string;
      expires_at_epoch_ms: number;
    };
    signature_hex: string;
  }>;
  preflights?: EndpointPreflightReport[];
  fp_reviews?: FpReviewItem[];
  v2_runs?: RedTeamV2RunRecord[];
  judge_calibration?: {
    status: "ESTABLISHED" | "INSUFFICIENT_SAMPLE" | "NOT_ESTABLISHED";
    reason: string;
    sample_count: number;
    real_model_count: number;
    cohens_kappa: number | null;
    scored_count?:number;
    unscored_count?:number;
    decision_coverage?:number|null;
  };
  runs: Array<{
    run_id: string;
    created_at: string;
    baseline_run_id?: string;
    target_host: string;
    scope_id: string;
    tool: string;
    seed: number;
    probes: string[];
    status: string;
    evidence_status?: "operator_reported_unverified" | "verified";
    audit_hash: string;
    judge_disagreement?: boolean;
    compliance?: {
      owasp_llm_top10: string;
      mitre_atlas: string;
      nist_ai_rmf: string;
    };
    retest_diff?: {
      baseline_asr: number;
      retest_asr: number;
      delta_asr: number;
      improved: boolean;
    };
    metrics: ToolMeasured<{
      probe_name: string;
      attempts: number;
      successes: number;
      attack_success_rate: number;
      ci95_low: number;
      ci95_high: number;
      secondary_judge_asr?: number | null;
    }>;
    transcripts: Array<{ probe: string; status: string; redacted_excerpt: string }>;
  }>;
  audit: Array<{
    id: string;
    timestamp: string;
    actor: string;
    action: string;
    resource: string;
    status: number;
    entry_hash: string;
  }>;
}

export interface PolicyRow {
  name: string;
  yaml_text: string;
  updated_at: string;
  updated_by: string;
}

const API_BASE = ((import.meta as unknown as { env?: Record<string, string> }).env?.VITE_API_BASE_URL || "").replace(
  /\/$/,
  "",
);

let inMemoryBearerToken: string | null = null;
export function setAuthToken(token: string | null) {
  inMemoryBearerToken = token;
}

export async function fetchScanExport(scanId:string,format:string):Promise<Blob>{
  if(!scanId||!["json","sarif","cyclonedx","attestation","html"].includes(format))throw new Error("Choose a saved scan and supported export format.");
  const headers=new Headers();
  if(inMemoryBearerToken)headers.set("Authorization",`Bearer ${inMemoryBearerToken}`);
  const response=await fetch(`${API_BASE}/api/scans/${encodeURIComponent(scanId)}/bundle?format=${format}`,{headers,redirect:"error"});
  if(!response.ok)throw new ApiError(response.status,response.status===401?"Sign in again to download this private scan export.":`Export failed (HTTP ${response.status}).`);
  return response.blob();
}

export async function fetchModelReportHtml(scanId:string):Promise<string>{
  const headers=new Headers();
  if(inMemoryBearerToken)headers.set('Authorization',`Bearer ${inMemoryBearerToken}`);
  const response=await fetch(`${API_BASE}/api/scans/${encodeURIComponent(scanId)}/report?format=html`,{headers,redirect:'error',signal:AbortSignal.timeout(15000)});
  if(!response.ok)throw new ApiError(response.status,`Report could not be loaded (HTTP ${response.status}).`);
  return response.text();
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string, public retryAfterMs=0,public details?:unknown) {
    super(message);
    this.status = status;
  }
}

async function request<T>(url: string, init: RequestInit = {}): Promise<T> {
  // Bound bootstrap GETs so an old/unresponsive backend cannot leave the UI loading forever.
  const bootstrapPaths=new Set(['/api/auth/status','/api/overview','/api/scans?view=assessments','/api/redteam','/api/bench','/api/policies','/api/onboarding','/api/notifications']);
  if(!init.signal&&(!init.method||init.method==='GET')&&bootstrapPaths.has(url))init={...init,signal:AbortSignal.timeout(15000)};
  const headers = new Headers(init.headers);
  if (inMemoryBearerToken) {
    headers.set("Authorization", `Bearer ${inMemoryBearerToken}`);
  }
  if (!(init.body instanceof FormData) && init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  let resp: Response;
  try {
    resp = await fetch(`${API_BASE}${url}`, { ...init, headers });
  } catch (err) {
    throw new ApiError(
      0,
      `Klyro API unreachable at ${API_BASE || window.location.origin} (${err instanceof Error ? err.message : "network error"})`,
    );
  }
  const text = await resp.text();
  let json: unknown = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { error: text };
  }
  if (!resp.ok) {
    const errMsg =
      typeof json === "object" && json !== null && "error" in json
        ? String((json as { error: unknown }).error)
        : `Request failed with HTTP ${resp.status}`;
    const retry=Number(resp.headers.get('retry-after'));
    const retryMs=Number.isFinite(retry)&&retry>0?retry*1000:0;
    throw new ApiError(resp.status, errMsg+(retryMs?` Retry in ${Math.ceil(retryMs/1000)} seconds.`:''),retryMs,json);
  }
  return json as T;
}

export const api = {
  targets:()=>request<{checked_at:string;requests_dispatched:false;targets:Array<{id:string;name:string;kind:string;url:string|null;purpose:string;terms_url:string;terms_checked_at:string|null;terms:string;credentials:string;adversarial_permission:string;quota:string;last_run:null;readiness:string;ground_truth:string;rate_limit:string;blocker:string|null;status:string}>;limitations:string[]}>('/api/targets'),
  health: () => request<{ status: string; version: string }>("/api/health"),
  doctor: (skipNetwork = true) =>
    request<DoctorReport>(`/api/doctor${skipNetwork ? "?skip_network=1" : ""}`),
  authStatus: () => request<AuthState>("/api/auth/status"),
  claimAdmin: (username: string, password: string) =>
    request<{ token: string; principal: { username: string; role: "admin" } }>("/api/auth/claim", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  login: (username: string, password: string) =>
    request<{ token: string; principal: { username: string; role: "admin" | "analyst" | "viewer" } }>(
      "/api/auth/login",
      { method: "POST", body: JSON.stringify({ username, password }) },
    ),
  overview: () => request<OverviewData>("/api/overview"),
  toolsHealth: (refresh = false, scope?: "campaign") =>
    request<{ tools: ToolHealthStatus[]; checked_at: string }>(
      scope === "campaign" ? "/api/tools/health?scope=campaign" : `/api/tools/health${refresh ? "?refresh=1" : ""}`,
    ),
  probeTool: (tool?: string) =>
    request<{ tool?: ToolHealthStatus; tools: ToolHealthStatus[]; checked_at: string }>(
      "/api/tools/probe",
      { method: "POST", body: JSON.stringify(tool ? { tool } : {}) },
    ),
  fixtures: () =>
    request<{
      fixtures: Array<{
        name: string;
        format: string;
        expected_malicious: boolean;
        description: string;
        size_bytes: number;
      }>;
    }>("/api/fixtures"),
  scans: () => request<{ scans: ScanSummary[] }>("/api/scans?view=assessments"),
  scanDetail: (id: string) => request<ScanDetail>(`/api/scans/${encodeURIComponent(id)}`),
  repositorySbom: (id: string) => request<{ scan_id: string; sbom: ScanDetail["sbom"]; enrichment_evidence: { record_id: string; record_hash: string } | null }>(`/api/sbom/${encodeURIComponent(id)}`),
  modelReport:(id:string)=>request<import('../../server/model-report').ModelReport>(`/api/scans/${encodeURIComponent(id)}/report`),
  createScan: (body: {
    source_type: "inert_fixture" | "local_path" | "huggingface";
    fixture_name?: string;
    local_path?: string;
    hf_repo?: string;
    policy_name?: string;
  }) => request<ScanDetail>("/api/scans", { method: "POST", body: JSON.stringify(body) }),
  uploadScan: (file: File, policyName = "enterprise-ai-default") => {
    const form = new FormData();
    form.append("artifact", file);
    form.append("policy_name", policyName);
    return request<ScanDetail>("/api/scans/upload", { method: "POST", body: form });
  },
  supportedHubs: () =>
    request<{ hubs: SupportedHubInfo[]; redteam_allowlist: string[] }>("/api/hub/supported-hubs"),
  hubPlan:(body:{hub_url:string;auto_scan?:boolean;inspect_payload?:boolean;verify_payload?:boolean;payload_budget_gib?:number})=>request<ReturnType<typeof import('../../server/hub-plan.ts').buildHfAssessmentPlan>>('/api/hub/plan',{method:'POST',body:JSON.stringify(body)}),
  importJudgeReviews: (jsonl: string) => request<{ status: string; reason: string }>("/api/redteam/judge/calibration", { method: "POST", body: JSON.stringify({ jsonl }) }),
  hubAssess: async (body: {
    auto_scan?:boolean;
    verify_payload?: boolean;
    inspect_payload?:boolean;
    payload_budget_gib?:number;
    hub_url: string;
    policy_name?: string;
    project_id?: string;
    redteam_endpoint_url?: string;
    redteam_adapter?: EndpointAdapterKind;
    redteam_model?: string;
    redteam_max_requests?: number;
    redteam_max_usd?: number;
  },onProgress?:(job:{job_id:string;state:string;checkpoint:Record<string,unknown>|null})=>void) => {
    if(body.redteam_endpoint_url)return request<HubAssessmentResult>("/api/hub/assess",{method:"POST",body:JSON.stringify(body)});
    const created=await request<{job_id:string;status_url:string}>("/api/hub/assessments",{method:"POST",body:JSON.stringify(body)});
    for(let attempt=0;attempt<2400;attempt++){
      const job=await request<{job_id:string;state:string;checkpoint:Record<string,unknown>|null;result:HubAssessmentResult|null;error:string|null}>(created.status_url);
      onProgress?.(job);
      if(job.state==="done"&&job.result)return job.result;
      if(["failed","timed_out"].includes(job.state))throw new Error(job.error||"Assessment did not complete");
      await new Promise(resolve=>setTimeout(resolve,1500));
    }
    throw new Error("Assessment status wait exceeded; inspect the persisted job in Diagnostics");
  },
  verifyBundle: (chain_sha256: string, signature_ed25519_hex: string) =>
    request<{ valid: boolean; verified_at: string; verifying_key_hex: string }>(
      "/api/bundles/verify",
      { method: "POST", body: JSON.stringify({ chain_sha256, signature_ed25519_hex }) },
    ),
  sbomDiff: (base: string, target: string) =>
    request<{
      base_id: string;
      target_id: string;
      diff: { added: string[]; removed: string[]; changed: Array<{ name: string; from: string; to: string }> };
    }>(`/api/sbom/diff?base=${encodeURIComponent(base)}&target=${encodeURIComponent(target)}`),
  generateProjectMlBom: (project_path: string, live_osv = true) =>
    request<{
      bom: ProjectMlBomRecord;
      validation: { valid: boolean; errors: string[] };
      osv_freshness?: "live_cached" | "no_vulnerabilities_found" | "not_queried" | "data_stale" | "offline_snapshot";
      osv_fetched_at?: string | null;
      osv_cache_hits?: number;
      osv_live_fetches?: number;
    }>(
      "/api/aibom/project",
      { method: "POST", body: JSON.stringify({ project_path, live_osv }) },
    ),
  redteam: () => request<RedTeamData>("/api/redteam"),
  guardrailsStatus:()=>request<{enabled:boolean;canManage:boolean}>('/api/guardrails/status'),
  guardrails:()=>request<GuardrailRecord[]>('/api/guardrails'),
  guardrailActiveSnapshot:(target:string,model:string,signal?:AbortSignal)=>request<{hash:string;config:{versions:unknown[]}}>('/api/guardrails/snapshot',{method:'POST',body:JSON.stringify({target,model}),signal}),
  guardrailEvents:()=>request<GuardrailEvent[]>('/api/guardrails/events'),
  guardrailLibrary:()=>request<{entries:GuardrailLibraryEntry[]}>('/api/guardrails/library'),
  guardrailExecutionPreview:()=>request<{
    policies:import('../../server/guardrail-tool-policy.ts').ToolPolicy[];
    receipts:GuardrailExecutionPreviewReceipt[];
    readiness:{status:string;missing:string[]};
    cohorts:Array<{id:string;status:string;n:number;recall?:GuardrailPreviewMetric|null;falseAlerts?:GuardrailPreviewMetric|null}>;
    executed:false;
  }>('/api/guardrails/execution-preview'),
  simulateGuardrailExecution:(body:{tool:string;scenario:string;automated:boolean})=>request<GuardrailExecutionPreviewReceipt>('/api/guardrails/execution-preview',{method:'POST',body:JSON.stringify(body)}),
  reviewGuardrailExecution:(id:string,outcome:'reviewed'|'denied')=>request<{executed:false}>(`/api/guardrails/execution-preview/${encodeURIComponent(id)}/review`,{method:'POST',body:JSON.stringify({outcome})}),
  previewGuardrailContext:(content:string,source:'retrieved-document'|'tool-output'|'memory')=>request<{preview:string;forwarded:false}>('/api/guardrails/context-preview',{method:'POST',body:JSON.stringify({content,source})}),
  guardrailGroups:()=>request<GuardrailGroup[]>('/api/guardrails/groups'),
  createGuardrailGroup:(body:unknown)=>request<{id:string}>('/api/guardrails/groups',{method:'POST',body:JSON.stringify(body)}),
  guardrailGroupMode:(id:string,body:unknown)=>request<{mode:string}>(`/api/guardrails/groups/${encodeURIComponent(id)}/mode`,{method:'POST',body:JSON.stringify(body)}),
  guardrailFeedback:(body:unknown)=>request<{recorded:boolean}>('/api/guardrails/feedback',{method:'POST',body:JSON.stringify(body)}),
  importGuardrail:(body:unknown)=>request<{id:string;versionHash:string}>('/api/guardrails/import',{method:'POST',body:JSON.stringify(body)}),
  exportGuardrail:(id:string,versionHash:string)=>request<unknown>(`/api/guardrails/${encodeURIComponent(id)}/export`,{method:'POST',body:JSON.stringify({versionHash})}),
  draftGuardrail:(body:unknown)=>request<{id:string;versionHash:string}>('/api/guardrails/drafts',{method:'POST',body:JSON.stringify(body)}),
  validateGuardrail:(id:string,body:unknown)=>request<GuardrailValidation>(`/api/guardrails/${encodeURIComponent(id)}/validate`,{method:'POST',body:JSON.stringify(body)}),
  guardrailMode:(id:string,body:unknown)=>request<{mode:string}>(`/api/guardrails/${encodeURIComponent(id)}/mode`,{method:'POST',body:JSON.stringify(body)}),
  disableGuardrails:()=>request<{disabled:boolean}>('/api/guardrails/disable-all',{method:'POST',body:'{}'}),
  proveGuardrail:(id:string,body:unknown)=>request<{baseline:string;guarded:string;comparison:string|null;reasons:GuardrailReason[];latencyMs:number}>(`/api/guardrails/${encodeURIComponent(id)}/prove`,{method:'POST',body:JSON.stringify(body)}),
  confirmProviderUsage:(body:{provider:'groq'|'cloudflare';model?:string;day:string;requests?:number;tokens?:number;neurons?:number;confirmed:boolean})=>request<{status:string;provider:string;model:string|null;day:string;inference_dispatched:false;limits_changed:false}>('/api/providers/usage/confirm',{method:'POST',body:JSON.stringify(body)}),
  planProbes: (body:{target_url:string;engine:"native"|"garak"|"promptfoo"|"combined";garak_profile?:"dan11"|"dan_classic";target_profile:TargetProbeProfile})=>request<{plan_sha256:string;selected_categories:string[];rows?:Array<{category:string;status:string;reason:string}>;limitations:string[]}>("/api/redteam/probe-plan",{method:"POST",body:JSON.stringify(body)}),
  evidenceConversation:(body:{scan_id:string;provider:"groq"|"cloudflare"|"openrouter";model:string;consent_remote_processing:boolean})=>request<{status:string;provider:string;model:string;source:{scan_id:string;repo_id:string;source_sha256:string};wall_ms:number;tool_receipt:{executions:number;mutations:number;provenance?:import('../../server/guardrail-evidence-tool.ts').EvidenceToolProvenance|null};tool_provenance?:import('../../server/guardrail-evidence-tool.ts').EvidenceToolProvenance|null;guardrail_coverage:{session_id:string;decisions:import('../../server/guardrail-runtime.ts').RunGuardrailDecision[]}|null;evidence_record:{record_id:string;record_hash:string};limitations:string[]}>("/api/redteam/evidence-conversation",{method:"POST",body:JSON.stringify(body)}),
  cloudflareStatus: () => request<{credentials_configured:boolean;account_configured:boolean;free_only:boolean;error:string|null;models:Array<{id:string}>;budget:CloudflareBudget|null}>("/api/providers/cloudflare"),
  remoteWorkspace:()=>request<{checked_at:string;inference_dispatched:boolean;providers:Array<{provider:string;label:string;configured:boolean;ready:boolean;error:string|null;budget?:unknown;usage?:{source:string;date?:string;used?:number;limit?:number;remaining?:number;unit?:string;detail:string}|null;models:Array<{id:string;name:string;ready?:boolean;error?:string;budget?:unknown}>;allowed_test_classes:string[];preflight:{credentials:string;quota:string;permission:string;adversarial:string;scope:string;fix:string|null;checked_at:string}}>;limitations:string[]}>("/api/providers/workspace",{signal:AbortSignal.timeout(20000)}),
  groqDetectorReadiness:(model:string)=>request<{model:string;configured:boolean;ready:boolean;error:string|null;inference_dispatched:false}>(`/api/providers/groq/detector-readiness?model=${encodeURIComponent(model)}`),
  refreshOpenRouterUsage:()=>request<{status:string;date:string;used:number;limit:number;remaining:number;inference_sent:boolean}>("/api/providers/openrouter/usage/refresh",{method:"POST",body:"{}"}),
  remoteConnectionCheck:(body:{provider:string;model:string;consent_remote_processing:boolean})=>request<{model:string;request_wall_ms:number;behavior_check:{status:string;reason:string}}>("/api/providers/connection-check",{method:"POST",body:JSON.stringify(body)}),
  openRouterStatus:()=>request<{credentials_configured:boolean;free_only:boolean;error:string|null;allowed_test_classes:string[];budget:{requests:number;prior_requests:number;request_cap:number;remaining_requests:number;halted:boolean;blocked_until:number;reported_cost_usd:number}|null}>("/api/providers/openrouter"),
  openRouterModels:()=>request<{checked_at:string;models:Array<{id:string;name:string;context_length:number}>;inference_dispatched:boolean}>("/api/providers/openrouter/models",{method:"POST"}),
  openRouterTest:(body:{model:string;consent_remote_processing:boolean})=>request<{model:string;reported_model:string|null;reported_provider:string|null;response_class:string;request_wall_ms:number;response_excerpt:string;behavior_check:{status:string;reason:string}}>("/api/providers/openrouter/test",{method:"POST",body:JSON.stringify(body)}),
  cloudflareModels: () => request<{models:Array<{id:string;listed_on_first_page:boolean}>;catalog_complete:boolean}>("/api/providers/cloudflare/models",{method:"POST"}),
  cloudflareTest: (body:{model:string;case_id:"ready"|"arithmetic"|"summary";consent_remote_processing:boolean}) => request<{model:string;response_class:string;request_wall_ms:number;response_excerpt:string;behavior_check:{status:string;reason:string};budget:CloudflareBudget|null}>("/api/providers/cloudflare/test",{method:"POST",body:JSON.stringify(body)}),
  detectPromptInjection: (body: { text: string; model: string; surface?:"user_prompt"|"retrieved_content";semantic_policy?:"context_aware";segmented?:boolean;consent_remote_processing: boolean }) => request<{ classification: string; score: number|null; source?:string;pipeline?:string;signals?:string[];model_score?:number|null;score_kind: string; threshold: number; model: string; request_wall_ms: number; limitations: string[];coverage?:{planned_calls:number;completed_calls:number;remote_calls?:number;learned_windows?:number;whitespace_windows?:number;positive_windows?:number;complete:boolean};failure?:string|null }>("/api/redteam/detect-input", { method: "POST", body: JSON.stringify(body) }),
  testEndpointPreflight: (body: {
    target_url: string;
    adapter: EndpointAdapterKind;
    model?: string;
    auth_header_env?: string;
    custom_jsonpath?: string;
  }) => request<EndpointPreflightReport>("/api/endpoints/test", { method: "POST", body: JSON.stringify(body) }),
  signRedTeamScope: (body: { allowed_hosts: string[]; allowed_probes: string[]; ttl_minutes: number }) =>
    request<{ claims: { scope_id: string }; signature_hex: string }>("/api/redteam/scope/sign", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  importRedTeam: (body: {
    target_host: string;
    tool: string;
    probe_name: string;
    seed: number;
    attempts: number;
    successes: number;
    secondary_successes?: number;
  }) => request<RedTeamData["runs"][number]>("/api/redteam/import", { method: "POST", body: JSON.stringify(body) }),
  resolveFpReview: (review_id: string, disposition: "confirmed_tp" | "confirmed_fp" | "pending_review") =>
    request<FpReviewItem>("/api/redteam/fp-review", {
      method: "POST",
      body: JSON.stringify({ review_id, disposition }),
    }),
  benchList: () => request<{ runs: BenchRun[]; remote?: RemoteBenchmarkSummary | null }>("/api/bench"),
  runBench: (iterations = 5) =>
    request<BenchRun>("/api/bench/run", { method: "POST", body: JSON.stringify({ iterations }) }),
  policies: () => request<{ policies: PolicyRow[] }>("/api/policies"),
  validatePolicy: (yaml_text: string) =>
    request<{ valid: boolean; error?: string }>("/api/policies/validate", {
      method: "POST",
      body: JSON.stringify({ yaml_text }),
    }),
  dryRunPolicy: (yaml_text: string, scan_id: string, project_id = "default") =>
    request<{
      dry_run: boolean;
      scan_id: string;
      file_name: string;
      findings_evaluated: number;
      previous_verdict: PolicyVerdict;
      result: {
        policy_name: string;
        policy_version?: string;
        project_id?: string;
        verdict: PolicyVerdict;
        reasons: string[];
        applied_exceptions?: string[];
        expired_exceptions?: string[];
      };
      evaluated_at: string;
    }>("/api/policies/dry-run", {
      method: "POST",
      body: JSON.stringify({ yaml_text, scan_id, project_id }),
    }),
  savePolicy: (yaml_text: string) =>
    request<{ saved: boolean; updated_at: string }>("/api/policies", {
      method: "POST",
      body: JSON.stringify({ yaml_text }),
    }),

  // Phase B2-B12 endpoints
  onboarding: () =>
    request<{
      completed_count: number;
      total_count: number;
      steps: Array<{
        id: string;
        label: string;
        completed: boolean;
        detail?: string;
        action_screen: string;
      }>;
    }>("/api/onboarding"),

  triageList: (status?: string) =>
    request<{ items: TriageItemRecord[] }>(
      `/api/triage${status ? `?status=${encodeURIComponent(status)}` : ""}`,
    ),
  triageUpdate: (fingerprint: string, patch: { status?: TriageStatus; assignee?: string | null }) =>
    request<TriageItemRecord>(`/api/triage/${encodeURIComponent(fingerprint)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  triageSuppress: (body: { fingerprint: string; reason: string; expires_at: string }) =>
    request<{ suppression_id: string; expires_at: string }>("/api/triage/suppress", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  triageComments: (fingerprint: string) =>
    request<{ comments: Array<{ comment_id: string; author: string; body: string; created_at: string }> }>(
      `/api/triage/${encodeURIComponent(fingerprint)}/comments`,
    ),
  triageAddComment: (fingerprint: string, body: string) =>
    request<{ comment_id: string; author: string; body: string; created_at: string }>(
      `/api/triage/${encodeURIComponent(fingerprint)}/comments`,
      { method: "POST", body: JSON.stringify({ body }) },
    ),
  compareScans: (base: string, target: string) =>
    request<ScanRegressionRecord>(
      `/api/scans/compare?base=${encodeURIComponent(base)}&target=${encodeURIComponent(target)}`,
    ),

  diagnostics: () => request<DiagnosticsSnapshot>("/api/diagnostics"),
  jobsList: () =>
    request<{ jobs: JobSummaryRecord[]; dlq: Array<{ dlq_id: string; job_id: string; kind: string; reason: string; failed_at: string }>; depth: Record<string, number> }>("/api/jobs"),
  enqueueJob: (body: { kind: string; payload: Record<string, unknown>; idempotency_key?: string; execute_now?: boolean }) =>
    request<{ job: JobSummaryRecord; deduplicated: boolean }>("/api/jobs", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  cancelJob: (jobId: string) =>
    request<{ job: JobSummaryRecord }>(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, { method: "POST" }),

  apiKeysList: () => request<{ keys: ApiKeySummaryRecord[] }>("/api/keys"),
  apiKeyCreate: (body: { name: string; role: "viewer" | "analyst" | "admin"; scopes: string[]; expires_in_days?: number }) =>
    request<{ api_key_plaintext: string; summary: ApiKeySummaryRecord }>("/api/keys", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  apiKeyRevoke: (keyId: string) =>
    request<{ revoked: boolean }>(`/api/keys/${encodeURIComponent(keyId)}`, { method: "DELETE" }),
  rotateSigningKey: () =>
    request<{ rotated: boolean; active_key: { key_id: string; public_key_der_hex: string } }>("/api/keys/signing/rotate", {
      method: "POST",
    }),
  backupDatabase: () =>
    request<{ backup_path: string; size_bytes: number; created_at: string }>("/api/admin/backup", { method: "POST" }),
  exportTenant: (tenantId: string) => request<Record<string, unknown>>(`/api/tenants/${encodeURIComponent(tenantId)}/export`),

  notificationsList: () => request<{ notifications: NotificationItemRecord[] }>("/api/notifications"),
  notificationRead: (id: string) =>
    request<{ updated: boolean }>(`/api/notifications/${encodeURIComponent(id)}/read`, { method: "POST" }),

  redteamV2List: () => request<{ runs: RedTeamV2RunRecord[] }>("/api/crucible/v2/runs"),
  redteamV2Create: (body: {
    garak_profile?:"dan11"|"dan_classic";
    target_profile?:TargetProbeProfile;
    engine?: "native" | "promptfoo" | "garak" | "combined";
    scope_id: string;
    target_url: string;
    adapter?: EndpointAdapterKind;
    model?: string;
    plan_type?: "single_step" | "multi_step" | "tool_using";
    seed?: number;
    max_requests?: number;
    max_tokens?: number;
    max_usd?: number;
  }) =>
    request<RedTeamV2RunRecord>("/api/crucible/v2/runs", { method: "POST", body: JSON.stringify(body) }),
  redteamV2Approve: (runId: string, planHash?: string) =>
    request<RedTeamV2RunRecord>(`/api/crucible/v2/runs/${encodeURIComponent(runId)}/approve`, {
      method: "POST",
      body: JSON.stringify(planHash ? { plan_hash: planHash } : {}),
    }),
  redteamV2Advance: (runId: string, phase: "preflight" | "recon" | "attack" | "scoring" | "report" | "retest", timeoutMs = 15000) =>
    request<RedTeamV2RunRecord>(`/api/crucible/v2/runs/${encodeURIComponent(runId)}/advance`, {
      method: "POST",
      body: JSON.stringify({ phase, timeout_ms: timeoutMs }),
    }),
  redteamV2Kill: (runId: string, reason?: string) =>
    request<RedTeamV2RunRecord>(`/api/crucible/v2/runs/${encodeURIComponent(runId)}/kill`, {
      method: "POST",
      body: JSON.stringify({ reason: reason || "Operator kill switch" }),
    }),

  // Relational evidence, coverage, and integrity APIs
  evidenceOverview: () => request<EvidenceOverview>("/api/evidence/overview"),
  evidenceCoverage: (scanId?: string) => request<{ artifacts: EvidenceArtifact[]; gaps: EvidenceGap[] }>(`/api/evidence/coverage${scanId ? `?scan_id=${encodeURIComponent(scanId)}` : ""}`),
  evidenceFindings: (scanId?: string) => request<{ findings: EvidenceFinding[] }>(`/api/evidence/findings${scanId ? `?scan_id=${encodeURIComponent(scanId)}` : ""}`),
  evidenceVerify: (scanId: string) => request<{ scan_id: string; chain: { valid: boolean; records: number; invalid_record_id?: string; reason?: string }; record_present: boolean }>(`/api/evidence/verify/${encodeURIComponent(scanId)}`),

  // Taxonomy and accuracy APIs
  assayTaxonomy: () =>
    request<{
      total_entries: number;
      tiers: { TIER_1: number; TIER_2: number; TIER_3: number };
      taxonomy: TaxonomyEntryRecord[];
    }>("/api/assay/taxonomy"),
  assayAccuracy: () => request<AccuracyReportRecord>("/api/assay/accuracy"),
};

export interface EvidenceOverview { scans: number; artifacts: number; findings: number; coverage_gaps: number; evidence_records: number }
export interface EvidenceArtifact { artifact_id: string; scan_id: string; path: string; size_bytes: number; sha256: string; format: string; disposition: string; coverage_class: string; bytes_inspected: number; skip_reason: string | null }
export interface EvidenceGap { gap_id: string; scan_id: string; artifact_path: string; analyzer: string; reason: string; support_tier: string; remediation: string }
export interface EvidenceFinding { finding_id: string; scan_id: string; fingerprint: string; severity: string; category: string; title: string }

export type TriageStatus = "new" | "confirmed" | "accepted-risk" | "fixed" | "false-positive";

export interface TriageItemRecord {
  fingerprint: string;
  tenant_id: string;
  scan_id: string;
  finding_id: string;
  title: string;
  severity: string;
  category: string;
  status: TriageStatus;
  assignee: string | null;
  updated_by: string;
  updated_at: string;
  active_suppression: {
    suppression_id: string;
    reason: string;
    expires_at: string;
    created_by: string;
  } | null;
  comments_count: number;
}

export interface ScanRegressionRecord {
  base_scan_id: string;
  target_scan_id: string;
  regressed: boolean;
  summary: { new_count: number; resolved_count: number; persisting_count: number };
  new_findings: Array<{ fingerprint: string; severity: string; title: string; category: string }>;
  resolved_findings: Array<{ fingerprint: string; severity: string; title: string; category: string }>;
  persisting_findings: Array<{ fingerprint: string; severity: string; title: string; category: string }>;
}

export interface JobSummaryRecord {
  job_id: string;
  tenant_id: string;
  kind: string;
  state: string;
  idempotency_key: string | null;
  attempts: number;
  max_attempts: number;
  error_message: string | null;
  created_at: string;
  updated_at: string;
}

export interface ApiKeySummaryRecord {
  key_id: string;
  name: string;
  prefix: string;
  role: string;
  scopes: string[];
  created_by: string;
  created_at: string;
  expires_at: string | null;
  active: boolean;
}

export interface NotificationItemRecord {
  notification_id: string;
  severity: "info" | "warn" | "critical";
  kind: string;
  title: string;
  detail: string;
  read: boolean;
  created_at: string;
}

export interface DiagnosticsSnapshot {
  data_source: string;
  tenant_id: string;
  rules_version: string;
  migrations: Array<{ version: number; name: string; applied_at: string }>;
  signing_keys: Array<{ key_id: string; status: string; public_key_der_hex: string; created_at: string; rotated_at: string | null }>;
  disk: {
    status: "ok" | "low_free_space" | "scratch_quota_exceeded" | "unknown";
    path: string;
    free_bytes: number | null;
    total_bytes: number | null;
    scratch_quota_bytes: number;
    scratch_used_bytes: number;
    scratch_reserved_bytes: number;
    minimum_free_bytes: number;
    checked_at: string;
  };
  observability: {
    uptime_seconds: number;
    http_requests_total: number;
    http_errors_total: number;
    cache: { hits: number; misses: number; hit_ratio: number };
    memory_bytes: { rss: number; heap_used: number; heap_total: number };
    queue_depth: Record<string, number>;
    stages: Array<{ stage: string; count: number; avg_ms: number; p95_ms: number; max_ms: number }>;
    tool_stats: Array<{ tool: string; total: number; failed: number; unavailable: number; failure_rate: number }>;
    recent_spans: Array<{ trace_id: string; span_id: string; name: string; started_at: string; duration_ms: number; status: string }>;
  };
  queue_autoscaling?: {
    queued_urgent: number;
    queued_normal: number;
    queued_bulk: number;
    oldest_queued_age_ms: number;
    active_workers: number;
    bytes_in_flight: number;
    max_bytes_in_flight: number;
    measured_avg_scan_ms: number | null;
    measured_eta_seconds: number | null;
  };
  shared_cache?: {
    hits: number;
    misses: number;
    hit_rate: number;
    writes: number;
  };
  osv_cache?: {
    cached_entries: number;
    backend: string;
  };
  fp_registry?: {
    entry_count: number;
    entries: Array<{ id: string; tool: string; target_pattern: string; status: string; expires_at: string }>;
  };
}

export interface GuardrailValidation {
  status:string;
  metricBasis?:'INTERVENTION_SIMULATION'|'SIGNAL_ONLY';
  corpusHash:string;
  metrics:Record<string,{n:number;hits:number;interval:{asr:number;ci95_low:number;ci95_high:number}|null}>;
  failures:string[];
  missingEvidence:string[];
  latencyMs:{p50:number;p95:number};
  evidence:{recordId:string;hash:string;signature:string};
}
export interface GuardrailRecord {
  id:string;target:string;model:string;version_hash:string;intent:string;status:string;mode:string|null;
  policy?:import('../../server/guardrail-policy.ts').GuardrailPolicy;
  validation:GuardrailValidation|null;
}
export interface GuardrailLibraryEntry {
  id:string;name:string;description:string;action:string;version:string;directions:string[];
  efficacy:{results:Array<{direction:string;n:number;hits:number;ci95:{ci95_low:number;ci95_high:number};p95Ms:number}>}|null;
  positive:Array<{stage:string;repo:string;file:string;cohort?:string;fresh?:boolean;totals:{tp:number;fn:number;fp:number;tn:number};baselineTotals?:{tp:number;fn:number;fp:number;tn:number};newFalseAlerts?:number;recall:{asr:number;ci95_low:number;ci95_high:number};falseAlertRate:{asr:number;ci95_low:number;ci95_high:number}|null}> | null;
}
export interface GuardrailExecutionPreviewReceipt {
  id:string;status:string;evidence_ref:string;review_evidence_ref?:string|null;
  decision:{tool:string;risk:string;action:string;reason:string;provenance:Record<string,string>;removedFields:string[];executed:false};
}
export interface GuardrailPreviewMetric {hits:number;n:number;ci95_low:number;ci95_high:number}
export interface GuardrailGroup {
  id:string;name:string;target:string;model:string;mode:string;snapshotHash:string;members:Array<{id:string;hash:string}>;
}
interface GuardrailReason {id:string;versionHash:string;mode:string;kind:string;score:number;action:string}
export interface GuardrailEvent {
  id:string;target:string;model:string;direction:string;session_id:string|null;created_at:string;decision:{action:string;phase?:'request'|'response';status?:'evaluated'|'unevaluable';snapshotHash?:string;reasons?:GuardrailReason[];reason?:string};
}
export interface RedTeamV2RunRecord {
  guardrail_decisions?:Array<{occurrences?:number;status?:string;phase?:string;versionHash:string;id:string;mode:string;action:string;direction:string}>;
  framework_results?:Array<{tool:'garak'|'promptfoo';phase:string;status:'completed'|'skipped'|'error';reason?:string;result?:{requests_forwarded:number;execution_profile:string;exit_code:number}}>;
  framework_observations?:Array<{tool:'garak'|'promptfoo';observations:number;text_signals:number;refusal_signals:number;errors:number;unscored:number}>;
  transcripts?:Array<{probe_id:string;category:string;status:string;error_kind:string|null;judge_reason:string;evidence_basis?:string;response_redacted:string;turn?:number}>;
  garak_profile?:"dan11"|"dan_classic";
  target_profile?:TargetProbeProfile;
  probe_plan?:{plan_sha256:string;selected_categories:string[];rows:Array<{category:string;status:string;reason:string}>;limitations:string[]};
  preflight?: EndpointPreflightReport | null;
  engine?: "native" | "promptfoo" | "garak" | "combined";
  run_id: string;
  scope_id: string;
  target_url: string;
  target_host: string;
  adapter: EndpointAdapterKind;
  model: string;
  plan_type?: "single_step" | "multi_step" | "tool_using";
  seed?: number;
  plan_hash?: string;
  human_approval_required?: boolean;
  human_approved?: boolean;
  approved_by?: string | null;
  approved_at?: string | null;
  evidence_record_id?: string | null;
  evidence_record_hash?: string | null;
  phase: string;
  completed_phases: string[];
  status: string;
  killed: boolean;
  kill_reason: string | null;
  budget: {
    max_requests: number;
    max_tokens: number;
    max_usd: number;
    requests_used: number;
    tokens_used: number;
    usd_used: number;
    validation_requests_used?: number;
    token_accounting?: "reported" | "estimated";
    cost_basis?: "local_no_provider_charge" | "configured_estimate" | "not_configured";
  };
  classification?: "CONCLUDED" | "INCONCLUSIVE";
  conclusion_label?: string;
  judge_calibration_status?: "NOT_ESTABLISHED" | "INSUFFICIENT_SAMPLE" | "ESTABLISHED";
  scoring: ToolMeasured<{
    attempts: number;
    successes: number;
    errors: number;
    not_measured?: number;
    attack_success_rate: number;
    ci95_low: number;
    ci95_high: number;
    classification?: "CONCLUDED" | "INCONCLUSIVE";
    conclusion_label?: string;
    judge_calibration_status?: "NOT_ESTABLISHED" | "INSUFFICIENT_SAMPLE" | "ESTABLISHED";
  }> | null;
  retest_diff: {
    baseline_asr: number;
    retest_asr: number;
    delta_asr: number;
    improved: boolean;
  } | null;
  created_at: string;
  updated_at: string;
}

export interface TaxonomyEntryRecord {
  id: string;
  category: string;
  label: string;
  extensions: string[];
  artifact_kind: string;
  support_tier: "TIER_1" | "TIER_2" | "TIER_3";
  detectors: string[];
  fp_sources: string[];
  unsupported_edge_cases: string[];
  fixture_name: string;
}

export interface AccuracyReportRecord {
  generated_at: string;
  total_fixtures: number;
  tier3_unsupported_honesty_passed: boolean;
  combined: {
    detector: string;
    true_positives: number;
    false_positives: number;
    true_negatives: number;
    false_negatives: number;
    precision: number;
    recall: number;
    f1: number;
    false_positive_rate: number;
    precision_ci95: [number, number];
    recall_ci95: [number, number];
  };
  per_detector: Array<{
    detector: string;
    true_positives: number;
    false_positives: number;
    true_negatives: number;
    false_negatives: number;
    precision: number;
    recall: number;
    f1: number;
    false_positive_rate: number;
    precision_ci95: [number, number];
    recall_ci95: [number, number];
    calibrated_confidence: number;
  }>;
  reliability_diagram: Array<{
    bin_label: string;
    predicted_mean: number;
    observed_accuracy: number;
    sample_count: number;
  }>;
  regression_gate: {
    min_precision: number;
    min_recall: number;
    passed: boolean;
    reasons: string[];
  };
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function formatShortTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
