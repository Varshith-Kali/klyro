export type Severity = "info" | "low" | "medium" | "high" | "critical";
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
  bomFormat: "CycloneDX";
  specVersion: "1.6";
  serialNumber: string;
  version: number;
  timestamp: string;
  generatorTools: string[];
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
    status: "offline_cache" | "live_checked" | "not_configured";
    updated_at: string | null;
    advisory_count: number;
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
    size_bytes: number;
    format: string;
    shannon_entropy: number;
    entropy_anomaly: boolean;
    cache_hit: boolean;
    source_ref?: string;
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
  lattice?: {
    snapshot_id: string;
    merkle_root: string;
    support_tier: "TIER_1" | "TIER_2" | "TIER_3";
    coverage_score: number | null;
    gaps_count: number;
    compression_ratio: number | null;
  };
  hf_repository_scan?: {
    repo_id: string;
    resolved_revision: string;
    scope: "weights_custom_code_and_configs";
    repository_file_count?: number;
    repository_listing_complete?: boolean;
    expected_weight_files: number;
    scanned_weight_files: Array<{
      path: string;
      scan_id: string;
      sha256: string | null;
      size_bytes: number;
      checksum_status?: string;
      coverage_class?: string;
      bytes_inspected?: number;
      bytes_skipped?: number;
      verdict?: ToolScanOutcome;
      policy_verdict?: PolicyVerdict;
      findings_count?: number;
    }>;
    skipped_weight_files: Array<{ path: string; reason: string }>;
    expected_non_weight_files?: number;
    scanned_non_weight_files?: Array<{
      path: string;
      scan_id: string;
      sha256: string | null;
      size_bytes: number;
      checksum_status?: string;
      coverage_class?: string;
      bytes_inspected?: number;
      bytes_skipped?: number;
      verdict?: ToolScanOutcome;
      policy_verdict?: PolicyVerdict;
      findings_count?: number;
    }>;
    skipped_non_weight_files?: Array<{ path: string; reason: string }>;
    skipped_files?: Array<{ path: string; reason: string }>;
    truncated: boolean;
    weight_coverage_complete: boolean;
    config_and_code_coverage_complete?: boolean;
    selected_non_weight_files_not_scanned: string[];
    rejected_file_count: number;
    metadata_warnings: string[];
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
    }>;
    skipped_files: Array<{ path: string; reason: string }>;
    lattice_snapshot_id: string;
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

export interface AuthState {
  admin_configured: boolean;
  principal: { username: string; role: "admin" | "analyst" | "viewer" };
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

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(url: string, init: RequestInit = {}): Promise<T> {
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
    throw new ApiError(resp.status, errMsg);
  }
  return json as T;
}

export const api = {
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
  toolsHealth: (refresh = false) =>
    request<{ tools: ToolHealthStatus[]; checked_at: string }>(
      `/api/tools/health${refresh ? "?refresh=1" : ""}`,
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
  scans: () => request<{ scans: ScanSummary[] }>("/api/scans"),
  scanDetail: (id: string) => request<ScanDetail>(`/api/scans/${encodeURIComponent(id)}`),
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
  hubAssess: (body: {
    hub_url: string;
    policy_name?: string;
    project_id?: string;
    redteam_endpoint_url?: string;
    redteam_adapter?: EndpointAdapterKind;
    redteam_model?: string;
    redteam_max_requests?: number;
    redteam_max_usd?: number;
  }) =>
    request<HubAssessmentResult>("/api/hub/assess", {
      method: "POST",
      body: JSON.stringify(body),
    }),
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
  retestRedTeam: (body: { baseline_run_id: string; attempts: number; successes: number }) =>
    request<RedTeamData["runs"][number]>("/api/redteam/retest", { method: "POST", body: JSON.stringify(body) }),
  resolveFpReview: (review_id: string, disposition: "confirmed_tp" | "confirmed_fp" | "pending_review") =>
    request<FpReviewItem>("/api/redteam/fp-review", {
      method: "POST",
      body: JSON.stringify({ review_id, disposition }),
    }),
  benchList: () => request<{ runs: BenchRun[] }>("/api/bench"),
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
  redteamV2Advance: (runId: string, phase: "preflight" | "recon" | "attack" | "scoring" | "report" | "retest") =>
    request<RedTeamV2RunRecord>(`/api/crucible/v2/runs/${encodeURIComponent(runId)}/advance`, {
      method: "POST",
      body: JSON.stringify({ phase }),
    }),
  redteamV2Kill: (runId: string, reason?: string) =>
    request<RedTeamV2RunRecord>(`/api/crucible/v2/runs/${encodeURIComponent(runId)}/kill`, {
      method: "POST",
      body: JSON.stringify({ reason: reason || "Operator kill switch" }),
    }),

  // Lattice Compressed Findings Graph, Input Taxonomy & Accuracy
  latticeOverview: (scanId?: string) =>
    request<LatticeOverviewResponse>(
      `/api/lattice/overview${scanId ? `?scan_id=${encodeURIComponent(scanId)}` : ""}`,
    ),
  latticeQuery: (params: {
    scan_id?: string;
    node_types?: string[];
    severities?: string[];
    search?: string;
    center?: string;
    depth?: number;
    limit?: number;
    cursor?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params.scan_id) qs.set("scan_id", params.scan_id);
    if (params.node_types?.length) qs.set("node_types", params.node_types.join(","));
    if (params.severities?.length) qs.set("severities", params.severities.join(","));
    if (params.search) qs.set("search", params.search);
    if (params.center) qs.set("center", params.center);
    if (params.depth) qs.set("depth", String(params.depth));
    if (params.limit) qs.set("limit", String(params.limit));
    if (params.cursor) qs.set("cursor", String(params.cursor));
    return request<{
      nodes: LatticeNodeRecord[];
      edges: LatticeEdgeRecord[];
      total_matching_nodes: number;
      total_matching_edges: number;
      next_cursor: number | null;
      truncated: boolean;
      query_latency_ms: number;
    }>(`/api/lattice/query?${qs.toString()}`);
  },
  latticeReconstruct: (scanId: string) =>
    request<Record<string, unknown>>(`/api/lattice/reconstruct/${encodeURIComponent(scanId)}`),
  latticeBlastRadius: (q: string) =>
    request<LatticeBlastRadiusResponse>(`/api/lattice/blast-radius?q=${encodeURIComponent(q)}`),
  latticeDiff: (base: string, target: string) =>
    request<LatticeDeltaResponse>(
      `/api/lattice/diff?base=${encodeURIComponent(base)}&target=${encodeURIComponent(target)}`,
    ),
  latticeUnconfirmed: () =>
    request<{ findings: LatticeNodeRecord[]; disputed_count: number; query_latency_ms: number }>(
      "/api/lattice/unconfirmed",
    ),
  latticeEvidencePath: (nodeId: string) =>
    request<{
      root_node: LatticeNodeRecord | null;
      path_nodes: LatticeNodeRecord[];
      path_edges: LatticeEdgeRecord[];
      query_latency_ms: number;
    }>(`/api/lattice/evidence-path/${encodeURIComponent(nodeId)}`),
  latticeVerify: (snapshotId: string, nodeId?: string) =>
    request<LatticeVerifyResponse>(`/api/lattice/verify/${encodeURIComponent(snapshotId)}`, {
      method: "POST",
      body: JSON.stringify(nodeId ? { node_id: nodeId } : {}),
    }),
  latticeAnnotate: (nodeId: string) =>
    request<LatticeAnnotationResponse>(`/api/lattice/annotate/${encodeURIComponent(nodeId)}`, {
      method: "POST",
      body: JSON.stringify({}),
    }),
  assayTaxonomy: () =>
    request<{
      total_entries: number;
      tiers: { TIER_1: number; TIER_2: number; TIER_3: number };
      taxonomy: TaxonomyEntryRecord[];
    }>("/api/assay/taxonomy"),
  assayAccuracy: () => request<AccuracyReportRecord>("/api/assay/accuracy"),
};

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

export interface RedTeamV2RunRecord {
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
  lattice_snapshot_id?: string | null;
  lattice_merkle_root?: string | null;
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
  };
  classification?: "CONCLUDED" | "INCONCLUSIVE";
  conclusion_label?: string;
  judge_calibration_status?: "NOT_ESTABLISHED" | "INSUFFICIENT_SAMPLE" | "ESTABLISHED";
  scoring: ToolMeasured<{
    attempts: number;
    successes: number;
    errors: number;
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

export interface LatticeNodeRecord {
  id: string;
  type:
    | "Artifact"
    | "Component"
    | "Finding"
    | "Evidence"
    | "ToolRun"
    | "PolicyDecision"
    | "Control"
    | "Remediation"
    | "Scope"
    | "Coverage"
    | "Seal"
    | "Attempt"
    | "Response";
  label: string;
  tenant_id: string;
  scan_id: string;
  severity?: Severity;
  rule_id?: string;
  tool?: string;
  confidence?: number;
  agreement_score?: number;
  provenance_tools?: string[];
  disagreement?: boolean;
  tags?: string[];
  meta: Record<string, unknown>;
  created_at: string;
}

export interface LatticeEdgeRecord {
  id: string;
  type: string;
  source: string;
  target: string;
  tenant_id: string;
  scan_id: string;
}

export interface LatticeCompressionRecord {
  raw_json_bytes: number;
  interned_columnar_bytes: number;
  zstd_plain_bytes: number;
  zstd_dict_bytes: number;
  compression_ratio: number | null;
  dict_improvement_pct: number;
  cas_logical_bytes: number;
  cas_unique_bytes: number;
  cas_dedup_rate: number;
  symbol_table_entries: number;
  delta_encoded: boolean;
}

export interface LatticeSnapshotSummary {
  snapshot_id: string;
  scan_id: string;
  merkle_root: string;
  prev_merkle_root: string;
  seal_key_id: string;
  node_count: number;
  edge_count: number;
  compression: LatticeCompressionRecord;
  created_at: string;
}

export interface LatticeGapRecord {
  gap_id: string;
  artifact_id: string;
  artifact_label: string;
  analyzer: string;
  reason: string;
  support_tier: "TIER_1" | "TIER_2" | "TIER_3";
  remediation: string;
}

export interface LatticeCoverageMapRecord {
  artifact_id: string;
  artifact_label: string;
  scan_id: string;
  input_type: string;
  support_tier: "TIER_1" | "TIER_2" | "TIER_3";
  coverage_score: number | null;
  analyses_ran: Array<{
    analyzer: string;
    version: string;
    status: "ran" | "tool_unavailable" | "unsupported";
    duration_ms: number;
    findings_count: number;
    reason?: string;
  }>;
  gaps: LatticeGapRecord[];
  tools_agreed: boolean | null;
    agreement_score: number | null;
  disagreements: Array<{
    rule_or_topic: string;
    tools_flagged: string[];
    tools_clean: string[];
    routed_to_triage: boolean;
  }>;
  updated_at: string;
}

export interface LatticeOverviewResponse {
  total_nodes: number;
  total_edges: number;
  total_snapshots: number;
  latest_merkle_root: string;
  compression_summary: LatticeCompressionRecord;
  snapshots: LatticeSnapshotSummary[];
  nodes: LatticeNodeRecord[];
  edges: LatticeEdgeRecord[];
  coverage_maps: LatticeCoverageMapRecord[];
  gaps: LatticeGapRecord[];
  query_latency_ms: number;
}

export interface LatticeBlastRadiusResponse {
  query: string;
  matched_components: LatticeNodeRecord[];
  affected_artifacts: LatticeNodeRecord[];
  related_findings: LatticeNodeRecord[];
  query_latency_ms: number;
}

export interface LatticeDeltaResponse {
  base_scan_id: string;
  target_scan_id: string;
  base_merkle_root: string | null;
  target_merkle_root: string | null;
  added_findings: LatticeNodeRecord[];
  resolved_findings: LatticeNodeRecord[];
  persisting_findings: LatticeNodeRecord[];
  coverage_delta: number;
  query_latency_ms: number;
}

export interface LatticeVerifyResponse {
  snapshot_id: string;
  frame_ok: boolean;
  merkle_ok: boolean;
  seal_signature_ok: boolean;
  verified: boolean;
  merkle_root: string;
  recomputed_merkle_root: string | null;
  node_proof_ok: boolean | null;
  error?: string;
}

export interface LatticeAnnotationResponse {
  finding_id: string;
  verdict_mutated: boolean;
  summary: string;
  evidence_path_steps: string[];
  injection_signals_stripped: number;
  token_cap_enforced: number;
  advisory_only: boolean;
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
