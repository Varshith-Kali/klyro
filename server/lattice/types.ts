export type LatticeNodeType =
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

export type LatticeArtifactKind =
  | "file"
  | "model"
  | "dataset"
  | "container_image"
  | "repo"
  | "notebook"
  | "endpoint"
  | "archive"
  | "config"
  | "rag_corpus"
  | "shard"
  | "archive_member";

export type LatticeEdgeType =
  | "contains"
  | "derived_from"
  | "depends_on"
  | "yields"
  | "evidenced_by"
  | "duplicates"
  | "supersedes"
  | "mitigated_by"
  | "violates"
  | "covered_by"
  | "attests"
  | "attempts"
  | "responds_with"
  | "has_coverage"
  | "occurrence_of";

export type CoverageClassLabel = "FULL" | "STRUCTURAL" | "HEADER_ONLY" | "NOT_INSPECTED";

/**
 * Strict schema of allowed (source.type, edge.type, target.type) triples.
 * Enforced on every graph write before snapshot sealing.
 */
export const LATTICE_EDGE_SCHEMA: Record<
  LatticeEdgeType,
  Array<[LatticeNodeType, LatticeNodeType]>
> = {
  contains: [
    ["Artifact", "Component"],
    ["Artifact", "Artifact"],
    ["Component", "Component"],
  ],
  derived_from: [
    ["Artifact", "Artifact"],
    ["Component", "Artifact"],
    ["Finding", "Artifact"],
  ],
  depends_on: [
    ["Artifact", "Component"],
    ["Component", "Component"],
  ],
  yields: [
    ["Artifact", "PolicyDecision"],
    ["Artifact", "Finding"],
    ["ToolRun", "Finding"],
    ["Attempt", "Finding"],
  ],
  evidenced_by: [
    ["Finding", "Evidence"],
    ["ToolRun", "Evidence"],
    ["Attempt", "Evidence"],
    ["Response", "Evidence"],
  ],
  duplicates: [
    ["Finding", "Finding"],
  ],
  supersedes: [
    ["Finding", "Finding"],
    ["PolicyDecision", "PolicyDecision"],
    ["Artifact", "Artifact"],
  ],
  mitigated_by: [
    ["Finding", "Remediation"],
    ["Finding", "Control"],
  ],
  violates: [
    ["Finding", "PolicyDecision"],
    ["Finding", "Control"],
  ],
  covered_by: [
    ["Artifact", "ToolRun"],
    ["Artifact", "Scope"],
    ["Artifact", "Coverage"],
    ["Component", "ToolRun"],
  ],
  has_coverage: [
    ["Artifact", "Coverage"],
    ["ToolRun", "Coverage"],
  ],
  attests: [
    ["Seal", "Artifact"],
    ["Seal", "PolicyDecision"],
    ["Seal", "ToolRun"],
  ],
  attempts: [
    ["ToolRun", "Attempt"],
    ["Scope", "Attempt"],
  ],
  responds_with: [
    ["Attempt", "Response"],
  ],
  occurrence_of: [
    ["Finding", "Finding"],
    ["Finding", "Artifact"],
  ],
};

export const LATTICE_MAX_NODE_META_BYTES = 64 * 1024;

export interface LatticeNode {
  id: string;
  type: LatticeNodeType;
  label: string;
  tenant_id: string;
  scan_id: string;
  artifact_kind?: LatticeArtifactKind;
  content_sha256?: string;
  severity?: "info" | "low" | "medium" | "high" | "critical";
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

export interface LatticeEdge {
  id: string;
  type: LatticeEdgeType;
  source: string;
  target: string;
  tenant_id: string;
  scan_id: string;
  weight?: number;
  meta?: Record<string, unknown>;
}

export interface GraphValidationError {
  code:
    | "DANGLING_EDGE_SOURCE"
    | "DANGLING_EDGE_TARGET"
    | "INVALID_EDGE_SCHEMA"
    | "DUPLICATE_NODE_ID"
    | "DUPLICATE_EDGE_ID"
    | "TENANT_MISMATCH"
    | "META_SIZE_EXCEEDED";
  message: string;
  node_id?: string;
  edge_id?: string;
}

export interface GraphValidationResult {
  valid: boolean;
  errors: GraphValidationError[];
}

export interface CoverageGap {
  gap_id: string;
  artifact_id: string;
  artifact_label: string;
  analyzer: string;
  reason: string;
  support_tier: "TIER_1" | "TIER_2" | "TIER_3";
  remediation: string;
}

export interface AnalyzerRunCoverage {
  analyzer: string;
  version: string;
  status: "ran" | "skipped" | "tool_unavailable" | "unsupported" | "error" | "timed_out" | "not_applicable";
  duration_ms: number;
  findings_count: number;
  reason?: string;
}

export interface ArtifactCoverageMap {
  artifact_id: string;
  artifact_label: string;
  scan_id: string;
  input_type: string;
  support_tier: "TIER_1" | "TIER_2" | "TIER_3";
  coverage_class?: CoverageClassLabel;
  bytes_inspected?: number;
  bytes_skipped?: number;
  coverage_score: number | null;
  analyses_ran: AnalyzerRunCoverage[];
  gaps: CoverageGap[];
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

export interface LatticeCompressionMetrics {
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

export interface LatticeSnapshotRecord {
  snapshot_id: string;
  scan_id: string;
  tenant_id: string;
  parent_snapshot_id: string | null;
  prev_merkle_root: string;
  merkle_root: string;
  seal_key_id: string;
  seal_signature_hex: string;
  node_count: number;
  edge_count: number;
  compression: LatticeCompressionMetrics;
  created_at: string;
}

export interface MerkleProof {
  leaf_hash: string;
  merkle_root: string;
  siblings: Array<{ hash: string; position: "left" | "right" }>;
}

export interface LatticeDeltaReport {
  base_scan_id: string;
  target_scan_id: string;
  base_merkle_root: string | null;
  target_merkle_root: string | null;
  added_findings: LatticeNode[];
  resolved_findings: LatticeNode[];
  persisting_findings: LatticeNode[];
  coverage_delta: number;
  query_latency_ms: number;
}

export interface SafeFindingAnnotation {
  finding_id: string;
  verdict_mutated: false;
  summary: string;
  evidence_path_steps: string[];
  injection_signals_stripped: number;
  token_cap_enforced: number;
  advisory_only: true;
}

export interface GraphPageQuery {
  scan_id?: string;
  node_types?: LatticeNodeType[];
  edge_types?: LatticeEdgeType[];
  severities?: Array<"info" | "low" | "medium" | "high" | "critical">;
  search?: string;
  center_node_id?: string;
  depth?: number;
  limit?: number;
  cursor?: number;
}

export interface GraphPageResult {
  nodes: LatticeNode[];
  edges: LatticeEdge[];
  total_matching_nodes: number;
  total_matching_edges: number;
  next_cursor: number | null;
  truncated: boolean;
  query_latency_ms: number;
}

export interface ReconstructedScanReport {
  scan_id: string;
  tenant_id: string;
  artifact: {
    id: string;
    file_name: string;
    sha256: string;
    format: string;
    size_bytes: number;
    support_tier: string;
    artifact_kind: string;
  };
  coverage: {
    coverage_class: CoverageClassLabel;
    bytes_inspected: number;
    bytes_skipped: number;
    coverage_score: number | null;
    gaps_count: number;
  } | null;
  tool_runs: Array<{
    tool: string;
    version: string;
    outcome: string;
    duration_ms: number;
    finding_count: number;
    diagnostic?: string;
  }>;
  findings: Array<{
    id: string;
    title: string;
    severity: string;
    rule_id?: string;
    tool?: string;
    provenance_tools: string[];
    agreement_score: number | null;
    disagreement: boolean;
    evidence_lines: string[];
    remediation: string;
    fingerprint?: string;
    location?: string;
  }>;
  components: Array<{
    name: string;
    version: string;
    purl: string | null;
    component_type: string;
    vulnerabilities: unknown[];
    data_freshness?: string;
  }>;
  policy_decision: {
    policy_name: string;
    verdict: string;
    reasons: string[];
  } | null;
  seal: {
    key_id: string;
    merkle_root: string;
    signature_hex: string;
    bundle_chain_sha256?: string;
  } | null;
}
