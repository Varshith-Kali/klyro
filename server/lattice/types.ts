export type LatticeNodeType =
  | "Artifact"
  | "Component"
  | "Finding"
  | "Evidence"
  | "ToolRun"
  | "PolicyDecision"
  | "Control"
  | "Remediation"
  | "Scope";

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
  | "rag_corpus";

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
  | "covered_by";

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
  status: "ran" | "skipped" | "tool_unavailable" | "unsupported";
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
  coverage_score: number;
  analyses_ran: AnalyzerRunCoverage[];
  gaps: CoverageGap[];
  tools_agreed: boolean;
  agreement_score: number;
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
  compression_ratio: number;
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
