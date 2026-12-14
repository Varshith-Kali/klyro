export type ArtifactKind =
  | "file" | "model" | "dataset" | "container_image" | "repo" | "notebook" | "endpoint"
  | "archive" | "config" | "rag_corpus" | "shard" | "archive_member";

export interface CoverageGap {
  gap_id: string;
  artifact_id: string;
  artifact_label: string;
  analyzer: string;
  reason: string;
  support_tier: "TIER_1" | "TIER_2" | "TIER_3";
  remediation: string;
}
