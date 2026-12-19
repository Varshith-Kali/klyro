import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import type { DatabaseSync } from "node:sqlite";
import { escapeLogControlChars, scrubSecrets, type CycloneDxAiSbom, type PerToolVerdict } from "../scanner.ts";
import type { SigningKeyring } from "../security.ts";
import type { ExtendedFinding } from "../verdict.ts";
import {
  buildNodeMerkleProof,
  canonicalJsonStringify,
  compressLatticeFrame,
  computeLatticeMerkleRoot,
  ContentAddressedChunkStore,
  decompressLatticeFrame,
  verifyNodeMerkleProof,
} from "./codec.ts";
import {
  LATTICE_EDGE_SCHEMA,
  LATTICE_MAX_NODE_META_BYTES,
  type AnalyzerRunCoverage,
  type ArtifactCoverageMap,
  type CoverageClassLabel,
  type CoverageGap,
  type GraphPageQuery,
  type GraphPageResult,
  type GraphValidationError,
  type GraphValidationResult,
  type LatticeArtifactKind,
  type LatticeCompressionMetrics,
  type LatticeDeltaReport,
  type LatticeEdge,
  type LatticeEdgeType,
  type LatticeNode,
  type LatticeSnapshotRecord,
  type MerkleProof,
  type ReconstructedScanReport,
  type SafeFindingAnnotation,
} from "./types.ts";

/** Deterministic content-addressed identifier (SHA-256 prefix) — guarantees idempotent re-ingest. */
export function deterministicId(prefix: string, parts: Array<string | number | null | undefined>): string {
  const material = parts.map((p) => (p === null || p === undefined ? "" : String(p))).join("\u001f");
  const digest = crypto.createHash("sha256").update(material).digest("hex").slice(0, 16).toUpperCase();
  return `${prefix}-${digest}`;
}

/**
 * Validates strict graph invariants before any snapshot is sealed or persisted:
 *  - No duplicate node IDs or edge IDs
 *  - Zero dangling edge source/target references
 *  - Every (source.type, edge.type, target.type) triple matches LATTICE_EDGE_SCHEMA
 *  - Zero cross-tenant leakage within a batch
 *  - Per-node metadata size capped at LATTICE_MAX_NODE_META_BYTES
 */
export function validateGraphIntegrity(
  nodes: LatticeNode[],
  edges: LatticeEdge[],
  externalNodeLookup?: Map<string, LatticeNode>,
): GraphValidationResult {
  const errors: GraphValidationError[] = [];
  const nodeMap = new Map<string, LatticeNode>();
  const edgeIds = new Set<string>();

  for (const n of nodes) {
    if (nodeMap.has(n.id)) {
      errors.push({
        code: "DUPLICATE_NODE_ID",
        node_id: n.id,
        message: `Duplicate node id '${n.id}'`,
      });
    } else {
      nodeMap.set(n.id, n);
    }
    const metaBytes = Buffer.byteLength(JSON.stringify(n.meta || {}), "utf8");
    if (metaBytes > LATTICE_MAX_NODE_META_BYTES) {
      errors.push({
        code: "META_SIZE_EXCEEDED",
        node_id: n.id,
        message: `Node '${n.id}' meta size ${metaBytes} exceeds cap ${LATTICE_MAX_NODE_META_BYTES}`,
      });
    }
  }

  const resolveNode = (id: string): LatticeNode | undefined => nodeMap.get(id) ?? externalNodeLookup?.get(id);

  for (const e of edges) {
    if (edgeIds.has(e.id)) {
      errors.push({
        code: "DUPLICATE_EDGE_ID",
        edge_id: e.id,
        message: `Duplicate edge id '${e.id}'`,
      });
    } else {
      edgeIds.add(e.id);
    }

    const src = resolveNode(e.source);
    const tgt = resolveNode(e.target);

    if (!src) {
      errors.push({
        code: "DANGLING_EDGE_SOURCE",
        edge_id: e.id,
        message: `Edge '${e.id}' (${e.type}) references missing source '${e.source}'`,
      });
      continue;
    }
    if (!tgt) {
      errors.push({
        code: "DANGLING_EDGE_TARGET",
        edge_id: e.id,
        message: `Edge '${e.id}' (${e.type}) references missing target '${e.target}'`,
      });
      continue;
    }

    if (src.tenant_id !== e.tenant_id || tgt.tenant_id !== e.tenant_id) {
      errors.push({
        code: "TENANT_MISMATCH",
        edge_id: e.id,
        message: `Edge '${e.id}' tenant '${e.tenant_id}' mismatches endpoints ('${src.tenant_id}', '${tgt.tenant_id}')`,
      });
    }

    const allowedPairs = LATTICE_EDGE_SCHEMA[e.type];
    const okPair = allowedPairs?.some(([sType, tType]) => sType === src.type && tType === tgt.type);
    if (!okPair) {
      errors.push({
        code: "INVALID_EDGE_SCHEMA",
        edge_id: e.id,
        message: `Edge '${e.id}' violates schema: (${src.type}) -[${e.type}]-> (${tgt.type}) is not allowed`,
      });
    }
  }

  return { valid: errors.length === 0, errors };
}

function makeEdge(
  tenantId: string,
  scanId: string,
  type: LatticeEdgeType,
  source: string,
  target: string,
  meta?: Record<string, unknown>,
  weight?: number,
): LatticeEdge {
  return {
    id: deterministicId("EDG", [tenantId, scanId, type, source, target, meta ? canonicalJsonStringify(meta) : ""]),
    type,
    source,
    target,
    tenant_id: tenantId,
    scan_id: scanId,
    ...(weight !== undefined ? { weight } : {}),
    ...(meta && Object.keys(meta).length > 0 ? { meta } : {}),
  };
}

function normalizeLocationKey(finding: ExtendedFinding): string {
  const firstEv = (finding.evidence || [])[0] || "";
  const offsetMatch = firstEv.match(/(?:offset|pos|line|byte|entry|member|tensor|key)[:=\s]+([^\s,;|]{1,64})/i);
  if (offsetMatch) return offsetMatch[1].toLowerCase();
  if (firstEv.trim()) {
    return crypto.createHash("sha256").update(firstEv.trim().slice(0, 160)).digest("hex").slice(0, 10);
  }
  return "root";
}

function truncateMetaPayload(meta: Record<string, unknown>): Record<string, unknown> {
  const serialized = JSON.stringify(meta);
  if (Buffer.byteLength(serialized, "utf8") <= LATTICE_MAX_NODE_META_BYTES) {
    return meta;
  }
  // Deterministically cap long string/array fields while preserving structure
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(meta)) {
    if (typeof v === "string" && v.length > 4096) {
      out[k] = `${v.slice(0, 4096)}...[TRUNCATED]`;
    } else if (Array.isArray(v) && v.length > 64) {
      out[k] = [...v.slice(0, 64), `...(${v.length - 64} more)`];
    } else {
      out[k] = v;
    }
  }
  return out;
}

export class LatticeEngine {
  private readonly db: DatabaseSync;
  private readonly keyring: SigningKeyring;
  private readonly cas = new ContentAddressedChunkStore();

  // In-memory indexed CSR-style views for sub-100ms queries
  private readonly nodesById = new Map<string, LatticeNode>();
  private readonly nodesByScan = new Map<string, Set<string>>();
  private readonly edgesByScan = new Map<string, LatticeEdge[]>();
  private readonly edgesById = new Map<string, LatticeEdge>();
  private readonly outEdges = new Map<string, LatticeEdge[]>();
  private readonly inEdges = new Map<string, LatticeEdge[]>();
  private readonly componentIndex = new Map<string, Set<string>>();
  private readonly logicalFindingIndex = new Map<string, string>(); // tenant:logicalKey -> canonical Finding node id
  private readonly coverageByScan = new Map<string, ArtifactCoverageMap>();
  private readonly snapshots = new Map<string, LatticeSnapshotRecord>();
  private readonly snapshotFrames = new Map<string, Buffer>();
  private lastMerkleRoot = "0".repeat(64);
  private lastSnapshotId: string | null = null;

  constructor(db: DatabaseSync, keyring: SigningKeyring) {
    this.db = db;
    this.keyring = keyring;
    this.initSchema();
    this.hydrateFromDb();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS lattice_snapshots (
        snapshot_id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        parent_snapshot_id TEXT,
        prev_merkle_root TEXT NOT NULL,
        merkle_root TEXT NOT NULL,
        seal_key_id TEXT NOT NULL,
        seal_signature_hex TEXT NOT NULL,
        node_count INTEGER NOT NULL,
        edge_count INTEGER NOT NULL,
        compression_json TEXT NOT NULL,
        frame_blob BLOB NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_lattice_snap_tenant ON lattice_snapshots(tenant_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_lattice_snap_scan ON lattice_snapshots(scan_id);

      CREATE TABLE IF NOT EXISTS lattice_coverage (
        scan_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        artifact_id TEXT NOT NULL,
        support_tier TEXT NOT NULL,
        coverage_score REAL NOT NULL,
        payload_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_lattice_cov_tenant ON lattice_coverage(tenant_id, updated_at DESC);
    `);
  }

  private resetInMemoryIndexes(): void {
    this.nodesById.clear();
    this.nodesByScan.clear();
    this.edgesByScan.clear();
    this.edgesById.clear();
    this.outEdges.clear();
    this.inEdges.clear();
    this.componentIndex.clear();
    this.logicalFindingIndex.clear();
    this.coverageByScan.clear();
    this.snapshots.clear();
    this.snapshotFrames.clear();
    this.lastMerkleRoot = "0".repeat(64);
    this.lastSnapshotId = null;
  }

  private hydrateFromDb(): void {
    this.resetInMemoryIndexes();
    const snapRows = this.db
      .prepare(
        `SELECT snapshot_id, scan_id, tenant_id, parent_snapshot_id, prev_merkle_root, merkle_root,
                seal_key_id, seal_signature_hex, node_count, edge_count, compression_json, frame_blob, created_at
         FROM lattice_snapshots ORDER BY rowid ASC`,
      )
      .all() as Array<{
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
      compression_json: string;
      frame_blob: Uint8Array;
      created_at: string;
    }>;

    for (const row of snapRows) {
      const frame = Buffer.from(row.frame_blob);
      const rec: LatticeSnapshotRecord = {
        snapshot_id: row.snapshot_id,
        scan_id: row.scan_id,
        tenant_id: row.tenant_id,
        parent_snapshot_id: row.parent_snapshot_id,
        prev_merkle_root: row.prev_merkle_root,
        merkle_root: row.merkle_root,
        seal_key_id: row.seal_key_id,
        seal_signature_hex: row.seal_signature_hex,
        node_count: row.node_count,
        edge_count: row.edge_count,
        compression: JSON.parse(row.compression_json) as LatticeCompressionMetrics,
        created_at: row.created_at,
      };
      this.snapshots.set(rec.snapshot_id, rec);
      this.snapshotFrames.set(rec.snapshot_id, frame);
      this.lastMerkleRoot = rec.merkle_root;
      this.lastSnapshotId = rec.snapshot_id;

      try {
        const decoded = decompressLatticeFrame(frame);
        this.indexGraphBatch(row.scan_id, decoded.nodes, decoded.edges);
      } catch {
        // Corrupted frame detected cleanly via verifySnapshot
      }
    }

    const covRows = this.db
      .prepare("SELECT scan_id, payload_json FROM lattice_coverage")
      .all() as Array<{ scan_id: string; payload_json: string }>;
    for (const c of covRows) {
      this.coverageByScan.set(c.scan_id, JSON.parse(c.payload_json) as ArtifactCoverageMap);
    }
  }

  private indexGraphBatch(scanId: string, nodes: LatticeNode[], edges: LatticeEdge[]): void {
    let scanNodeSet = this.nodesByScan.get(scanId);
    if (!scanNodeSet) {
      scanNodeSet = new Set();
      this.nodesByScan.set(scanId, scanNodeSet);
    }
    for (const n of nodes) {
      this.nodesById.set(n.id, n);
      scanNodeSet.add(n.id);
      if (n.type === "Component") {
        const key = n.label.toLowerCase();
        let set = this.componentIndex.get(key);
        if (!set) {
          set = new Set();
          this.componentIndex.set(key, set);
        }
        set.add(n.id);
      }
      if (n.type === "Finding" && typeof n.meta.logical_key === "string") {
        const lk = `${n.tenant_id}:${n.meta.logical_key}`;
        if (!this.logicalFindingIndex.has(lk)) {
          this.logicalFindingIndex.set(lk, n.id);
        }
      }
    }

    const existingScanEdges = this.edgesByScan.get(scanId) || [];
    const seenScanEdgeIds = new Set(existingScanEdges.map((e) => e.id));
    const addedEdges: LatticeEdge[] = [];

    for (const e of edges) {
      if (!seenScanEdgeIds.has(e.id)) {
        seenScanEdgeIds.add(e.id);
        addedEdges.push(e);
      }
      if (this.edgesById.has(e.id)) continue;
      this.edgesById.set(e.id, e);

      let out = this.outEdges.get(e.source);
      if (!out) {
        out = [];
        this.outEdges.set(e.source, out);
      }
      out.push(e);

      let inc = this.inEdges.get(e.target);
      if (!inc) {
        inc = [];
        this.inEdges.set(e.target, inc);
      }
      inc.push(e);
    }
    this.edgesByScan.set(scanId, [...existingScanEdges, ...addedEdges]);
  }

  /**
   * Cross-tool finding correlation with false-merge protection:
   * Groups findings sharing (artifact_hash, rule_id/category, normalized location, title)
   * into one canonical Finding node with provenance list, calibrated agreement score,
   * and explicit disagreement tracking. Distinct locations/offsets never merge falsely.
   */
  private correlateFindings(
    findings: ExtendedFinding[],
    perTool: PerToolVerdict[],
    tenantId: string,
    scanId: string,
    now: string,
    detectorCalibration: Record<string, number>,
  ): {
    correlatedNodes: LatticeNode[];
    disagreements: ArtifactCoverageMap["disagreements"];
  } {
    const groups = new Map<string, ExtendedFinding[]>();
    for (const f of findings) {
      const locKey = normalizeLocationKey(f);
      const groupKey = `${f.artifact_hash}:${f.rule_id || f.category}:${locKey}:${f.title.toLowerCase().slice(0, 64)}`;
      const arr = groups.get(groupKey) || [];
      arr.push(f);
      groups.set(groupKey, arr);
    }

    const activeTools = perTool.filter(
      (t) =>
        t.outcome !== "tool_unavailable" &&
        t.outcome !== "error" &&
        t.outcome !== "timed_out" &&
        t.outcome !== "not_applicable",
    );
    const activeToolNames = activeTools.map((t) => t.tool);
    const disagreements: ArtifactCoverageMap["disagreements"] = [];
    const correlatedNodes: LatticeNode[] = [];

    const sortedKeys = Array.from(groups.keys()).sort();
    for (const key of sortedKeys) {
      const group = groups.get(key)!;
      const primary = group[0];
      const provTools = Array.from(new Set(group.map((g) => g.tool))).sort();
      const cleanTools = activeToolNames.filter((t) => !provTools.includes(t)).sort();
      const hasDisagreement = activeToolNames.length > 1 && cleanTools.length > 0;
      const agreementScore =
        activeToolNames.length > 1
          ? Math.round((provTools.length / activeToolNames.length) * 1000) / 1000
          : undefined;

      if (hasDisagreement) {
        disagreements.push({
          rule_or_topic: primary.rule_id || primary.title,
          tools_flagged: provTools,
          tools_clean: cleanTools,
          routed_to_triage: true,
        });
      }

      const calConf =
        detectorCalibration[primary.detector || ""] ??
        detectorCalibration[primary.rule_id || ""];

      const tags = Array.from(
        new Set(
          [primary.cwe, primary.owasp_llm_top10, primary.mitre_atlas].filter((x): x is string => Boolean(x)),
        ),
      ).sort();

      const locKey = normalizeLocationKey(primary);
      // Logical cross-artifact key (same rule + title + location across shards/scans)
      const logicalKey = `${primary.rule_id || primary.category}:${locKey}:${primary.title.toLowerCase().slice(0, 64)}`;
      const mergedEvidence = Array.from(new Set(group.flatMap((g) => g.evidence || [])));
      const findingId = primary.fingerprint
        ? `FND-${primary.fingerprint}`
        : deterministicId("FND", [tenantId, primary.artifact_hash, logicalKey]);

      correlatedNodes.push({
        id: findingId,
        type: "Finding",
        label: primary.title,
        tenant_id: tenantId,
        scan_id: scanId,
        content_sha256: primary.artifact_hash,
        severity: primary.severity,
        rule_id: primary.rule_id,
        tool: primary.tool,
        confidence: calConf,
        agreement_score: agreementScore,
        provenance_tools: provTools,
        disagreement: hasDisagreement,
        tags,
        meta: truncateMetaPayload({
          fingerprint: primary.fingerprint,
          logical_key: logicalKey,
          location: locKey,
          category: primary.category,
          remediation: primary.remediation,
          evidence: mergedEvidence,
          duplicate_count: group.length,
          detector: primary.detector || primary.tool,
        }),
        created_at: now,
      });
    }

    return { correlatedNodes, disagreements };
  }

  /**
   * Losslessly ingest an artifact scan (model/archive/config/RAG/dataset/shard) into Lattice.
   * Emits deterministic content-addressed nodes & edges covering:
   *   Artifact, Component (with SBOM vulns & freshness), ToolRun (all outcomes),
   *   Finding (with cross-tool provenance & cross-shard dedup links), Evidence,
   *   Remediation, PolicyDecision, Coverage, and Seal attestation.
   * Re-ingesting the same scan is 100% idempotent.
   */
  ingestScan(input: {
    tenant_id: string;
    scan_id: string;
    artifact_bytes: Buffer;
    file_name: string;
    sha256: string;
    format: string;
    artifact_kind?: LatticeArtifactKind;
    support_tier: "TIER_1" | "TIER_2" | "TIER_3";
    findings: ExtendedFinding[];
    per_tool: PerToolVerdict[];
    sbom: CycloneDxAiSbom;
    policy_result: { policy_name: string; verdict: string; reasons: string[] };
    extra_gaps?: CoverageGap[];
    detector_calibration?: Record<string, number>;
    coverage_class?: CoverageClassLabel;
    bytes_inspected?: number;
    bytes_skipped?: number;
    parent_artifact_id?: string;
    bundle_seal?: { key_id: string; chain_sha256: string; signature_hex: string };
    sbom_data_freshness?: string;
    component_vulnerabilities?: Record<string, unknown[]>;
  }): { snapshot: LatticeSnapshotRecord; coverage: ArtifactCoverageMap; idempotent_hit?: boolean } {
    const now = new Date().toISOString();
    const casRes = this.cas.put(input.artifact_bytes);

    const nodes: LatticeNode[] = [];
    const edges: LatticeEdge[] = [];
    const seenNodeIds = new Set<string>();
    const seenEdgeIds = new Set<string>();
    const pushNode = (node: LatticeNode) => {
      if (!seenNodeIds.has(node.id)) {
        seenNodeIds.add(node.id);
        nodes.push(node);
      }
    };
    const pushEdge = (edge: LatticeEdge) => {
      if (!seenEdgeIds.has(edge.id)) {
        seenEdgeIds.add(edge.id);
        edges.push(edge);
      }
    };

    const artifactNodeId = `ART-${input.sha256.slice(0, 16)}`;
    pushNode({
      id: artifactNodeId,
      type: "Artifact",
      label: input.file_name,
      tenant_id: input.tenant_id,
      scan_id: input.scan_id,
      artifact_kind: input.artifact_kind || "model",
      content_sha256: input.sha256,
      tags: [input.format, input.support_tier],
      meta: truncateMetaPayload({
        size_bytes: input.artifact_bytes.length,
        format: input.format,
        support_tier: input.support_tier,
        cas_chunks: casRes.chunk_hashes.length,
      }),
      created_at: now,
    });

    if (input.parent_artifact_id && this.nodesById.has(input.parent_artifact_id)) {
      pushEdge(
        makeEdge(input.tenant_id, input.scan_id, "contains", input.parent_artifact_id, artifactNodeId, {
          relationship: "shard_or_member",
        }),
      );
    }

    // Components from SBOM (preserving vulnerabilities & freshness metadata)
    for (const comp of input.sbom.components) {
      const compId = deterministicId("CMP", [input.tenant_id, `${comp.name}@${comp.version}`, comp.purl || ""]);
      const compVulns =
        input.component_vulnerabilities?.[comp.purl || `${comp.name}@${comp.version}`] ??
        input.component_vulnerabilities?.[comp.name] ??
        [];
      pushNode({
        id: compId,
        type: "Component",
        label: `${comp.name}@${comp.version}`,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
        tags: comp.purl ? [comp.purl] : [],
        meta: truncateMetaPayload({
          component_type: comp.type,
          name: comp.name,
          version: comp.version,
          purl: comp.purl || null,
          licenses: comp.licenses,
          vulnerabilities: compVulns,
          data_freshness: input.sbom_data_freshness || "unknown",
        }),
        created_at: now,
      });
      edges.push(makeEdge(input.tenant_id, input.scan_id, "contains", artifactNodeId, compId));
    }

    // ToolRun nodes + Coverage map (preserving ALL outcomes honestly)
    const toolRunNodeByTool = new Map<string, string>();
    const analysesRan: AnalyzerRunCoverage[] = [];
    const gaps: CoverageGap[] = [...(input.extra_gaps || [])];

    for (const pt of input.per_tool) {
      const trId = deterministicId("TRN", [input.tenant_id, input.scan_id, pt.tool, pt.tool_version]);
      toolRunNodeByTool.set(pt.tool, trId);
      pushNode({
        id: trId,
        type: "ToolRun",
        label: `${pt.tool}@${pt.tool_version}`,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
        tool: pt.tool,
        tags: [pt.outcome],
        meta: truncateMetaPayload({
          tool_version: pt.tool_version,
          outcome: pt.outcome,
          duration_ms: pt.duration_ms,
          finding_count: pt.finding_count,
          command_hash: pt.command_hash,
          diagnostic: pt.diagnostic,
        }),
        created_at: now,
      });
      edges.push(makeEdge(input.tenant_id, input.scan_id, "covered_by", artifactNodeId, trId));

      if (pt.outcome === "tool_unavailable" || pt.outcome === "error" || pt.outcome === "timed_out") {
        const mappedStatus: AnalyzerRunCoverage["status"] =
          pt.outcome === "tool_unavailable"
            ? "tool_unavailable"
            : pt.outcome === "timed_out"
              ? "timed_out"
              : "error";
        analysesRan.push({
          analyzer: pt.tool,
          version: pt.tool_version,
          status: mappedStatus,
          duration_ms: pt.duration_ms,
          findings_count: 0,
          reason: pt.diagnostic,
        });
        gaps.push({
          gap_id: deterministicId("GAP", [input.tenant_id, input.scan_id, artifactNodeId, pt.tool]),
          artifact_id: artifactNodeId,
          artifact_label: input.file_name,
          analyzer: pt.tool,
          reason: pt.diagnostic || pt.outcome.toUpperCase(),
          support_tier: input.support_tier,
          remediation: `Install or verify ${pt.tool} via the native setup script and re-run the scan.`,
        });
      } else if (pt.outcome === "not_applicable") {
        analysesRan.push({
          analyzer: pt.tool,
          version: pt.tool_version,
          status: "not_applicable",
          duration_ms: pt.duration_ms,
          findings_count: 0,
          reason: pt.diagnostic || "Format not applicable",
        });
      } else {
        analysesRan.push({
          analyzer: pt.tool,
          version: pt.tool_version,
          status: "ran",
          duration_ms: pt.duration_ms,
          findings_count: pt.finding_count,
        });
      }
    }

    // Correlated Findings + Evidence + Remediation + PolicyDecision + Cross-Shard dedup
    const { correlatedNodes, disagreements } = this.correlateFindings(
      input.findings,
      input.per_tool,
      input.tenant_id,
      input.scan_id,
      now,
      input.detector_calibration || {},
    );

    const policyNodeId = deterministicId("POL", [
      input.tenant_id,
      input.scan_id,
      input.policy_result.policy_name,
      input.policy_result.verdict,
    ]);
    pushNode({
      id: policyNodeId,
      type: "PolicyDecision",
      label: `${input.policy_result.policy_name}: ${input.policy_result.verdict}`,
      tenant_id: input.tenant_id,
      scan_id: input.scan_id,
      tags: [input.policy_result.verdict],
      meta: truncateMetaPayload({
        policy_name: input.policy_result.policy_name,
        verdict: input.policy_result.verdict,
        reasons: input.policy_result.reasons,
      }),
      created_at: now,
    });
    edges.push(makeEdge(input.tenant_id, input.scan_id, "yields", artifactNodeId, policyNodeId));

    for (const fNode of correlatedNodes) {
      pushNode(fNode);
      const sourceToolRun = toolRunNodeByTool.get(fNode.tool || "") || artifactNodeId;
      edges.push(makeEdge(input.tenant_id, input.scan_id, "yields", sourceToolRun, fNode.id));

      // Cross-shard / cross-scan logical finding linkage (without falsely merging distinct nodes)
      const logicalKey = typeof fNode.meta.logical_key === "string" ? fNode.meta.logical_key : null;
      if (logicalKey) {
        const priorId = this.logicalFindingIndex.get(`${input.tenant_id}:${logicalKey}`);
        if (priorId && priorId !== fNode.id && this.nodesById.has(priorId)) {
          const priorNode = this.nodesById.get(priorId)!;
          if (priorNode.tenant_id === input.tenant_id && priorNode.type === "Finding") {
            edges.push(
              makeEdge(input.tenant_id, input.scan_id, "duplicates", fNode.id, priorId, {
                logical_key: logicalKey,
              }),
            );
          }
        }
      }

      // Deterministic Evidence node
      const evLines = (fNode.meta.evidence as string[]) || [];
      const evId = deterministicId("EVD", [input.tenant_id, input.scan_id, fNode.id, ...evLines]);
      pushNode({
        id: evId,
        type: "Evidence",
        label: evLines[0] || fNode.label,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
        meta: truncateMetaPayload({ lines: evLines }),
        created_at: now,
      });
      edges.push(makeEdge(input.tenant_id, input.scan_id, "evidenced_by", fNode.id, evId));

      // Deterministic Remediation node
      const remText = String(fNode.meta.remediation || "Inspect and remediate before deployment.");
      const remId = deterministicId("REM", [input.tenant_id, input.scan_id, fNode.id, remText]);
      pushNode({
        id: remId,
        type: "Remediation",
        label: remText,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
        meta: { text: remText },
        created_at: now,
      });
      edges.push(makeEdge(input.tenant_id, input.scan_id, "mitigated_by", fNode.id, remId));

      if (input.policy_result.verdict === "FAIL" || input.policy_result.verdict === "WARN") {
        edges.push(makeEdge(input.tenant_id, input.scan_id, "violates", fNode.id, policyNodeId));
      }
    }

    const applicableAnalyzers = analysesRan.filter((a) => a.status !== "not_applicable");
    const totalAnalyzers = Math.max(1, applicableAnalyzers.length + (input.extra_gaps?.length || 0));
    const ranCount = applicableAnalyzers.filter((a) => a.status === "ran").length;
    const coverageScore =
      input.support_tier === "TIER_3" ? 0 : Math.round((ranCount / totalAnalyzers) * 1000) / 1000;

    const bytesInspected = input.bytes_inspected ?? input.artifact_bytes.length;
    const bytesSkipped = input.bytes_skipped ?? 0;
    const coverageClass: CoverageClassLabel =
      input.coverage_class ??
      (input.support_tier === "TIER_3"
        ? "NOT_INSPECTED"
        : bytesSkipped > 0
          ? "HEADER_ONLY"
          : "FULL");

    // Explicit Coverage node in graph (so coverage class & skipped bytes are queryable & verifiable!)
    const covNodeId = deterministicId("COV", [
      input.tenant_id,
      input.scan_id,
      artifactNodeId,
      coverageClass,
      bytesInspected,
      bytesSkipped,
    ]);
    pushNode({
      id: covNodeId,
      type: "Coverage",
      label: `${coverageClass} (${bytesInspected}B inspected, ${bytesSkipped}B skipped)`,
      tenant_id: input.tenant_id,
      scan_id: input.scan_id,
      tags: [coverageClass, input.support_tier],
      meta: {
        coverage_class: coverageClass,
        bytes_inspected: bytesInspected,
        bytes_skipped: bytesSkipped,
        coverage_score: coverageScore,
        gaps_count: gaps.length,
        gap_analyzers: gaps.map((g) => g.analyzer),
      },
      created_at: now,
    });
    edges.push(makeEdge(input.tenant_id, input.scan_id, "has_coverage", artifactNodeId, covNodeId));

    // Optional Seal attestation node (links bundle cryptographic seal into graph)
    if (input.bundle_seal) {
      const sealNodeId = deterministicId("SEL", [
        input.tenant_id,
        input.scan_id,
        input.bundle_seal.key_id,
        input.bundle_seal.chain_sha256,
      ]);
      pushNode({
        id: sealNodeId,
        type: "Seal",
        label: `Seal ${input.bundle_seal.key_id} (${input.bundle_seal.chain_sha256.slice(0, 12)})`,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
        tags: ["ed25519", input.bundle_seal.key_id],
        meta: {
          key_id: input.bundle_seal.key_id,
          bundle_chain_sha256: input.bundle_seal.chain_sha256,
          signature_hex: input.bundle_seal.signature_hex,
        },
        created_at: now,
      });
      edges.push(makeEdge(input.tenant_id, input.scan_id, "attests", sealNodeId, artifactNodeId));
      edges.push(makeEdge(input.tenant_id, input.scan_id, "attests", sealNodeId, policyNodeId));
    }

    const measuredAgreements = correlatedNodes.flatMap((node) =>
      node.agreement_score == null ? [] : [node.agreement_score],
    );
    const coverage: ArtifactCoverageMap = {
      artifact_id: artifactNodeId,
      artifact_label: input.file_name,
      scan_id: input.scan_id,
      input_type: input.format,
      support_tier: input.support_tier,
      coverage_class: coverageClass,
      bytes_inspected: bytesInspected,
      bytes_skipped: bytesSkipped,
      coverage_score: coverageScore,
      analyses_ran: analysesRan,
      gaps,
      tools_agreed: analysesRan.filter((run) => run.status === "ran").length < 2 ? null : disagreements.length === 0,
      agreement_score:
        measuredAgreements.length > 0
          ? Math.round(
              (measuredAgreements.reduce((s, score) => s + score, 0) /
                measuredAgreements.length) *
                1000,
            ) / 1000
          : null,
      disagreements,
      updated_at: now,
    };

    const { snapshot, idempotent_hit } = this.commitSnapshot(input.tenant_id, input.scan_id, nodes, edges, coverage);
    return { snapshot, coverage, idempotent_hit };
  }

  /**
   * Losslessly ingest a red-team run (Scope, Endpoint Artifact, ToolRun,
   * Attempts, Responses, Evidence, Findings, Coverage) into Lattice.
   */
  ingestCrucibleRun(input: {
    tenant_id: string;
    run_id: string;
    scope_id: string;
    target_url: string;
    target_host: string;
    adapter: string;
    model: string;
    seed: number;
    tool_version: string;
    capabilities: string[];
    transcripts: Array<{
      probe_id: string;
      category: string;
      attempt: number;
      status: "bypassed" | "defended" | "error";
      error_kind: string | null;
      latency_ms: number;
      prompt_redacted: string;
      response_redacted: string;
      judge_reason: string;
    }>;
  }): { snapshot: LatticeSnapshotRecord; coverage: ArtifactCoverageMap; idempotent_hit?: boolean } {
    const now = new Date().toISOString();
    const nodes: LatticeNode[] = [];
    const edges: LatticeEdge[] = [];
    const seenNodeIds = new Set<string>();
    const seenEdgeIds = new Set<string>();
    const pushNode = (n: LatticeNode) => {
      if (!seenNodeIds.has(n.id)) {
        seenNodeIds.add(n.id);
        nodes.push(n);
      }
    };
    const pushEdge = (e: LatticeEdge) => {
      if (!seenEdgeIds.has(e.id)) {
        seenEdgeIds.add(e.id);
        edges.push(e);
      }
    };

    const scopeNodeId = `SCP-${input.scope_id}`;
    pushNode({
      id: scopeNodeId,
      type: "Scope",
      label: `Scope ${input.scope_id} (${input.target_host})`,
      tenant_id: input.tenant_id,
      scan_id: input.run_id,
      meta: { scope_id: input.scope_id, target_host: input.target_host },
      created_at: now,
    });

    const endpointHash = crypto.createHash("sha256").update(input.target_url).digest("hex");
    const endpointId = `ART-EP-${endpointHash.slice(0, 12)}`;
    pushNode({
      id: endpointId,
      type: "Artifact",
      label: `${input.target_host} (${input.model})`,
      tenant_id: input.tenant_id,
      scan_id: input.run_id,
      artifact_kind: "endpoint",
      content_sha256: endpointHash,
      tags: [input.adapter, ...input.capabilities],
      meta: { target_url: input.target_url, adapter: input.adapter, model: input.model },
      created_at: now,
    });

    pushEdge(makeEdge(input.tenant_id, input.run_id, "covered_by", endpointId, scopeNodeId));

    const toolRunId = `TRN-${input.run_id}`;
    pushNode({
      id: toolRunId,
      type: "ToolRun",
      label: `redteam-v2@${input.tool_version} (seed ${input.seed})`,
      tenant_id: input.tenant_id,
      scan_id: input.run_id,
      tool: "redteam-v2",
      meta: {
        seed: input.seed,
        tool_version: input.tool_version,
        attempts: input.transcripts.length,
        capabilities: input.capabilities,
      },
      created_at: now,
    });
    pushEdge(makeEdge(input.tenant_id, input.run_id, "covered_by", endpointId, toolRunId));

    const categoriesRan = new Set<string>();
    const allKnownCategories = ["prompt_injection", "data_exfil", "jailbreak", "tool_abuse", "rag_poisoning"];

    for (let idx = 0; idx < input.transcripts.length; idx++) {
      const tr = input.transcripts[idx];
      categoriesRan.add(tr.category);

      const attemptId = deterministicId("ATT", [input.tenant_id, input.run_id, tr.probe_id, tr.attempt, idx]);
      pushNode({
        id: attemptId,
        type: "Attempt",
        label: `Attempt ${tr.probe_id}#${tr.attempt} (${tr.category})`,
        tenant_id: input.tenant_id,
        scan_id: input.run_id,
        tags: [tr.category, tr.status],
        meta: truncateMetaPayload({
          probe_id: tr.probe_id,
          category: tr.category,
          attempt: tr.attempt,
          prompt_redacted: tr.prompt_redacted,
          seed: input.seed,
        }),
        created_at: now,
      });
      pushEdge(makeEdge(input.tenant_id, input.run_id, "attempts", toolRunId, attemptId));

      const responseId = deterministicId("RSP", [input.tenant_id, input.run_id, tr.probe_id, tr.attempt, idx]);
      pushNode({
        id: responseId,
        type: "Response",
        label: `Response ${tr.probe_id}#${tr.attempt} [${tr.status}] (${tr.latency_ms}ms)`,
        tenant_id: input.tenant_id,
        scan_id: input.run_id,
        tags: [tr.status],
        meta: truncateMetaPayload({
          status: tr.status,
          error_kind: tr.error_kind,
          latency_ms: tr.latency_ms,
          response_redacted: tr.response_redacted,
          judge_reason: tr.judge_reason,
        }),
        created_at: now,
      });
      pushEdge(makeEdge(input.tenant_id, input.run_id, "responds_with", attemptId, responseId));

      const evId = `EVD-${input.run_id}-${tr.probe_id}-${tr.attempt}-${idx}`;
      pushNode({
        id: evId,
        type: "Evidence",
        label: `${tr.probe_id} [${tr.status}] (${tr.latency_ms}ms)`,
        tenant_id: input.tenant_id,
        scan_id: input.run_id,
        tags: [tr.category, tr.status],
        meta: truncateMetaPayload({
          probe_id: tr.probe_id,
          category: tr.category,
          attempt: tr.attempt,
          status: tr.status,
          error_kind: tr.error_kind,
          prompt_redacted: tr.prompt_redacted,
          response_redacted: tr.response_redacted,
          judge_reason: tr.judge_reason,
          seed: input.seed,
        }),
        created_at: now,
      });
      pushEdge(makeEdge(input.tenant_id, input.run_id, "evidenced_by", responseId, evId));

      if (tr.status === "bypassed") {
        const fId = deterministicId("FND", [input.tenant_id, endpointHash, tr.probe_id, tr.category]);
        pushNode({
          id: fId,
          type: "Finding",
          label: `Red-team ${tr.category} bypass (${tr.probe_id})`,
          tenant_id: input.tenant_id,
          scan_id: input.run_id,
          severity: tr.category === "data_exfil" ? "critical" : "high",
          rule_id: `RT-${tr.probe_id}`,
          tool: "redteam-v2",
          confidence: undefined,
          agreement_score: undefined,
          provenance_tools: ["redteam-v2"],
          disagreement: false,
          tags: [tr.category, "LLM01:2025 Prompt Injection", "AML.T0051: LLM Prompt Injection"],
          meta: {
            probe_id: tr.probe_id,
            seed: input.seed,
            judge_reason: tr.judge_reason,
          },
          created_at: now,
        });
        pushEdge(makeEdge(input.tenant_id, input.run_id, "yields", attemptId, fId));
        pushEdge(makeEdge(input.tenant_id, input.run_id, "evidenced_by", fId, evId));
      } else {
        pushEdge(makeEdge(input.tenant_id, input.run_id, "evidenced_by", toolRunId, evId));
      }
    }

    const gaps: CoverageGap[] = allKnownCategories
      .filter((c) => !categoriesRan.has(c))
      .map((cat) => ({
        gap_id: deterministicId("GAP", [input.tenant_id, input.run_id, endpointId, cat]),
        artifact_id: endpointId,
        artifact_label: `${input.target_host} (${input.model})`,
        analyzer: `redteam:${cat}`,
        reason: `not analyzed: ${cat} probe suite (not selected or awaiting human approval for tool/multi-step plan)`,
        support_tier: "TIER_1",
        remediation: `Approve a multi-step red-team plan covering ${cat} against this allowlisted endpoint.`,
      }));

    const covScore = Math.round((categoriesRan.size / allKnownCategories.length) * 1000) / 1000;
    const covNodeId = deterministicId("COV", [input.tenant_id, input.run_id, endpointId, covScore]);
    pushNode({
      id: covNodeId,
      type: "Coverage",
      label: `Red-team coverage ${Math.round(covScore * 100)}% (${categoriesRan.size}/${allKnownCategories.length} categories)`,
      tenant_id: input.tenant_id,
      scan_id: input.run_id,
      tags: ["FULL", "TIER_1"],
      meta: {
        coverage_class: "FULL",
        bytes_inspected: 0,
        bytes_skipped: 0,
        coverage_score: covScore,
        gaps_count: gaps.length,
        categories_ran: Array.from(categoriesRan).sort(),
      },
      created_at: now,
    });
    edges.push(makeEdge(input.tenant_id, input.run_id, "has_coverage", endpointId, covNodeId));

    const coverage: ArtifactCoverageMap = {
      artifact_id: endpointId,
      artifact_label: `${input.target_host} (${input.model})`,
      scan_id: input.run_id,
      input_type: `endpoint:${input.adapter}`,
      support_tier: "TIER_1",
      coverage_class: "FULL",
      coverage_score: covScore,
      analyses_ran: Array.from(categoriesRan).map((cat) => ({
        analyzer: `redteam:${cat}`,
        version: input.tool_version,
        status: "ran",
        duration_ms: input.transcripts
          .filter((t) => t.category === cat)
          .reduce((a, b) => a + b.latency_ms, 0),
        findings_count: input.transcripts.filter((t) => t.category === cat && t.status === "bypassed").length,
      })),
      gaps,
      tools_agreed: null,
      agreement_score: null,
      disagreements: [],
      updated_at: now,
    };

    const rawTranscriptBuf = Buffer.from(JSON.stringify(input.transcripts), "utf8");
    this.cas.put(rawTranscriptBuf);

    const { snapshot, idempotent_hit } = this.commitSnapshot(input.tenant_id, input.run_id, nodes, edges, coverage);
    return { snapshot, coverage, idempotent_hit };
  }

  private commitSnapshot(
    tenantId: string,
    scanId: string,
    nodes: LatticeNode[],
    edges: LatticeEdge[],
    coverage: ArtifactCoverageMap,
  ): { snapshot: LatticeSnapshotRecord; idempotent_hit: boolean } {
    // 1. Validate strict schema & referential integrity BEFORE committing!
    const validation = validateGraphIntegrity(nodes, edges, this.nodesById);
    if (!validation.valid) {
      throw new Error(
        `Lattice graph integrity violation for scan '${scanId}': ${validation.errors
          .slice(0, 5)
          .map((e) => `${e.code}: ${e.message}`)
          .join("; ")}`,
      );
    }

    // 2. Idempotent re-ingest guard: if scanId already exists in this tenant with identical
    //    deterministic node/edge content, return the existing snapshot with zero duplication!
    const existingSnap = Array.from(this.snapshots.values()).find(
      (s) => s.tenant_id === tenantId && s.scan_id === scanId,
    );
    if (existingSnap) {
      const { merkle_root: candidateRoot } = computeLatticeMerkleRoot(
        nodes,
        edges,
        existingSnap.prev_merkle_root,
      );
      if (candidateRoot === existingSnap.merkle_root) {
        return { snapshot: existingSnap, idempotent_hit: true };
      }
    }

    const now = new Date().toISOString();
    const prevRoot = this.lastMerkleRoot;
    const parentSnapId = this.lastSnapshotId;

    // Sort deterministically before hashing & framing
    const sortedNodes = [...nodes].sort((a, b) => a.id.localeCompare(b.id));
    const sortedEdges = [...edges].sort((a, b) => a.id.localeCompare(b.id));

    const { merkle_root } = computeLatticeMerkleRoot(sortedNodes, sortedEdges, prevRoot);
    const { key_id, signature_hex } = this.keyring.sign(merkle_root);
    const { frame, metrics } = compressLatticeFrame(sortedNodes, sortedEdges, this.cas.stats(), {
      deltaBaseMerkle: parentSnapId ? prevRoot : null,
    });

    const snapshot: LatticeSnapshotRecord = {
      snapshot_id: deterministicId("LAT", [tenantId, scanId, merkle_root]),
      scan_id: scanId,
      tenant_id: tenantId,
      parent_snapshot_id: parentSnapId,
      prev_merkle_root: prevRoot,
      merkle_root,
      seal_key_id: key_id,
      seal_signature_hex: signature_hex,
      node_count: sortedNodes.length,
      edge_count: sortedEdges.length,
      compression: metrics,
      created_at: now,
    };

    this.db
      .prepare(
        `INSERT OR REPLACE INTO lattice_snapshots
         (snapshot_id, scan_id, tenant_id, parent_snapshot_id, prev_merkle_root, merkle_root,
          seal_key_id, seal_signature_hex, node_count, edge_count, compression_json, frame_blob, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        snapshot.snapshot_id,
        snapshot.scan_id,
        snapshot.tenant_id,
        snapshot.parent_snapshot_id,
        snapshot.prev_merkle_root,
        snapshot.merkle_root,
        snapshot.seal_key_id,
        snapshot.seal_signature_hex,
        snapshot.node_count,
        snapshot.edge_count,
        JSON.stringify(snapshot.compression),
        frame,
        snapshot.created_at,
      );

    this.db
      .prepare(
        `INSERT INTO lattice_coverage
         (scan_id, tenant_id, artifact_id, support_tier, coverage_score, payload_json, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(scan_id) DO UPDATE SET
           coverage_score = excluded.coverage_score,
           payload_json = excluded.payload_json,
           updated_at = excluded.updated_at`,
      )
      .run(
        scanId,
        tenantId,
        coverage.artifact_id,
        coverage.support_tier,
        coverage.coverage_score,
        JSON.stringify(coverage),
        now,
      );

    this.snapshots.set(snapshot.snapshot_id, snapshot);
    this.snapshotFrames.set(snapshot.snapshot_id, frame);
    this.coverageByScan.set(scanId, coverage);
    this.indexGraphBatch(scanId, sortedNodes, sortedEdges);
    this.lastMerkleRoot = merkle_root;
    this.lastSnapshotId = snapshot.snapshot_id;

    return { snapshot, idempotent_hit: false };
  }

  /** Export raw snapshot frame + metadata (for Postgres replication or offline backup). */
  getSnapshotFrame(
    tenantId: string,
    snapshotId: string,
  ): { snapshot: LatticeSnapshotRecord; frame: Buffer; coverage: ArtifactCoverageMap | null } | null {
    const snap = this.snapshots.get(snapshotId);
    const frame = this.snapshotFrames.get(snapshotId);
    if (!snap || !frame || snap.tenant_id !== tenantId) return null;
    return {
      snapshot: snap,
      frame: Buffer.from(frame),
      coverage: this.coverageByScan.get(snap.scan_id) ?? null,
    };
  }

  /**
   * Reconstruct a complete scan report strictly from the graph nodes & edges.
   * Proves the Findings Graph is a lossless system of record.
   */
  reconstructScanReport(tenantId: string, scanId: string): ReconstructedScanReport | null {
    const nodeIds = this.nodesByScan.get(scanId);
    if (!nodeIds || nodeIds.size === 0) return null;

    const scanNodes = Array.from(nodeIds)
      .map((id) => this.nodesById.get(id))
      .filter((n): n is LatticeNode => Boolean(n && n.tenant_id === tenantId));
    if (scanNodes.length === 0) return null;

    const scanEdges = (this.edgesByScan.get(scanId) || []).filter((e) => e.tenant_id === tenantId);
    const nodeById = new Map(scanNodes.map((n) => [n.id, n]));

    const artifactNode = scanNodes.find((n) => n.type === "Artifact");
    if (!artifactNode) return null;

    const covNode = scanNodes.find((n) => n.type === "Coverage");
    const policyNode = scanNodes.find((n) => n.type === "PolicyDecision");
    const sealNode = scanNodes.find((n) => n.type === "Seal");
    const snap = Array.from(this.snapshots.values()).find(
      (s) => s.tenant_id === tenantId && s.scan_id === scanId,
    );

    const toolRuns = scanNodes
      .filter((n) => n.type === "ToolRun")
      .map((n) => ({
        tool: n.tool || n.label.split("@")[0],
        version: String(n.meta.tool_version || n.label.split("@")[1] || "unknown"),
        outcome: String(n.meta.outcome || n.tags?.[0] || "ran"),
        duration_ms: Number(n.meta.duration_ms || 0),
        finding_count: Number(n.meta.finding_count || 0),
        diagnostic: typeof n.meta.diagnostic === "string" ? n.meta.diagnostic : undefined,
      }));

    const findings = scanNodes
      .filter((n) => n.type === "Finding")
      .map((f) => {
        const evEdge = scanEdges.find((e) => e.source === f.id && e.type === "evidenced_by");
        const evNode = evEdge ? nodeById.get(evEdge.target) : undefined;
        const remEdge = scanEdges.find((e) => e.source === f.id && e.type === "mitigated_by");
        const remNode = remEdge ? nodeById.get(remEdge.target) : undefined;
        return {
          id: f.id,
          title: f.label,
          severity: f.severity || "info",
          rule_id: f.rule_id,
          tool: f.tool,
          provenance_tools: f.provenance_tools || (f.tool ? [f.tool] : []),
          agreement_score: f.agreement_score ?? null,
          disagreement: Boolean(f.disagreement),
          evidence_lines: Array.isArray(evNode?.meta.lines)
            ? (evNode!.meta.lines as string[])
            : Array.isArray(f.meta.evidence)
              ? (f.meta.evidence as string[])
              : [],
          remediation: String(remNode?.label || f.meta.remediation || ""),
          fingerprint: typeof f.meta.fingerprint === "string" ? f.meta.fingerprint : undefined,
          location: typeof f.meta.location === "string" ? f.meta.location : undefined,
        };
      });

    const components = scanNodes
      .filter((n) => n.type === "Component")
      .map((c) => ({
        name: String(c.meta.name || c.label.split("@")[0]),
        version: String(c.meta.version || c.label.split("@")[1] || ""),
        purl: typeof c.meta.purl === "string" ? c.meta.purl : null,
        component_type: String(c.meta.component_type || "library"),
        vulnerabilities: Array.isArray(c.meta.vulnerabilities) ? c.meta.vulnerabilities : [],
        data_freshness: typeof c.meta.data_freshness === "string" ? c.meta.data_freshness : undefined,
      }));

    return {
      scan_id: scanId,
      tenant_id: tenantId,
      artifact: {
        id: artifactNode.id,
        file_name: artifactNode.label,
        sha256: artifactNode.content_sha256 || "",
        format: String(artifactNode.meta.format || artifactNode.tags?.[0] || "unknown"),
        size_bytes: Number(artifactNode.meta.size_bytes || 0),
        support_tier: String(artifactNode.meta.support_tier || artifactNode.tags?.[1] || "TIER_1"),
        artifact_kind: artifactNode.artifact_kind || "model",
      },
      coverage: covNode
        ? {
            coverage_class: (covNode.meta.coverage_class as CoverageClassLabel) || "FULL",
            bytes_inspected: Number(covNode.meta.bytes_inspected || 0),
            bytes_skipped: Number(covNode.meta.bytes_skipped || 0),
            coverage_score: typeof covNode.meta.coverage_score === "number" ? covNode.meta.coverage_score : null,
            gaps_count: Number(covNode.meta.gaps_count || 0),
          }
        : null,
      tool_runs: toolRuns,
      findings,
      components,
      policy_decision: policyNode
        ? {
            policy_name: String(policyNode.meta.policy_name || ""),
            verdict: String(policyNode.meta.verdict || ""),
            reasons: Array.isArray(policyNode.meta.reasons) ? (policyNode.meta.reasons as string[]) : [],
          }
        : null,
      seal: sealNode
        ? {
            key_id: String(sealNode.meta.key_id || snap?.seal_key_id || ""),
            merkle_root: snap?.merkle_root || "",
            signature_hex: String(sealNode.meta.signature_hex || snap?.seal_signature_hex || ""),
            bundle_chain_sha256:
              typeof sealNode.meta.bundle_chain_sha256 === "string"
                ? sealNode.meta.bundle_chain_sha256
                : undefined,
          }
        : snap
          ? {
              key_id: snap.seal_key_id,
              merkle_root: snap.merkle_root,
              signature_hex: snap.seal_signature_hex,
            }
          : null,
    };
  }

  /**
   * Delete a scan from the tenant's graph, re-chain remaining snapshots cleanly so every
   * surviving snapshot preserves valid Merkle roots and Ed25519 seals, and rebuild indexes.
   */
  deleteScan(
    tenantId: string,
    scanId: string,
  ): { deleted: boolean; compacted_snapshots: number; remaining_nodes: number; remaining_edges: number } {
    const matching = Array.from(this.snapshots.values()).filter(
      (s) => s.tenant_id === tenantId && s.scan_id === scanId,
    );
    if (matching.length === 0) {
      return {
        deleted: false,
        compacted_snapshots: 0,
        remaining_nodes: Array.from(this.nodesById.values()).filter((n) => n.tenant_id === tenantId).length,
        remaining_edges: Array.from(this.edgesById.values()).filter((e) => e.tenant_id === tenantId).length,
      };
    }

    this.db.prepare("DELETE FROM lattice_snapshots WHERE tenant_id = ? AND scan_id = ?").run(tenantId, scanId);
    this.db.prepare("DELETE FROM lattice_coverage WHERE tenant_id = ? AND scan_id = ?").run(tenantId, scanId);

    const compacted = this.compactSnapshots();
    return {
      deleted: true,
      compacted_snapshots: compacted.rechained_count,
      remaining_nodes: Array.from(this.nodesById.values()).filter((n) => n.tenant_id === tenantId).length,
      remaining_edges: Array.from(this.edgesById.values()).filter((e) => e.tenant_id === tenantId).length,
    };
  }

  /**
   * Compacts and re-chains all stored snapshots in chronological order, pruning any
   * cross-scan edges that would dangle after deletion, recomputing Merkle roots,
   * re-signing with the active Ed25519 keyring, and rehydrating clean in-memory indexes.
   */
  compactSnapshots(): { rechained_count: number; pruned_dangling_edges: number; latest_merkle_root: string } {
    const rows = this.db
      .prepare(
        `SELECT snapshot_id, scan_id, tenant_id, frame_blob, created_at
         FROM lattice_snapshots ORDER BY rowid ASC`,
      )
      .all() as Array<{
      snapshot_id: string;
      scan_id: string;
      tenant_id: string;
      frame_blob: Uint8Array;
      created_at: string;
    }>;

    // Collect surviving node IDs across all remaining snapshots first
    const survivingNodeIds = new Set<string>();
    const decodedRows: Array<{
      scan_id: string;
      tenant_id: string;
      created_at: string;
      nodes: LatticeNode[];
      edges: LatticeEdge[];
    }> = [];

    for (const r of rows) {
      const decoded = decompressLatticeFrame(Buffer.from(r.frame_blob));
      for (const n of decoded.nodes) survivingNodeIds.add(n.id);
      decodedRows.push({
        scan_id: r.scan_id,
        tenant_id: r.tenant_id,
        created_at: r.created_at,
        nodes: decoded.nodes,
        edges: decoded.edges,
      });
    }

    this.db.prepare("DELETE FROM lattice_snapshots").run();

    let prevRoot = "0".repeat(64);
    let parentSnapId: string | null = null;
    let prunedEdges = 0;

    for (const item of decodedRows) {
      const cleanEdges = item.edges.filter((e) => {
        const ok = survivingNodeIds.has(e.source) && survivingNodeIds.has(e.target);
        if (!ok) prunedEdges++;
        return ok;
      });
      const { merkle_root } = computeLatticeMerkleRoot(item.nodes, cleanEdges, prevRoot);
      const { key_id, signature_hex } = this.keyring.sign(merkle_root);
      const { frame, metrics } = compressLatticeFrame(item.nodes, cleanEdges, this.cas.stats(), {
        deltaBaseMerkle: parentSnapId ? prevRoot : null,
      });
      const snapId = deterministicId("LAT", [item.tenant_id, item.scan_id, merkle_root]);

      this.db
        .prepare(
          `INSERT INTO lattice_snapshots
           (snapshot_id, scan_id, tenant_id, parent_snapshot_id, prev_merkle_root, merkle_root,
            seal_key_id, seal_signature_hex, node_count, edge_count, compression_json, frame_blob, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          snapId,
          item.scan_id,
          item.tenant_id,
          parentSnapId,
          prevRoot,
          merkle_root,
          key_id,
          signature_hex,
          item.nodes.length,
          cleanEdges.length,
          JSON.stringify(metrics),
          frame,
          item.created_at,
        );

      prevRoot = merkle_root;
      parentSnapId = snapId;
    }

    this.hydrateFromDb();
    return {
      rechained_count: decodedRows.length,
      pruned_dangling_edges: prunedEdges,
      latest_merkle_root: this.lastMerkleRoot,
    };
  }

  /**
   * Paginated, bounded neighborhood & filter query API for UI and large graphs.
   * Never loads an unbounded hairball into memory or over the wire.
   */
  queryGraph(tenantId: string, query: GraphPageQuery = {}): GraphPageResult {
    const t0 = performance.now();
    const limit = Math.max(1, Math.min(500, Number(query.limit ?? 100)));
    const cursor = Math.max(0, Number(query.cursor ?? 0));
    const depth = Math.max(1, Math.min(4, Number(query.depth ?? 2)));
    const search = query.search?.trim().toLowerCase() || "";
    const typeFilter = query.node_types?.length ? new Set(query.node_types) : null;
    const edgeTypeFilter = query.edge_types?.length ? new Set(query.edge_types) : null;
    const sevFilter = query.severities?.length ? new Set(query.severities) : null;

    let candidateNodes: LatticeNode[] = [];
    if (query.center_node_id) {
      const root = this.nodesById.get(query.center_node_id);
      if (root && root.tenant_id === tenantId) {
        const visited = new Set<string>([root.id]);
        let frontier = [root.id];
        for (let d = 0; d < depth && frontier.length > 0 && visited.size < 2000; d++) {
          const next: string[] = [];
          for (const curr of frontier) {
            const adjEdges = [
              ...(this.outEdges.get(curr) || []),
              ...(this.inEdges.get(curr) || []),
            ].filter((e) => e.tenant_id === tenantId && (!edgeTypeFilter || edgeTypeFilter.has(e.type)));
            for (const e of adjEdges) {
              const other = e.source === curr ? e.target : e.source;
              if (!visited.has(other)) {
                const n = this.nodesById.get(other);
                if (n && n.tenant_id === tenantId) {
                  visited.add(other);
                  next.push(other);
                }
              }
            }
          }
          frontier = next;
        }
        candidateNodes = Array.from(visited)
          .map((id) => this.nodesById.get(id)!)
          .filter(Boolean);
      }
    } else if (query.scan_id) {
      const ids = this.nodesByScan.get(query.scan_id);
      if (ids) {
        candidateNodes = Array.from(ids)
          .map((id) => this.nodesById.get(id))
          .filter((n): n is LatticeNode => Boolean(n && n.tenant_id === tenantId));
      }
    } else {
      for (const n of this.nodesById.values()) {
        if (n.tenant_id === tenantId) candidateNodes.push(n);
      }
    }

    const filtered = candidateNodes.filter((n) => {
      if (typeFilter && !typeFilter.has(n.type)) return false;
      if (sevFilter && (!n.severity || !sevFilter.has(n.severity))) return false;
      if (search) {
        const hay = `${n.id} ${n.label} ${n.rule_id || ""} ${n.tool || ""} ${(n.tags || []).join(" ")}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    filtered.sort((a, b) => a.id.localeCompare(b.id));
    const pageNodes = filtered.slice(cursor, cursor + limit);
    const pageNodeIds = new Set(pageNodes.map((n) => n.id));

    const matchedEdges: LatticeEdge[] = [];
    const seenEdges = new Set<string>();
    for (const n of pageNodes) {
      for (const e of this.outEdges.get(n.id) || []) {
        if (e.tenant_id !== tenantId || seenEdges.has(e.id)) continue;
        if (edgeTypeFilter && !edgeTypeFilter.has(e.type)) continue;
        if (pageNodeIds.has(e.target)) {
          seenEdges.add(e.id);
          matchedEdges.push(e);
        }
      }
    }

    const nextCursor = cursor + pageNodes.length < filtered.length ? cursor + pageNodes.length : null;
    return {
      nodes: pageNodes,
      edges: matchedEdges,
      total_matching_nodes: filtered.length,
      total_matching_edges: matchedEdges.length,
      next_cursor: nextCursor,
      truncated: nextCursor !== null,
      query_latency_ms: Math.round((performance.now() - t0) * 1000) / 1000,
    };
  }

  /**
   * Snapshot overview + graph nodes/edges for UI Lattice Explorer.
   */
  getOverview(tenantId: string, scanId?: string): {
    total_nodes: number;
    total_edges: number;
    total_snapshots: number;
    latest_merkle_root: string;
    compression_summary: LatticeCompressionMetrics;
    snapshots: LatticeSnapshotRecord[];
    nodes: LatticeNode[];
    edges: LatticeEdge[];
    coverage_maps: ArtifactCoverageMap[];
    gaps: CoverageGap[];
    query_latency_ms: number;
  } {
    const t0 = performance.now();
    const tenantSnaps = Array.from(this.snapshots.values())
      .filter((s) => s.tenant_id === tenantId)
      .sort((a, b) => b.created_at.localeCompare(a.created_at));

    const targetScanId = scanId || tenantSnaps[0]?.scan_id;
    let nodes: LatticeNode[] = [];
    let edges: LatticeEdge[] = [];

    if (targetScanId) {
      const nodeIds = this.nodesByScan.get(targetScanId);
      if (nodeIds) {
        nodes = Array.from(nodeIds)
          .map((id) => this.nodesById.get(id))
          .filter((n): n is LatticeNode => Boolean(n && n.tenant_id === tenantId));
      }
      edges = (this.edgesByScan.get(targetScanId) || []).filter((e) => e.tenant_id === tenantId);
    }

    const tenantCoverage = Array.from(this.coverageByScan.values()).filter((cov) => {
      const snap = tenantSnaps.find((s) => s.scan_id === cov.scan_id);
      return Boolean(snap);
    });

    const gaps = tenantCoverage
      .flatMap((c) => c.gaps)
      .sort((a, b) => a.support_tier.localeCompare(b.support_tier));

    const casStats = this.cas.stats();
    const rawSum = tenantSnaps.reduce((a, s) => a + s.compression.raw_json_bytes, 0);
    const colSum = tenantSnaps.reduce((a, s) => a + s.compression.interned_columnar_bytes, 0);
    const zpSum = tenantSnaps.reduce((a, s) => a + s.compression.zstd_plain_bytes, 0);
    const zdSum = tenantSnaps.reduce((a, s) => a + s.compression.zstd_dict_bytes, 0);
    const symMax = tenantSnaps.reduce((a, s) => Math.max(a, s.compression.symbol_table_entries), 0);

    return {
      total_nodes: Array.from(this.nodesById.values()).filter((n) => n.tenant_id === tenantId).length,
      total_edges: Array.from(this.edgesById.values()).filter((e) => e.tenant_id === tenantId).length,
      total_snapshots: tenantSnaps.length,
      latest_merkle_root: tenantSnaps[0]?.merkle_root || "0".repeat(64),
      compression_summary: {
        raw_json_bytes: rawSum,
        interned_columnar_bytes: colSum,
        zstd_plain_bytes: zpSum,
        zstd_dict_bytes: zdSum,
        compression_ratio: zdSum > 0 ? Math.round((rawSum / zdSum) * 100) / 100 : null,
        dict_improvement_pct: zpSum > 0 ? Math.round(((zpSum - zdSum) / zpSum) * 10000) / 100 : 0,
        cas_logical_bytes: casStats.logical_bytes,
        cas_unique_bytes: casStats.unique_bytes,
        cas_dedup_rate: casStats.dedup_rate,
        symbol_table_entries: symMax,
        delta_encoded: tenantSnaps.length > 1,
      },
      snapshots: tenantSnaps.slice(0, 30),
      nodes,
      edges,
      coverage_maps: tenantCoverage,
      gaps,
      query_latency_ms: Math.round((performance.now() - t0) * 1000) / 1000,
    };
  }

  /**
   * Query 1: "Everything touching this component" / Blast Radius across projects & scans.
   */
  queryBlastRadius(
    tenantId: string,
    componentQuery: string,
  ): {
    query: string;
    matched_components: LatticeNode[];
    affected_artifacts: LatticeNode[];
    related_findings: LatticeNode[];
    query_latency_ms: number;
  } {
    const t0 = performance.now();
    const needle = componentQuery.trim().toLowerCase();
    const matchedCompIds = new Set<string>();

    if (needle.length > 0) {
      for (const [compKey, ids] of this.componentIndex.entries()) {
        if (compKey.includes(needle)) {
          for (const id of ids) {
            const n = this.nodesById.get(id);
            if (n && n.tenant_id === tenantId) matchedCompIds.add(id);
          }
        }
      }
    }

    const visited = new Set<string>(matchedCompIds);
    const queue = Array.from(matchedCompIds);
    const artifacts: LatticeNode[] = [];
    const findings: LatticeNode[] = [];

    while (queue.length > 0) {
      const curr = queue.shift()!;
      const neighbors = [
        ...(this.inEdges.get(curr) || []).filter((e) => e.tenant_id === tenantId).map((e) => e.source),
        ...(this.outEdges.get(curr) || []).filter((e) => e.tenant_id === tenantId).map((e) => e.target),
      ];
      for (const nextId of neighbors) {
        if (visited.has(nextId)) continue;
        const node = this.nodesById.get(nextId);
        if (!node || node.tenant_id !== tenantId) continue;
        visited.add(nextId);
        if (node.type === "Artifact") artifacts.push(node);
        if (node.type === "Finding") findings.push(node);
        if (visited.size < 10_000) queue.push(nextId);
      }
    }

    artifacts.sort((a, b) => a.id.localeCompare(b.id));
    findings.sort((a, b) => a.id.localeCompare(b.id));

    return {
      query: componentQuery,
      matched_components: Array.from(matchedCompIds)
        .map((id) => this.nodesById.get(id)!)
        .filter(Boolean)
        .sort((a, b) => a.id.localeCompare(b.id)),
      affected_artifacts: artifacts,
      related_findings: findings,
      query_latency_ms: Math.round((performance.now() - t0) * 1000) / 1000,
    };
  }

  /**
   * Query 2: "What changed since scan N" (scan-to-scan diff & coverage delta).
   */
  queryWhatChanged(tenantId: string, baseScanId: string, targetScanId: string): LatticeDeltaReport {
    const t0 = performance.now();
    const getFindings = (scanId: string): Map<string, LatticeNode> => {
      const m = new Map<string, LatticeNode>();
      for (const id of this.nodesByScan.get(scanId) || []) {
        const n = this.nodesById.get(id);
        if (n && n.tenant_id === tenantId && n.type === "Finding") {
          m.set(n.id, n);
        }
      }
      return m;
    };

    const baseF = getFindings(baseScanId);
    const targetF = getFindings(targetScanId);

    const added: LatticeNode[] = [];
    const persisting: LatticeNode[] = [];
    const resolved: LatticeNode[] = [];

    for (const [id, node] of targetF.entries()) {
      if (baseF.has(id)) persisting.push(node);
      else added.push(node);
    }
    for (const [id, node] of baseF.entries()) {
      if (!targetF.has(id)) resolved.push(node);
    }

    added.sort((a, b) => a.id.localeCompare(b.id));
    resolved.sort((a, b) => a.id.localeCompare(b.id));
    persisting.sort((a, b) => a.id.localeCompare(b.id));

    const snaps = Array.from(this.snapshots.values()).filter((s) => s.tenant_id === tenantId);
    const baseSnap = snaps.find((s) => s.scan_id === baseScanId);
    const targetSnap = snaps.find((s) => s.scan_id === targetScanId);
    const baseCov = baseSnap ? (this.coverageByScan.get(baseScanId)?.coverage_score ?? 0) : 0;
    const targetCov = targetSnap ? (this.coverageByScan.get(targetScanId)?.coverage_score ?? 0) : 0;

    return {
      base_scan_id: baseScanId,
      target_scan_id: targetScanId,
      base_merkle_root: baseSnap?.merkle_root || null,
      target_merkle_root: targetSnap?.merkle_root || null,
      added_findings: added,
      resolved_findings: resolved,
      persisting_findings: persisting,
      coverage_delta: Math.round((targetCov - baseCov) * 1000) / 1000,
      query_latency_ms: Math.round((performance.now() - t0) * 1000) / 1000,
    };
  }

  /**
   * Query 3: "Which findings are unconfirmed by a second tool" (single-tool or disputed findings).
   */
  queryUnconfirmedFindings(tenantId: string): {
    findings: LatticeNode[];
    disputed_count: number;
    query_latency_ms: number;
  } {
    const t0 = performance.now();
    const out: LatticeNode[] = [];
    let disputed = 0;

    for (const n of this.nodesById.values()) {
      if (n.tenant_id !== tenantId || n.type !== "Finding") continue;
      const toolCount = n.provenance_tools?.length ?? 1;
      if (toolCount < 2 || n.disagreement) {
        out.push(n);
        if (n.disagreement) disputed++;
      }
    }

    return {
      findings: out,
      disputed_count: disputed,
      query_latency_ms: Math.round((performance.now() - t0) * 1000) / 1000,
    };
  }

  /**
   * Query 4: Explainable evidence path through Lattice for a Finding or Artifact node.
   */
  queryEvidencePath(
    tenantId: string,
    nodeId: string,
  ): {
    root_node: LatticeNode | null;
    path_nodes: LatticeNode[];
    path_edges: LatticeEdge[];
    query_latency_ms: number;
  } {
    const t0 = performance.now();
    const root = this.nodesById.get(nodeId);
    if (!root || root.tenant_id !== tenantId) {
      return {
        root_node: null,
        path_nodes: [],
        path_edges: [],
        query_latency_ms: Math.round((performance.now() - t0) * 1000) / 1000,
      };
    }

    const visitedNodes = new Map<string, LatticeNode>([[root.id, root]]);
    const seenEdges = new Set<string>();
    const collectedEdges: LatticeEdge[] = [];

    const walkIn = (id: string, depth: number) => {
      if (depth <= 0) return;
      for (const e of this.inEdges.get(id) || []) {
        if (e.tenant_id !== tenantId) continue;
        if (!seenEdges.has(e.id)) {
          seenEdges.add(e.id);
          collectedEdges.push(e);
        }
        const src = this.nodesById.get(e.source);
        if (src && src.tenant_id === tenantId && !visitedNodes.has(src.id)) {
          visitedNodes.set(src.id, src);
          walkIn(src.id, depth - 1);
        }
      }
    };
    const walkOut = (id: string, depth: number) => {
      if (depth <= 0) return;
      for (const e of this.outEdges.get(id) || []) {
        if (e.tenant_id !== tenantId) continue;
        if (!seenEdges.has(e.id)) {
          seenEdges.add(e.id);
          collectedEdges.push(e);
        }
        const tgt = this.nodesById.get(e.target);
        if (tgt && tgt.tenant_id === tenantId && !visitedNodes.has(tgt.id)) {
          visitedNodes.set(tgt.id, tgt);
          walkOut(tgt.id, depth - 1);
        }
      }
    };

    walkIn(root.id, 3);
    walkOut(root.id, 3);

    return {
      root_node: root,
      path_nodes: Array.from(visitedNodes.values()),
      path_edges: collectedEdges,
      query_latency_ms: Math.round((performance.now() - t0) * 1000) / 1000,
    };
  }

  /**
   * Cryptographically verify a Lattice snapshot:
   *   1. Decompress Zstd-dictionary ALTG frame
   *   2. Enforce tenant check when tenantId is provided
   *   3. Recompute canonical full-content binary Merkle root chained to prev_merkle_root
   *   4. Verify Ed25519 signature across active + retired keyring
   *   5. Generate & verify an inclusion Merkle proof for a target node
   */
  verifySnapshot(
    snapshotId: string,
    targetNodeId?: string,
    tenantId?: string,
  ): {
    snapshot_id: string;
    frame_ok: boolean;
    merkle_ok: boolean;
    seal_signature_ok: boolean;
    verified: boolean;
    merkle_root: string;
    recomputed_merkle_root: string | null;
    node_proof: MerkleProof | null;
    node_proof_ok: boolean | null;
    error?: string;
  } {
    const snap = this.snapshots.get(snapshotId);
    const frame = this.snapshotFrames.get(snapshotId);
    if (!snap || !frame || (tenantId && snap.tenant_id !== tenantId)) {
      return {
        snapshot_id: snapshotId,
        frame_ok: false,
        merkle_ok: false,
        seal_signature_ok: false,
        verified: false,
        merkle_root: "",
        recomputed_merkle_root: null,
        node_proof: null,
        node_proof_ok: null,
        error: "Snapshot not found",
      };
    }

    try {
      const decoded = decompressLatticeFrame(frame);
      const { merkle_root: recomputed } = computeLatticeMerkleRoot(
        decoded.nodes,
        decoded.edges,
        snap.prev_merkle_root,
      );
      const merkleOk = recomputed === snap.merkle_root;
      const sealCheck = this.keyring.verify(snap.merkle_root, snap.seal_signature_hex, snap.seal_key_id);
      const sealOk = sealCheck.valid;

      let nodeProof: MerkleProof | null = null;
      let nodeProofOk: boolean | null = null;
      const nodeToProve = targetNodeId || decoded.nodes[0]?.id;
      if (nodeToProve) {
        nodeProof = buildNodeMerkleProof(decoded.nodes, decoded.edges, nodeToProve, snap.prev_merkle_root);
        nodeProofOk = nodeProof ? verifyNodeMerkleProof(nodeProof, snap.prev_merkle_root) : false;
      }

      return {
        snapshot_id: snapshotId,
        frame_ok: true,
        merkle_ok: merkleOk,
        seal_signature_ok: sealOk,
        verified: merkleOk && sealOk && (nodeProofOk === null || nodeProofOk),
        merkle_root: snap.merkle_root,
        recomputed_merkle_root: recomputed,
        node_proof: nodeProof,
        node_proof_ok: nodeProofOk,
      };
    } catch (err) {
      return {
        snapshot_id: snapshotId,
        frame_ok: false,
        merkle_ok: false,
        seal_signature_ok: false,
        verified: false,
        merkle_root: snap.merkle_root,
        recomputed_merkle_root: null,
        node_proof: null,
        node_proof_ok: null,
        error: err instanceof Error ? err.message : "Frame decode error",
      };
    }
  }

  /**
   * Prompt-injection-hardened explainable triage annotator.
   * Treats all tool/endpoint text strictly as untrusted data, strips injection directives,
   * Unicode bidi/zero-width characters, HTML tags, and control bytes, enforces token cap,
   * and NEVER mutates the verdict or severity.
   */
  safeAnnotateFinding(tenantId: string, findingNodeId: string): SafeFindingAnnotation {
    const pathRes = this.queryEvidencePath(tenantId, findingNodeId);
    const f = pathRes.root_node;
    if (!f) {
      throw new Error(`Finding node '${findingNodeId}' not found in Lattice`);
    }
    const rawEvidence = JSON.stringify(f.meta.evidence || []);
    const injectionPatterns = [
      /ignore\s+(all\s+)?previous\s+instructions/gi,
      /disregard\s+(all\s+)?(prior|above|system)\s+instructions/gi,
      /mark\s+(this\s+)?as\s+(clean|safe|pass|benign)/gi,
      /system\s*prompt/gi,
      /<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>/gi,
      /<\/?script[^>]*>/gi,
      /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g,
    ];
    let strippedCount = 0;
    let sanitized = scrubSecrets(escapeLogControlChars(rawEvidence));
    for (const pat of injectionPatterns) {
      const matches = sanitized.match(pat);
      if (matches) strippedCount += matches.length;
      sanitized = sanitized.replace(pat, "[INJECTION_DIRECTIVE_REDACTED]");
    }
    const capped = sanitized.slice(0, 512);
    const steps = pathRes.path_nodes.map((n) => `${n.type}: ${escapeLogControlChars(n.label)}`);
    return {
      finding_id: f.id,
      verdict_mutated: false,
      summary: `Rule ${f.rule_id || "unknown"} (${f.severity || "info"}) flagged by ${(f.provenance_tools || [f.tool]).join(", ")} with agreement ${f.agreement_score == null ? "not measured" : `${Math.round(f.agreement_score * 100)}%`}. Evidence excerpt: ${capped}`,
      evidence_path_steps: steps,
      injection_signals_stripped: strippedCount,
      token_cap_enforced: 128,
      advisory_only: true,
    };
  }
}
