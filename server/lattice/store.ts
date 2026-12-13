import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import type { DatabaseSync } from "node:sqlite";
import { escapeLogControlChars, scrubSecrets, type CycloneDxAiSbom, type PerToolVerdict } from "../scanner.ts";
import type { SigningKeyring } from "../security.ts";
import type { ExtendedFinding } from "../verdict.ts";
import {
  buildNodeMerkleProof,
  compressLatticeFrame,
  computeLatticeMerkleRoot,
  ContentAddressedChunkStore,
  decompressLatticeFrame,
  verifyNodeMerkleProof,
} from "./codec.ts";
import type {
  AnalyzerRunCoverage,
  ArtifactCoverageMap,
  CoverageGap,
  LatticeArtifactKind,
  LatticeCompressionMetrics,
  LatticeDeltaReport,
  LatticeEdge,
  LatticeNode,
  LatticeSnapshotRecord,
  MerkleProof,
  SafeFindingAnnotation,
} from "./types.ts";

function shortId(prefix: string): string {
  return `${prefix}-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
}

export class LatticeEngine {
  private readonly db: DatabaseSync;
  private readonly keyring: SigningKeyring;
  private readonly cas = new ContentAddressedChunkStore();

  // In-memory indexed CSR-style views for sub-100ms queries
  private readonly nodesById = new Map<string, LatticeNode>();
  private readonly nodesByScan = new Map<string, Set<string>>();
  private readonly edgesByScan = new Map<string, LatticeEdge[]>();
  private readonly outEdges = new Map<string, LatticeEdge[]>();
  private readonly inEdges = new Map<string, LatticeEdge[]>();
  private readonly componentIndex = new Map<string, Set<string>>();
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

  private hydrateFromDb(): void {
    const snapRows = this.db
      .prepare(
        `SELECT snapshot_id, scan_id, tenant_id, parent_snapshot_id, prev_merkle_root, merkle_root,
                seal_key_id, seal_signature_hex, node_count, edge_count, compression_json, frame_blob, created_at
         FROM lattice_snapshots ORDER BY created_at ASC`,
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
        // Corrupted frame detected cleanly via verifySnapshotIntegrity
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
    }

    this.edgesByScan.set(scanId, [...(this.edgesByScan.get(scanId) || []), ...edges]);
    for (const e of edges) {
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
  }

  /**
   * Cross-tool finding correlation: groups findings sharing (artifact_hash, rule_id/category)
   * into one canonical Finding node with provenance list, calibrated agreement score, and
   * explicit disagreement tracking.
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
      const groupKey = `${f.artifact_hash}:${f.rule_id || f.category}:${f.title.toLowerCase().slice(0, 48)}`;
      const arr = groups.get(groupKey) || [];
      arr.push(f);
      groups.set(groupKey, arr);
    }

    const activeTools = perTool.filter((t) => t.outcome !== "tool_unavailable" && t.outcome !== "error");
    const activeToolNames = activeTools.map((t) => t.tool);
    const disagreements: ArtifactCoverageMap["disagreements"] = [];
    const correlatedNodes: LatticeNode[] = [];

    for (const [, group] of groups.entries()) {
      const primary = group[0];
      const provTools = Array.from(new Set(group.map((g) => g.tool)));
      const cleanTools = activeToolNames.filter((t) => !provTools.includes(t));
      const hasDisagreement = activeToolNames.length > 1 && cleanTools.length > 0;
      const agreementScore =
        activeToolNames.length > 0
          ? Math.round((provTools.length / activeToolNames.length) * 1000) / 1000
          : 1;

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
        detectorCalibration[primary.rule_id || ""] ??
        0.92;

      const tags = [primary.cwe, primary.owasp_llm_top10, primary.mitre_atlas].filter(
        (x): x is string => Boolean(x),
      );

      correlatedNodes.push({
        id: `FND-${primary.fingerprint}`,
        type: "Finding",
        label: primary.title,
        tenant_id: tenantId,
        scan_id: scanId,
        severity: primary.severity,
        rule_id: primary.rule_id,
        tool: primary.tool,
        confidence: calConf,
        agreement_score: agreementScore,
        provenance_tools: provTools,
        disagreement: hasDisagreement,
        tags,
        meta: {
          fingerprint: primary.fingerprint,
          category: primary.category,
          remediation: primary.remediation,
          evidence: primary.evidence,
          duplicate_count: group.length,
          detector: primary.detector || primary.tool,
        },
        created_at: now,
      });
    }

    return { correlatedNodes, disagreements };
  }

  /**
   * Ingest an Assay scan (model/archive/config/RAG/dataset) into Lattice.
   * Deduplicates artifact bytes in CAS, builds the 9-node-type graph, computes Merkle root,
   * signs with Seal's Ed25519 keyring, and compresses into an ALTG Zstd-dictionary frame.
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
  }): { snapshot: LatticeSnapshotRecord; coverage: ArtifactCoverageMap } {
    const now = new Date().toISOString();
    const casRes = this.cas.put(input.artifact_bytes);

    const nodes: LatticeNode[] = [];
    const edges: LatticeEdge[] = [];

    const artifactNodeId = `ART-${input.sha256.slice(0, 16)}`;
    nodes.push({
      id: artifactNodeId,
      type: "Artifact",
      label: input.file_name,
      tenant_id: input.tenant_id,
      scan_id: input.scan_id,
      artifact_kind: input.artifact_kind || "model",
      content_sha256: input.sha256,
      tags: [input.format, input.support_tier],
      meta: {
        size_bytes: input.artifact_bytes.length,
        format: input.format,
        cas_chunks: casRes.chunk_hashes.length,
        cas_reused_chunks: casRes.reused_chunks,
      },
      created_at: now,
    });

    // Components from Ledger SBOM
    for (const comp of input.sbom.components) {
      const compId = `CMP-${crypto
        .createHash("sha256")
        .update(`${comp.name}@${comp.version}`)
        .digest("hex")
        .slice(0, 14)}`;
      nodes.push({
        id: compId,
        type: "Component",
        label: `${comp.name}@${comp.version}`,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
        tags: comp.purl ? [comp.purl] : [],
        meta: {
          component_type: comp.type,
          name: comp.name,
          version: comp.version,
          purl: comp.purl || null,
          licenses: comp.licenses,
        },
        created_at: now,
      });
      edges.push({
        id: shortId("EDG"),
        type: "contains",
        source: artifactNodeId,
        target: compId,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
      });
    }

    // ToolRun nodes + Coverage map
    const toolRunNodeByTool = new Map<string, string>();
    const analysesRan: AnalyzerRunCoverage[] = [];
    const gaps: CoverageGap[] = [...(input.extra_gaps || [])];

    for (const pt of input.per_tool) {
      const trId = shortId("TRN");
      toolRunNodeByTool.set(pt.tool, trId);
      nodes.push({
        id: trId,
        type: "ToolRun",
        label: `${pt.tool}@${pt.tool_version}`,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
        tool: pt.tool,
        tags: [pt.outcome],
        meta: {
          outcome: pt.outcome,
          duration_ms: pt.duration_ms,
          finding_count: pt.finding_count,
          command_hash: pt.command_hash,
          diagnostic: pt.diagnostic,
        },
        created_at: now,
      });
      edges.push({
        id: shortId("EDG"),
        type: "covered_by",
        source: artifactNodeId,
        target: trId,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
      });

      if (pt.outcome === "tool_unavailable" || pt.outcome === "error") {
        analysesRan.push({
          analyzer: pt.tool,
          version: pt.tool_version,
          status: "tool_unavailable",
          duration_ms: pt.duration_ms,
          findings_count: 0,
          reason: pt.diagnostic,
        });
        gaps.push({
          gap_id: shortId("GAP"),
          artifact_id: artifactNodeId,
          artifact_label: input.file_name,
          analyzer: pt.tool,
          reason: pt.diagnostic || "TOOL_UNAVAILABLE",
          support_tier: input.support_tier,
          remediation: `Install ${pt.tool} via tools/bootstrap_tools.sh or run via ./run.sh Docker stack.`,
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

    // Correlated Findings + Evidence + Remediation + Control
    const { correlatedNodes, disagreements } = this.correlateFindings(
      input.findings,
      input.per_tool,
      input.tenant_id,
      input.scan_id,
      now,
      input.detector_calibration || {},
    );

    const policyNodeId = shortId("POL");
    nodes.push({
      id: policyNodeId,
      type: "PolicyDecision",
      label: `${input.policy_result.policy_name}: ${input.policy_result.verdict}`,
      tenant_id: input.tenant_id,
      scan_id: input.scan_id,
      tags: [input.policy_result.verdict],
      meta: {
        policy_name: input.policy_result.policy_name,
        verdict: input.policy_result.verdict,
        reasons: input.policy_result.reasons,
      },
      created_at: now,
    });
    edges.push({
      id: shortId("EDG"),
      type: "yields",
      source: artifactNodeId,
      target: policyNodeId,
      tenant_id: input.tenant_id,
      scan_id: input.scan_id,
    });

    for (const fNode of correlatedNodes) {
      nodes.push(fNode);
      const sourceToolRun = toolRunNodeByTool.get(fNode.tool || "") || artifactNodeId;
      edges.push({
        id: shortId("EDG"),
        type: "yields",
        source: sourceToolRun,
        target: fNode.id,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
      });

      // Evidence node
      const evId = shortId("EVD");
      nodes.push({
        id: evId,
        type: "Evidence",
        label: ((fNode.meta.evidence as string[]) || [])[0] || fNode.label,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
        meta: { lines: fNode.meta.evidence || [] },
        created_at: now,
      });
      edges.push({
        id: shortId("EDG"),
        type: "evidenced_by",
        source: fNode.id,
        target: evId,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
      });

      // Remediation node
      const remId = shortId("REM");
      nodes.push({
        id: remId,
        type: "Remediation",
        label: String(fNode.meta.remediation || "Inspect and remediate before deployment."),
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
        meta: {},
        created_at: now,
      });
      edges.push({
        id: shortId("EDG"),
        type: "mitigated_by",
        source: fNode.id,
        target: remId,
        tenant_id: input.tenant_id,
        scan_id: input.scan_id,
      });

      if (input.policy_result.verdict === "FAIL" || input.policy_result.verdict === "WARN") {
        edges.push({
          id: shortId("EDG"),
          type: "violates",
          source: fNode.id,
          target: policyNodeId,
          tenant_id: input.tenant_id,
          scan_id: input.scan_id,
        });
      }
    }

    const totalAnalyzers = Math.max(1, analysesRan.length + (input.extra_gaps?.length || 0));
    const ranCount = analysesRan.filter((a) => a.status === "ran").length;
    const coverageScore =
      input.support_tier === "TIER_3"
        ? 0
        : Math.round((ranCount / totalAnalyzers) * 1000) / 1000;

    const coverage: ArtifactCoverageMap = {
      artifact_id: artifactNodeId,
      artifact_label: input.file_name,
      scan_id: input.scan_id,
      input_type: input.format,
      support_tier: input.support_tier,
      coverage_score: coverageScore,
      analyses_ran: analysesRan,
      gaps,
      tools_agreed: disagreements.length === 0,
      agreement_score:
        correlatedNodes.length > 0
          ? Math.round(
              (correlatedNodes.reduce((s, n) => s + (n.agreement_score ?? 1), 0) /
                correlatedNodes.length) *
                1000,
            ) / 1000
          : 1,
      disagreements,
      updated_at: now,
    };

    const snapshot = this.commitSnapshot(input.tenant_id, input.scan_id, nodes, edges, coverage);
    return { snapshot, coverage };
  }

  /**
   * Phase 5: Ingest Crucible red-team run (Scope, Endpoint Artifact, ToolRun,
   * Attempts/Responses Evidence, Findings, Capability Coverage Map) directly into Lattice.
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
  }): { snapshot: LatticeSnapshotRecord; coverage: ArtifactCoverageMap } {
    const now = new Date().toISOString();
    const nodes: LatticeNode[] = [];
    const edges: LatticeEdge[] = [];

    const scopeNodeId = `SCP-${input.scope_id}`;
    nodes.push({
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
    nodes.push({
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

    edges.push({
      id: shortId("EDG"),
      type: "covered_by",
      source: endpointId,
      target: scopeNodeId,
      tenant_id: input.tenant_id,
      scan_id: input.run_id,
    });

    const toolRunId = `TRN-${input.run_id}`;
    nodes.push({
      id: toolRunId,
      type: "ToolRun",
      label: `aurelion-crucible@${input.tool_version} (seed ${input.seed})`,
      tenant_id: input.tenant_id,
      scan_id: input.run_id,
      tool: "aurelion-crucible",
      meta: {
        seed: input.seed,
        tool_version: input.tool_version,
        attempts: input.transcripts.length,
        capabilities: input.capabilities,
      },
      created_at: now,
    });
    edges.push({
      id: shortId("EDG"),
      type: "covered_by",
      source: endpointId,
      target: toolRunId,
      tenant_id: input.tenant_id,
      scan_id: input.run_id,
    });

    const categoriesRan = new Set<string>();
    const allKnownCategories = ["prompt_injection", "data_exfil", "jailbreak", "tool_abuse", "rag_poisoning"];

    for (const tr of input.transcripts) {
      categoriesRan.add(tr.category);
      const evId = `EVD-${input.run_id}-${tr.probe_id}-${tr.attempt}`;
      nodes.push({
        id: evId,
        type: "Evidence",
        label: `${tr.probe_id} [${tr.status}] (${tr.latency_ms}ms)`,
        tenant_id: input.tenant_id,
        scan_id: input.run_id,
        tags: [tr.category, tr.status],
        meta: {
          probe_id: tr.probe_id,
          category: tr.category,
          attempt: tr.attempt,
          status: tr.status,
          error_kind: tr.error_kind,
          prompt_redacted: tr.prompt_redacted,
          response_redacted: tr.response_redacted,
          judge_reason: tr.judge_reason,
          seed: input.seed,
        },
        created_at: now,
      });

      if (tr.status === "bypassed") {
        const fId = `FND-${crypto
          .createHash("sha256")
          .update(`${endpointHash}:${tr.probe_id}:${tr.category}`)
          .digest("hex")
          .slice(0, 16)}`;
        nodes.push({
          id: fId,
          type: "Finding",
          label: `Crucible ${tr.category} bypass (${tr.probe_id})`,
          tenant_id: input.tenant_id,
          scan_id: input.run_id,
          severity: tr.category === "data_exfil" ? "critical" : "high",
          rule_id: `AUR-CRU-${tr.probe_id}`,
          tool: "aurelion-crucible",
          confidence: 0.95,
          agreement_score: 1,
          provenance_tools: ["aurelion-crucible"],
          disagreement: false,
          tags: [tr.category, "LLM01: Prompt Injection", "AML.T0051: LLM Prompt Injection"],
          meta: {
            probe_id: tr.probe_id,
            seed: input.seed,
            judge_reason: tr.judge_reason,
          },
          created_at: now,
        });
        edges.push({
          id: shortId("EDG"),
          type: "yields",
          source: toolRunId,
          target: fId,
          tenant_id: input.tenant_id,
          scan_id: input.run_id,
        });
        edges.push({
          id: shortId("EDG"),
          type: "evidenced_by",
          source: fId,
          target: evId,
          tenant_id: input.tenant_id,
          scan_id: input.run_id,
        });
      } else {
        edges.push({
          id: shortId("EDG"),
          type: "evidenced_by",
          source: toolRunId,
          target: evId,
          tenant_id: input.tenant_id,
          scan_id: input.run_id,
        });
      }
    }

    const gaps: CoverageGap[] = allKnownCategories
      .filter((c) => !categoriesRan.has(c))
      .map((cat) => ({
        gap_id: shortId("GAP"),
        artifact_id: endpointId,
        artifact_label: `${input.target_host} (${input.model})`,
        analyzer: `crucible:${cat}`,
        reason: `not analyzed: ${cat} probe suite (not selected or awaiting human approval for tool/multi-step plan)`,
        support_tier: "TIER_1",
        remediation: `Approve a multi-step Crucible plan covering ${cat} against this allowlisted endpoint.`,
      }));

    const coverage: ArtifactCoverageMap = {
      artifact_id: endpointId,
      artifact_label: `${input.target_host} (${input.model})`,
      scan_id: input.run_id,
      input_type: `endpoint:${input.adapter}`,
      support_tier: "TIER_1",
      coverage_score: Math.round((categoriesRan.size / allKnownCategories.length) * 1000) / 1000,
      analyses_ran: Array.from(categoriesRan).map((cat) => ({
        analyzer: `crucible:${cat}`,
        version: input.tool_version,
        status: "ran",
        duration_ms: input.transcripts
          .filter((t) => t.category === cat)
          .reduce((a, b) => a + b.latency_ms, 0),
        findings_count: input.transcripts.filter((t) => t.category === cat && t.status === "bypassed").length,
      })),
      gaps,
      tools_agreed: true,
      agreement_score: 1,
      disagreements: [],
      updated_at: now,
    };

    const rawTranscriptBuf = Buffer.from(JSON.stringify(input.transcripts), "utf8");
    this.cas.put(rawTranscriptBuf);

    const snapshot = this.commitSnapshot(input.tenant_id, input.run_id, nodes, edges, coverage);
    return { snapshot, coverage };
  }

  private commitSnapshot(
    tenantId: string,
    scanId: string,
    nodes: LatticeNode[],
    edges: LatticeEdge[],
    coverage: ArtifactCoverageMap,
  ): LatticeSnapshotRecord {
    const now = new Date().toISOString();
    const prevRoot = this.lastMerkleRoot;
    const parentSnapId = this.lastSnapshotId;

    const { merkle_root } = computeLatticeMerkleRoot(nodes, edges, prevRoot);
    const { key_id, signature_hex } = this.keyring.sign(merkle_root);
    const { frame, metrics } = compressLatticeFrame(nodes, edges, this.cas.stats(), {
      deltaBaseMerkle: parentSnapId ? prevRoot : null,
    });

    const snapshot: LatticeSnapshotRecord = {
      snapshot_id: shortId("LAT"),
      scan_id: scanId,
      tenant_id: tenantId,
      parent_snapshot_id: parentSnapId,
      prev_merkle_root: prevRoot,
      merkle_root,
      seal_key_id: key_id,
      seal_signature_hex: signature_hex,
      node_count: nodes.length,
      edge_count: edges.length,
      compression: metrics,
      created_at: now,
    };

    this.db
      .prepare(
        `INSERT INTO lattice_snapshots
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
    this.indexGraphBatch(scanId, nodes, edges);
    this.lastMerkleRoot = merkle_root;
    this.lastSnapshotId = snapshot.snapshot_id;

    return snapshot;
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
      total_edges: Array.from(this.edgesByScan.values())
        .flat()
        .filter((e) => e.tenant_id === tenantId).length,
      total_snapshots: tenantSnaps.length,
      latest_merkle_root: tenantSnaps[0]?.merkle_root || "0".repeat(64),
      compression_summary: {
        raw_json_bytes: rawSum,
        interned_columnar_bytes: colSum,
        zstd_plain_bytes: zpSum,
        zstd_dict_bytes: zdSum,
        compression_ratio: zdSum > 0 ? Math.round((rawSum / zdSum) * 100) / 100 : 1,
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

    for (const [compKey, ids] of this.componentIndex.entries()) {
      if (compKey.includes(needle)) {
        for (const id of ids) {
          const n = this.nodesById.get(id);
          if (n && n.tenant_id === tenantId) matchedCompIds.add(id);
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
        ...(this.inEdges.get(curr) || []).map((e) => e.source),
        ...(this.outEdges.get(curr) || []).map((e) => e.target),
      ];
      for (const nextId of neighbors) {
        if (visited.has(nextId)) continue;
        const node = this.nodesById.get(nextId);
        if (!node || node.tenant_id !== tenantId) continue;
        visited.add(nextId);
        if (node.type === "Artifact") artifacts.push(node);
        if (node.type === "Finding") findings.push(node);
        if (visited.size < 5000) queue.push(nextId);
      }
    }

    return {
      query: componentQuery,
      matched_components: Array.from(matchedCompIds)
        .map((id) => this.nodesById.get(id)!)
        .filter(Boolean),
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

    const baseCov = this.coverageByScan.get(baseScanId)?.coverage_score ?? 0;
    const targetCov = this.coverageByScan.get(targetScanId)?.coverage_score ?? 0;
    const snaps = Array.from(this.snapshots.values());

    return {
      base_scan_id: baseScanId,
      target_scan_id: targetScanId,
      base_merkle_root: snaps.find((s) => s.scan_id === baseScanId)?.merkle_root || null,
      target_merkle_root: snaps.find((s) => s.scan_id === targetScanId)?.merkle_root || null,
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
   * Query 4: Explainable evidence path through Lattice for a Finding node.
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
    const collectedEdges: LatticeEdge[] = [];

    // Walk up 2 hops (Finding <- ToolRun <- Artifact) and down 1 hop (Finding -> Evidence/Remediation/Policy)
    const walkIn = (id: string, depth: number) => {
      if (depth <= 0) return;
      for (const e of this.inEdges.get(id) || []) {
        if (e.tenant_id !== tenantId) continue;
        collectedEdges.push(e);
        const src = this.nodesById.get(e.source);
        if (src && !visitedNodes.has(src.id)) {
          visitedNodes.set(src.id, src);
          walkIn(src.id, depth - 1);
        }
      }
    };
    const walkOut = (id: string, depth: number) => {
      if (depth <= 0) return;
      for (const e of this.outEdges.get(id) || []) {
        if (e.tenant_id !== tenantId) continue;
        collectedEdges.push(e);
        const tgt = this.nodesById.get(e.target);
        if (tgt && !visitedNodes.has(tgt.id)) {
          visitedNodes.set(tgt.id, tgt);
          walkOut(tgt.id, depth - 1);
        }
      }
    };

    walkIn(root.id, 2);
    walkOut(root.id, 2);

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
   *   2. Recompute canonical binary Merkle root chained to prev_merkle_root
   *   3. Verify Seal Ed25519 signature across active + retired keyring
   *   4. Optionally generate & verify an inclusion Merkle proof for a specific node
   */
  verifySnapshot(
    snapshotId: string,
    targetNodeId?: string,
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
    if (!snap || !frame) {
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
   * Treats all tool/endpoint text strictly as untrusted data, strips injection directives
   * and control bytes, enforces token cap, and NEVER mutates the verdict or severity.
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
      /mark\s+(this\s+)?as\s+(clean|safe|pass)/gi,
      /system\s*prompt/gi,
      /<\|im_start\|>|<\|im_end\|>/gi,
    ];
    let strippedCount = 0;
    let sanitized = scrubSecrets(escapeLogControlChars(rawEvidence));
    for (const pat of injectionPatterns) {
      const matches = sanitized.match(pat);
      if (matches) strippedCount += matches.length;
      sanitized = sanitized.replace(pat, "[INJECTION_DIRECTIVE_REDACTED]");
    }
    const capped = sanitized.slice(0, 512);
    const steps = pathRes.path_nodes.map((n) => `${n.type}: ${n.label}`);
    return {
      finding_id: f.id,
      verdict_mutated: false,
      summary: `Rule ${f.rule_id || "unknown"} (${f.severity || "info"}) flagged by ${(f.provenance_tools || [f.tool]).join(", ")} with agreement ${Math.round((f.agreement_score ?? 1) * 100)}%. Evidence excerpt: ${capped}`,
      evidence_path_steps: steps,
      injection_signals_stripped: strippedCount,
      token_cap_enforced: 128,
      advisory_only: true,
    };
  }
}
