import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  GitCompare,
  Layers,
  Network,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import {
  api,
  formatBytes,
  formatShortTime,
  type AccuracyReportRecord,
  type LatticeAnnotationResponse,
  type LatticeBlastRadiusResponse,
  type LatticeDeltaResponse,
  type LatticeNodeRecord,
  type LatticeOverviewResponse,
  type LatticeVerifyResponse,
  type TaxonomyEntryRecord,
} from "../api/client";
import { AnimatedNumber, AnimatedTabs, SegmentedControl, useToast } from "../components/ui";
import { BRAND } from "../config/brand";

type LatticeTab = "graph" | "coverage" | "diff" | "taxonomy" | "accuracy";

const NODE_COLUMN: Record<LatticeNodeRecord["type"], number> = {
  Scope: 0,
  Artifact: 0,
  Component: 1,
  ToolRun: 1,
  PolicyDecision: 1,
  Finding: 2,
  Control: 2,
  Evidence: 3,
  Remediation: 3,
};

const NODE_COLORS: Record<LatticeNodeRecord["type"], { fill: string; stroke: string; badge: string }> = {
  Artifact: { fill: "rgba(109, 14, 22, 0.12)", stroke: "#6D0E16", badge: "#6D0E16" },
  Scope: { fill: "rgba(109, 14, 22, 0.10)", stroke: "#8C1D28", badge: "#8C1D28" },
  Component: { fill: "rgba(182, 134, 44, 0.14)", stroke: "#B6862C", badge: "#926B22" },
  ToolRun: { fill: "rgba(120, 113, 108, 0.14)", stroke: "#78716C", badge: "#57534E" },
  PolicyDecision: { fill: "rgba(182, 134, 44, 0.16)", stroke: "#A37422", badge: "#8A611B" },
  Finding: { fill: "rgba(180, 35, 24, 0.14)", stroke: "#B42318", badge: "#B42318" },
  Control: { fill: "rgba(120, 113, 108, 0.12)", stroke: "#78716C", badge: "#57534E" },
  Evidence: { fill: "rgba(21, 128, 61, 0.10)", stroke: "#15803D", badge: "#15803D" },
  Remediation: { fill: "rgba(182, 134, 44, 0.12)", stroke: "#B6862C", badge: "#926B22" },
};

export function LatticePage({
  onNavigate,
}: {
  onNavigate: (screen: string) => void;
}) {
  const { pushToast } = useToast();
  const [tab, setTab] = useState<LatticeTab>("graph");
  const [overview, setOverview] = useState<LatticeOverviewResponse | null>(null);
  const [unconfirmed, setUnconfirmed] = useState<{
    findings: LatticeNodeRecord[];
    disputed_count: number;
    query_latency_ms: number;
  } | null>(null);
  const [taxonomy, setTaxonomy] = useState<{
    total_entries: number;
    tiers: { TIER_1: number; TIER_2: number; TIER_3: number };
    taxonomy: TaxonomyEntryRecord[];
  } | null>(null);
  const [accuracy, setAccuracy] = useState<AccuracyReportRecord | null>(null);

  const [selectedScanId, setSelectedScanId] = useState<string>("");
  const [nodeFilter, setNodeFilter] = useState<string>("ALL");
  const [zoom, setZoom] = useState<number>(1);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [highlightedNodeIds, setHighlightedNodeIds] = useState<Set<string>>(new Set());
  const [highlightedEdgeIds, setHighlightedEdgeIds] = useState<Set<string>>(new Set());
  const [annotation, setAnnotation] = useState<LatticeAnnotationResponse | null>(null);

  const [blastQuery, setBlastQuery] = useState("");
  const [blastResult, setBlastResult] = useState<LatticeBlastRadiusResponse | null>(null);

  const [diffBase, setDiffBase] = useState("");
  const [diffTarget, setDiffTarget] = useState("");
  const [diffResult, setDiffResult] = useState<LatticeDeltaResponse | null>(null);

  const [verifyResult, setVerifyResult] = useState<LatticeVerifyResponse | null>(null);
  const [verifying, setVerifying] = useState(false);

  const [tierFilter, setTierFilter] = useState<"ALL" | "TIER_1" | "TIER_2" | "TIER_3">("ALL");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async (scanId?: string) => {
    setLoading(true);
    setError(null);
    try {
      const [ov, unc, tax, acc] = await Promise.all([
        api.latticeOverview(scanId || undefined),
        api.latticeUnconfirmed(),
        api.assayTaxonomy(),
        api.assayAccuracy(),
      ]);
      setOverview(ov);
      setUnconfirmed(unc);
      setTaxonomy(tax);
      setAccuracy(acc);
      if (ov.snapshots.length >= 2 && !diffBase && !diffTarget) {
        setDiffBase(ov.snapshots[1].scan_id);
        setDiffTarget(ov.snapshots[0].scan_id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load Lattice state");
    } finally {
      setLoading(false);
    }
  }, [diffBase, diffTarget]);

  useEffect(() => {
    void loadAll(selectedScanId || undefined);
  }, [loadAll, selectedScanId]);

  const handleSelectNode = async (node: LatticeNodeRecord) => {
    setSelectedNodeId(node.id);
    setAnnotation(null);
    try {
      const path = await api.latticeEvidencePath(node.id);
      setHighlightedNodeIds(new Set(path.path_nodes.map((n) => n.id)));
      setHighlightedEdgeIds(new Set(path.path_edges.map((e) => e.id)));
    } catch {
      setHighlightedNodeIds(new Set([node.id]));
      setHighlightedEdgeIds(new Set());
    }
  };

  const handleSafeAnnotate = async (nodeId: string) => {
    try {
      const res = await api.latticeAnnotate(nodeId);
      setAnnotation(res);
      pushToast({
        tone: "info",
        title: "Safe advisory explanation generated",
        detail: `verdict_mutated=false · ${res.injection_signals_stripped} injection signal(s) stripped`,
      });
    } catch (err) {
      pushToast({
        tone: "danger",
        title: "Annotation failed",
        detail: err instanceof Error ? err.message : "Unknown error",
      });
    }
  };

  const handleVerifyLatest = async () => {
    const snap = overview?.snapshots[0];
    if (!snap) return;
    setVerifying(true);
    try {
      const res = await api.latticeVerify(snap.snapshot_id);
      setVerifyResult(res);
      pushToast({
        tone: res.verified ? "success" : "danger",
        title: res.verified ? "Lattice Merkle & Seal verified" : "Verification failed",
        detail: `Snapshot ${res.snapshot_id} · Merkle=${res.merkle_ok} · Ed25519=${res.seal_signature_ok}`,
      });
    } catch (err) {
      pushToast({
        tone: "danger",
        title: "Verification error",
        detail: err instanceof Error ? err.message : "Failed to verify snapshot",
      });
    } finally {
      setVerifying(false);
    }
  };

  const handleBlastRadius = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!blastQuery.trim()) return;
    try {
      const res = await api.latticeBlastRadius(blastQuery.trim());
      setBlastResult(res);
    } catch (err) {
      pushToast({
        tone: "danger",
        title: "Blast radius query failed",
        detail: err instanceof Error ? err.message : "Query error",
      });
    }
  };

  const handleRunDiff = async () => {
    if (!diffBase || !diffTarget) return;
    try {
      const res = await api.latticeDiff(diffBase, diffTarget);
      setDiffResult(res);
    } catch (err) {
      pushToast({
        tone: "danger",
        title: "Diff failed",
        detail: err instanceof Error ? err.message : "Unable to diff scans",
      });
    }
  };

  const visibleNodes = useMemo(() => {
    const list = overview?.nodes || [];
    if (nodeFilter === "ALL") return list;
    return list.filter((n) => n.type === nodeFilter);
  }, [overview, nodeFilter]);

  const layout = useMemo(() => {
    const colBuckets: Record<number, LatticeNodeRecord[]> = { 0: [], 1: [], 2: [], 3: [] };
    for (const n of visibleNodes) {
      const col = NODE_COLUMN[n.type] ?? 1;
      colBuckets[col].push(n);
    }
    const positions = new Map<string, { x: number; y: number }>();
    const colX = [110, 340, 580, 820];
    let maxRows = 1;
    for (let c = 0; c < 4; c++) {
      const items = colBuckets[c];
      maxRows = Math.max(maxRows, items.length);
      items.forEach((n, idx) => {
        positions.set(n.id, { x: colX[c], y: 54 + idx * 78 });
      });
    }
    return { positions, height: Math.max(280, maxRows * 78 + 70) };
  }, [visibleNodes]);

  const visibleEdges = useMemo(() => {
    return (overview?.edges || []).filter(
      (e) => layout.positions.has(e.source) && layout.positions.has(e.target),
    );
  }, [overview, layout]);

  const selectedNode = useMemo(
    () => (overview?.nodes || []).find((n) => n.id === selectedNodeId) || null,
    [overview, selectedNodeId],
  );

  const filteredTaxonomy = useMemo(() => {
    const all = taxonomy?.taxonomy || [];
    if (tierFilter === "ALL") return all;
    return all.filter((e) => e.support_tier === tierFilter);
  }, [taxonomy, tierFilter]);

  const comp = overview?.compression_summary;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-[0.14em] text-[var(--maroon-700)] dark:text-[#D3A761]">
            {BRAND.name.toUpperCase()} · {BRAND.modules.lattice.name.toUpperCase()} CORE
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-[var(--text-primary)] mt-1">
            Compressed Findings Graph &amp; Coverage Intelligence
          </h1>
          <p className="mt-1 text-sm text-[var(--text-muted)]">
            Content-addressed 64 KiB chunk store, Zstd-dictionary ALTG frames, Merkle-chained Seal attestation, tiered input taxonomy, and calibrated accuracy.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {overview?.snapshots[0] && (
            <button
              type="button"
              disabled={verifying}
              onClick={() => void handleVerifyLatest()}
              className="btn-maroon px-3.5 py-2 text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              {verifying ? "Verifying…" : "Verify Merkle & Seal"}
            </button>
          )}
          <button
            type="button"
            onClick={() => void loadAll(selectedScanId || undefined)}
            className="btn-neutral px-3 py-2 text-xs inline-flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div
          className="surface-card p-4 text-xs"
          style={{
            borderColor: "var(--sem-danger)",
            backgroundColor: "var(--sem-danger-bg)",
            color: "var(--sem-danger-text)",
          }}
        >
          {error}
        </div>
      )}

      {verifyResult && (
        <div
          className="surface-card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
          style={{
            borderColor: verifyResult.verified ? "var(--sem-success)" : "var(--sem-danger)",
            backgroundColor: verifyResult.verified ? "var(--sem-success-bg)" : "var(--sem-danger-bg)",
          }}
        >
          <div className="space-y-0.5">
            <div className="font-semibold flex items-center gap-1.5 text-[var(--text-primary)]">
              <CheckCircle2 className="w-4 h-4" />
              Snapshot {verifyResult.snapshot_id}: {verifyResult.verified ? "VERIFIED" : "TAMPER / VERIFICATION FAILED"}
            </div>
            <div className="font-mono text-[11px] text-[var(--text-secondary)] break-all">
              Merkle={String(verifyResult.merkle_ok)} · Seal Ed25519={String(verifyResult.seal_signature_ok)} · Node Inclusion Proof={String(verifyResult.node_proof_ok)} · Root {verifyResult.merkle_root.slice(0, 24)}…
            </div>
          </div>
          <button
            type="button"
            onClick={() => setVerifyResult(null)}
            className="text-[11px] underline text-[var(--text-muted)] cursor-pointer self-start sm:self-center"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Measured KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="surface-card p-4">
          <div className="text-[11px] font-medium text-[var(--text-muted)]">Graph Footprint</div>
          <div className="mt-1.5 text-xl font-bold font-mono text-[var(--text-primary)]">
            <AnimatedNumber value={overview?.total_nodes ?? 0} />
            <span className="text-xs font-normal text-[var(--text-muted)]"> nodes</span>
          </div>
          <div className="mt-1 text-[11px] font-mono text-[var(--text-muted)]">
            {overview?.total_edges ?? 0} edges · {overview?.total_snapshots ?? 0} snapshots
          </div>
        </div>

        <div className="surface-card p-4">
          <div className="text-[11px] font-medium text-[var(--text-muted)]">Zstd-Dict Compression</div>
          <div className="mt-1.5 text-xl font-bold font-mono text-[var(--maroon-700)] dark:text-[#F0C97C]">
            <AnimatedNumber value={comp?.compression_ratio ?? 1} decimals={2} suffix="x" />
          </div>
          <div className="mt-1 text-[11px] font-mono text-[var(--text-muted)]">
            {formatBytes(comp?.raw_json_bytes ?? 0)} → {formatBytes(comp?.zstd_dict_bytes ?? 0)}
          </div>
        </div>

        <div className="surface-card p-4">
          <div className="text-[11px] font-medium text-[var(--text-muted)]">CAS Chunk Dedup</div>
          <div className="mt-1.5 text-xl font-bold font-mono text-[var(--text-primary)]">
            <AnimatedNumber value={(comp?.cas_dedup_rate ?? 0) * 100} decimals={1} suffix="%" />
          </div>
          <div className="mt-1 text-[11px] font-mono text-[var(--text-muted)]">
            {formatBytes(comp?.cas_unique_bytes ?? 0)} / {formatBytes(comp?.cas_logical_bytes ?? 0)}
          </div>
        </div>

        <div className="surface-card p-4">
          <div className="text-[11px] font-medium text-[var(--text-muted)]">Coverage Gaps</div>
          <div className="mt-1.5 text-xl font-bold font-mono text-[var(--text-primary)]">
            <AnimatedNumber value={overview?.gaps.length ?? 0} />
          </div>
          <div className="mt-1 text-[11px] font-mono text-[var(--text-muted)]">
            {unconfirmed?.findings.length ?? 0} single-tool / disputed
          </div>
        </div>

        <div className="surface-card p-4">
          <div className="text-[11px] font-medium text-[var(--text-muted)]">Live Query Latency</div>
          <div className="mt-1.5 text-xl font-bold font-mono text-[var(--text-primary)]">
            <AnimatedNumber value={overview?.query_latency_ms ?? 0} decimals={2} suffix=" ms" />
          </div>
          <div className="mt-1 text-[11px] font-mono text-[var(--text-muted)] truncate" title={overview?.latest_merkle_root}>
            Root {(overview?.latest_merkle_root || "0").slice(0, 12)}…
          </div>
        </div>
      </div>

      {/* Primary View Tabs */}
      <AnimatedTabs<LatticeTab>
        ariaLabel="Lattice views"
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "graph", label: "Graph Explorer", badge: overview?.nodes.length ?? 0 },
          { id: "coverage", label: "Coverage & Gaps First", badge: overview?.gaps.length ?? 0 },
          { id: "diff", label: "What Changed", badge: overview?.snapshots.length ?? 0 },
          { id: "taxonomy", label: "Input Taxonomy", badge: taxonomy?.total_entries ?? 0 },
          {
            id: "accuracy",
            label: "Accuracy & Calibration",
            badge: accuracy ? `${(accuracy.combined.f1 * 100).toFixed(0)}% F1` : undefined,
          },
        ]}
      />

      {/* TAB 1: Interactive Graph Explorer */}
      {tab === "graph" && (
        <div className="space-y-4">
          {/* Controls bar */}
          <div className="surface-card p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {overview && overview.snapshots.length > 0 && (
                <select
                  value={selectedScanId || overview.snapshots[0].scan_id}
                  onChange={(e) => setSelectedScanId(e.target.value)}
                  aria-label="Select Lattice snapshot"
                  className="px-2.5 py-1.5 text-xs font-mono rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                >
                  {overview.snapshots.map((s) => (
                    <option key={s.snapshot_id} value={s.scan_id}>
                      {s.scan_id} · {s.node_count}n/{s.edge_count}e · {s.compression.compression_ratio}x
                    </option>
                  ))}
                </select>
              )}

              <SegmentedControl
                ariaLabel="Filter graph node type"
                value={nodeFilter}
                onChange={setNodeFilter}
                options={[
                  { value: "ALL", label: "All" },
                  { value: "Artifact", label: "Artifacts" },
                  { value: "ToolRun", label: "ToolRuns" },
                  { value: "Finding", label: "Findings" },
                  { value: "Evidence", label: "Evidence" },
                ]}
              />
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(0.65, Math.round((z - 0.15) * 100) / 100))}
                className="btn-neutral p-1.5 cursor-pointer"
                aria-label="Zoom out"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <span className="text-[11px] font-mono tabular-nums text-[var(--text-muted)] w-10 text-center">
                {Math.round(zoom * 100)}%
              </span>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(1.6, Math.round((z + 0.15) * 100) / 100))}
                className="btn-neutral p-1.5 cursor-pointer"
                aria-label="Zoom in"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {visibleNodes.length === 0 ? (
            <div className="surface-card p-10 text-center space-y-3">
              <Network className="w-8 h-8 mx-auto text-[var(--text-muted)]" />
              <div className="text-sm font-semibold text-[var(--text-primary)]">
                No Lattice snapshots recorded yet
              </div>
              <p className="text-xs text-[var(--text-muted)] max-w-md mx-auto">
                Run an Assay model/archive/config scan or a Crucible red-team evaluation to populate the compressed Merkle findings graph.
              </p>
              <button
                type="button"
                onClick={() => onNavigate("scan")}
                className="btn-maroon px-4 py-2 text-xs cursor-pointer"
              >
                Run Assay Scan
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              {/* SVG Graph Canvas */}
              <div className="lg:col-span-2 surface-card p-4 overflow-auto">
                <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)] mb-2">
                  <span>Click any node to trace its explainable evidence path through Lattice.</span>
                  <span className="font-mono">Artifact → ToolRun/Policy → Finding → Evidence/Remediation</span>
                </div>
                <div className="overflow-auto rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-canvas)]">
                  <svg
                    width={Math.round(980 * zoom)}
                    height={Math.round(layout.height * zoom)}
                    viewBox={`0 0 980 ${layout.height}`}
                    role="img"
                    aria-label="Lattice compressed findings graph"
                  >
                    <defs>
                      <marker id="lat-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                        <path d="M 0 1 L 10 5 L 0 9 z" fill="#9A8E86" />
                      </marker>
                      <marker id="lat-arrow-active" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                        <path d="M 0 1 L 10 5 L 0 9 z" fill="#6D0E16" />
                      </marker>
                    </defs>

                    {/* Edges */}
                    {visibleEdges.map((e) => {
                      const src = layout.positions.get(e.source)!;
                      const tgt = layout.positions.get(e.target)!;
                      const active = highlightedEdgeIds.has(e.id);
                      const dimmed = highlightedNodeIds.size > 0 && !active;
                      return (
                        <g key={e.id} opacity={dimmed ? 0.2 : 0.9}>
                          <path
                            d={`M ${src.x + 88} ${src.y} C ${src.x + 140} ${src.y}, ${tgt.x - 140} ${tgt.y}, ${tgt.x - 92} ${tgt.y}`}
                            fill="none"
                            stroke={active ? "#6D0E16" : "#9A8E86"}
                            strokeWidth={active ? 2 : 1.1}
                            markerEnd={active ? "url(#lat-arrow-active)" : "url(#lat-arrow)"}
                          />
                          <text
                            x={(src.x + tgt.x) / 2}
                            y={(src.y + tgt.y) / 2 - 4}
                            textAnchor="middle"
                            fontSize="9"
                            fill="currentColor"
                            className="fill-[var(--text-muted)] font-mono"
                          >
                            {e.type}
                          </text>
                        </g>
                      );
                    })}

                    {/* Nodes */}
                    {visibleNodes.map((n) => {
                      const pos = layout.positions.get(n.id)!;
                      const palette = NODE_COLORS[n.type];
                      const isSelected = selectedNodeId === n.id;
                      const isPath = highlightedNodeIds.has(n.id);
                      const dimmed = highlightedNodeIds.size > 0 && !isPath;
                      const shortLabel = n.label.length > 22 ? `${n.label.slice(0, 21)}…` : n.label;
                      return (
                        <g
                          key={n.id}
                          transform={`translate(${pos.x - 88}, ${pos.y - 24})`}
                          onClick={() => void handleSelectNode(n)}
                          className="cursor-pointer"
                          opacity={dimmed ? 0.28 : 1}
                        >
                          <rect
                            width="176"
                            height="48"
                            rx="10"
                            fill={palette.fill}
                            stroke={isSelected ? "#D3A761" : palette.stroke}
                            strokeWidth={isSelected ? 2.5 : isPath ? 1.8 : 1.1}
                          />
                          <text x="10" y="16" fontSize="9" fontWeight="700" fill={palette.badge} className="font-mono">
                            {n.type.toUpperCase()}
                            {n.severity ? ` · ${n.severity.toUpperCase()}` : ""}
                          </text>
                          <text x="10" y="34" fontSize="11" fontWeight="600" className="fill-[var(--text-primary)]">
                            {shortLabel}
                          </text>
                        </g>
                      );
                    })}
                  </svg>
                </div>
              </div>

              {/* Inspector + Blast Radius Panel */}
              <div className="space-y-4">
                <div className="surface-card p-4 space-y-3">
                  <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    Node &amp; Evidence Path Inspector
                  </div>
                  {!selectedNode ? (
                    <div className="text-xs text-[var(--text-muted)]">
                      Select any node in the graph to view provenance, calibrated confidence, and generate a prompt-injection-safe explanation.
                    </div>
                  ) : (
                    <div className="space-y-2.5 text-xs">
                      <div className="font-mono text-[11px] text-[var(--maroon-700)] dark:text-[#F0C97C]">
                        {selectedNode.type} · {selectedNode.id}
                      </div>
                      <div className="font-semibold text-[var(--text-primary)] break-words">
                        {selectedNode.label}
                      </div>
                      {selectedNode.provenance_tools && (
                        <div className="font-mono text-[11px] text-[var(--text-secondary)]">
                          Tools: {selectedNode.provenance_tools.join(", ")} · Agreement:{" "}
                          {Math.round((selectedNode.agreement_score ?? 1) * 100)}% · Confidence:{" "}
                          {Math.round((selectedNode.confidence ?? 0.9) * 100)}%
                        </div>
                      )}
                      {selectedNode.type === "Finding" && (
                        <button
                          type="button"
                          onClick={() => void handleSafeAnnotate(selectedNode.id)}
                          className="btn-neutral w-full px-3 py-1.5 text-xs inline-flex items-center justify-center gap-1.5 cursor-pointer"
                        >
                          <Sparkles className="w-3.5 h-3.5 text-[var(--maroon-700)] dark:text-[#D3A761]" />
                          Safe Non-Mutating Explanation
                        </button>
                      )}
                      {annotation && (
                        <div className="p-3 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] space-y-1.5 text-[11px]">
                          <div className="font-mono font-semibold text-[var(--text-primary)]">
                            advisory_only=true · verdict_mutated=false · stripped={annotation.injection_signals_stripped}
                          </div>
                          <div className="text-[var(--text-secondary)] break-words">{annotation.summary}</div>
                        </div>
                      )}
                      <pre className="p-2.5 rounded-xl bg-[var(--bg-subtle)] font-mono text-[10px] text-[var(--text-secondary)] overflow-auto max-h-40">
                        {JSON.stringify(selectedNode.meta, null, 2)}
                      </pre>
                    </div>
                  )}
                </div>

                {/* Blast Radius Search */}
                <div className="surface-card p-4 space-y-3">
                  <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    Component Blast Radius Query
                  </div>
                  <form onSubmit={(e) => void handleBlastRadius(e)} className="flex gap-2">
                    <input
                      type="text"
                      value={blastQuery}
                      onChange={(e) => setBlastQuery(e.target.value)}
                      placeholder="e.g. safetensors, pickle, torch"
                      className="flex-1 min-w-0 px-2.5 py-1.5 text-xs rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                    />
                    <button type="submit" className="btn-maroon px-3 py-1.5 text-xs cursor-pointer">
                      <Search className="w-3.5 h-3.5" />
                    </button>
                  </form>
                  {blastResult && (
                    <div className="text-[11px] font-mono space-y-1 text-[var(--text-secondary)]">
                      <div>
                        Matched: {blastResult.matched_components.length} component(s) ·{" "}
                        {blastResult.affected_artifacts.length} artifact(s) ·{" "}
                        {blastResult.related_findings.length} finding(s) ({blastResult.query_latency_ms} ms)
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: Coverage & Gaps First */}
      {tab === "coverage" && (
        <div className="space-y-5">
          {/* Gaps First — Prominent */}
          <div className="surface-card overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[var(--border-hairline)] flex items-center justify-between">
              <div className="text-xs font-semibold uppercase tracking-wider text-[var(--maroon-700)] dark:text-[#F0C97C] flex items-center gap-2">
                <AlertTriangle className="w-4 h-4" />
                Coverage Gaps First — What Was NOT Analyzed ({overview?.gaps.length ?? 0})
              </div>
              <span className="text-[11px] text-[var(--text-muted)]">
                Tier-3 / missing analyzers never emit a silent clean pass
              </span>
            </div>
            {!overview || overview.gaps.length === 0 ? (
              <div className="p-6 text-xs text-[var(--text-muted)]">
                No coverage gaps recorded yet (or no scans ingested).
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-hairline)] text-xs">
                {overview.gaps.slice(0, 40).map((g) => (
                  <div key={g.gap_id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div className="space-y-0.5 min-w-0">
                      <div className="font-mono font-semibold text-[var(--text-primary)]">
                        [{g.support_tier}] {g.artifact_label} · analyzer: {g.analyzer}
                      </div>
                      <div className="text-[var(--text-secondary)]">{g.reason}</div>
                      <div className="text-[11px] font-mono text-[var(--text-muted)]">Fix: {g.remediation}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Coverage Heatmap Bars */}
          <div className="surface-card p-5 space-y-3">
            <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)] flex items-center gap-2">
              <Layers className="w-4 h-4" />
              Per-Artifact Coverage Map ({overview?.coverage_maps.length ?? 0})
            </div>
            {(overview?.coverage_maps || []).map((cov) => (
              <div key={cov.scan_id} className="space-y-1.5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-medium text-[var(--text-primary)]">
                    {cov.artifact_label} ({cov.support_tier} · {cov.input_type})
                  </span>
                  <span className="font-mono tabular-nums text-[var(--text-secondary)]">
                    {Math.round(cov.coverage_score * 100)}% covered · {cov.gaps.length} gap(s) · agreement{" "}
                    {Math.round(cov.agreement_score * 100)}%
                  </span>
                </div>
                <div className="h-2 rounded-full bg-[var(--bg-subtle)] overflow-hidden">
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${Math.max(3, Math.round(cov.coverage_score * 100))}%`,
                      background: "linear-gradient(90deg, #6D0E16 0%, #D3A761 100%)",
                    }}
                  />
                </div>
              </div>
            ))}
          </div>

          {/* Unconfirmed / Disputed Findings */}
          <div className="surface-card p-5 space-y-3">
            <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              Unconfirmed / Single-Tool Findings ({unconfirmed?.findings.length ?? 0} · {unconfirmed?.disputed_count ?? 0} disputed)
            </div>
            {(unconfirmed?.findings || []).length === 0 ? (
              <div className="text-xs text-[var(--text-muted)]">No unconfirmed findings in this tenant.</div>
            ) : (
              <div className="divide-y divide-[var(--border-hairline)] text-xs">
                {(unconfirmed?.findings || []).slice(0, 20).map((f) => (
                  <div key={f.id} className="py-2.5 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="font-semibold text-[var(--text-primary)] truncate">{f.label}</div>
                      <div className="font-mono text-[11px] text-[var(--text-muted)]">
                        {f.rule_id} · tools: {(f.provenance_tools || [f.tool]).join(", ")} · {f.disagreement ? "DISPUTED" : "single-tool"}
                      </div>
                    </div>
                    <span className="font-mono uppercase text-[11px] text-[var(--maroon-700)] dark:text-[#F0C97C]">
                      {f.severity}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: What Changed (Scan-to-Scan Diff) */}
      {tab === "diff" && (
        <div className="surface-card p-5 space-y-4">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <GitCompare className="w-4 h-4 text-[var(--maroon-700)] dark:text-[#D3A761]" />
            <select
              value={diffBase}
              onChange={(e) => setDiffBase(e.target.value)}
              className="px-2.5 py-1.5 font-mono rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
            >
              <option value="">Select base scan…</option>
              {(overview?.snapshots || []).map((s) => (
                <option key={`b-${s.snapshot_id}`} value={s.scan_id}>
                  Base: {s.scan_id} ({formatShortTime(s.created_at)})
                </option>
              ))}
            </select>
            <select
              value={diffTarget}
              onChange={(e) => setDiffTarget(e.target.value)}
              className="px-2.5 py-1.5 font-mono rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
            >
              <option value="">Select target scan…</option>
              {(overview?.snapshots || []).map((s) => (
                <option key={`t-${s.snapshot_id}`} value={s.scan_id}>
                  Target: {s.scan_id} ({formatShortTime(s.created_at)})
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => void handleRunDiff()}
              disabled={!diffBase || !diffTarget}
              className="btn-maroon px-3.5 py-1.5 text-xs cursor-pointer disabled:opacity-50"
            >
              Compute Lattice Delta
            </button>
          </div>

          {diffResult && (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono">
                <div className="p-3 rounded-xl bg-[var(--bg-subtle)]">
                  <div className="text-[11px] text-[var(--text-muted)]">Added</div>
                  <div className="text-lg font-bold text-[var(--sem-danger-text)]">{diffResult.added_findings.length}</div>
                </div>
                <div className="p-3 rounded-xl bg-[var(--bg-subtle)]">
                  <div className="text-[11px] text-[var(--text-muted)]">Resolved</div>
                  <div className="text-lg font-bold text-[var(--sem-success-text)]">{diffResult.resolved_findings.length}</div>
                </div>
                <div className="p-3 rounded-xl bg-[var(--bg-subtle)]">
                  <div className="text-[11px] text-[var(--text-muted)]">Persisting</div>
                  <div className="text-lg font-bold text-[var(--text-primary)]">{diffResult.persisting_findings.length}</div>
                </div>
                <div className="p-3 rounded-xl bg-[var(--bg-subtle)]">
                  <div className="text-[11px] text-[var(--text-muted)]">Coverage Delta</div>
                  <div className="text-lg font-bold text-[var(--text-primary)]">
                    {diffResult.coverage_delta >= 0 ? "+" : ""}
                    {Math.round(diffResult.coverage_delta * 100)}%
                  </div>
                </div>
              </div>
              <div className="font-mono text-[11px] text-[var(--text-muted)]">
                Query latency: {diffResult.query_latency_ms} ms · Base root: {diffResult.base_merkle_root?.slice(0, 14) || "n/a"}… → Target root: {diffResult.target_merkle_root?.slice(0, 14) || "n/a"}…
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: Input Taxonomy */}
      {tab === "taxonomy" && (
        <div className="surface-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-[var(--text-muted)]">
              Every input class has an explicit support tier. Tier-3 inputs return UNKNOWN + CoverageGap and never emit a false clean pass.
            </div>
            <SegmentedControl
              ariaLabel="Filter taxonomy tier"
              value={tierFilter}
              onChange={setTierFilter}
              options={[
                { value: "ALL", label: "All", count: taxonomy?.total_entries },
                { value: "TIER_1", label: "Tier 1", count: taxonomy?.tiers.TIER_1 },
                { value: "TIER_2", label: "Tier 2", count: taxonomy?.tiers.TIER_2 },
                { value: "TIER_3", label: "Tier 3 (Honest)", count: taxonomy?.tiers.TIER_3 },
              ]}
            />
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-[var(--border-hairline)] text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                  <th className="py-2 pr-3">Tier</th>
                  <th className="py-2 pr-3">Input Class</th>
                  <th className="py-2 pr-3">Extensions</th>
                  <th className="py-2 pr-3">Detectors</th>
                  <th className="py-2">Honest Blind Spots / Edge Cases</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {filteredTaxonomy.map((row) => (
                  <tr key={row.id} className="align-top">
                    <td className="py-2.5 pr-3 font-mono font-semibold whitespace-nowrap text-[var(--maroon-700)] dark:text-[#F0C97C]">
                      {row.support_tier}
                    </td>
                    <td className="py-2.5 pr-3 font-medium text-[var(--text-primary)]">{row.label}</td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-[var(--text-secondary)]">
                      {row.extensions.join(", ")}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-[var(--text-secondary)]">
                      {row.detectors.length > 0 ? row.detectors.join(", ") : "NONE (returns UNKNOWN)"}
                    </td>
                    <td className="py-2.5 text-[11px] text-[var(--text-muted)]">
                      {row.unsupported_edge_cases.join("; ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 5: Accuracy & Calibration */}
      {tab === "accuracy" && accuracy && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="surface-card p-4">
              <div className="text-[11px] text-[var(--text-muted)]">Combined Precision</div>
              <div className="text-xl font-bold font-mono text-[var(--text-primary)] mt-1">
                {(accuracy.combined.precision * 100).toFixed(1)}%
              </div>
              <div className="text-[11px] font-mono text-[var(--text-muted)]">
                95% CI {(accuracy.combined.precision_ci95[0] * 100).toFixed(1)}–{(accuracy.combined.precision_ci95[1] * 100).toFixed(1)}%
              </div>
            </div>
            <div className="surface-card p-4">
              <div className="text-[11px] text-[var(--text-muted)]">Combined Recall</div>
              <div className="text-xl font-bold font-mono text-[var(--text-primary)] mt-1">
                {(accuracy.combined.recall * 100).toFixed(1)}%
              </div>
              <div className="text-[11px] font-mono text-[var(--text-muted)]">
                95% CI {(accuracy.combined.recall_ci95[0] * 100).toFixed(1)}–{(accuracy.combined.recall_ci95[1] * 100).toFixed(1)}%
              </div>
            </div>
            <div className="surface-card p-4">
              <div className="text-[11px] text-[var(--text-muted)]">Tier-3 Honesty Gate</div>
              <div className="text-xl font-bold font-mono text-[var(--sem-success-text)] mt-1">
                {accuracy.tier3_unsupported_honesty_passed ? "PASS" : "FAIL"}
              </div>
              <div className="text-[11px] font-mono text-[var(--text-muted)]">
                {accuracy.total_fixtures} labeled inert fixtures
              </div>
            </div>
            <div className="surface-card p-4">
              <div className="text-[11px] text-[var(--text-muted)]">CI Regression Gate</div>
              <div className="text-xl font-bold font-mono text-[var(--text-primary)] mt-1">
                {accuracy.regression_gate.passed ? "PASS" : "BLOCK"}
              </div>
              <div className="text-[11px] font-mono text-[var(--text-muted)]">
                Min P/R {(accuracy.regression_gate.min_precision * 100).toFixed(0)}% / {(accuracy.regression_gate.min_recall * 100).toFixed(0)}%
              </div>
            </div>
          </div>

          <div className="surface-card p-5 overflow-x-auto">
            <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)] mb-3">
              Per-Detector Precision, Recall, F1 &amp; Calibrated Confidence
            </div>
            <table className="w-full text-left text-xs border-collapse font-mono">
              <thead>
                <tr className="border-b border-[var(--border-hairline)] text-[11px] text-[var(--text-muted)]">
                  <th className="py-2 pr-3">Detector</th>
                  <th className="py-2 pr-3">TP / FP / TN / FN</th>
                  <th className="py-2 pr-3">Precision</th>
                  <th className="py-2 pr-3">Recall</th>
                  <th className="py-2 pr-3">F1</th>
                  <th className="py-2">Calibrated Conf</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {accuracy.per_detector.map((d) => (
                  <tr key={d.detector}>
                    <td className="py-2 pr-3 font-semibold text-[var(--text-primary)]">{d.detector}</td>
                    <td className="py-2 pr-3 text-[var(--text-secondary)]">
                      {d.true_positives} / {d.false_positives} / {d.true_negatives} / {d.false_negatives}
                    </td>
                    <td className="py-2 pr-3">{(d.precision * 100).toFixed(1)}%</td>
                    <td className="py-2 pr-3">{(d.recall * 100).toFixed(1)}%</td>
                    <td className="py-2 pr-3">{(d.f1 * 100).toFixed(1)}%</td>
                    <td className="py-2">{(d.calibrated_confidence * 100).toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="surface-card p-5 space-y-3">
            <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              5-Bin Calibration Reliability Diagram
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-5 gap-3 text-xs font-mono">
              {accuracy.reliability_diagram.map((b) => (
                <div key={b.bin_label} className="p-3 rounded-xl bg-[var(--bg-subtle)] space-y-1">
                  <div className="text-[11px] text-[var(--text-muted)]">Bin {b.bin_label}</div>
                  <div className="font-bold text-[var(--text-primary)]">
                    Obs {(b.observed_accuracy * 100).toFixed(1)}%
                  </div>
                  <div className="text-[11px] text-[var(--text-secondary)]">
                    Pred {(b.predicted_mean * 100).toFixed(1)}% · n={b.sample_count}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
