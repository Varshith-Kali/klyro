import React, { useMemo, useState } from "react";
import {
  ArrowLeft,
  Download,
  Search,
  AlertTriangle,
  Bookmark,
  Plus,
  Trash2,
} from "lucide-react";
import { EvidenceDrawer } from "../components/EvidenceDrawer";
import {
  formatBytes,
  formatShortTime,
  type FindingRecord,
  type ScanDetail,
  type ScanSummary,
  type Severity,
} from "../api/client";

const SEV_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

interface SavedFilterView {
  id: string;
  name: string;
  severity: "all" | Severity;
  query: string;
  sortBy: "severity" | "tool";
  builtIn?: boolean;
}

const BUILTIN_VIEWS: SavedFilterView[] = [
  { id: "all", name: "All Findings", severity: "all", query: "", sortBy: "severity", builtIn: true },
  { id: "crit", name: "Critical Only", severity: "critical", query: "", sortBy: "severity", builtIn: true },
  { id: "deser", name: "Deserialization", severity: "all", query: "deserialization", sortBy: "severity", builtIn: true },
  { id: "archive", name: "Archive & Integrity", severity: "all", query: "artifact_integrity", sortBy: "severity", builtIn: true },
];

const VIEWS_STORAGE_KEY = "klyro.savedFilterViews.v1";
const LEGACY_VIEWS_STORAGE_KEY = "warden.savedFilterViews.v1"; // legacy-alias-ok: one-release saved-view migration

function loadCustomViews(): SavedFilterView[] {
  try {
    let raw = window.localStorage.getItem(VIEWS_STORAGE_KEY);
    if (!raw) {
      raw = window.localStorage.getItem(LEGACY_VIEWS_STORAGE_KEY);
      if (raw) window.localStorage.setItem(VIEWS_STORAGE_KEY, raw);
    }
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function ScanDetailPage({
  scan,
  allScans,
  loading,
  onSelectScan,
  onBack,
}: {
  scan: ScanDetail | null;
  allScans: ScanSummary[];
  loading: boolean;
  onSelectScan: (scanId: string) => void;
  onBack: () => void;
}) {
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const [sortBy, setSortBy] = useState<"severity" | "tool">("severity");
  const [selectedFinding, setSelectedFinding] = useState<FindingRecord | null>(null);
  const [customViews, setCustomViews] = useState<SavedFilterView[]>(() => loadCustomViews());
  const [activeViewId, setActiveViewId] = useState<string>("all");
  const [newViewName, setNewViewName] = useState("");
  const [savingView, setSavingView] = useState(false);

  const allViews = useMemo(() => [...BUILTIN_VIEWS, ...customViews], [customViews]);

  const applyView = (v: SavedFilterView) => {
    setActiveViewId(v.id);
    setSeverityFilter(v.severity);
    setQuery(v.query);
    setSortBy(v.sortBy);
  };

  const handleSaveView = () => {
    const trimmed = newViewName.trim();
    if (!trimmed) return;
    const item: SavedFilterView = {
      id: `custom-${Date.now()}`,
      name: trimmed,
      severity: severityFilter,
      query,
      sortBy,
    };
    const next = [...customViews, item];
    setCustomViews(next);
    setActiveViewId(item.id);
    setNewViewName("");
    setSavingView(false);
    try {
      window.localStorage.setItem(VIEWS_STORAGE_KEY, JSON.stringify(next));
    } catch {
      // ignore storage quota errors
    }
  };

  const handleDeleteView = (id: string) => {
    const next = customViews.filter((v) => v.id !== id);
    setCustomViews(next);
    if (activeViewId === id) applyView(BUILTIN_VIEWS[0]);
    try {
      window.localStorage.setItem(VIEWS_STORAGE_KEY, JSON.stringify(next));
    } catch {
      // ignore
    }
  };

  const filteredFindings = useMemo(() => {
    if (!scan) return [];
    const q = query.trim().toLowerCase();
    return [...scan.findings]
      .filter((f) => {
        if (severityFilter !== "all" && f.severity !== severityFilter) return false;
        if (!q) return true;
        return (
          f.title.toLowerCase().includes(q) ||
          f.tool.toLowerCase().includes(q) ||
          f.category.toLowerCase().includes(q) ||
          (f.cwe || "").toLowerCase().includes(q) ||
          (f.owasp_llm_top10 || "").toLowerCase().includes(q)
        );
      })
      .sort((a, b) =>
        sortBy === "severity"
          ? SEV_ORDER[b.severity] - SEV_ORDER[a.severity]
          : a.tool.localeCompare(b.tool),
      );
  }, [scan, query, severityFilter, sortBy]);

  if (loading) {
    return <div className="surface-card p-10 text-center text-sm text-[var(--text-muted)]">Loading scan record…</div>;
  }

  if (!scan) {
    return (
      <div className="space-y-6">
        <h1 className="text-2xl font-semibold tracking-tight">Scan Detail</h1>
        <div className="surface-card p-10 text-center space-y-3">
          <p className="text-sm text-[var(--text-secondary)]">Select a persisted scan to inspect findings and tool verdicts.</p>
          {allScans.length > 0 && (
            <div className="pt-2 flex flex-wrap justify-center gap-2">
              {allScans.slice(0, 6).map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => onSelectScan(s.id)}
                  className="px-3.5 py-1.5 text-xs font-mono rounded-xl border border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)]"
                >
                  {s.file_name} ({s.verdict})
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  const verdictAccent =
    scan.consensus.merged_verdict === "malicious"
      ? "border-red-500/40 bg-red-500/5"
      : scan.consensus.merged_verdict === "suspicious"
        ? "border-amber-500/40 bg-amber-500/5"
        : scan.consensus.merged_verdict === "review"
          ? "border-sky-500/40 bg-sky-500/5"
          : "border-emerald-500/40 bg-emerald-500/5";

  return (
    <div className="space-y-8">
      {/* Header & Exports */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={onBack}
            className="p-2 rounded-xl border border-[var(--border-hairline)] text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
            aria-label="Back to Overview"
          >
            <ArrowLeft className="w-4 h-4" />
          </button>
          <div>
            <div className="text-xs font-mono text-[var(--text-muted)]">
              {scan.scan_id} · {formatShortTime(scan.timestamp)}
            </div>
            <h1 className="text-xl font-semibold tracking-tight text-[var(--text-primary)]">
              {scan.artifact.file_name}
            </h1>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {allScans.length > 1 && (
            <select
              value={scan.scan_id}
              onChange={(e) => onSelectScan(e.target.value)}
              aria-label="Switch scan"
              className="px-3 py-1.5 text-xs rounded-xl bg-[var(--bg-surface)] border border-[var(--border-hairline)]"
            >
              {allScans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.file_name} ({s.verdict})
                </option>
              ))}
            </select>
          )}
          <a
            href={`/api/scans/${encodeURIComponent(scan.scan_id)}/bundle?format=sarif`}
            className="px-3 py-1.5 text-xs font-medium rounded-xl border border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)] inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" />
            SARIF
          </a>
          <a
            href={`/api/scans/${encodeURIComponent(scan.scan_id)}/bundle?format=json`}
            className="px-3 py-1.5 text-xs font-medium rounded-xl bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" />
            Signed Bundle
          </a>
        </div>
      </div>

      {/* Verdict Banner — Zero Truncation on Policy Reasons */}
      <div className={`surface-card p-6 border ${verdictAccent} space-y-4`}>
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
          <div className="space-y-1.5">
            <div className="text-xs font-mono uppercase tracking-wider text-[var(--text-muted)]">
              Merged Consensus Verdict · {scan.artifact.format} · {formatBytes(scan.artifact.size_bytes)} · Entropy{" "}
              {scan.artifact.shannon_entropy}
            </div>
            <div className="text-2xl font-semibold uppercase tracking-tight text-[var(--text-primary)]">
              {scan.consensus.merged_verdict} · Policy {scan.policy_result.verdict}
            </div>
            {scan.consensus.merged_verdict === "review" && (
              <div className="text-xs text-sky-700 dark:text-sky-300">
                REVIEW: non-allowlisted or unusual constructs detected; requires analyst review (distinct from confirmed MALICIOUS).
              </div>
            )}
          </div>
          <div className="text-xs font-mono text-[var(--text-muted)] sm:text-right">
            <div>SHA-256: {scan.artifact.sha256.slice(0, 24)}…</div>
            <div className="mt-1">Cache: {scan.artifact.cache_hit ? "HIT (tool-version keyed)" : "COLD"}</div>
          </div>
        </div>
        <ul className="space-y-1 text-xs text-[var(--text-secondary)] border-t border-[var(--border-hairline)] pt-3">
          {scan.policy_result.reasons.map((r, i) => (
            <li key={i} className="leading-relaxed break-words">
              • {r}
            </li>
          ))}
        </ul>
      </div>

      {/* Per-File Inspection Coverage & Integrity (Hugging Face / Remote Range) */}
      {scan.hf_repository_scan && (
        <div className="surface-card p-6 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              Repository File Inspection Coverage ({scan.hf_repository_scan.repo_id})
            </h2>
            <span className="font-mono text-[11px] text-[var(--text-muted)]">
              rev {scan.hf_repository_scan.resolved_revision.slice(0, 12)} · {scan.hf_repository_scan.scanned_weight_files.length}/{scan.hf_repository_scan.expected_weight_files} weight file(s)
            </span>
          </div>
          <div className="divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-xl overflow-hidden font-mono">
            {scan.hf_repository_scan.scanned_weight_files.map((wf) => {
              const cov = wf.coverage_class || "FULL";
              const isPartial = cov !== "FULL";
              return (
                <div key={wf.path} className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 bg-[var(--bg-surface)]">
                  <span className="text-[var(--text-primary)]">{wf.path}</span>
                  <div className="flex flex-wrap items-center gap-3 text-[11px]">
                    <span className={isPartial ? "text-amber-600 dark:text-amber-400 font-semibold" : "text-emerald-600 dark:text-emerald-400 font-semibold"}>
                      {cov}
                    </span>
                    <span className="text-[var(--text-muted)]">integrity={wf.checksum_status}</span>
                    {wf.bytes_inspected !== undefined && (
                      <span className="text-[var(--text-muted)]">
                        inspected {formatBytes(wf.bytes_inspected)} / {formatBytes(wf.size_bytes)}
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Per-Tool Verdicts — Full Diagnostics */}
      <div className="surface-card p-6 space-y-4">
        <div className="flex items-center justify-between gap-4">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">Per-Tool Verdicts & Agreement</h2>
          <span className="text-xs font-mono text-[var(--text-muted)]">
            {scan.consensus.tools_agreed ? "Executed scanners agreed" : "Disagreement / conflict noted"}
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {scan.consensus.per_tool.map((v) => (
            <div key={v.tool} className="surface-subtle p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold font-mono text-[var(--text-primary)]">{v.tool}</span>
                <span className="text-[11px] font-mono tabular-nums text-[var(--text-muted)]">
                  {v.duration_ms.toFixed(2)} ms
                </span>
              </div>
              <div
                className={`text-xs font-mono font-semibold uppercase ${
                  v.outcome === "malicious"
                    ? "text-red-600 dark:text-red-400"
                    : v.outcome === "clean"
                      ? "text-emerald-600 dark:text-emerald-400"
                      : "text-amber-600 dark:text-amber-400"
                }`}
              >
                {v.outcome.replace("_", " ")} ({v.finding_count})
              </div>
              <div className="text-[11px] text-[var(--text-secondary)] leading-relaxed break-words">
                {v.diagnostic}
              </div>
            </div>
          ))}
        </div>

        {scan.consensus.conflicts.length > 0 && (
          <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/20 space-y-1.5 text-xs text-amber-800 dark:text-amber-300">
            <div className="font-semibold flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5" />
              Scanner Coverage & Conflict Notes
            </div>
            {scan.consensus.conflicts.map((c, idx) => (
              <div key={idx} className="font-mono text-[11px] leading-relaxed break-words">
                • {c}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Unified Findings Table with Saved Filter Views */}
      <div className="surface-card overflow-hidden">
        <div className="px-6 py-4 border-b border-[var(--border-hairline)] space-y-3.5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              Findings ({filteredFindings.length} / {scan.findings.length})
            </h2>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-3 top-2.5" />
                <input
                  value={query}
                  onChange={(e) => {
                    setQuery(e.target.value);
                    setActiveViewId("custom");
                  }}
                  placeholder="Search title, CWE, OWASP…"
                  className="pl-8 pr-3 py-1.5 text-xs rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                />
              </div>
              <select
                value={severityFilter}
                onChange={(e) => {
                  setSeverityFilter(e.target.value as "all" | Severity);
                  setActiveViewId("custom");
                }}
                aria-label="Filter by severity"
                className="px-2.5 py-1.5 text-xs rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as "severity" | "tool")}
                aria-label="Sort findings"
                className="px-2.5 py-1.5 text-xs rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
              >
                <option value="severity">Sort: Severity</option>
                <option value="tool">Sort: Scanner</option>
              </select>
            </div>
          </div>

          {/* Saved Filter Views Bar */}
          <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
            <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[var(--text-muted)] mr-1">
              <Bookmark className="w-3 h-3" />
              Saved Views:
            </span>
            {allViews.map((v) => (
              <span key={v.id} className="inline-flex items-center">
                <button
                  type="button"
                  onClick={() => applyView(v)}
                  className={`px-2.5 py-1 rounded-lg text-[11px] font-medium border ${
                    activeViewId === v.id
                      ? "border-[var(--accent)] bg-[var(--accent)]/10 text-[var(--accent)]"
                      : "border-[var(--border-hairline)] text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
                  }`}
                >
                  {v.name}
                </button>
                {!v.builtIn && (
                  <button
                    type="button"
                    onClick={() => handleDeleteView(v.id)}
                    className="ml-0.5 p-1 text-[var(--text-muted)] hover:text-red-500"
                    aria-label={`Delete view ${v.name}`}
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                )}
              </span>
            ))}
            {savingView ? (
              <div className="inline-flex items-center gap-1.5">
                <input
                  value={newViewName}
                  onChange={(e) => setNewViewName(e.target.value)}
                  placeholder="View name…"
                  className="px-2 py-1 text-[11px] rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
                />
                <button
                  type="button"
                  onClick={handleSaveView}
                  className="px-2.5 py-1 rounded-lg text-[11px] font-medium bg-[var(--accent)] text-white"
                >
                  Save
                </button>
                <button
                  type="button"
                  onClick={() => setSavingView(false)}
                  className="px-2 py-1 text-[11px] text-[var(--text-muted)]"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setSavingView(true)}
                className="px-2.5 py-1 rounded-lg text-[11px] font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)] inline-flex items-center gap-1"
              >
                <Plus className="w-3 h-3" />
                Save View
              </button>
            )}
          </div>
        </div>

        {filteredFindings.length === 0 ? (
          <div className="p-10 text-center text-xs text-[var(--text-muted)]">
            No findings match the active filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[var(--border-hairline)] text-[var(--text-muted)]">
                <tr>
                  <th className="px-6 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Finding</th>
                  <th className="px-4 py-3 font-medium">Scanner</th>
                  <th className="px-4 py-3 font-medium">Taxonomy</th>
                  <th className="px-6 py-3 font-medium text-right">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-hairline)]">
                {filteredFindings.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => setSelectedFinding(f)}
                    className="hover:bg-[var(--bg-subtle)]/60 cursor-pointer"
                  >
                    <td className="px-6 py-3.5 font-mono uppercase font-semibold">
                      <span
                        className={
                          f.severity === "critical"
                            ? "text-red-600 dark:text-red-400"
                            : f.severity === "high"
                              ? "text-amber-600 dark:text-amber-400"
                              : "text-[var(--text-secondary)]"
                        }
                      >
                        {f.severity}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-[var(--text-primary)] font-medium">
                      <div>{f.title}</div>
                      <div className="text-[11px] text-[var(--text-muted)] font-normal mt-0.5">{f.category}</div>
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[var(--text-secondary)]">{f.tool}</td>
                    <td className="px-4 py-3.5 font-mono text-[11px] text-[var(--text-muted)]">
                      <div>{f.owasp_llm_top10 || "—"}</div>
                      <div>{f.cwe || f.mitre_atlas || ""}</div>
                    </td>
                    <td className="px-6 py-3.5 text-right font-medium text-[var(--accent)]">Inspect</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <EvidenceDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}
