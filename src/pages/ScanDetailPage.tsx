import { WorkflowHeader } from "../components/WorkflowHeader";
import {WorkspaceLoading} from "../components/WorkspaceLoading";
import {ScanExportLink} from "../components/ScanExportLink";
import {FileInspectionReceipt} from "../components/FileInspectionReceipt";
import {scannerAgreement,scannerExecutionLabel,scannerVerdictCount} from "../../shared/scanner-execution";
import React, { useMemo, useState, useEffect } from "react";
import {displayOwaspLabel} from "../../shared/owasp.ts";
import {findingValidationTier} from "../../shared/finding-validation.ts";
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
import { Select } from "../components/Dropdowns";
import {AnimatedTabs} from "../components/ui";
import {resultLabel} from "../components/WorkspaceStart";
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

function explainVerdict(verdict: ScanDetail["consensus"]["merged_verdict"]): string {
  switch (verdict) {
    case "clean": return "No issue was detected by scanners that completed. This does not prove the model is safe.";
    case "review": return "An unusual or unsupported construct needs a human review; this is not a confirmed malicious verdict.";
    case "suspicious": return "One or more scanners found a suspicious structure. Review the findings and scanner evidence below.";
    case "malicious": return "A scanner identified a dangerous pattern. Treat this artifact as unsafe until investigated.";
    case "tool_unavailable": return "Required scanner tooling was unavailable, so the result is incomplete.";
    case "not_applicable": return "This artifact format did not apply to the available scanners.";
    case "error": return "A scanner failed while inspecting this artifact. Review the scanner diagnostics below.";
    default: return "The available scanners could not determine a reliable outcome. Review coverage and diagnostics.";
  }
}

function explainPolicy(verdict: ScanDetail["policy_result"]["verdict"]): string {
  if (verdict === "PASS") return "Meets the active policy thresholds.";
  if (verdict === "WARN") return "Policy requires a review of the reasons listed below.";
  return "Blocked by the active policy thresholds.";
}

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
  onStartScan,
  onNavigate,
}: {
  scan: ScanDetail | null;
  allScans: ScanSummary[];
  loading: boolean;
  onSelectScan: (scanId: string) => void;
  onBack: () => void;
  onStartScan?:()=>void;
  onNavigate?:(screen:'sbom'|'redteam',scanId:string)=>void;
}) {
  const [resultScope,setResultScope]=useState<'repositories'|'artifacts'|null>(null);
  const effectiveResultScope=resultScope||(allScans.some(item=>item.format==='repository')?'repositories':'artifacts');
  const [detailView,setDetailView]=useState('summary');
  useEffect(()=>{setDetailView('summary');setSelectedFinding(null);},[scan?.scan_id]);
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const [sortBy, setSortBy] = useState<"severity" | "tool">("severity");
  const [selectedFinding, setSelectedFinding] = useState<FindingRecord | null>(null);
  const [customViews, setCustomViews] = useState<SavedFilterView[]>(() => loadCustomViews());
  const [activeViewId, setActiveViewId] = useState<string>("all");
  const [newViewName, setNewViewName] = useState("");
  const [savingView, setSavingView] = useState(false);
  const [scanSearch, setScanSearch] = useState("");
  const [runFilter, setRunFilter] = useState("all");

  const onnxReferenceGroups=useMemo(()=>{
    const groups=new Map<string,{graph:string;resolved_path:string;status:string;reason?:string;count:number}>();
    for(const link of scan?.hf_repository_scan?.onnx_external_data||[]){
      const key=JSON.stringify([link.graph,link.resolved_path,link.status,link.reason]);
      const group=groups.get(key);if(group)group.count++;else groups.set(key,{...link,count:1});
    }
    return [...groups.values()];
  },[scan]);

  const visibleScans = useMemo(() => {
    const q = scanSearch.trim().toLowerCase();
    return allScans.filter(item=>effectiveResultScope==='repositories'?item.format==='repository':item.format!=='repository')
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
      .filter((s) => runFilter === "all" || (runFilter === "findings" ? s.findings_count > 0 : s.verdict !== "clean"))
      .filter((s) => !q || `${s.file_name} ${s.id} ${s.verdict} ${s.policy_verdict}`.toLowerCase().includes(q));
  }, [allScans, scanSearch, effectiveResultScope, runFilter]);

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

  const displayFindings=scan?.repository_result?.findings||scan?.findings||[];
  const repositoryResult=scan?.repository_result;
  const repository=scan?.hf_repository_scan;
  const inspectedWeights=repository?.scanned_weight_files.filter(file=>file.coverage_class!=="NOT_INSPECTED").length??0;
  const inspectedFiles=inspectedWeights+(repository?.scanned_non_weight_files?.filter(file=>file.coverage_class!=="NOT_INSPECTED").length??0);
  const filteredFindings = useMemo(() => {
    if (!scan) return [];
    const q = query.trim().toLowerCase();
    return [...displayFindings]
      .filter((f) => {
        if (severityFilter !== "all" && f.severity !== severityFilter) return false;
        if (!q) return true;
        return (
          f.title.toLowerCase().includes(q) ||
          f.tool.toLowerCase().includes(q) ||
          f.category.toLowerCase().includes(q) ||
          (f.cwe || "").toLowerCase().includes(q) ||
          (displayOwaspLabel(f.owasp_llm_top10) || "").toLowerCase().includes(q)
        );
      })
      .sort((a, b) =>
        sortBy === "severity"
          ? SEV_ORDER[b.severity] - SEV_ORDER[a.severity]
          : a.tool.localeCompare(b.tool),
      );
  }, [scan, displayFindings, query, severityFilter, sortBy]);

  if (loading) {
    return <WorkspaceLoading title="Loading assessment…" detail="Retrieving file coverage, findings and signed evidence."/>;
  }

  if (!scan) {
    return (
      <div className="space-y-6">
        <WorkflowHeader title="Scan results" description="Find a saved assessment by model, outcome, or scan ID. Each run keeps its own findings and coverage."
          action={<button type="button" onClick={onStartScan||onBack} className="btn-maroon px-4 py-2 text-sm">Start a model scan</button>} />
        {allScans.length === 0 ? (
          <div className="surface-card p-10 text-center space-y-3">
            <p className="text-sm font-medium text-[var(--text-primary)]">No scans have been saved yet.</p>
            <p className="text-xs text-[var(--text-secondary)]">Run a model scan first. Its results will appear here.</p>
          </div>
        ) : (
          <>
            <AnimatedTabs ariaLabel="Saved result types" value={effectiveResultScope} onChange={setResultScope} tabs={[{id:'repositories',label:'Model repositories',badge:allScans.filter(item=>item.format==='repository').length},{id:'artifacts',label:'Individual artifacts',badge:allScans.filter(item=>item.format!=='repository').length}]}/>
            <section className="surface-card overflow-hidden" aria-label="Saved scan runs">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-5 py-4 border-b border-[var(--border-hairline)]">
                <div><h2 className="text-sm font-semibold text-[var(--text-primary)]">Saved runs</h2><p className="mt-1 text-xs text-[var(--text-muted)]">{visibleScans.length} shown · newest first</p></div>
                <div className="flex flex-wrap items-center gap-2">
                  <Select ariaLabel="Filter scan outcomes" value={runFilter} onChange={setRunFilter} className="min-w-40" options={[
                    { value: "all", label: "All outcomes" },
                    { value: "review", label: "Review scan outcome" },
                    { value: "findings", label: "Has recorded findings" },
                  ]} />
                  <div className="relative w-full sm:w-64">
                  <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-3 top-2.5" />
                  <input value={scanSearch} onChange={(event) => setScanSearch(event.target.value)} type="search" aria-label="Search saved scans" placeholder="Search by model or scan ID…" className="w-full pl-8 pr-3 py-2 text-xs rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]" />
                  </div>
                </div>
              </div>
              {visibleScans.length === 0 ? (
                <div className="p-8 text-center text-xs text-[var(--text-muted)]">No saved scans match these filters.</div>
              ) : (
                <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Repository scan inventory table">
                  <table className="w-full min-w-[760px] text-left text-xs">
                    <thead className="bg-[var(--bg-subtle)] text-[10px] uppercase tracking-wide text-[var(--text-muted)]"><tr><th className="px-5 py-3 font-semibold">Model / artifact</th><th className="px-3 py-3 font-semibold">Scan outcome</th><th className="px-3 py-3 font-semibold">Policy decision</th><th className="px-3 py-3 text-right font-semibold">Findings</th><th className="px-3 py-3 font-semibold">Run time</th><th className="px-5 py-3 font-semibold">Scan ID</th></tr></thead>
                    <tbody className="divide-y divide-[var(--border-hairline)]">
                      {visibleScans.map((item) => (
                        <tr key={item.id} className="hover:bg-[var(--bg-subtle)]/70">
                          <td className="px-5 py-3"><button type="button" onClick={() => onSelectScan(item.id)} className="text-left font-semibold text-[var(--action-link)] hover:underline dark:text-[#F0C97C]">{item.file_name}</button><div className="mt-0.5 font-mono text-[10px] text-[var(--text-muted)]">{item.format} · {formatBytes(item.size_bytes)}</div></td>
                          <td className="px-3 py-3"><span className="workflow-badge" data-tone={item.verdict==="clean"?"clear":item.verdict==="malicious"?"finding":"review"}>{resultLabel(item.verdict)}</span></td>
                          <td className="px-3 py-3 font-mono">{item.policy_verdict}</td>
                          <td className="px-3 py-3 text-right font-mono tabular-nums">{item.findings_count}</td>
                          <td className="px-3 py-3 text-[var(--text-secondary)]">{formatShortTime(item.created_at)}</td>
                          <td className="px-5 py-3 font-mono text-[10px] text-[var(--text-muted)]">{item.id}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </>
        )}
      </div>
    );
  }

  const selectorScans:Pick<ScanSummary,'id'|'file_name'|'verdict'|'created_at'>[]=allScans.filter(item=>scan.hf_repository_scan?item.format==='repository':item.format!=='repository');
  if(!selectorScans.some(item=>item.id===scan.scan_id))selectorScans.unshift({id:scan.scan_id,file_name:scan.hf_repository_scan?.repo_id||scan.artifact.file_name,verdict:scan.consensus.merged_verdict,created_at:scan.timestamp});
  const outcomeTone = repositoryResult
    ? repositoryResult.status === "FINDINGS_REQUIRE_REVIEW" ? "finding"
      : repositoryResult.status === "NO_FINDINGS_IN_COMPLETED_SCOPE" ? "clear" : "review"
    : scan.consensus.merged_verdict === "malicious" ? "finding"
      : scan.consensus.merged_verdict === "clean" ? "clear" : "review";
  const priorityFindings = displayFindings.filter(finding => finding.severity === "critical" || finding.severity === "high");

  return (
    <div className="space-y-8">
      {/* Header & Exports */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={onBack}
            className="p-2 rounded-xl border border-[var(--border-hairline)] text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
            aria-label="Back to scan results"
          >
            <ArrowLeft className="w-4 h-4" />
          </button>
          <div>
            <div className="text-xs font-mono text-[var(--text-muted)]">
              Scan run · {formatShortTime(scan.timestamp)}
            </div>
            <h1 className="text-xl font-semibold tracking-tight text-[var(--text-primary)]">
              {scan.hf_repository_scan?.repo_id||scan.artifact.file_name}
            </h1>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {selectorScans.length > 1 && (
            <Select
              value={scan.scan_id}
              onChange={onSelectScan}
              ariaLabel="Switch scan run"
              className="min-w-[280px]"
              options={selectorScans.map((s) => ({
                value: s.id,
                label: `${s.file_name} · ${resultLabel(s.verdict)} · ${formatShortTime(s.created_at)} · ${s.id.slice(-6)}`,
              }))}
            />
          )}
          <ScanExportLink
            href={`/api/scans/${encodeURIComponent(scan.scan_id)}/bundle?format=sarif`}
            className="px-3 py-1.5 text-xs font-medium rounded-xl border border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)] inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" />
            SARIF
          </ScanExportLink>
          <ScanExportLink
            href={`/api/scans/${encodeURIComponent(scan.scan_id)}/bundle?format=json`}
            className="px-3 py-1.5 text-xs font-medium rounded-xl bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" />
            Signed Bundle
          </ScanExportLink>
        </div>
      </div>

      {/* Verdict Banner — Zero Truncation on Policy Reasons */}
      <div className="surface-card p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
          <div className="space-y-1.5">
            <div className="workflow-badge" data-tone={outcomeTone}>{repository ? `Repository assessment · ${inspectedWeights} weight files inspected` : `Model scan outcome · ${scan.artifact.format} · ${formatBytes(scan.artifact.size_bytes)}`}</div>
            <div className="text-2xl font-semibold tracking-tight text-[var(--text-primary)]">
              {repositoryResult ? ({COVERAGE_INCOMPLETE:'Coverage needs review',FINDINGS_REQUIRE_REVIEW:'Security findings require review',VERDICT_UNRESOLVED:'Some file verdicts are unresolved',NO_FINDINGS_IN_COMPLETED_SCOPE:'No security findings in completed scope'}[repositoryResult.status]||'Review required') : resultLabel(scan.consensus.merged_verdict)} <span className="text-base font-medium">{!repositoryResult&&`· Policy decision: ${scan.policy_result.verdict}`}</span>
            </div>
            <p className="max-w-3xl text-sm leading-relaxed text-[var(--text-secondary)]">{repositoryResult ? `${repositoryResult.file_count} file results combined. ${repositoryResult.unresolved_files.length} files have unresolved verdicts; ${repositoryResult.missing_files.length} stored file results missing. ${repositoryResult.scope}` : explainVerdict(scan.consensus.merged_verdict)}</p>
            <p className="text-xs text-[var(--text-secondary)]">{repositoryResult ? "The static format assessment and the broader artifact verdict are reported separately. Review file-level coverage, full payload integrity and behavioral testing as applicable." : explainPolicy(scan.policy_result.verdict)}</p>
            <p className="text-xs text-[var(--text-secondary)]">Validation: {displayFindings.filter(f=>findingValidationTier(f)==="Confirmed").length} Confirmed · {displayFindings.filter(f=>["Likely","Needs-review"].includes(findingValidationTier(f))).length} need review · {displayFindings.filter(f=>findingValidationTier(f)==="Informational").length} informational. A scanner verdict is separate from independent finding confirmation.</p>
            {scan.consensus.merged_verdict === "review" && (
              <div className="text-xs text-sky-700 dark:text-sky-300">
                REVIEW: non-allowlisted or unusual constructs detected; requires analyst review. Check each finding's validation tier and evidence.
              </div>
            )}
          </div>
          {detailView==='evidence'&&<div className="text-xs font-mono text-[var(--text-muted)] sm:text-right">
            <div>{scan.hf_repository_scan&&<span>Representative artifact ({scan.artifact.file_name}) · </span>}{scan.artifact.sha256_kind === "repository_identity" ? "Repository identity digest" : "File-content SHA-256"}: {scan.artifact.sha256.slice(0, 24)}…</div>
            <div className="mt-1">Cache: {scan.artifact.cache_hit ? "HIT (tool-version keyed)" : "COLD"}</div>
          </div>}
        </div>
        {detailView==='evidence'&&<div>
        {repositoryResult&&<p className="text-xs">Original representative file: {scan.artifact.file_name} · {scan.consensus.merged_verdict.toUpperCase()} · Policy {scan.policy_result.verdict}. The following policy reasons apply to this file.</p>}
        <ul className="space-y-1 text-xs text-[var(--text-secondary)] border-t border-[var(--border-hairline)] pt-3">
          {scan.policy_result.reasons.map((r, i) => (
            <li key={i} className="leading-relaxed break-words">
              • {r}
            </li>
          ))}
        </ul></div>}
      </div>

      <AnimatedTabs ariaLabel="Assessment sections" value={detailView} onChange={setDetailView} tabs={[{id:'summary',label:'Summary'},{id:'findings',label:'Findings',badge:displayFindings.length},{id:'files',label:'Files & coverage',badge:repositoryResult?.file_count},{id:'evidence',label:'Technical evidence'}]}/>
      {detailView==='summary'&&<>
      {priorityFindings.length > 0 && <section className="surface-card p-5 space-y-3" aria-label="Priority findings">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-semibold">High and critical findings ({priorityFindings.length})</h2>
          <button type="button" className="btn-neutral px-3 py-2 text-xs" onClick={() => setDetailView("findings")}>Review all findings</button>
        </div>
        <ul className="divide-y divide-[var(--border-hairline)]">
          {priorityFindings.slice(0, 5).map((finding, index) => <li key={index} className="flex flex-wrap items-baseline gap-2 py-2 text-sm">
            <span className="workflow-badge capitalize" data-tone="finding">{finding.severity}</span>
            <span className="break-words font-medium">{finding.title}</span>
            <span className="text-xs text-[var(--text-muted)]">{findingValidationTier(finding)}</span>
          </li>)}
        </ul>
      </section>}

      {/* Operator summary: identify the model and its result before exposing scanner diagnostics. */}
      <section className="space-y-3" aria-label="Scan summary">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-[var(--text-primary)]">Scan at a glance</h2>
            <p className="mt-1 text-xs text-[var(--text-muted)]">Artifact identity, inspection scope, findings, and scanner execution for this scan.</p>
          </div>
          <span className="text-[11px] font-mono text-[var(--text-muted)]">{formatShortTime(scan.timestamp)}</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
          <div className="surface-card p-4 min-w-0">
            <div className="text-[11px] font-medium text-[var(--text-muted)]">Model / artifact</div>
            <div className="mt-1 truncate text-sm font-semibold text-[var(--text-primary)]" title={scan.hf_repository_scan?.repo_id||scan.artifact.file_name}>{scan.hf_repository_scan?.repo_id||scan.artifact.file_name}</div>
            <div className="mt-1 text-[11px] text-[var(--text-secondary)]">{scan.hf_repository_scan ? `Declared weight file sizes: ${formatBytes(scan.hf_repository_scan.scanned_weight_files.reduce((sum,file)=>sum+(file.size_bytes||0),0))}` : `${scan.artifact.format} · ${formatBytes(scan.artifact.size_bytes)}`}</div>
            <div className="mt-1 truncate font-mono text-[10px] text-[var(--text-muted)]" title={scan.artifact.source_ref || scan.artifact.sha256}>
              {scan.artifact.source_ref || `${scan.artifact.sha256_kind === "repository_identity" ? "Identity" : "SHA-256"} ${scan.artifact.sha256.slice(0, 16)}…`}
            </div>
          </div>
          <div className="surface-card p-4 min-w-0">
            <div className="text-[11px] font-medium text-[var(--text-muted)]">Inspection scope</div>
            <div className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {scan.hf_repository_scan
                ? `${inspectedFiles} files inspected`
                : "1 uploaded or local artifact"}
            </div>
            <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
              {scan.hf_repository_scan
                ? `${scan.hf_repository_scan.skipped_files?.length ?? (scan.hf_repository_scan.skipped_weight_files.length + (scan.hf_repository_scan.skipped_non_weight_files?.length || 0))} files skipped or excluded`
                : "Single-artifact scan; repository files are not included"}
            </div>
          </div>
          <div className="surface-card p-4 min-w-0">
            <div className="text-[11px] font-medium text-[var(--text-muted)]">Findings</div>
            <div className="mt-1 text-sm font-semibold text-[var(--text-primary)]">{repositoryResult?.actionable_findings_count??displayFindings.filter(finding=>finding.severity!=='info').length} requiring security review</div>
            <p className="text-[11px] text-[var(--text-muted)]">{repositoryResult?.informational_findings_count??displayFindings.filter(finding=>finding.severity==='info').length} informational observations</p>
            {!!repositoryResult?.repository_findings_count&&<p className="text-[11px]">{repositoryResult.repository_findings_count} repository consistency findings in the shard index section below; file finding severity counts follow.</p>}
            <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
              {(["critical", "high", "medium", "low", "info"] as Severity[])
                .map((severity) => `${displayFindings.filter((finding) => finding.severity === severity).length} ${severity}`)
                .join(" · ")}
            </div>
          </div>
          <div className="surface-card p-4 min-w-0">
            <div className="text-[11px] font-medium text-[var(--text-muted)]">{repositoryResult ? "Repository engine runs" : "Scanner execution"}</div>
            <div className="mt-1 text-sm font-semibold text-[var(--text-primary)]">
              {repositoryResult ? `${repositoryResult.completed_engine_runs}/${repositoryResult.applicable_engine_runs} engine runs returned a verdict` : `${scan.consensus.per_tool.filter((tool) => !["tool_unavailable", "not_applicable", "error", "unknown"].includes(tool.outcome)).length}/${scan.consensus.per_tool.filter(tool=>tool.outcome!=="not_applicable").length} applicable engines completed`}
            </div>
            <div className="mt-1 text-[11px] text-[var(--text-secondary)]">
              {repositoryResult ? "Counts cover the repository. Scanner diagnostics describe the representative file." : scannerAgreement(scan.consensus.per_tool,scan.consensus.tools_agreed)}
            </div>
          </div>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="surface-card p-5 space-y-3"><h2 className="text-sm font-semibold">What was inspected?</h2><p className="text-sm text-[var(--text-secondary)]">{scan.hf_repository_scan?`${repositoryResult?.file_count||scan.hf_repository_scan.scanned_weight_files.length+(scan.hf_repository_scan.scanned_non_weight_files?.length||0)} files from the pinned model repository. Inspect file-level results to see full, structural, partial and excluded coverage.`:'One submitted artifact. Other files from its model repository are outside this scan.'}</p><p className="text-xs text-[var(--text-muted)]">Static inspection does not establish model behavior or backdoor safety.</p><button type="button" className="btn-neutral px-3 py-2 text-xs" onClick={()=>setDetailView('files')}>Review file coverage</button></section>
        <section className="surface-card p-5 space-y-3"><div className="flex justify-between gap-3"><h2 className="text-sm font-semibold">Recorded findings</h2><button type="button" className="text-xs text-[var(--action-link)]" onClick={()=>setDetailView('findings')}>View all findings</button></div>{displayFindings.length?[...displayFindings].sort((a,b)=>SEV_ORDER[b.severity]-SEV_ORDER[a.severity]).slice(0,3).map(finding=><button type="button" key={finding.id} onClick={()=>setSelectedFinding(finding)} className="block w-full text-left border-t border-[var(--border-hairline)] pt-2"><span className="text-[10px] uppercase text-[var(--text-muted)]">{finding.severity} · {finding.file_name||scan.artifact.file_name}</span><span className="block text-xs mt-1">{finding.title}</span></button>):<p className="text-sm text-[var(--text-secondary)]">No findings recorded. Review any unresolved verdicts and coverage limits before making a decision.</p>}</section>
      </div>
      {onNavigate&&<div className="surface-subtle rounded-xl p-4 flex flex-wrap items-center justify-between gap-3"><p className="text-xs text-[var(--text-secondary)]">Continue with this assessment</p><div className="flex flex-wrap gap-2"><button type="button" className="btn-neutral px-3 py-2 text-xs" onClick={()=>onNavigate('sbom',scan.scan_id)}>Open this model's AI SBOM</button><button type="button" className="btn-neutral px-3 py-2 text-xs" onClick={()=>onNavigate('redteam',scan.scan_id)}>Use evidence in endpoint testing</button></div></div>}
      </>}
      {detailView==='files'&&!scan.hf_repository_scan&&<section className="surface-card p-5 space-y-3"><h2 className="font-semibold">Single-artifact coverage</h2><p className="text-sm">{scan.artifact.file_name} · {scan.artifact.format} · {formatBytes(scan.artifact.size_bytes)}</p><p className="text-sm text-[var(--text-secondary)]">This scan covers one artifact. A repository inventory is unavailable here.</p><p className="text-xs">{scannerVerdictCount(scan.consensus.per_tool)} of {scan.consensus.per_tool.length} engines returned a verdict. {scannerAgreement(scan.consensus.per_tool,scan.consensus.tools_agreed)}.</p><button type="button" className="btn-neutral px-3 py-2 text-xs" onClick={()=>setDetailView('evidence')}>Review scanner evidence</button></section>}
      {/* Per-File Inspection Coverage & Integrity (Hugging Face / Remote Range) */}
      {detailView==='files'&&scan.hf_repository_scan && (
        <section className="surface-card p-6 space-y-4 text-xs" aria-label="Repository file coverage">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">Files inspected in this model repository</h2>
              <p className="mt-1 text-[11px] text-[var(--text-secondary)]">{scan.hf_repository_scan.repo_id} · revision {scan.hf_repository_scan.resolved_revision.slice(0, 12)} · weights, tokenizer assets, selected code, and configs; excluded files are listed below</p>
            </div>
            <span className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold ${(scan.hf_repository_scan.weight_content_coverage_complete ?? scan.hf_repository_scan.scanned_weight_files.every(file=>file.coverage_class==="FULL")) && scan.hf_repository_scan.weight_coverage_complete && (scan.hf_repository_scan.config_and_code_coverage_complete ?? true) && scan.hf_repository_scan.repository_listing_complete !== false && !scan.hf_repository_scan.truncated ? "bg-[var(--sem-success-bg)] text-[var(--sem-success-text)]" : "bg-[var(--sem-warning-bg)] text-[var(--sem-warning-text)]"}`}>
              {(scan.hf_repository_scan.weight_content_coverage_complete ?? scan.hf_repository_scan.scanned_weight_files.every(file=>file.coverage_class==="FULL")) && scan.hf_repository_scan.weight_coverage_complete && (scan.hf_repository_scan.config_and_code_coverage_complete ?? true) && scan.hf_repository_scan.repository_listing_complete !== false && !scan.hf_repository_scan.truncated ? "Selected scope fully inspected" : scan.hf_repository_scan.payload_analysis_summary?.requested ? "Static security and numerical payload coverage shown separately" : "Coverage is partial or structural only"}
            </span>
          </div>
          {scan.hf_repository_scan.security_scope&&<div className="surface-subtle rounded-xl p-4 space-y-2" aria-label="Static security inspection scope"><strong>Static security inspection · {scan.hf_repository_scan.security_scope.status==="INCOMPLETE"?"Coverage gaps require review":"Selected format scope reviewed"}</strong><p>{scan.hf_repository_scan.security_scope.inspected_files} / {scan.hf_repository_scan.security_scope.selected_files} selected security-relevant files inspected. Repository inventory: {scan.hf_repository_scan.security_scope.inventory_complete?"complete":"incomplete"}.</p><p className="text-xs text-[var(--text-muted)]">{scan.hf_repository_scan.security_scope.definition} This does not establish 100% vulnerability detection or behavioral safety.</p>{!!scan.hf_repository_scan.security_scope.format_scope_gaps.length&&<details><summary className="cursor-pointer">{scan.hf_repository_scan.security_scope.format_scope_gaps.length} analysis gaps</summary><div className="max-h-64 overflow-auto">{scan.hf_repository_scan.security_scope.format_scope_gaps.map((gap,index)=><p key={index} className="text-xs py-1 break-words">{gap.path}: {gap.reason}</p>)}</div></details>}</div>}
          {!!scan.hf_repository_scan.onnx_external_data?.length&&<details className="surface-subtle rounded-xl p-4" aria-label="ONNX external tensor coverage"><summary className="cursor-pointer font-medium">ONNX external tensor coverage: {scan.hf_repository_scan.onnx_external_data.filter(link=>link.status==="COMPLETE").length} / {scan.hf_repository_scan.onnx_external_data.length} references fully streamed; {scan.hf_repository_scan.onnx_external_data.filter(link=>link.status==="LAYOUT_VALIDATED").length} layout-only</summary><p className="text-xs text-[var(--text-muted)] my-2">Only safe paths in the pinned repository are followed. Layout-only checks validate declarations against pinned blob sizes without reading payload bytes. Missing or budget-limited blobs remain explicit gaps. Runtime and full shape validation are not performed.</p><div className="max-h-72 overflow-auto space-y-2">{onnxReferenceGroups.map((link,index)=><div key={index} className="text-xs border-t border-[var(--border)] py-2 break-all"><strong>{link.graph}</strong> to {link.resolved_path}: {link.status} ({link.count} tensor references){link.reason&&<p>{link.reason}</p>}</div>)}</div></details>}
          {scan.hf_repository_scan.payload_analysis_summary&&<div className="surface-subtle rounded-xl p-4 space-y-2" aria-label="Full payload analysis coverage"><strong>{scan.hf_repository_scan.payload_analysis_summary.automatic?"Automatically selected payload coverage":scan.hf_repository_scan.payload_analysis_summary.requested?"Full streamed payload inspection requested":"Additional payload transfer not requested"}</strong>{scan.hf_repository_scan.payload_analysis_summary.reason&&<p>{scan.hf_repository_scan.payload_analysis_summary.reason}</p>}<p>{scan.hf_repository_scan.payload_analysis_summary.complete_files} / {scan.hf_repository_scan.payload_analysis_summary.eligible_files} supported files completed full-byte supplemental checks{scan.hf_repository_scan.payload_analysis_summary.planned_files!==undefined&&` · ${scan.hf_repository_scan.payload_analysis_summary.planned_files} planned`} · {formatBytes(scan.hf_repository_scan.payload_analysis_summary.bytes_streamed)} payload stream received</p><p>{formatBytes(scan.hf_repository_scan.payload_analysis_summary.numerically_checked_bytes)} numerically checked · {formatBytes(scan.hf_repository_scan.payload_analysis_summary.opaque_dtype_bytes)} opaque dtype bytes. Behavioral/backdoor tests: not performed.</p><p className="text-[var(--text-muted)]">Layout/header inspection, full-byte hashing, numerical checks and model behavior are separate coverage dimensions. File verdicts and engine failures below remain authoritative.</p></div>}
          {!!scan.hf_repository_scan.tool_execution_gaps?.length&&<div role="status" className="surface-subtle rounded-xl p-3"><strong>Scanner execution gaps</strong><p className="mt-1">Files may have native inspection while an external engine failed. These are not clean engine results.</p>{scan.hf_repository_scan.tool_execution_gaps.map((gap,index)=><p key={index} className="mt-1 break-words">{gap.path} · {gap.tool} · {gap.outcome} · {gap.diagnostic}</p>)}</div>}
          {!!scan.hf_repository_scan.shard_index_audits?.length&&<div className="surface-subtle rounded-xl p-3 space-y-2" aria-label="Weight shard index consistency">{scan.hf_repository_scan.shard_index_audits.map(audit=><div key={audit.path}><strong>{audit.valid?"Index consistent":"Index needs review"}</strong> · {audit.path} · {audit.referenced_shards.length} referenced shards · {audit.missing_shards.length} missing · {audit.extra_shards.length} extra{audit.tensor_mapping&&<p className="mt-1">Tensor mapping {audit.tensor_mapping.status.toLowerCase()} · {audit.tensor_mapping.checked_tensors.toLocaleString()} / {audit.tensor_mapping.referenced_tensors.toLocaleString()} tensor names checked across {audit.tensor_mapping.checked_shards} shards</p>}{!audit.valid&&<p className="mt-1">{audit.findings.map(finding=>finding.title).join("; ")}</p>}<p className="text-[var(--text-muted)]">Publisher tree and validated header consistency. Full weight digests and tensor behavior have separate coverage.</p></div>)}</div>}
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-2">
            <div className="surface-subtle rounded-xl p-3"><div className="text-[10px] text-[var(--text-muted)]">Weight files</div><div className="mt-1 font-mono font-semibold">{scan.hf_repository_scan.scanned_weight_files.length} scanned / {scan.hf_repository_scan.expected_weight_files} selected</div></div>
            <div className="surface-subtle rounded-xl p-3"><div className="text-[10px] text-[var(--text-muted)]">Config &amp; code</div><div className="mt-1 font-mono font-semibold">{scan.hf_repository_scan.scanned_non_weight_files?.length ?? 0} scanned / {scan.hf_repository_scan.expected_non_weight_files ?? "—"} selected</div></div>
            <div className="surface-subtle rounded-xl p-3"><div className="text-[10px] text-[var(--text-muted)]">Skipped / excluded</div><div className="mt-1 font-mono font-semibold">{scan.hf_repository_scan.skipped_files?.length ?? (new Set([...scan.hf_repository_scan.skipped_weight_files.map((file) => file.path), ...(scan.hf_repository_scan.skipped_non_weight_files || []).map((file) => file.path), ...scan.hf_repository_scan.selected_non_weight_files_not_scanned]).size + scan.hf_repository_scan.rejected_file_count)}</div></div>
            <div className="surface-subtle rounded-xl p-3"><div className="text-[10px] text-[var(--text-muted)]">Repository files observed</div><div className="mt-1 font-mono font-semibold">{scan.hf_repository_scan.repository_file_count ?? "Not recorded"} · {scan.hf_repository_scan.repository_listing_complete === false ? "listing capped" : "listing complete"}</div></div>
            <div className="surface-subtle rounded-xl p-3"><div className="text-[10px] text-[var(--text-muted)]">Repository limits</div><div className="mt-1 font-mono font-semibold">{scan.hf_repository_scan.truncated ? "File selection capped" : "No file-count cap reached"}</div></div>
          </div>
          <div className="overflow-hidden rounded-xl border border-[var(--border-hairline)]">
            <div className="grid grid-cols-1 lg:grid-cols-[minmax(180px,1fr)_minmax(0,2fr)_minmax(120px,0.65fr)] gap-3 bg-[var(--bg-subtle)] px-4 py-2.5 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-muted)]"><span>File</span><span>Inspection coverage</span><span>Result</span></div>
            <div className="divide-y divide-[var(--border-hairline)] font-mono">
            {[...scan.hf_repository_scan.scanned_weight_files, ...(scan.hf_repository_scan.scanned_non_weight_files || [])].map((wf) => {
              const cov = wf.coverage_class || "Coverage not recorded";
              const isPartial = cov !== "FULL";
              return (
                <div key={wf.path} data-inspected-file={wf.path} className="grid grid-cols-1 lg:grid-cols-[minmax(180px,1fr)_minmax(0,2fr)_minmax(120px,0.65fr)] items-start sm:items-center gap-2 px-4 py-2.5 bg-[var(--bg-surface)]">
                  <span data-payload-file={wf.path} className="min-w-0 break-all text-[var(--text-primary)]">{wf.path}</span>
                  <div className="min-w-0 flex flex-wrap items-start gap-2 text-[11px]">
                    <span className={isPartial ? "text-amber-700 dark:text-amber-300 font-semibold" : "text-emerald-700 dark:text-emerald-300 font-semibold"}>
                      {cov}
                    </span>
                    {!wf.integrity_status&&<span className="text-[var(--text-muted)]">{wf.checksum_status ? `Integrity ${wf.checksum_status}` : "Publisher digest comparison not reported"}</span>}
                    {wf.integrity_status&&<span>Full digest: {wf.integrity_status}</span>}
                    {wf.payload_analysis&&<span className="max-w-sm break-words">Payload: {wf.payload_analysis.status} · {formatBytes(wf.payload_analysis.bytes_read)} streamed · {formatBytes(wf.payload_analysis.numerically_checked_bytes||0)} numerical · {formatBytes(wf.payload_analysis.opaque_dtype_bytes||0)} opaque · NaN {wf.payload_analysis.nan_values??"not measured"}, Infinity {wf.payload_analysis.infinite_values??"not measured"}{wf.payload_analysis.layout_status?` · ${wf.payload_analysis.layout_status}`:""}{wf.payload_analysis.reason?` · ${wf.payload_analysis.reason}`:""}</span>}
                    {wf.payload_analysis?.inspection_profile==="GGUF_METADATA_TENSOR_LAYOUT"&&<details className="max-w-sm text-[var(--text-secondary)]"><summary className="cursor-pointer">GGUF: {wf.payload_analysis.metadata_entries_inspected}/{wf.payload_analysis.metadata_entries_declared} metadata entries · {wf.payload_analysis.tensors_inspected}/{wf.payload_analysis.tensors_declared} tensor descriptors</summary><p className="break-words mt-1">{wf.payload_analysis.tensor_regions_validated} storage regions validated · {formatBytes(wf.payload_analysis.metadata_bytes_read||0)} metadata bytes read. {wf.payload_analysis.unsupported_tensor_types?.length?`Unsupported tensor types: ${wf.payload_analysis.unsupported_tensor_types.join(", ")}.`:""}</p></details>}
                    {wf.payload_analysis?.nodes_inspected!==undefined&&<details className="max-w-sm text-[var(--text-secondary)]"><summary className="cursor-pointer">ONNX: {wf.payload_analysis.graphs_inspected} graphs · {wf.payload_analysis.nodes_inspected} nodes · {wf.payload_analysis.tensors_inspected} tensors · {wf.payload_analysis.external_tensors_declared} external references</summary><p className="break-words mt-1">Operators: {wf.payload_analysis.operators?.join(", ")||"none"}. Domains: {wf.payload_analysis.domains?.map(domain=>domain||"ONNX default").join(", ")}. Semantic/shape checker: {wf.payload_analysis.semantic_onnx_checker||"NOT_RUN"}.</p></details>}
                    {wf.bytes_inspected !== undefined && (
                      <span className="text-[var(--text-muted)]">
                        Structural coverage: {wf.bytes_inspected.toLocaleString("en-US")} / {wf.size_bytes.toLocaleString("en-US")} B
                      </span>
                    )}
                    <FileInspectionReceipt bytesRead={wf.bytes_read} scanners={wf.scanner_results} selection={wf.payload_selection}/>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[11px] sm:justify-end">
                    <span className="text-[var(--text-secondary)]">{wf.verdict ? `${wf.verdict.replace(/_/g, " ")} · ${wf.findings_count ?? 0} finding(s)` : "Inspected"}</span>
                    {wf.scan_id && wf.scan_id !== scan.scan_id && <button type="button" onClick={() => onSelectScan(wf.scan_id!)} className="font-semibold text-[var(--action-link)] hover:underline">Open file result</button>}
                  </div>
                </div>
              );
            })}
            {(scan.hf_repository_scan.skipped_files || [...scan.hf_repository_scan.skipped_weight_files, ...(scan.hf_repository_scan.skipped_non_weight_files || [])]).map((file) => (
              <div key={`skipped:${file.path}`} data-skipped-file={file.path} className="grid grid-cols-1 lg:grid-cols-[minmax(180px,1fr)_minmax(0,2fr)_minmax(120px,0.65fr)] items-start gap-2 px-4 py-2.5 bg-[var(--sem-warning-bg)]/40">
                <span className="break-all text-[var(--text-primary)]">{file.path}</span>
                <div className="text-[11px] text-[var(--sem-warning-text)]"><strong>Not scanned</strong><p data-file-bytes>File bytes received: {file.bytes_read==null?"Not recorded":file.bytes_read.toLocaleString("en-US")+" B"}</p></div><span className="text-[11px] break-words text-[var(--sem-warning-text)] sm:text-right">{file.reason}</span>
              </div>
            ))}
            {!scan.hf_repository_scan.skipped_files && scan.hf_repository_scan.selected_non_weight_files_not_scanned
              .filter((file) => !(scan.hf_repository_scan?.skipped_non_weight_files || []).some((skipped) => skipped.path === file))
              .map((file) => (
                <div key={`not-scanned:${file}`} className="grid grid-cols-1 sm:grid-cols-[minmax(0,1fr)_auto] items-start gap-2 px-4 py-2.5 bg-[var(--sem-warning-bg)]/40">
                  <span className="break-all text-[var(--text-primary)]">{file}</span>
                  <span className="text-[11px] text-[var(--sem-warning-text)] sm:text-right">Selected by repository listing, not scanned</span>
                </div>
              ))}
            {scan.hf_repository_scan.scanned_weight_files.length + (scan.hf_repository_scan.scanned_non_weight_files?.length ?? 0) === 0 && (
              <div className="px-4 py-5 text-center text-[var(--text-muted)]">No repository files were recorded as scanned.</div>
            )}
            </div>
          </div>
          {scan.hf_repository_scan.file_inventory && (
            <details className="overflow-hidden rounded-xl border border-[var(--border-hairline)]">
              <summary className="flex cursor-pointer list-none flex-wrap items-center justify-between gap-2 bg-[var(--bg-subtle)] px-4 py-3 text-xs">
                <span className="font-semibold text-[var(--text-primary)]">Complete repository inventory</span>
                <span className="font-mono text-[var(--text-secondary)]">
                  {scan.hf_repository_scan.file_inventory.length} files · {scan.hf_repository_scan.file_inventory.filter((file) => file.disposition === "selected").length} selected · {scan.hf_repository_scan.file_inventory.filter((file) => file.disposition === "skipped").length} excluded · {scan.hf_repository_scan.file_inventory.filter((file) => file.disposition === "rejected").length} rejected
                </span>
              </summary>
              <div className="max-h-[28rem] overflow-auto">
                <div className="grid grid-cols-[minmax(0,1fr)_auto_auto] gap-3 border-b border-[var(--border-hairline)] px-4 py-2 text-[10px] font-semibold uppercase tracking-wide text-[var(--text-muted)]"><span>Repository path</span><span>Disposition</span><span>Size</span></div>
                {scan.hf_repository_scan.file_inventory.map((file) => (
                  <div key={`inventory:${file.path}`} className="grid grid-cols-[minmax(0,1fr)_auto_auto] items-start gap-3 border-b border-[var(--border-hairline)] px-4 py-2 text-[11px] last:border-b-0">
                    <div className="min-w-0">
                      <div className="break-all font-mono text-[var(--text-primary)]">{file.path}</div>
                      <div className="mt-0.5 break-words text-[var(--text-muted)]">{file.reason}</div>
                    </div>
                    <span className={`rounded-md px-2 py-1 font-semibold ${file.disposition === "selected" ? "bg-[var(--sem-success-bg)] text-[var(--sem-success-text)]" : file.disposition === "rejected" ? "bg-[var(--sem-danger-bg)] text-[var(--sem-danger-text)]" : "bg-[var(--bg-subtle)] text-[var(--text-secondary)]"}`}>{file.disposition}</span>
                    <span className="whitespace-nowrap font-mono text-[var(--text-secondary)]">{file.size_bytes == null ? "Unknown" : formatBytes(file.size_bytes)}</span>
                  </div>
                ))}
              </div>
            </details>
          )}
          {scan.hf_repository_scan.metadata_warnings.length > 0 && (
            <div className="rounded-xl border border-[var(--sem-warning)]/30 bg-[var(--sem-warning-bg)] p-3 text-[11px] text-[var(--sem-warning-text)]">
              <strong>Repository metadata warnings:</strong> {scan.hf_repository_scan.metadata_warnings.join(" · ")}
            </div>
          )}
          <p className="text-[10px] text-[var(--text-muted)]">Coverage applies to the selected repository scope. Files rejected by selection rules and inaccessible repository files may not have individual scan results; see counts and warnings above.</p>
        </section>
      )}

          {detailView==='files'&&scan.remote_range_scan && (
            <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-4 text-[11px] text-[var(--text-secondary)]">
              <div className="font-semibold text-[var(--text-primary)]">Remote range inspection</div>
              {scan.remote_range_scan.metadata?.full_payload_analysis&&<p className="mt-1">Payload: {scan.remote_range_scan.metadata.full_payload_analysis.status} · {formatBytes(scan.remote_range_scan.metadata.full_payload_analysis.bytes_read)} streamed · {formatBytes(scan.remote_range_scan.metadata.full_payload_analysis.numerically_checked_bytes||0)} numerical checks · {formatBytes(scan.remote_range_scan.metadata.full_payload_analysis.opaque_dtype_bytes||0)} opaque dtype bytes. {scan.remote_range_scan.metadata.full_payload_analysis.reason||"Behavioral backdoors not tested."}</p>}
              <p className="mt-1">{scan.remote_range_scan.coverage_class}: structurally inspected {scan.remote_range_scan.bytes_inspected.toLocaleString("en-US")} of {scan.remote_range_scan.total_bytes.toLocaleString("en-US")} B. {scan.remote_range_scan.bytes_skipped.toLocaleString("en-US")} B remain outside structural inspection. {scan.remote_range_scan.sha256_kind === "file_content" ? "The displayed digest hashes the complete file; it does not establish tensor behavior safety." : "The displayed digest identifies the pinned repository file and is not a full-file content hash."}</p>
              <p className="mt-1">Per-artifact limits (external tensor checks are reported separately above): {scan.remote_range_scan.undetectable_classes.join(", ") || "none reported"}</p>
            </div>
          )}

      {/* Per-Tool Verdicts — Full Diagnostics */}
      {detailView==='evidence'&&<>
      <details className="surface-card group">
        <summary className="cursor-pointer list-none p-5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Scanner details{repositoryResult?` · ${scan.artifact.file_name}`:''}</h2>
            <p className="mt-1 text-[11px] text-[var(--text-muted)]">Per-tool verdicts, diagnostic messages, and scanner agreement</p>
          </div>
          <span className="text-xs font-mono text-[var(--text-secondary)]">
            {scannerVerdictCount(scan.consensus.per_tool)} of {scan.consensus.per_tool.length} engines returned a verdict · {scannerAgreement(scan.consensus.per_tool,scan.consensus.tools_agreed)}
          </span>
        </summary>
        <div className="px-5 pb-5 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {scan.consensus.per_tool.map((v) => (
            <div key={v.tool} className="surface-subtle p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold font-mono text-[var(--text-primary)]">{v.tool}</span>
                <span className="text-[11px] font-mono tabular-nums text-[var(--text-muted)]">
                  {scannerExecutionLabel(v)}{v.execution!=="not_run"&&v.duration_ms>0?` · ${v.duration_ms.toFixed(2)} ms`:""}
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
      </details>

      </>}
      {detailView==='findings'&&<>
      {/* Unified Findings Table with Saved Filter Views */}
      <div className="surface-card overflow-hidden">
        <div className="px-6 py-4 border-b border-[var(--border-hairline)] space-y-3.5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              Findings ({filteredFindings.length} / {displayFindings.length})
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
              <Select
                value={severityFilter}
                onChange={(v) => {
                  setSeverityFilter(v as "all" | Severity);
                  setActiveViewId("custom");
                }}
                ariaLabel="Filter by severity"
                className="w-36"
                options={[
                  { value: "all", label: "All Severities" },
                  { value: "critical", label: "Critical" },
                  { value: "high", label: "High" },
                  { value: "medium", label: "Medium" },
                  { value: "low", label: "Low" },
                  { value: "info", label: "Info" },
                ]}
              />
              <Select
                value={sortBy}
                onChange={(v) => setSortBy(v as "severity" | "tool")}
                ariaLabel="Sort findings"
                className="w-36"
                options={[
                  { value: "severity", label: "Sort: Severity" },
                  { value: "tool", label: "Sort: Scanner" },
                ]}
              />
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
                      ? "border-[var(--accent)] bg-[var(--accent)]/10 text-[var(--action-link)]"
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
          <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Scan findings table">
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
                      {repositoryResult&&f.file_name&&<div className="mt-1 text-[10px] font-mono text-[var(--text-muted)]">{f.file_name}</div>}
                      <div className="text-[11px] text-[var(--text-secondary)]">{findingValidationTier(f)} · {f.blocking_qualified?"Blocking qualification recorded":"Review required; blocking not qualified"}</div>
                      <div className="text-[11px] text-[var(--text-muted)] font-normal mt-0.5">{f.category}</div>
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[var(--text-secondary)]">{f.tool}</td>
                    <td className="px-4 py-3.5 font-mono text-[11px] text-[var(--text-muted)]">
                      <div title={`Original recorded label: ${f.owasp_llm_top10 || "Not mapped"}`}>{displayOwaspLabel(f.owasp_llm_top10) || "—"}</div>
                      <div>{f.cwe || f.mitre_atlas || ""}</div>
                    </td>
                    <td className="px-6 py-3.5 text-right font-medium text-[var(--action-link)]">Inspect</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      </>}
      <EvidenceDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}
