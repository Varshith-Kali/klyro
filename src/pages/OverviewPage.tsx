import React, { useState } from "react";
import {WorkspaceStart} from '../components/WorkspaceStart';
import type {ScanSummary} from '../api/client';
import {
  ArrowRight,
  RefreshCw,
  ShieldCheck,
  AlertTriangle,
  Copy,
  Check,
  ChevronDown,
  ChevronUp,
  Info,
  Crosshair,
  CheckCircle2,
  AlertCircle,
} from "lucide-react";
import { FindingsTrendSparkline } from "../components/Charts";
import {
  AnimatedNumber,
  EmptyStateIllustration,
  PostureScoreRing,
  Skeleton,
  Tooltip,
  useToast,
} from "../components/ui";
import { formatBytes, formatShortTime, type OverviewData } from "../api/client";

export function OverviewPage({
  data,
  onboarding,
  loading,
  error,
  onRefreshTools,
  onProbeTool,
  probingTool,
  refreshingTools,
  onNavigate,
  onOpenScan,
  assessmentScans=[],
}: {
  data: OverviewData | null;
  onboarding?: {
    completed_count: number;
    total_count: number;
    steps: Array<{ id: string; label: string; completed: boolean; detail?: string; action_screen: string }>;
  } | null;
  loading: boolean;
  error: string | null;
  onRefreshTools: () => void;
  onProbeTool: (tool: string) => void;
  probingTool: string | null;
  refreshingTools: boolean;
  onNavigate: (screen: string) => void;
  onOpenScan: (scanId: string) => void;
  assessmentScans?:ScanSummary[];
}) {
  const { pushToast } = useToast();
  const [copiedTool, setCopiedTool] = useState<string | null>(null);
  const [expandedTools, setExpandedTools] = useState<Record<string, boolean>>({});
  const [showBreakdown, setShowBreakdown] = useState(true);

  const handleCopyCommand = async (toolName: string, command: string) => {
    try {
      await navigator.clipboard.writeText(command);
      setCopiedTool(toolName);
      pushToast({ tone: "success", title: "Command copied", detail: command });
      setTimeout(() => setCopiedTool((prev) => (prev === toolName ? null : prev)), 2000);
    } catch {
      pushToast({ tone: "warning", title: "Clipboard unavailable", detail: "Select and copy manually." });
    }
  };

  if (loading && !data) {
    return (
      <div className="space-y-6">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-44 w-full rounded-[20px]" />
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          {[0, 1, 2].map((i) => (
            <div key={i} className="surface-card p-6 space-y-3">
              <Skeleton className="h-3 w-24" />
              <Skeleton className="h-8 w-20" />
              <Skeleton className="h-3 w-40" />
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (error && !data) {
    return (
      <div className="surface-card p-8 text-center space-y-3">
        <p className="text-sm font-medium" style={{ color: "var(--sem-danger-text)" }}>
          {error}
        </p>
        <button
          type="button"
          onClick={onRefreshTools}
          className="btn-maroon px-4 py-2 text-xs cursor-pointer"
        >
          Retry
        </button>
      </div>
    );
  }

  const posture = data?.posture_score;
  const breakdown = data?.posture_breakdown;
  const sev = data?.severity_breakdown || { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const tools = data?.tools || [];
  const availableCount = tools.filter((t) => t.status === "available").length;
  const unavailableCount = tools.length - availableCount;
  const recentRedteam = data?.active_redteam_runs || [];
  const postureMeasured = posture?.state === "measured" && typeof posture.value === "number";

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">
            Workspace overview
          </h1>
          <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
            Choose a workflow or continue reviewing a saved assessment.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => onNavigate("diagnostics")}
            className="btn-neutral px-3.5 py-2 text-xs whitespace-nowrap cursor-pointer"
          >
            System health
          </button>
          <button
            type="button"
            onClick={() => onNavigate("scan")}
            className="btn-maroon px-4 py-2 text-xs inline-flex items-center gap-2 whitespace-nowrap cursor-pointer"
          >
            Scan a Model
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      <WorkspaceStart scans={assessmentScans} onNavigate={onNavigate} onOpenScan={onOpenScan}/>
      <details className="workspace-disclosure surface-card"><summary>Workspace activity and administration<span>Scanner health, recorded metrics and setup details</span></summary><div className="p-5 space-y-6">
      {/* Single Hero Posture Card — low-saturation maroon-to-near-black gradient reserved strictly here */}
      <section className="hero-posture-card p-6 sm:p-7" aria-label="Security posture score">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="flex flex-col lg:flex-row lg:items-center gap-6 min-w-0">
            <PostureScoreRing
              score={postureMeasured ? (posture.value as number) : null}
              measured={postureMeasured}
              size={132}
            />
            <div className="space-y-2 max-w-xl">
              <div className="text-[11px] font-mono uppercase tracking-[0.14em] text-[#F0C97C]">
                Measured AI Supply-Chain Posture
              </div>
              <h2 className="text-lg sm:text-xl font-semibold tracking-tight text-[#FAF8F5]">
                {postureMeasured
                  ? `Computed across ${data?.total_scans || 0} verified artifact scan(s)`
                  : "Awaiting first persisted model scan"}
              </h2>
              <p className="text-xs sm:text-[13px] text-[#D4CBC3] leading-relaxed">
                {breakdown?.explanation ||
                  "Scan an inert fixture or model artifact to establish a measured baseline with Ed25519-signed evidence."}
              </p>
            </div>
          </div>

          <div className="flex flex-col items-start lg:items-end gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setShowBreakdown((v) => !v)}
              className="px-3.5 py-1.5 rounded-xl text-xs font-medium border border-[rgba(240,201,124,0.3)] text-[#F0C97C] hover:bg-[rgba(240,201,124,0.1)] cursor-pointer"
            >
              {showBreakdown ? "Hide score formula" : "Show score formula"}
            </button>
            <div className="text-[11px] font-mono text-[#D4CBC3] tabular-nums">
              {data?.tool_health_state==='PENDING'?'Scanner health: checking':`Coverage: ${availableCount}/${tools.length} scanners ready${data?.tool_health_state==='STALE'?' (refreshing)':''}`}
            </div>
          </div>
        </div>
      </section>

      {/* Neutral KPI Strip (85-90% neutral surfaces) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="surface-card p-5 space-y-2">
          <div className="text-xs font-medium text-[var(--text-muted)]">Models Scanned</div>
          <div className="text-3xl font-bold tracking-tight text-[var(--maroon-700)] dark:text-[#F0C97C]">
            <AnimatedNumber value={data?.total_scans ?? 0} />
          </div>
          <div className="text-xs text-[var(--text-muted)] tabular-nums">
            Critical {sev.critical} · High {sev.high} · Medium {sev.medium}
          </div>
        </div>

        <div className="surface-card p-5 space-y-2">
          <div className="text-xs font-medium text-[var(--text-muted)]">Scanner Coverage</div>
          <div className="flex items-baseline gap-1.5">
            <span className="text-3xl font-bold tracking-tight text-[var(--text-primary)]">
              {data?.tool_health_state==='PENDING'?'Checking':<AnimatedNumber value={availableCount} />}
            </span>
            {data?.tool_health_state!=='PENDING'&&<span className="text-xs font-mono text-[var(--text-muted)]">/ {tools.length} ready</span>}
          </div>
          <div className="text-xs text-[var(--text-muted)]">
            {data?.tool_health_state==='PENDING'?'Engine probes are running; availability is not established.':data?.tool_health_state==='STALE'?'Refreshing previously measured availability.':unavailableCount === 0
              ? "All upstream scanners available"
              : `${unavailableCount} external tool(s) unavailable on host`}
          </div>
        </div>

        <div className="surface-card p-5 space-y-2">
          <div className="text-xs font-medium text-[var(--text-muted)]">Red-Team &amp; Benchmarks</div>
          <div className="text-3xl font-bold tracking-tight text-[var(--text-primary)]">
            <AnimatedNumber value={(data?.total_redteam_runs ?? 0) + (data?.total_benchmarks ?? 0)} />
          </div>
          <div className="text-xs text-[var(--text-muted)] tabular-nums">
            {data?.total_redteam_runs ?? 0} red-team · {data?.total_benchmarks ?? 0} bench runs
          </div>
        </div>
      </div>

      {/* Visible Posture Score Breakdown Card */}
      {showBreakdown && breakdown && (
        <div className="surface-card p-6 space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-center gap-2">
              <Info className="w-4 h-4 text-[var(--maroon-700)] dark:text-[#D3A761] shrink-0" />
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                Posture Score Breakdown &amp; Coverage Explanation
              </h2>
            </div>
            <span className="text-xs font-mono text-[var(--text-muted)] tabular-nums">
              {breakdown.scans_analyzed} scan(s) · {breakdown.scanners_available}/{breakdown.scanners_total} tools
            </span>
          </div>
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 pt-1">
            <div className="surface-subtle p-3.5">
              <div className="text-[11px] text-[var(--text-muted)]">Base Score</div>
              <div className="mt-1 text-base font-semibold font-mono tabular-nums text-[var(--text-primary)]">
                {breakdown.base_score}
              </div>
            </div>
            <div className="surface-subtle p-3.5">
              <div className="text-[11px] text-[var(--text-muted)]">Critical Deduction</div>
              <div
                className="mt-1 text-base font-semibold font-mono tabular-nums"
                style={{ color: "var(--sem-danger-text)" }}
              >
                -{breakdown.weighted_deductions.critical}
              </div>
            </div>
            <div className="surface-subtle p-3.5">
              <div className="text-[11px] text-[var(--text-muted)]">High Deduction</div>
              <div
                className="mt-1 text-base font-semibold font-mono tabular-nums"
                style={{ color: "var(--sem-warning-text)" }}
              >
                -{breakdown.weighted_deductions.high}
              </div>
            </div>
            <div className="surface-subtle p-3.5">
              <div className="text-[11px] text-[var(--text-muted)]">Medium / Low</div>
              <div className="mt-1 text-base font-semibold font-mono tabular-nums text-[var(--text-secondary)]">
                -{breakdown.weighted_deductions.medium + breakdown.weighted_deductions.low}
              </div>
            </div>
            <div className="surface-subtle p-3.5">
              <div className="text-[11px] text-[var(--text-muted)]">Missing Scanners</div>
              <div className="mt-1 text-base font-semibold font-mono tabular-nums text-[var(--text-primary)]">
                {breakdown.missing_tools.length}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Real Onboarding Checklist */}
      {onboarding && onboarding.completed_count < onboarding.total_count && (
        <div className="surface-card p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                Platform Setup &amp; Readiness Checklist
              </h2>
              <p className="text-xs text-[var(--text-muted)] mt-0.5">
                Live progress derived from persisted scans, policies, benchmarks, and scopes.
              </p>
            </div>
            <span className="text-xs font-mono tabular-nums text-[var(--gold-text-aa)] font-semibold">
              {onboarding.completed_count} / {onboarding.total_count} complete
            </span>
          </div>
          <div className="h-1.5 w-full rounded-full bg-[var(--bg-subtle)] overflow-hidden">
            <div
              className="h-full rounded-full transition-all duration-200"
              style={{
                width: `${(onboarding.completed_count / Math.max(1, onboarding.total_count)) * 100}%`,
                background: "linear-gradient(90deg, #6D0E16 0%, #D3A761 100%)",
              }}
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-xs">
            {onboarding.steps.map((st) => (
              <button
                key={st.id}
                type="button"
                onClick={() => onNavigate(st.action_screen)}
                className="text-left p-3 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)]/50 hover:bg-[var(--bg-subtle)] flex items-start gap-2.5 transition-colors cursor-pointer"
              >
                <span
                  className="mt-0.5 w-4 h-4 rounded-full flex items-center justify-center shrink-0"
                  style={
                    st.completed
                      ? { backgroundColor: "var(--sem-success)", color: "#FFFFFF" }
                      : { border: "1px solid var(--border-strong)" }
                  }
                >
                  {st.completed && <Check className="w-2.5 h-2.5" />}
                </span>
                <div className="min-w-0">
                  <div className={st.completed ? "line-through text-[var(--text-muted)]" : "font-medium text-[var(--text-primary)]"}>
                    {st.label}
                  </div>
                  {st.detail && (
                    <div className="text-[11px] font-mono text-[var(--text-muted)] mt-0.5">{st.detail}</div>
                  )}
                </div>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Findings Trend & Severity Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="surface-card p-6 lg:col-span-2 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">Findings Trend</h2>
              <p className="text-xs text-[var(--text-muted)] mt-0.5">
                Detected issues per persisted artifact scan
              </p>
            </div>
            <span className="text-xs font-mono text-[var(--text-muted)] tabular-nums">
              {data?.trend.length || 0} point(s)
            </span>
          </div>
          <FindingsTrendSparkline points={data?.trend || []} />
        </div>

        <div className="surface-card p-6 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Severity Distribution</h2>
            <p className="text-xs text-[var(--text-muted)] mt-0.5">Cumulative across stored scans</p>
          </div>
          <dl className="space-y-3.5 text-xs">
            {(
              [
                ["Critical", sev.critical, "var(--sem-danger)"],
                ["High", sev.high, "var(--sem-warning)"],
                ["Medium", sev.medium, "var(--sem-info)"],
                ["Low", sev.low, "var(--text-muted)"],
              ] as const
            ).map(([label, count, colorVar]) => {
              const total = Math.max(1, sev.critical + sev.high + sev.medium + sev.low + sev.info);
              return (
                <div key={label} className="grid grid-cols-[1fr_auto] gap-x-3 gap-y-1.5 items-center">
                  <dt className="text-[var(--text-secondary)] font-medium">{label}</dt>
                  <dd className="font-mono tabular-nums font-semibold text-[var(--text-primary)]">{count}</dd>
                  <dd className="col-span-2 h-1.5 rounded-full bg-[var(--bg-subtle)] overflow-hidden" aria-hidden="true">
                    <div
                      className="h-full rounded-full transition-all duration-200"
                      style={{
                        width: `${Math.min(100, (count / total) * 100)}%`,
                        backgroundColor: colorVar,
                      }}
                    />
                  </dd>
                </div>
              );
            })}
          </dl>
        </div>
      </div>

      {/* Scanner Health Panel — Zero Truncation, Guided Copyable Fix & Per-Tool Re-probe */}
      <details className="group">
        <summary className="surface-card p-4 cursor-pointer list-none flex flex-wrap items-center justify-between gap-2 text-sm font-semibold text-[var(--text-primary)]">
          <span>Scanner availability and fixes</span>
          <span className="text-xs font-mono font-normal text-[var(--text-secondary)]">{data?.tool_health_state==='PENDING'?'Health check running':`${availableCount}/${tools.length} available${data?.tool_health_state==='STALE'?' (refreshing)':''}`} · open details</span>
        </summary>
        <div className="pt-3">
      <div className="surface-card p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              Scanner &amp; Supply-Chain Health
            </h2>
            <p className="text-xs text-[var(--text-muted)] mt-0.5">
              Live probe of native and upstream external binaries. Missing tools surface full diagnostics and copyable setup commands — never fabricated.
            </p>
          </div>
          <button
            type="button"
            onClick={onRefreshTools}
            disabled={refreshingTools}
            className="btn-neutral px-3.5 py-2 text-xs inline-flex items-center gap-1.5 disabled:opacity-50 whitespace-nowrap self-start sm:self-auto cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshingTools ? "animate-spin" : ""}`} />
            Re-probe All Tools
          </button>
        </div>

        {unavailableCount > 0 && (
          <div className="surface-subtle p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="text-xs font-semibold text-[var(--text-primary)]">
                Running without external Python/Node scanners installed?
              </div>
              <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                Launch the self-contained container stack with all {tools.length} pinned scanners baked in using{" "}
                <code className="font-mono text-[var(--text-primary)]">./run.sh</code> (or{" "}
                <code className="font-mono text-[var(--text-primary)]">docker compose up --build</code>).
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleCopyCommand("docker-all", "docker compose up --build")}
              className="btn-neutral px-3 py-1.5 text-xs inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copiedTool === "docker-all" ? (
                <Check className="w-3.5 h-3.5" style={{ color: "var(--sem-success-text)" }} />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
              {copiedTool === "docker-all" ? "Copied" : "Copy Docker cmd"}
            </button>
          </div>
        )}

        <div className="divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-xl overflow-hidden">
          {tools.map((tool) => {
            const avail = tool.status === "available";
            const isExpanded = expandedTools[tool.tool] ?? !avail;
            const isProbing = probingTool === tool.tool;
            return (
              <div key={tool.tool} className="p-4 bg-[var(--bg-surface)] space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="flex items-start gap-3 min-w-0">
                    {avail ? (
                      <ShieldCheck
                        className="w-4 h-4 shrink-0 mt-0.5"
                        style={{ color: "var(--sem-success-text)" }}
                      />
                    ) : (
                      <AlertTriangle
                        className="w-4 h-4 shrink-0 mt-0.5"
                        style={{ color: "var(--sem-warning-text)" }}
                      />
                    )}
                    <div className="space-y-0.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                        <span className="text-sm font-semibold font-mono text-[var(--text-primary)]">
                          {tool.tool}
                        </span>
                        <span
                          className="text-[11px] font-mono font-semibold uppercase tracking-wide"
                          style={{ color: avail ? "var(--sem-success-text)" : "var(--sem-warning-text)" }}
                        >
                          {avail ? "AVAILABLE" : "TOOL UNAVAILABLE"}
                        </span>
                        {tool.floor && (
                          <span className="text-[11px] font-mono text-[var(--text-muted)]">
                            floor &ge; {tool.floor}
                          </span>
                        )}
                        {tool.source_repo && (
                          <span className="text-[11px] font-mono text-[var(--text-muted)]">
                            {tool.source_repo}
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-[var(--text-secondary)] font-mono break-words">
                        {avail ? tool.version || "installed" : "Not installed or below floor"}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <Tooltip content="Measured subprocess probe latency">
                      <span className="text-[11px] font-mono tabular-nums text-[var(--text-muted)]">
                        {tool.probe_latency_ms.toFixed(1)} ms
                      </span>
                    </Tooltip>
                    <button
                      type="button"
                      onClick={() => onProbeTool(tool.tool)}
                      disabled={isProbing}
                      className="btn-neutral px-2.5 py-1.5 text-[11px] inline-flex items-center gap-1 disabled:opacity-50 cursor-pointer"
                    >
                      <RefreshCw className={`w-3 h-3 ${isProbing ? "animate-spin" : ""}`} />
                      Re-probe
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedTools((prev) => ({ ...prev, [tool.tool]: !isExpanded }))
                      }
                      className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] cursor-pointer"
                      aria-label={`Toggle details for ${tool.tool}`}
                    >
                      {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>

                {isExpanded && (
                  <div className="pl-7 space-y-2.5 text-xs">
                    <div className="flex flex-wrap gap-x-6 gap-y-1 text-[var(--text-muted)] font-mono">
                      <span>Executable: {tool.executable || "not found"}</span>
                      <span>Checked: {formatShortTime(tool.checked_at)}</span>
                    </div>
                    {!avail && tool.reason && (
                      <p className="text-xs text-[var(--text-secondary)] leading-relaxed break-words">
                        {tool.reason}
                      </p>
                    )}
                    {!avail && tool.fix_command && (
                      <div className="surface-subtle p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                        <code className="text-[11px] font-mono text-[var(--text-primary)] break-all">
                          {tool.fix_command}
                        </code>
                        <button
                          type="button"
                          onClick={() => void handleCopyCommand(tool.tool, tool.fix_command!)}
                          className="btn-neutral px-2.5 py-1 text-[11px] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 self-start sm:self-auto cursor-pointer"
                        >
                          {copiedTool === tool.tool ? (
                            <Check className="w-3 h-3" style={{ color: "var(--sem-success-text)" }} />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                          {copiedTool === tool.tool ? "Copied" : "Copy fix"}
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
        </div>
      </details>

      {/* Recent Scans & Active Red-Team Runs */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="surface-card lg:col-span-2 overflow-hidden">
          <div className="px-6 py-4 border-b border-[var(--border-hairline)] flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Recent Scans</h2>
            <button
              type="button"
              onClick={() => onNavigate("scan")}
              className="text-xs font-semibold text-[var(--maroon-700)] dark:text-[#F0C97C] hover:underline cursor-pointer"
            >
              New Scan
            </button>
          </div>
          {!data || data.latest_scans.length === 0 ? (
            <EmptyStateIllustration
              title="No model artifacts have been scanned yet"
              description="Upload a model file, paste a Hugging Face or open-source hub URL, or scan an inert control fixture to produce real findings, a CycloneDX 1.6 AISBOM, and an Ed25519-signed evidence bundle."
              action={
                <button
                  type="button"
                  onClick={() => onNavigate("scan")}
                  className="btn-maroon px-4 py-2 text-xs cursor-pointer"
                >
                  Open Model Scanner
                </button>
              }
            />
          ) : (
            <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Recent scans table">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border-hairline)] text-[var(--text-muted)]">
                  <tr>
                    <th className="px-6 py-3 font-medium">Artifact</th>
                    <th className="px-4 py-3 font-medium">Format</th>
                    <th className="px-4 py-3 font-medium">Verdict</th>
                    <th className="px-4 py-3 font-medium">Policy</th>
                    <th className="px-4 py-3 font-medium text-right">Findings</th>
                    <th className="px-6 py-3 font-medium text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {data.latest_scans.map((scan) => (
                    <tr
                      key={scan.id}
                      onClick={() => onOpenScan(scan.id)}
                      className="hover:bg-[var(--bg-subtle)]/60 cursor-pointer"
                    >
                      <td className="px-6 py-3.5 font-medium text-[var(--text-primary)]">
                        <div>{scan.file_name}</div>
                        <div className="text-[11px] font-mono text-[var(--text-muted)]">
                          {formatBytes(scan.size_bytes)} · {scan.sha256.slice(0, 12)}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 font-mono text-[var(--text-secondary)]">{scan.format}</td>
                      <td className="px-4 py-3.5 font-mono uppercase">
                        <span
                          className="inline-flex items-center gap-1 font-semibold"
                          style={{
                            color:
                              scan.verdict === "malicious"
                                ? "var(--sem-danger-text)"
                                : scan.verdict === "suspicious"
                                  ? "var(--sem-warning-text)"
                                  : "var(--sem-success-text)",
                          }}
                        >
                          {scan.verdict === "malicious" ? (
                            <AlertCircle className="w-3.5 h-3.5" />
                          ) : scan.verdict === "suspicious" ? (
                            <AlertTriangle className="w-3.5 h-3.5" />
                          ) : (
                            <CheckCircle2 className="w-3.5 h-3.5" />
                          )}
                          {scan.verdict}
                        </span>
                      </td>
                      <td className="px-4 py-3.5 font-mono font-semibold text-[var(--text-primary)]">
                        {scan.policy_verdict}
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono tabular-nums text-[var(--text-primary)]">
                        {scan.findings_count}
                      </td>
                      <td className="px-6 py-3.5 text-right text-[var(--text-muted)] whitespace-nowrap">
                        {formatShortTime(scan.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Active Red-Team Runs Card */}
        <div className="surface-card overflow-hidden flex flex-col">
          <div className="px-6 py-4 border-b border-[var(--border-hairline)] flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <Crosshair className="w-3.5 h-3.5 text-[var(--maroon-700)] dark:text-[#D3A761]" />
              Red-Team Runs
            </h2>
            <button
              type="button"
              onClick={() => onNavigate("redteam")}
              className="text-xs font-semibold text-[var(--maroon-700)] dark:text-[#F0C97C] hover:underline cursor-pointer"
            >
              Manage
            </button>
          </div>
          {recentRedteam.length === 0 ? (
            <EmptyStateIllustration
              title="No red-team runs yet"
              description="Sign an allowlisted scope and run endpoint preflight on the Red Team screen."
            />
          ) : (
            <div className="divide-y divide-[var(--border-hairline)]">
              {recentRedteam.map((run) => (
                <div key={run.run_id} className="p-4 space-y-1 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-medium text-[var(--text-primary)]">
                      {run.tool} · {run.target_host}
                    </span>
                    <span className="font-mono text-[11px] uppercase text-[var(--text-muted)]">
                      {run.status}
                    </span>
                  </div>
                  {run.evidence_status === "operator_reported_unverified" && (
                    <div className="text-[10px] font-semibold text-amber-700 dark:text-amber-300">OPERATOR-REPORTED · UNVERIFIED</div>
                  )}
                  {run.metrics.state === "measured" && run.metrics.value ? (
                    <div className="font-mono tabular-nums text-[var(--text-secondary)]">
                      ASR {(run.metrics.value.attack_success_rate * 100).toFixed(1)}% (95% CI{" "}
                      {(run.metrics.value.ci95_low * 100).toFixed(1)}–{(run.metrics.value.ci95_high * 100).toFixed(1)}%)
                    </div>
                  ) : (
                    <div className="text-[11px] font-mono" style={{ color: "var(--sem-warning-text)" }}>
                      {run.metrics.state.replace("_", " ").toUpperCase()}
                    </div>
                  )}
                  <div className="text-[11px] text-[var(--text-muted)]">
                    {formatShortTime(run.created_at)} · seed {run.seed}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
      </div></details>
    </div>
  );
}
