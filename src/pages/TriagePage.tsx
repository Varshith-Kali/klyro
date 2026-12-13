import React, { useCallback, useEffect, useMemo, useState } from "react";
import { GitCompare, MessageSquare, ShieldOff, Search, Filter, CheckCircle2, AlertTriangle } from "lucide-react";
import {
  api,
  ApiError,
  formatShortTime,
  type ScanRegressionRecord,
  type ScanSummary,
  type TriageItemRecord,
  type TriageStatus,
} from "../api/client";

const STATUS_OPTIONS: TriageStatus[] = ["new", "confirmed", "accepted-risk", "fixed", "false-positive"];

export function TriagePage({
  scans,
  onRequireAuth,
}: {
  scans: ScanSummary[];
  onRequireAuth: () => void;
}) {
  const [items, setItems] = useState<TriageItemRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Suppression drawer state
  const [suppressTarget, setSuppressTarget] = useState<string | null>(null);
  const [suppressReason, setSuppressReason] = useState("");
  const [suppressDays, setSuppressDays] = useState(30);

  // Comment state
  const [commentTarget, setCommentTarget] = useState<string | null>(null);
  const [comments, setComments] = useState<Array<{ comment_id: string; author: string; body: string; created_at: string }>>([]);
  const [commentBody, setCommentBody] = useState("");

  // Regression diff state
  const [baseScanId, setBaseScanId] = useState(scans[1]?.id || scans[0]?.id || "");
  const [targetScanId, setTargetScanId] = useState(scans[0]?.id || "");
  const [regression, setRegression] = useState<ScanRegressionRecord | null>(null);
  const [comparing, setComparing] = useState(false);

  const loadTriage = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.triageList(statusFilter === "all" ? undefined : statusFilter);
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load triage items");
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    void loadTriage();
  }, [loadTriage]);

  useEffect(() => {
    if (!targetScanId && scans.length > 0) setTargetScanId(scans[0].id);
    if (!baseScanId && scans.length > 1) setBaseScanId(scans[1].id);
    else if (!baseScanId && scans.length > 0) setBaseScanId(scans[0].id);
  }, [scans, baseScanId, targetScanId]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (i) =>
        i.title.toLowerCase().includes(q) ||
        i.category.toLowerCase().includes(q) ||
        i.fingerprint.toLowerCase().includes(q) ||
        (i.assignee || "").toLowerCase().includes(q),
    );
  }, [items, query]);

  async function handleStatusChange(fingerprint: string, status: TriageStatus) {
    setError(null);
    setNotice(null);
    try {
      await api.triageUpdate(fingerprint, { status });
      setNotice(`Updated ${fingerprint.slice(0, 10)} → ${status}`);
      await loadTriage();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Failed to update status");
    }
  }

  async function handleSuppressSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!suppressTarget) return;
    setError(null);
    setNotice(null);
    const expires_at = new Date(Date.now() + Math.max(1, suppressDays) * 86_400_000).toISOString();
    try {
      await api.triageSuppress({ fingerprint: suppressTarget, reason: suppressReason, expires_at });
      setNotice(`Time-bound suppression created until ${formatShortTime(expires_at)}`);
      setSuppressTarget(null);
      setSuppressReason("");
      await loadTriage();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Suppression rejected");
    }
  }

  async function handleOpenComments(fp: string) {
    setCommentTarget(fp);
    try {
      const res = await api.triageComments(fp);
      setComments(res.comments);
    } catch {
      setComments([]);
    }
  }

  async function handlePostComment(e: React.FormEvent) {
    e.preventDefault();
    if (!commentTarget || !commentBody.trim()) return;
    try {
      await api.triageAddComment(commentTarget, commentBody);
      setCommentBody("");
      const res = await api.triageComments(commentTarget);
      setComments(res.comments);
      await loadTriage();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Failed to post comment");
    }
  }

  async function handleCompareScans() {
    if (!baseScanId || !targetScanId) return;
    setComparing(true);
    setError(null);
    try {
      const res = await api.compareScans(baseScanId, targetScanId);
      setRegression(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan comparison failed");
    } finally {
      setComparing(false);
    }
  }

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-[var(--text-primary)]">
          Finding Triage &amp; Scan Regressions
        </h1>
        <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
          Deduplicated findings across scans with lifecycle tracking, mandatory-reason expiring suppressions, analyst comments, and scan-to-scan regression diffs.
        </p>
      </div>

      {error && (
        <div className="text-xs text-red-600 dark:text-red-400 bg-red-500/10 border border-red-500/20 rounded-xl px-4 py-3">
          {error}
        </div>
      )}
      {notice && (
        <div className="text-xs text-emerald-700 dark:text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 rounded-xl px-4 py-3">
          {notice}
        </div>
      )}

      {/* Filter & Search Bar */}
      <div className="surface-card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-2 flex-1 min-w-0">
          <Search className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter findings by title, fingerprint, category, or assignee…"
            aria-label="Search findings"
            className="w-full bg-transparent text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none"
          />
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Filter className="w-3.5 h-3.5 text-[var(--text-muted)]" />
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter by triage status"
            className="px-2.5 py-1.5 text-xs rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
          >
            <option value="all">All statuses</option>
            {STATUS_OPTIONS.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Triage Queue Table */}
      <div className="surface-card overflow-hidden">
        <div className="px-6 py-4 border-b border-[var(--border-hairline)] flex items-center justify-between">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Deduplicated Findings Queue ({filtered.length})
          </h2>
        </div>

        {loading ? (
          <div className="p-8 text-xs text-[var(--text-muted)]">Loading triage queue…</div>
        ) : filtered.length === 0 ? (
          <div className="p-10 text-center space-y-2 text-xs text-[var(--text-muted)]">
            <CheckCircle2 className="w-5 h-5 mx-auto text-emerald-500" />
            <div className="text-sm text-[var(--text-secondary)]">No findings match the current filter.</div>
            <div>Scan a model artifact containing static findings to populate the triage lifecycle queue.</div>
          </div>
        ) : (
          <div className="divide-y divide-[var(--border-hairline)]">
            {filtered.map((item) => (
              <div key={item.fingerprint} className="p-5 space-y-3 text-xs">
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`font-mono uppercase font-semibold ${
                          item.severity === "critical"
                            ? "text-red-600 dark:text-red-400"
                            : item.severity === "high"
                              ? "text-amber-600 dark:text-amber-400"
                              : "text-[var(--text-secondary)]"
                        }`}
                      >
                        {item.severity}
                      </span>
                      <span className="font-semibold text-[var(--text-primary)] break-words">{item.title}</span>
                    </div>
                    <div className="font-mono text-[11px] text-[var(--text-muted)] flex flex-wrap gap-x-4 gap-y-0.5">
                      <span>fp:{item.fingerprint.slice(0, 12)}</span>
                      <span>category:{item.category}</span>
                      <span>scan:{item.scan_id}</span>
                      <span>updated:{formatShortTime(item.updated_at)}</span>
                    </div>
                    {item.active_suppression && (
                      <div className="text-[11px] font-mono text-amber-700 dark:text-amber-400">
                        SUPPRESSED until {formatShortTime(item.active_suppression.expires_at)} — {item.active_suppression.reason}
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <select
                      value={item.status}
                      onChange={(e) => void handleStatusChange(item.fingerprint, e.target.value as TriageStatus)}
                      aria-label={`Status for ${item.title}`}
                      className="px-2.5 py-1.5 text-xs font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                    >
                      {STATUS_OPTIONS.map((st) => (
                        <option key={st} value={st}>
                          {st}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() => setSuppressTarget(item.fingerprint)}
                      className="px-2.5 py-1.5 rounded-lg border border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)] inline-flex items-center gap-1"
                    >
                      <ShieldOff className="w-3.5 h-3.5" />
                      Suppress
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleOpenComments(item.fingerprint)}
                      className="px-2.5 py-1.5 rounded-lg border border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)] inline-flex items-center gap-1 tabular-nums"
                    >
                      <MessageSquare className="w-3.5 h-3.5" />
                      {item.comments_count}
                    </button>
                  </div>
                </div>

                {/* Inline suppression form */}
                {suppressTarget === item.fingerprint && (
                  <form
                    onSubmit={handleSuppressSubmit}
                    className="surface-subtle p-4 space-y-3 border border-[var(--border-hairline)]"
                  >
                    <div className="font-semibold text-[var(--text-primary)]">
                      Create Time-Bound Suppression (Mandatory Justification &amp; Expiry)
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
                      <input
                        type="text"
                        required
                        minLength={8}
                        value={suppressReason}
                        onChange={(e) => setSuppressReason(e.target.value)}
                        placeholder="Justification reason (min 8 chars)…"
                        className="sm:col-span-3 px-3 py-1.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                      />
                      <input
                        type="number"
                        min={1}
                        max={365}
                        value={suppressDays}
                        onChange={(e) => setSuppressDays(Number(e.target.value))}
                        aria-label="Expiry days"
                        className="px-3 py-1.5 font-mono rounded-lg bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                      />
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="submit"
                        className="px-3 py-1.5 rounded-lg bg-[var(--accent)] text-white font-medium"
                      >
                        Save Suppression ({suppressDays}d)
                      </button>
                      <button
                        type="button"
                        onClick={() => setSuppressTarget(null)}
                        className="px-3 py-1.5 rounded-lg border border-[var(--border-hairline)]"
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                )}

                {/* Inline comments thread */}
                {commentTarget === item.fingerprint && (
                  <div className="surface-subtle p-4 space-y-3 border border-[var(--border-hairline)]">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-[var(--text-primary)]">Analyst Audit Notes</span>
                      <button
                        type="button"
                        onClick={() => setCommentTarget(null)}
                        className="text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                      >
                        Close
                      </button>
                    </div>
                    {comments.length === 0 ? (
                      <div className="text-[var(--text-muted)]">No notes yet.</div>
                    ) : (
                      <div className="space-y-2">
                        {comments.map((c) => (
                          <div key={c.comment_id} className="border-b border-[var(--border-hairline)] pb-2">
                            <div className="font-mono text-[11px] text-[var(--text-muted)]">
                              {c.author} · {formatShortTime(c.created_at)}
                            </div>
                            <div className="text-[var(--text-primary)] mt-0.5">{c.body}</div>
                          </div>
                        ))}
                      </div>
                    )}
                    <form onSubmit={handlePostComment} className="flex gap-2">
                      <input
                        type="text"
                        value={commentBody}
                        onChange={(e) => setCommentBody(e.target.value)}
                        placeholder="Add remediation note or verification evidence…"
                        className="flex-1 px-3 py-1.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                      />
                      <button type="submit" className="px-3 py-1.5 rounded-lg bg-[var(--accent)] text-white font-medium">
                        Add Note
                      </button>
                    </form>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Scan-to-Scan Regression Diff */}
      <div className="surface-card p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <GitCompare className="w-4 h-4 text-[var(--accent)]" />
              Scan-to-Scan Regression Detector
            </h2>
            <p className="text-xs text-[var(--text-muted)] mt-0.5">
              Compare any baseline scan against a newer release to detect newly introduced, persisting, or resolved vulnerabilities.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          <select
            value={baseScanId}
            onChange={(e) => setBaseScanId(e.target.value)}
            aria-label="Baseline scan"
            className="px-3 py-2 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
          >
            {scans.length === 0 ? (
              <option value="">No scans available</option>
            ) : (
              scans.map((s) => (
                <option key={s.id} value={s.id}>
                  Base: {s.file_name} ({s.id})
                </option>
              ))
            )}
          </select>
          <span className="text-[var(--text-muted)]">&rarr;</span>
          <select
            value={targetScanId}
            onChange={(e) => setTargetScanId(e.target.value)}
            aria-label="Target scan"
            className="px-3 py-2 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
          >
            {scans.length === 0 ? (
              <option value="">No scans available</option>
            ) : (
              scans.map((s) => (
                <option key={s.id} value={s.id}>
                  Target: {s.file_name} ({s.id})
                </option>
              ))
            )}
          </select>
          <button
            type="button"
            disabled={!baseScanId || !targetScanId || comparing}
            onClick={() => void handleCompareScans()}
            className="px-4 py-2 rounded-xl bg-[var(--accent)] text-white font-medium disabled:opacity-50"
          >
            {comparing ? "Comparing…" : "Compare Scans"}
          </button>
        </div>

        {regression && (
          <div className="surface-subtle p-4 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold flex items-center gap-1.5">
                {regression.regressed ? (
                  <span className="text-red-600 dark:text-red-400 inline-flex items-center gap-1">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    REGRESSION DETECTED ({regression.summary.new_count} new finding(s))
                  </span>
                ) : (
                  <span className="text-emerald-600 dark:text-emerald-400 inline-flex items-center gap-1">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    NO NEW REGRESSIONS
                  </span>
                )}
              </div>
              <div className="font-mono tabular-nums text-[var(--text-muted)]">
                New {regression.summary.new_count} · Persisting {regression.summary.persisting_count} · Resolved {regression.summary.resolved_count}
              </div>
            </div>
            {regression.new_findings.length > 0 && (
              <div className="space-y-1">
                <div className="font-semibold text-red-600 dark:text-red-400">New Findings:</div>
                {regression.new_findings.map((f) => (
                  <div key={f.fingerprint} className="font-mono text-[11px] text-[var(--text-primary)]">
                    + [{f.severity.toUpperCase()}] {f.title}
                  </div>
                ))}
              </div>
            )}
            {regression.resolved_findings.length > 0 && (
              <div className="space-y-1">
                <div className="font-semibold text-emerald-600 dark:text-emerald-400">Resolved Findings:</div>
                {regression.resolved_findings.map((f) => (
                  <div key={f.fingerprint} className="font-mono text-[11px] text-[var(--text-secondary)]">
                    - [{f.severity.toUpperCase()}] {f.title}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
