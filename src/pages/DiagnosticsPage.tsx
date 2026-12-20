import React, { useCallback, useEffect, useState } from "react";
import { Select } from "../components/Dropdowns";
import {
  Activity,
  Key,
  RefreshCw,
  Database,
  Play,
  Trash2,
  Copy,
  Check,
  ExternalLink,
  CheckCircle2,
  AlertTriangle,
  AlertCircle,
  Stethoscope,
} from "lucide-react";
import {
  api,
  ApiError,
  formatBytes,
  formatShortTime,
  type ApiKeySummaryRecord,
  type DiagnosticsSnapshot,
  type DoctorReport,
  type JobSummaryRecord,
} from "../api/client";
import { AnimatedTabs, AnimatedNumber, SegmentedControl, ToggleSwitch, useToast } from "../components/ui";

export function DiagnosticsPage({ onRequireAuth }: { onRequireAuth: () => void }) {
  const { pushToast } = useToast();
  const [diagnosticView,setDiagnosticView]=useState('health');
  const [diag, setDiag] = useState<DiagnosticsSnapshot | null>(null);
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [doctorFilter, setDoctorFilter] = useState<"ALL" | "FAIL" | "WARN" | "PASS">("ALL");
  const [doctorNetworkProbe, setDoctorNetworkProbe] = useState(false);
  const [runningDoctor, setRunningDoctor] = useState(false);
  const [copiedFixId, setCopiedFixId] = useState<string | null>(null);

  const [jobs, setJobs] = useState<JobSummaryRecord[]>([]);
  const [dlqCount, setDlqCount] = useState(0);
  const [apiKeys, setApiKeys] = useState<ApiKeySummaryRecord[]>([]);
  const [newKeyName, setNewKeyName] = useState("");
  const [newKeyRole, setNewKeyRole] = useState<"viewer" | "analyst" | "admin">("analyst");
  const [createdKeyPlaintext, setCreatedKeyPlaintext] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);

  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadDoctor = useCallback(
    async (withNetwork: boolean) => {
      setRunningDoctor(true);
      try {
        const doc = await api.doctor(!withNetwork);
        setDoctor(doc);
      } catch (err) {
        pushToast({
          tone: "danger",
          title: "Preflight doctor failed",
          detail: err instanceof Error ? err.message : "Could not reach /api/doctor",
        });
      } finally {
        setRunningDoctor(false);
      }
    },
    [pushToast],
  );

  const loadAll = useCallback(async () => {
    try {
      const [d, j, doc] = await Promise.all([
        api.diagnostics(),
        api.jobsList(),
        api.doctor(!doctorNetworkProbe),
      ]);
      setDiag(d);
      setJobs(j.jobs);
      setDlqCount(j.dlq.length);
      setDoctor(doc);
      try {
        const k = await api.apiKeysList();
        setApiKeys(k.keys);
      } catch {
        setApiKeys([]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load diagnostics");
    }
  }, [doctorNetworkProbe]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleCopyFix(id: string, cmd: string) {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedFixId(id);
      pushToast({ tone: "success", title: "Fix command copied", detail: cmd });
      setTimeout(() => setCopiedFixId((p) => (p === id ? null : p)), 2000);
    } catch {
      pushToast({ tone: "warning", title: "Copy failed", detail: "Select and copy the command manually." });
    }
  }

  async function handleRotateSigningKey() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.rotateSigningKey();
      const msg = `Rotated active Ed25519 key to ${res.active_key.key_id}. Previous keys remain verifiable.`;
      setNotice(msg);
      pushToast({ tone: "success", title: "Signing key rotated", detail: res.active_key.key_id });
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Key rotation failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateApiKey(e: React.FormEvent) {
    e.preventDefault();
    if (!newKeyName.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const scopes =
        newKeyRole === "admin"
          ? ["*"]
          : newKeyRole === "analyst"
            ? ["read:scans", "write:scans", "read:triage", "write:triage", "run:redteam"]
            : ["read:scans"];
      const res = await api.apiKeyCreate({ name: newKeyName, role: newKeyRole, scopes, expires_in_days: 90 });
      setCreatedKeyPlaintext(res.api_key_plaintext);
      setNewKeyName("");
      setNotice(
        `Created scoped API key ${res.summary.key_id}. Copy the plaintext secret now — it will not be shown again.`,
      );
      pushToast({ tone: "success", title: "API key created", detail: res.summary.key_id });
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Failed to create API key");
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeKey(id: string) {
    setBusy(true);
    setError(null);
    try {
      await api.apiKeyRevoke(id);
      setNotice(`Revoked API key ${id}`);
      pushToast({ tone: "info", title: "API key revoked", detail: id });
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Revocation failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleEnqueueSampleJob() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.enqueueJob({
        kind: "scan_fixture",
        payload: { fixture_name: "benign_linear.safetensors" },
        execute_now: true,
      });
      setNotice(`Durable job ${res.job.job_id} completed with state '${res.job.state}'.`);
      pushToast({ tone: "success", title: "Durable scan job completed", detail: res.job.job_id });
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Failed to enqueue job");
    } finally {
      setBusy(false);
    }
  }

  async function handleBackupDb() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const snap = await api.backupDatabase();
      setNotice(`SQLite WAL snapshot written (${formatBytes(snap.size_bytes)}) at ${snap.created_at}.`);
      pushToast({ tone: "success", title: "SQLite snapshot written", detail: formatBytes(snap.size_bytes) });
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Backup failed");
    } finally {
      setBusy(false);
    }
  }

  const obs = diag?.observability;
  const visibleDoctorChecks = (doctor?.checks || []).filter((c) =>
    doctorFilter === "ALL" ? true : c.status === doctorFilter,
  );

  return (
    <div className="space-y-8 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <p className="workspace-kicker">Administration</p>
        <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">
            System health &amp; access
          </h1>
          <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
            Check scanner and host availability, inspect background jobs and telemetry, and manage scoped API access.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <a
            href="/metrics"
            target="_blank"
            rel="noreferrer"
            className="btn-neutral px-3 py-2 text-xs inline-flex items-center gap-1.5"
          >
            Prometheus /metrics
            <ExternalLink className="w-3 h-3" />
          </a>
          <button
            type="button"
            onClick={() => void loadAll()}
            className="btn-neutral px-3.5 py-2 text-xs inline-flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div
          className="text-xs rounded-xl px-4 py-3 border flex items-center gap-2"
          style={{
            color: "var(--sem-danger-text)",
            backgroundColor: "var(--sem-danger-bg)",
            borderColor: "var(--sem-danger)",
          }}
        >
          <AlertCircle className="w-4 h-4 shrink-0" />
          {error}
        </div>
      )}
      {notice && (
        <div
          className="text-xs rounded-xl px-4 py-3 border flex items-center gap-2"
          style={{
            color: "var(--sem-success-text)",
            backgroundColor: "var(--sem-success-bg)",
            borderColor: "var(--sem-success)",
          }}
        >
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          {notice}
        </div>
      )}

      <AnimatedTabs ariaLabel="System administration sections" value={diagnosticView} onChange={setDiagnosticView} tabs={[{id:'health',label:'Health checks'},{id:'jobs',label:'Jobs & queues'},{id:'access',label:'Access & signing'},{id:'metrics',label:'Telemetry'}]}/>
      {diagnosticView==='health'&&<>
      {/* Live Host & Environment Preflight Doctor (GET /api/doctor) */}
      <section className="surface-card p-6 space-y-5" aria-label="Host preflight doctor">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <Stethoscope className="w-4 h-4 text-[var(--maroon-700)] dark:text-[#D3A761]" />
              Live Preflight Doctor (<code className="font-mono text-xs">klyro doctor</code>)
            </h2>
            <p className="text-xs text-[var(--text-muted)]">
              Checks OS/arch, RAM, disk, Docker/Podman, toolchains, port conflicts, volume permissions, CRLF, proxy/CA, and clock skew.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <ToggleSwitch
              label="Probe outbound registries"
              checked={doctorNetworkProbe}
              onChange={(next) => {
                setDoctorNetworkProbe(next);
                void loadDoctor(next);
              }}
            />
            <button
              type="button"
              disabled={runningDoctor}
              onClick={() => void loadDoctor(doctorNetworkProbe)}
              className="btn-maroon px-3.5 py-2 text-xs inline-flex items-center gap-1.5 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${runningDoctor ? "animate-spin" : ""}`} />
              {runningDoctor ? "Probing…" : "Re-run Doctor"}
            </button>
          </div>
        </div>

        {doctor && (
          <>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="surface-subtle p-3.5">
                <div className="text-[11px] text-[var(--text-muted)]">Host Platform</div>
                <div className="mt-1 font-mono font-semibold text-[var(--text-primary)]">
                  {doctor.host.os}/{doctor.host.arch}
                  {doctor.host.wsl2 ? " (WSL2)" : ""}
                </div>
              </div>
              <div className="surface-subtle p-3.5">
                <div className="text-[11px] text-[var(--text-muted)]">Memory / Disk Free</div>
                <div className="mt-1 font-mono font-semibold tabular-nums text-[var(--text-primary)]">
                  {(doctor.host.free_ram_mb / 1024).toFixed(1)} GiB RAM
                  {doctor.host.free_disk_mb !== null
                    ? ` · ${(doctor.host.free_disk_mb / 1024).toFixed(1)} GiB disk`
                    : ""}
                </div>
              </div>
              <div className="surface-subtle p-3.5">
                <div className="text-[11px] text-[var(--text-muted)]">Suggested Free Port</div>
                <div className="mt-1 font-mono font-semibold tabular-nums text-[var(--maroon-700)] dark:text-[#F0C97C]">
                  :{doctor.suggested_port}
                </div>
              </div>
              <div className="surface-subtle p-3.5">
                <div className="text-[11px] text-[var(--text-muted)]">Check Totals</div>
                <div className="mt-1 font-mono font-semibold tabular-nums text-[var(--text-primary)]">
                  <span style={{ color: "var(--sem-success-text)" }}>{doctor.pass_count} PASS</span>
                  {" · "}
                  <span style={{ color: "var(--sem-warning-text)" }}>{doctor.warn_count} WARN</span>
                  {" · "}
                  <span style={{ color: "var(--sem-danger-text)" }}>{doctor.fail_count} FAIL</span>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <SegmentedControl
                ariaLabel="Filter preflight doctor checks"
                value={doctorFilter}
                onChange={setDoctorFilter}
                options={[
                  { value: "ALL", label: "All", count: doctor.checks.length },
                  { value: "FAIL", label: "Fail", count: doctor.fail_count },
                  { value: "WARN", label: "Warn", count: doctor.warn_count },
                  { value: "PASS", label: "Pass", count: doctor.pass_count },
                ]}
              />
              <span className="text-[11px] font-mono text-[var(--text-muted)]">
                Checked {formatShortTime(doctor.generated_at)}
              </span>
            </div>

            <div className="divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-xl overflow-hidden">
              {visibleDoctorChecks.map((c) => {
                const isPass = c.status === "PASS";
                const isWarn = c.status === "WARN";
                const StatusIcon = isPass ? CheckCircle2 : isWarn ? AlertTriangle : AlertCircle;
                const statusColor = isPass
                  ? "var(--sem-success-text)"
                  : isWarn
                    ? "var(--sem-warning-text)"
                    : "var(--sem-danger-text)";

                return (
                  <div key={c.id} className="p-4 bg-[var(--bg-surface)] space-y-2 text-xs">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <StatusIcon className="w-4 h-4 shrink-0" style={{ color: statusColor }} />
                        <span className="font-semibold text-[var(--text-primary)]">{c.name}</span>
                        <span
                          className="font-mono text-[11px] font-semibold uppercase"
                          style={{ color: statusColor }}
                        >
                          {c.status}
                        </span>
                        <span className="font-mono text-[11px] text-[var(--text-muted)]">
                          {c.failure_mode_id}
                        </span>
                      </div>
                      <div className="flex items-center gap-3 font-mono text-[11px] text-[var(--text-muted)] shrink-0">
                        <span className="text-[var(--text-secondary)]">{c.value}</span>
                        <span className="tabular-nums">{c.latency_ms} ms</span>
                      </div>
                    </div>
                    <p className="pl-6.5 text-[var(--text-secondary)] leading-relaxed">{c.reason}</p>
                    {!isPass && c.fix_command && (
                      <div className="ml-6.5 surface-subtle p-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <code className="text-[11px] font-mono text-[var(--text-primary)] break-all">
                          {c.fix_command}
                        </code>
                        <button
                          type="button"
                          onClick={() => void handleCopyFix(c.id, c.fix_command)}
                          className="btn-neutral px-2.5 py-1 text-[11px] inline-flex items-center gap-1 whitespace-nowrap shrink-0 cursor-pointer"
                        >
                          {copiedFixId === c.id ? (
                            <Check className="w-3 h-3" style={{ color: "var(--sem-success-text)" }} />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                          {copiedFixId === c.id ? "Copied" : "Copy fix"}
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </>
        )}
      </section>

      </>}
      {diagnosticView==='metrics'&&<>
      {/* Observability KPI Row */}
      <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-4">
        <div className="surface-card p-5 space-y-1">
          <div className="text-xs text-[var(--text-muted)]">HTTP Requests / 5xx</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[var(--text-primary)]">
            <AnimatedNumber value={obs?.http_requests_total ?? 0} />{" "}
            <span className="text-xs text-[var(--text-muted)]">/ {obs?.http_errors_total ?? 0}</span>
          </div>
          <div className="text-[11px] font-mono text-[var(--text-muted)]">
            Uptime {obs?.uptime_seconds ?? 0}s
          </div>
        </div>
        <div className="surface-card p-5 space-y-1">
          <div className="text-xs text-[var(--text-muted)]">Artifact Cache Hit Ratio</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[var(--maroon-700)] dark:text-[#F0C97C]">
            {((obs?.cache.hit_ratio ?? 0) * 100).toFixed(1)}%
          </div>
          <div className="text-[11px] font-mono text-[var(--text-muted)]">
            Hits {obs?.cache.hits ?? 0} · Misses {obs?.cache.misses ?? 0}
          </div>
        </div>
        <div className="surface-card p-5 space-y-1">
          <div className="text-xs text-[var(--text-muted)]">Process Memory (RSS)</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[var(--text-primary)]">
            {formatBytes(obs?.memory_bytes.rss ?? 0)}
          </div>
          <div className="text-[11px] font-mono text-[var(--text-muted)]">
            Heap {formatBytes(obs?.memory_bytes.heap_used ?? 0)}
          </div>
        </div>
        <div className="surface-card p-5 space-y-1">
          <div className="text-xs text-[var(--text-muted)]">Disk / Scratch</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[var(--text-primary)]">
            {diag?.disk.free_bytes === null || diag?.disk.free_bytes === undefined ? "Unknown" : `${(diag.disk.free_bytes / (1024 ** 3)).toFixed(1)} GiB`}
          </div>
          <div className="text-[11px] font-mono text-[var(--text-muted)]">
            {diag ? `${formatBytes(diag.disk.scratch_used_bytes + diag.disk.scratch_reserved_bytes)} / ${formatBytes(diag.disk.scratch_quota_bytes)} · ${diag.disk.status.replaceAll("_", " ").toUpperCase()}` : "Loading disk guard status…"}
          </div>
        </div>
        <div className="surface-card p-5 space-y-1">
          <div className="text-xs text-[var(--text-muted)]">Schema &amp; Rules</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[var(--text-primary)]">
            v{diag?.rules_version ?? "2.0.0"}
          </div>
          <div className="text-[11px] font-mono text-[var(--text-muted)]">
            {diag?.migrations.length ?? 0} migrations · DLQ {dlqCount} · OSV cache {diag?.osv_cache?.cached_entries ?? 0}
          </div>
        </div>
      </div>

      </>}
      {diagnosticView==='jobs'&&<>
      {/* Live Queue Lanes, Measured Throughput/ETA, Shared Cache & Confirmed FP Registry */}
      {diag?.queue_autoscaling && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-xs">
          <div className="surface-card p-5 space-y-2">
            <div className="text-xs font-semibold text-[var(--text-primary)]">Queue Lanes &amp; Measured ETA</div>
            <div className="font-mono tabular-nums text-[var(--text-secondary)]">
              Urgent: {diag.queue_autoscaling.queued_urgent} · Normal: {diag.queue_autoscaling.queued_normal} · Bulk: {diag.queue_autoscaling.queued_bulk}
            </div>
            <div className="font-mono tabular-nums text-[11px] text-[var(--text-muted)]">
              Active workers: {diag.queue_autoscaling.active_workers} · In-flight: {formatBytes(diag.queue_autoscaling.bytes_in_flight)} / {formatBytes(diag.queue_autoscaling.max_bytes_in_flight)}
            </div>
            <div className="font-mono tabular-nums text-[11px] text-[var(--text-muted)]">
              {diag.queue_autoscaling.measured_eta_seconds !== null
                ? `Measured ETA: ${diag.queue_autoscaling.measured_eta_seconds}s (avg ${diag.queue_autoscaling.measured_avg_scan_ms}ms/scan)`
                : diag.queue_autoscaling.measured_avg_scan_ms !== null
                  ? `Queue idle (measured avg ${diag.queue_autoscaling.measured_avg_scan_ms}ms/scan)`
                  : "ETA: not measured (no completed scan timings yet)"}
            </div>
          </div>

          <div className="surface-card p-5 space-y-2">
            <div className="text-xs font-semibold text-[var(--text-primary)]">Per-Stage Latency (Avg / p95)</div>
            {(obs?.stages || []).length === 0 ? (
              <div className="text-[11px] text-[var(--text-muted)]">No completed pipeline stages recorded yet.</div>
            ) : (
              <div className="space-y-1 font-mono text-[11px] tabular-nums">
                {(obs?.stages || []).slice(0, 4).map((st) => (
                  <div key={st.stage} className="flex items-center justify-between gap-2">
                    <span className="text-[var(--text-secondary)] truncate">{st.stage}</span>
                    <span className="text-[var(--text-primary)]">{st.avg_ms}ms / p95 {st.p95_ms}ms</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="surface-card p-5 space-y-2">
            <div className="text-xs font-semibold text-[var(--text-primary)]">
              Confirmed Tool FP Registry ({diag.fp_registry?.entry_count ?? 0})
            </div>
            <div className="text-[11px] text-[var(--text-muted)]">
              Known external-scanner false positives documented with root cause and expiry; never silent rule suppression.
            </div>
            <div className="space-y-1 font-mono text-[11px]">
              {(diag.fp_registry?.entries || []).slice(0, 3).map((e) => (
                <div key={e.id} className="text-[var(--text-secondary)] truncate">
                  {e.id} · {e.tool} ({e.status})
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Durable Job Queue */}
      <div className="surface-card p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <Activity className="w-4 h-4 text-[var(--maroon-700)] dark:text-[#D3A761]" />
              Durable Job Queue (SQLite WAL)
            </h2>
            <p className="text-xs text-[var(--text-muted)] mt-0.5">
              State machine: queued &rarr; running &rarr; done/failed/timed_out with idempotency keys, backoff retries, and DLQ.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleEnqueueSampleJob()}
              className="btn-maroon px-3.5 py-2 text-xs inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              Run Durable Scan Job
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleBackupDb()}
              className="btn-neutral px-3.5 py-2 text-xs inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Database className="w-3.5 h-3.5" />
              Snapshot DB
            </button>
          </div>
        </div>

        {jobs.length === 0 ? (
          <div className="text-xs text-[var(--text-muted)] py-4">
            No background jobs recorded for this tenant yet.
          </div>
        ) : (
          <div className="divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-xl overflow-hidden text-xs font-mono">
            {jobs.slice(0, 10).map((j) => (
              <div
                key={j.job_id}
                className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 bg-[var(--bg-surface)]"
              >
                <div>
                  <span className="font-semibold text-[var(--text-primary)]">{j.job_id}</span>
                  <span className="mx-2 text-[var(--text-muted)]">·</span>
                  <span className="text-[var(--text-secondary)]">{j.kind}</span>
                </div>
                <div className="flex items-center gap-3">
                  <span
                    className="font-semibold"
                    style={{
                      color:
                        j.state === "done"
                          ? "var(--sem-success-text)"
                          : j.state === "failed" || j.state === "timed_out"
                            ? "var(--sem-danger-text)"
                            : "var(--sem-warning-text)",
                    }}
                  >
                    {j.state.toUpperCase()}
                  </span>
                  <span className="text-[var(--text-muted)] tabular-nums">
                    attempts {j.attempts}/{j.max_attempts}
                  </span>
                  <span className="text-[var(--text-muted)]">{formatShortTime(j.updated_at)}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      </>}
      {diagnosticView==='access'&&<>
      {/* Ed25519 Signing Keyring & Scoped API Keys */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="surface-card p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
                <Key className="w-4 h-4 text-[var(--maroon-700)] dark:text-[#D3A761]" />
                Ed25519 Signing Keyring
              </h2>
              <p className="text-xs text-[var(--text-muted)] mt-0.5">
                Rotate keys without invalidating previously signed bundles. Verify offline with{" "}
                <code className="font-mono">bin/klyro-verify.mjs</code>.
              </p>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleRotateSigningKey()}
              className="btn-maroon px-3 py-1.5 text-xs whitespace-nowrap cursor-pointer"
            >
              Rotate Key
            </button>
          </div>
          <div className="divide-y divide-[var(--border-hairline)] text-xs font-mono">
            {(diag?.signing_keys || []).map((k) => (
              <div key={k.key_id} className="py-2.5 flex items-center justify-between gap-3">
                <div>
                  <div className="font-semibold text-[var(--text-primary)]">{k.key_id}</div>
                  <div className="text-[11px] text-[var(--text-muted)]">
                    spki:{k.public_key_der_hex.slice(0, 24)}…
                  </div>
                </div>
                <span
                  className="uppercase font-semibold"
                  style={{ color: k.status === "active" ? "var(--sem-success-text)" : "var(--text-muted)" }}
                >
                  {k.status}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="surface-card p-6 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Scoped API Keys</h2>
            <p className="text-xs text-[var(--text-muted)] mt-0.5">
              Tenant-isolated keys stored as prefix + salted scrypt hash.
            </p>
          </div>

          <form onSubmit={handleCreateApiKey} className="flex flex-wrap gap-2 text-xs">
            <input
              type="text"
              value={newKeyName}
              onChange={(e) => setNewKeyName(e.target.value)}
              placeholder="Key name (e.g. ci-pipeline)"
              className="flex-1 min-w-[140px] px-3 py-1.5 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
            />
            <Select
              value={newKeyRole}
              onChange={(v) => setNewKeyRole(v as "viewer" | "analyst" | "admin")}
              ariaLabel="API key role"
              className="w-28"
              options={[
                { value: "viewer", label: "viewer" },
                { value: "analyst", label: "analyst" },
                { value: "admin", label: "admin" },
              ]}
            />
            <button type="submit" disabled={busy} className="btn-maroon px-3.5 py-1.5 text-xs cursor-pointer">
              Create Key
            </button>
          </form>

          {createdKeyPlaintext && (
            <div
              className="p-3 rounded-xl flex items-center justify-between gap-2 text-xs font-mono border"
              style={{
                borderColor: "var(--sem-success)",
                backgroundColor: "var(--sem-success-bg)",
                color: "var(--sem-success-text)",
              }}
            >
              <span className="break-all">{createdKeyPlaintext}</span>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(createdKeyPlaintext);
                  setCopiedKey(true);
                  setTimeout(() => setCopiedKey(false), 2000);
                }}
                className="p-1.5 rounded-lg border border-[var(--border-hairline)] shrink-0 cursor-pointer"
                aria-label="Copy API key"
              >
                {copiedKey ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>
          )}

          <div className="divide-y divide-[var(--border-hairline)] text-xs font-mono">
            {apiKeys.length === 0 ? (
              <div className="py-3 text-[var(--text-muted)] font-sans">
                Sign in as admin to view and manage scoped API keys.
              </div>
            ) : (
              apiKeys.map((k) => (
                <div key={k.key_id} className="py-2.5 flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-[var(--text-primary)]">
                      {k.name} <span className="text-[var(--text-muted)]">({k.prefix}…)</span>
                    </div>
                    <div className="text-[11px] text-[var(--text-muted)]">
                      {k.role} · {k.active ? "active" : "revoked"}
                    </div>
                  </div>
                  {k.active && (
                    <button
                      type="button"
                      onClick={() => void handleRevokeKey(k.key_id)}
                      className="p-1.5 rounded-lg cursor-pointer"
                      style={{ color: "var(--sem-danger-text)" }}
                      aria-label={`Revoke ${k.name}`}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      </>}
      {diagnosticView==='metrics'&&<>
      {/* Recent OpenTelemetry Spans */}
      {obs && obs.recent_spans.length > 0 && (
        <div className="surface-card p-6 space-y-3">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">Recent OpenTelemetry Spans</h2>
          <div className="divide-y divide-[var(--border-hairline)] text-xs font-mono">
            {obs.recent_spans.slice(0, 10).map((sp) => (
              <div key={sp.span_id} className="py-2 flex items-center justify-between gap-4">
                <span className="text-[var(--text-primary)]">{sp.name}</span>
                <span className="text-[var(--text-muted)]">trace:{sp.trace_id.slice(0, 12)}</span>
                <span className="tabular-nums text-[var(--text-secondary)]">{sp.duration_ms} ms</span>
              </div>
            ))}
          </div>
        </div>
      )}
      </>}
    </div>
  );
}
