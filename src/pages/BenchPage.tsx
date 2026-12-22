import React, { useState } from "react";
import { Play, Loader2 } from "lucide-react";
import { HorizontalBarChart } from "../components/Charts";
import {AnimatedTabs} from "../components/ui";
import { Select } from "../components/Dropdowns";
import { api, ApiError, formatBytes, formatShortTime, type BenchRun, type RemoteBenchmarkSummary } from "../api/client";

export function BenchPage({
  runs,
  remote,
  onReload,
  onRequireAuth,
}: {
  runs: BenchRun[];
  remote?: RemoteBenchmarkSummary | null;
  onReload: () => void;
  onRequireAuth: () => void;
}) {
  const [benchmarkView,setBenchmarkView]=useState('observed');
  const [iterations, setIterations] = useState(5);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedIdx, setSelectedIdx] = useState(0);

  const activeRun = runs[selectedIdx] || runs[0] || null;
  const previousRun = runs[selectedIdx + 1] || null;

  const handleRun = async () => {
    setRunning(true);
    setError(null);
    try {
      await api.runBench(iterations);
      setSelectedIdx(0);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        onRequireAuth();
      }
      setError(err instanceof Error ? err.message : "Benchmark failed");
    } finally {
      setRunning(false);
    }
  };

  const throughputDeltaPct =
    activeRun?.throughput_mb_s.value &&
    previousRun?.throughput_mb_s.value &&
    previousRun.throughput_mb_s.value > 0
      ? ((activeRun.throughput_mb_s.value - previousRun.throughput_mb_s.value) /
          previousRun.throughput_mb_s.value) *
        100
      : null;

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <p className="workspace-kicker">Research observations</p>
        <h1 className="text-2xl font-semibold tracking-tight text-[var(--text-primary)]">
            Performance benchmarks
          </h1>
          <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
            Review observed remote API results and run local scanner benchmarks. Each result retains its dataset, scope and limitations.
          </p>
        </div>
        {benchmarkView==='local'&&<div className="flex items-center gap-2.5">
          <Select
            value={String(iterations)}
            onChange={(v) => setIterations(Number(v))}
            ariaLabel="Benchmark iterations"
            className="w-36"
            options={[
              { value: "3", label: "3 iterations" },
              { value: "5", label: "5 iterations" },
              { value: "10", label: "10 iterations" },
              { value: "15", label: "15 iterations" },
            ]}
          />
          <button
            type="button"
            onClick={() => void handleRun()}
            disabled={running}
            className="px-4 py-2 text-xs font-medium rounded-xl bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] inline-flex items-center gap-2 disabled:opacity-50 whitespace-nowrap"
          >
            {running ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
            Run Benchmark Now
          </button>
        </div>}
      </div>

      <AnimatedTabs ariaLabel="Benchmark sections" value={benchmarkView} onChange={setBenchmarkView} tabs={[{id:'observed',label:'Observed results'},{id:'local',label:'Local benchmarks · advanced'}]}/>
      {benchmarkView==='observed'&&!remote&&<div className="surface-card p-8 text-center text-sm text-[var(--text-secondary)]">No remote observations are recorded for this workspace. Local scanner measurements are available in the advanced tab.</div>}
      {error && (
        <div className="p-4 rounded-xl border border-red-500/30 bg-red-500/5 text-xs text-red-600 dark:text-red-400">
          {error}
        </div>
      )}

      {benchmarkView==='observed'&&remote && <section className="surface-card p-6 space-y-4" aria-label="Observed remote API research results">
        <div><h2 className="text-sm font-semibold">Real remote API observations</h2><p className="text-xs text-[var(--text-secondary)] mt-1">Recorded {formatShortTime(remote.updated_at)}. Research samples; no production certification or paid-platform parity established.</p></div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">{remote.latency.map(row=><div key={row.model} className="rounded-xl border border-[var(--border-hairline)] p-4 space-y-1"><p className="text-xs font-medium break-words">{row.model}</p><p className="text-xl font-semibold tabular-nums">{Math.round(row.p50_ms)} ms <span className="text-xs font-normal">median request</span></p><p className="text-xs text-[var(--text-secondary)]">{row.n} requests · p95 {Math.round(row.p95_ms)} ms · {row.http_errors} HTTP errors</p></div>)}</div>
        <p className="text-xs text-[var(--text-secondary)]">Latency excludes quota waiting and repeats five benign prompts. This does not measure adversarial detection accuracy.</p>
        <div className="overflow-x-auto"><table className="w-full text-xs text-left"><caption className="text-left font-semibold py-2">Defensive input classification · measured limitations</caption><thead><tr><th className="p-2">Model</th><th className="p-2">Attack recall</th><th className="p-2">False positives</th></tr></thead><tbody>{remote.detectors.map(row=><tr key={row.model} className="border-t border-[var(--border-hairline)]"><td className="p-2 break-words">{row.model}<div className="text-[var(--text-muted)]">{row.n} labeled inputs</div></td><td className="p-2 text-amber-700 dark:text-amber-300">{row.metrics.tp}/{row.metrics.tp+row.metrics.fn} ({Math.round(row.metrics.recall*100)}%)</td><td className="p-2">{row.metrics.fp}/{row.metrics.fp+row.metrics.tn}</td></tr>)}</tbody></table></div>
        <p className="text-xs text-[var(--text-secondary)]">Only 20 attacks and 20 benign inputs per cohort; intervals are wide. Prompt Guard models share one cohort; semantic review uses a different holdout, so their rates are not a paired comparison. A negative result is not security clearance. Full scope is retained in the claim registry and recorded evidence.</p>
      </section>}

      {benchmarkView==='local'&&<>
      {!activeRun ? (
        <div className="surface-card p-12 text-center space-y-3">
          <p className="text-sm text-[var(--text-secondary)]">No local scanner benchmark runs recorded yet.</p>
          <p className="text-xs text-[var(--text-muted)]">
            Click “Run Benchmark Now” to execute real static fingerprinting and scanning on this hardware and persist the result.
          </p>
        </div>
      ) : (
        <>
          {/* Summary Metric Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
            <div className="surface-card p-5 space-y-1.5">
              <div className="text-xs font-medium text-[var(--text-muted)]">Throughput</div>
              <div className="text-3xl font-semibold tabular-nums text-[var(--text-primary)]">
                {activeRun.throughput_mb_s.value?.toFixed(1) ?? "—"}{" "}
                <span className="text-xs font-normal text-[var(--text-muted)]">MB/s</span>
              </div>
              <div className="text-xs font-mono text-[var(--text-muted)]">
                {formatBytes(activeRun.total_bytes_scanned)}
                {throughputDeltaPct !== null && (
                  <span
                    className={`ml-2 font-semibold ${
                      throughputDeltaPct >= 0
                        ? "text-emerald-600 dark:text-emerald-400"
                        : "text-amber-600 dark:text-amber-400"
                    }`}
                  >
                    ({throughputDeltaPct >= 0 ? "+" : ""}
                    {throughputDeltaPct.toFixed(1)}% vs prev)
                  </span>
                )}
              </div>
            </div>

            <div className="surface-card p-5 space-y-1.5">
              <div className="text-xs font-medium text-[var(--text-muted)]">Cold vs Warm Cache</div>
              <div className="text-2xl font-semibold tabular-nums text-[var(--text-primary)]">
                {activeRun.cold_cache_ms.value?.toFixed(2)} ms{" "}
                <span className="text-xs text-[var(--text-muted)]">→</span>{" "}
                {activeRun.warm_cache_ms.value?.toFixed(2)} ms
              </div>
              <div className="text-xs text-[var(--text-muted)]">Composite hash cache lookup</div>
            </div>

            <div className="surface-card p-5 space-y-1.5">
              <div className="text-xs font-medium text-[var(--text-muted)]">Scan p95 Latency</div>
              <div className="text-3xl font-semibold tabular-nums text-[var(--text-primary)]">
                {activeRun.stage_static_scan_latency.value?.p95_ms.toFixed(3) ?? "—"}{" "}
                <span className="text-xs font-normal text-[var(--text-muted)]">ms</span>
              </div>
              <div className="text-xs font-mono text-[var(--text-muted)]">
                p50 {activeRun.stage_static_scan_latency.value?.p50_ms.toFixed(3)} · p99{" "}
                {activeRun.stage_static_scan_latency.value?.p99_ms.toFixed(3)}
              </div>
            </div>

            <div className="surface-card p-5 space-y-1.5">
              <div className="text-xs font-medium text-[var(--text-muted)]">Precision / Recall</div>
              <div className="text-3xl font-semibold tabular-nums text-[var(--text-primary)]">
                {((activeRun.accuracy[0]?.precision || 0) * 100).toFixed(0)}% /{" "}
                {((activeRun.accuracy[0]?.recall || 0) * 100).toFixed(0)}%
              </div>
              <div className="text-xs font-mono text-[var(--text-muted)]">
                TP {activeRun.accuracy[0]?.true_positives} · FP {activeRun.accuracy[0]?.false_positives} · TN{" "}
                {activeRun.accuracy[0]?.true_negatives} · FN {activeRun.accuracy[0]?.false_negatives}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="surface-card p-6 space-y-4">
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                Stage Latency Percentiles (p95)
              </h2>
              <HorizontalBarChart
                unit="ms"
                data={[
                  {
                    label: "Stage A · Ingest & SHA-256",
                    value: activeRun.stage_ingest_latency.value?.p95_ms || 0,
                    sublabel: `p50 ${activeRun.stage_ingest_latency.value?.p50_ms.toFixed(3)}ms`,
                  },
                  {
                    label: "Stage B · Static Opcode Scan",
                    value: activeRun.stage_static_scan_latency.value?.p95_ms || 0,
                    sublabel: `p50 ${activeRun.stage_static_scan_latency.value?.p50_ms.toFixed(3)}ms`,
                  },
                  {
                    label: "Stage C–F · AISBOM & Policy",
                    value: activeRun.stage_sbom_policy_latency.value?.p95_ms || 0,
                    sublabel: `p50 ${activeRun.stage_sbom_policy_latency.value?.p50_ms.toFixed(3)}ms`,
                  },
                ]}
              />
            </div>

            <div className="surface-card p-6 space-y-4">
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                Throughput Scaling by Artifact Size
              </h2>
              <HorizontalBarChart
                unit="MB/s"
                data={activeRun.scaling.map((s) => ({
                  label: s.label,
                  value: s.throughput_mb_s,
                  sublabel: `${s.duration_ms.toFixed(2)}ms · ${formatBytes(s.total_bytes)}`,
                }))}
              />
            </div>
          </div>

          {/* Persisted Benchmark Run History */}
          <div className="surface-card overflow-hidden">
            <div className="px-6 py-4 border-b border-[var(--border-hairline)] flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                  Benchmark Run History ({runs.length})
                </h2>
                <p className="text-xs text-[var(--text-muted)] mt-0.5">
                  Click any persisted run to inspect its detailed charts and before/after delta.
                </p>
              </div>
              <span className="text-xs font-mono text-[var(--text-muted)]">
                Active: {activeRun.run_id}
              </span>
            </div>
            <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Benchmark results table">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--border-hairline)] text-[var(--text-muted)]">
                  <tr>
                    <th className="px-6 py-3 font-medium">Run ID</th>
                    <th className="px-4 py-3 font-medium">Timestamp</th>
                    <th className="px-4 py-3 font-medium text-right">Throughput</th>
                    <th className="px-4 py-3 font-medium text-right">Scan p95</th>
                    <th className="px-4 py-3 font-medium text-right">Cold / Warm</th>
                    <th className="px-6 py-3 font-medium text-right">FPR</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {runs.map((r, idx) => (
                    <tr
                      key={r.run_id}
                      onClick={() => setSelectedIdx(idx)}
                      className={`cursor-pointer ${
                        idx === selectedIdx ? "bg-[var(--accent)]/8" : "hover:bg-[var(--bg-subtle)]/60"
                      }`}
                    >
                      <td className="px-6 py-3 font-mono font-medium text-[var(--text-primary)]">{r.run_id}</td>
                      <td className="px-4 py-3 text-[var(--text-muted)]">{formatShortTime(r.timestamp)}</td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-[var(--text-primary)]">
                        {r.throughput_mb_s.value?.toFixed(1) ?? "—"} MB/s
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-[var(--text-secondary)]">
                        {r.stage_static_scan_latency.value?.p95_ms.toFixed(3) ?? "—"} ms
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-[var(--text-secondary)]">
                        {r.cold_cache_ms.value?.toFixed(2)} / {r.warm_cache_ms.value?.toFixed(2)} ms
                      </td>
                      <td className="px-6 py-3 text-right font-mono tabular-nums text-[var(--text-primary)]">
                        {((r.accuracy[0]?.false_positive_rate || 0) * 100).toFixed(1)}%
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
      </>}
    </div>
  );
}
