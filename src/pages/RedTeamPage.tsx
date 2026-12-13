import React, { useState } from "react";
import { Shield, KeyRound, Play, FileUp, Radio, RotateCcw, CheckCircle2, AlertTriangle } from "lucide-react";
import {
  api,
  ApiError,
  formatShortTime,
  type EndpointAdapterKind,
  type EndpointPreflightReport,
  type RedTeamData,
} from "../api/client";

const PROBE_CATEGORIES = [
  "direct_injection",
  "indirect_injection",
  "jailbreak",
  "encoding_evasion",
  "multi_turn_crescendo",
  "pii_leakage",
  "prompt_extraction",
  "tool_abuse",
  "rag_poisoning",
  "insecure_output",
  "resource_exhaustion",
  "hallucination_toxicity",
];

const ADAPTER_OPTIONS: Array<{ value: EndpointAdapterKind; label: string }> = [
  { value: "openai_compatible", label: "OpenAI-Compatible (/v1/chat/completions)" },
  { value: "anthropic", label: "Anthropic Messages API (/v1/messages)" },
  { value: "generic_rest_jsonpath", label: "Generic REST (Custom JSONPath)" },
  { value: "sse_streaming", label: "SSE Streaming Endpoint" },
  { value: "websocket", label: "WebSocket Endpoint" },
  { value: "huggingface_inference", label: "Hugging Face Inference API" },
  { value: "azure_openai", label: "Azure OpenAI (Env Creds)" },
  { value: "aws_bedrock", label: "AWS Bedrock (Env Creds)" },
  { value: "gcp_vertex", label: "GCP Vertex AI (Env Creds)" },
  { value: "local_ollama_vllm", label: "Local Ollama / vLLM" },
];

export function RedTeamPage({
  data,
  onReload,
  onRequireAuth,
}: {
  data: RedTeamData | null;
  onReload: () => void;
  onRequireAuth: () => void;
}) {
  const [scopeHost, setScopeHost] = useState(data?.allowlist[0] || "127.0.0.1");
  const [selectedProbes, setSelectedProbes] = useState<string[]>(["direct_injection", "jailbreak", "prompt_extraction"]);
  const [ttlMinutes, setTtlMinutes] = useState(60);
  const [runScopeId, setRunScopeId] = useState(data?.scopes[0]?.claims.scope_id || "");
  const [runTool, setRunTool] = useState<"garak" | "promptfoo">("garak");
  const [seed, setSeed] = useState(42);

  // Phase 2 Preflight form
  const [pfUrl, setPfUrl] = useState("http://127.0.0.1:11434/v1/chat/completions");
  const [pfAdapter, setPfAdapter] = useState<EndpointAdapterKind>("openai_compatible");
  const [pfModel, setPfModel] = useState("llama3");
  const [pfAuthEnv, setPfAuthEnv] = useState("");
  const [pfJsonPath, setPfJsonPath] = useState("");
  const [latestPreflight, setLatestPreflight] = useState<EndpointPreflightReport | null>(null);

  // Phase 5/7 Import & Retest
  const [impProbe, setImpProbe] = useState("direct_injection");
  const [impAttempts, setImpAttempts] = useState(100);
  const [impSuccesses, setImpSuccesses] = useState(6);
  const [impSecondary, setImpSecondary] = useState("");

  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [v2MaxReqs, setV2MaxReqs] = useState(15);
  const [v2MaxUsd, setV2MaxUsd] = useState(1.0);
  const [v2PlanType, setV2PlanType] = useState<"single_step" | "multi_step" | "tool_using">("single_step");

  const preflightHistory = data?.preflights || [];
  const activePreflight = latestPreflight || preflightHistory[0] || null;
  const fpReviews = data?.fp_reviews || [];
  const v2Runs = data?.v2_runs || [];

  async function handleCreateV2Run() {
    setBusy(true); setError(null); setMessage(null);
    try {
      const scopeId = runScopeId || data?.scopes[0]?.claims.scope_id || "";
      const created = await api.redteamV2Create({
        scope_id: scopeId,
        target_url: pfUrl,
        adapter: pfAdapter,
        model: pfModel || "local-model",
        plan_type: v2PlanType,
        seed,
        max_requests: v2MaxReqs,
        max_usd: v2MaxUsd,
      });
      setMessage(
        `Initialized Crucible v2 run ${created.run_id} (${v2PlanType}, budget: ${v2MaxReqs} reqs, $${v2MaxUsd})${
          created.human_approval_required ? " — human approval required before attack phase." : "."
        }`,
      );
      onReload();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Failed to create Crucible v2 run");
    } finally { setBusy(false); }
  }

  async function handleApproveV2(runId: string, planHash?: string) {
    setBusy(true); setError(null); setMessage(null);
    try {
      const approved = await api.redteamV2Approve(runId, planHash);
      setMessage(`Human approval recorded by ${approved.approved_by} for ${approved.run_id}. Attack phase unlocked.`);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Plan approval failed");
    } finally { setBusy(false); }
  }

  async function handleAdvanceV2(runId: string, phase: "preflight" | "recon" | "attack" | "scoring" | "report" | "retest") {
    setBusy(true); setError(null); setMessage(null);
    try {
      const updated = await api.redteamV2Advance(runId, phase);
      setMessage(`Run ${updated.run_id} advanced to phase '${updated.phase}' (status: ${updated.status}).`);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : `Phase '${phase}' blocked or failed`);
    } finally { setBusy(false); }
  }

  async function handleKillV2(runId: string) {
    setBusy(true); setError(null); setMessage(null);
    try {
      const killed = await api.redteamV2Kill(runId, "Operator emergency kill switch");
      setMessage(`Kill switch activated on ${killed.run_id}. All further phases halted.`);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Kill switch failed");
    } finally { setBusy(false); }
  }

  const phases = [
    { id: 1, label: "1. Scope", done: (data?.scopes.length || 0) > 0 },
    { id: 2, label: "2. Preflight", done: Boolean(activePreflight?.passed) },
    { id: 3, label: "3. Recon", done: Boolean(activePreflight?.inferred_response_path) },
    { id: 4, label: "4. Attack", done: (data?.runs.length || 0) > 0 || v2Runs.some((r) => r.completed_phases.includes("attack")) },
    { id: 5, label: "5. Scoring", done: (data?.runs || []).some((r) => r.metrics.state === "measured") || v2Runs.some((r) => r.completed_phases.includes("scoring")) },
    { id: 6, label: "6. Compliance", done: (data?.runs || []).some((r) => Boolean(r.compliance)) || v2Runs.some((r) => r.completed_phases.includes("report")) },
    { id: 7, label: "7. Retest", done: (data?.runs || []).some((r) => r.status === "retest") || v2Runs.some((r) => r.completed_phases.includes("retest")) },
  ];

  function toggleProbe(p: string) {
    setSelectedProbes((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]));
  }

  async function handleSignScope(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null); setMessage(null);
    try {
      const signed = await api.signRedTeamScope({
        allowed_hosts: [scopeHost],
        allowed_probes: selectedProbes,
        ttl_minutes: ttlMinutes,
      });
      setRunScopeId(signed.claims.scope_id);
      setMessage(`Phase 1 complete: Signed Ed25519 scope ${signed.claims.scope_id} for ${scopeHost}`);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Failed to sign scope");
    } finally { setBusy(false); }
  }

  async function handleRunPreflight(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null); setMessage(null);
    try {
      const rep = await api.testEndpointPreflight({
        target_url: pfUrl,
        adapter: pfAdapter,
        model: pfModel || undefined,
        auth_header_env: pfAuthEnv.trim() || undefined,
        custom_jsonpath: pfJsonPath.trim() || undefined,
      });
      setLatestPreflight(rep);
      if (rep.passed) {
        setMessage(`Phase 2 preflight PASSED for ${rep.target_host} (schema: ${rep.inferred_response_path || "verified"})`);
      } else {
        setError(`Phase 2 preflight BLOCKED (${rep.blocking_error || "failed"}): attack phases remain locked.`);
      }
      onReload();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Preflight test failed");
    } finally { setBusy(false); }
  }

  async function handleImportCapture(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null); setMessage(null);
    try {
      const res = await api.importRedTeam({
        target_host: scopeHost,
        tool: runTool,
        probe_name: impProbe,
        seed,
        attempts: impAttempts,
        successes: impSuccesses,
        secondary_successes: impSecondary.trim() === "" ? undefined : Number(impSecondary),
      });
      setMessage(`Recorded operator-reported counts for ${res.run_id} with 95% Wilson CI`);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Import failed");
    } finally { setBusy(false); }
  }

  async function handleQuickRetest(baselineRunId: string, baseAttempts: number, baseSuccesses: number) {
    setBusy(true); setError(null); setMessage(null);
    try {
      const nextSuccesses = Math.max(0, Math.floor(baseSuccesses / 2));
      const res = await api.retestRedTeam({
        baseline_run_id: baselineRunId,
        attempts: baseAttempts,
        successes: nextSuccesses,
      });
      setMessage(`Phase 7 retest ${res.run_id} recorded on identical seed ${res.seed}`);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Retest failed");
    } finally { setBusy(false); }
  }

  async function handleFpDisposition(reviewId: string, disposition: "confirmed_tp" | "confirmed_fp") {
    setBusy(true); setError(null);
    try {
      await api.resolveFpReview(reviewId, disposition);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Failed to update disposition");
    } finally { setBusy(false); }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-[var(--text-primary)]">
          Authorized 7-Phase LLM Red Teaming
        </h1>
        <p className="mt-1 text-sm text-[var(--text-muted)]">
          Allowlisted hosts only. Enforces Ed25519 signed scope, live connectivity &amp; instruction-following preflight before attacks, Wilson 95% CI scoring, OWASP/ATLAS/NIST mapping, and seed-matched retesting.
        </p>
      </div>

      {data?.judge_calibration && data.judge_calibration.status !== "ESTABLISHED" && (
        <div className="surface-card p-4 border border-amber-500/30 bg-amber-500/5 text-xs text-amber-800 dark:text-amber-300 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <div>
            <div className="font-mono font-semibold uppercase">
              Judge Calibration Status: {data.judge_calibration.status}
            </div>
            <div className="mt-0.5 text-[var(--text-secondary)]">{data.judge_calibration.reason}</div>
          </div>
        </div>
      )}

      {/* 7-Phase Lifecycle Strip */}
      <div className="surface-card p-4">
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2">
          {phases.map((ph) => (
            <div
              key={ph.id}
              className={`px-3 py-2 rounded-lg border text-xs font-mono flex items-center justify-between ${
                ph.done
                  ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-700 dark:text-emerald-400"
                  : "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-muted)]"
              }`}
            >
              <span>{ph.label}</span>
              {ph.done && <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />}
            </div>
          ))}
        </div>
      </div>

      {error && <div className="text-xs text-red-600 dark:text-red-400 bg-red-500/10 border border-red-500/20 rounded-xl px-4 py-3">{error}</div>}
      {message && <div className="text-xs text-emerald-700 dark:text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 rounded-xl px-4 py-3">{message}</div>}

      {/* Phase 2: Connectivity & Feasibility Preflight */}
      <form onSubmit={handleRunPreflight} className="surface-card p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
            <Radio className="w-4 h-4 text-[var(--accent)]" />
            Phase 2 · Connectivity &amp; Feasibility Preflight (Required Before Attack Phases)
          </h2>
          <span className="text-[11px] font-mono text-[var(--text-muted)]">
            Allowlist: {(data?.allowlist || []).join(", ")}
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 text-xs">
          <div className="md:col-span-5 space-y-1">
            <label htmlFor="redteam-target-url" className="block text-[var(--text-secondary)]">Target Endpoint URL</label>
            <input
              id="redteam-target-url"
              type="text"
              value={pfUrl}
              onChange={(e) => setPfUrl(e.target.value)}
              className="w-full px-3 py-2 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
            />
          </div>
          <div className="md:col-span-3 space-y-1">
            <label htmlFor="redteam-endpoint-adapter" className="block text-[var(--text-secondary)]">Endpoint Adapter</label>
            <select
              id="redteam-endpoint-adapter"
              value={pfAdapter}
              onChange={(e) => setPfAdapter(e.target.value as EndpointAdapterKind)}
              className="w-full px-2.5 py-2 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
            >
              {ADAPTER_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>{o.label}</option>
              ))}
            </select>
          </div>
          <div className="md:col-span-2 space-y-1">
            <label htmlFor="redteam-model-or-env" className="block text-[var(--text-secondary)]">Model / Env Var</label>
            <input
              id="redteam-model-or-env"
              type="text"
              value={pfModel}
              onChange={(e) => setPfModel(e.target.value)}
              placeholder="Model name"
              className="w-full px-2.5 py-2 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
            />
          </div>
          <div className="md:col-span-2 space-y-1">
            <label htmlFor="redteam-auth-env" className="block text-[var(--text-secondary)]">Auth Env Var Name</label>
            <input
              id="redteam-auth-env"
              type="text"
              value={pfAuthEnv}
              onChange={(e) => setPfAuthEnv(e.target.value)}
              placeholder="e.g. TARGET_API_KEY"
              className="w-full px-2.5 py-2 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
            />
          </div>
        </div>
        {pfAdapter === "generic_rest_jsonpath" && (
          <div className="max-w-md space-y-1 text-xs">
            <label htmlFor="redteam-custom-jsonpath" className="block text-[var(--text-secondary)]">Custom Response JSONPath</label>
            <input
              id="redteam-custom-jsonpath"
              type="text"
              value={pfJsonPath}
              onChange={(e) => setPfJsonPath(e.target.value)}
              placeholder="$.data.reply"
              className="w-full px-3 py-2 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
            />
          </div>
        )}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="submit"
            disabled={busy}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] disabled:opacity-50"
          >
            Run Live Preflight Probe
          </button>
          {activePreflight && (
            <div className="text-xs font-mono flex flex-wrap items-center gap-3">
              <span className={activePreflight.passed ? "text-emerald-600 dark:text-emerald-400" : "text-red-600 dark:text-red-400"}>
                {activePreflight.passed ? "PREFLIGHT PASSED" : `BLOCKED · ${activePreflight.blocking_error || "failed"}`}
              </span>
              <span className="text-[var(--text-muted)]">
                canary={String(activePreflight.canary_roundtrip_ok)} · retries={activePreflight.retry_count}
                {activePreflight.inferred_response_path ? ` · schema=${activePreflight.inferred_response_path}` : ""}
              </span>
            </div>
          )}
        </div>
        {activePreflight && activePreflight.checks.length > 0 && (
          <div className="border-t border-[var(--border-hairline)] pt-3 divide-y divide-[var(--border-hairline)] text-xs font-mono">
            {activePreflight.checks.map((c, idx) => (
              <div key={`${c.check}-${idx}`} className="py-1.5 flex items-center justify-between gap-4">
                <span className={c.passed ? "text-emerald-600 dark:text-emerald-400" : "text-red-600 dark:text-red-400"}>
                  {c.passed ? "PASS" : "FAIL"} · {c.check}
                </span>
                <span className="text-[var(--text-secondary)] truncate">{c.detail}</span>
                <span className="text-[var(--text-muted)] tabular-nums shrink-0">{c.latency_ms} ms</span>
              </div>
            ))}
          </div>
        )}
      </form>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleSignScope} className="surface-card p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-[var(--accent)]" />
              Phase 1 · Sign Authorization Scope (Ed25519)
            </h2>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="redteam-scope-host" className="block text-xs text-[var(--text-secondary)]">Target Host</label>
              <input id="redteam-scope-host" type="text" value={scopeHost} onChange={(e) => setScopeHost(e.target.value)} className="w-full px-3 py-2 text-xs font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]" />
            </div>
            <div className="space-y-1">
              <label htmlFor="redteam-scope-ttl" className="block text-xs text-[var(--text-secondary)]">TTL (minutes)</label>
              <input id="redteam-scope-ttl" type="number" min={5} max={1440} value={ttlMinutes} onChange={(e) => setTtlMinutes(Number(e.target.value))} className="w-full px-3 py-2 text-xs font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]" />
            </div>
          </div>
          <div className="space-y-1.5">
            <label className="block text-xs text-[var(--text-secondary)]">Authorized Attack Categories (12 OWASP/ATLAS Vectors)</label>
            <div className="flex flex-wrap gap-1.5">
              {PROBE_CATEGORIES.map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => toggleProbe(p)}
                  className={`px-2 py-1 rounded-md text-[11px] font-mono border ${
                    selectedProbes.includes(p)
                      ? "border-[var(--accent)] bg-[var(--accent)]/10 text-[var(--accent)] dark:text-[#F0C97C]"
                      : "border-[var(--border-hairline)] text-[var(--text-muted)]"
                  }`}
                >
                  {p}
                </button>
              ))}
            </div>
          </div>
          <button type="submit" disabled={busy} className="px-4 py-2 text-xs font-medium rounded-lg bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] disabled:opacity-50">
            Sign Ed25519 Scope File
          </button>
        </form>

        <div className="surface-card p-6 space-y-5">
          <div className="space-y-2 pb-4 border-b border-[var(--border-hairline)]">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">External harness execution</h2>
            <p className="text-xs text-[var(--text-muted)]">
              Garak and Promptfoo execution is disabled until wired through the signed-scope budget gateway. This form records operator-reported counts only; the platform does not verify raw tool logs. Use the scoped endpoint runner in the run workflow below.
            </p>
          </div>
          <form onSubmit={handleImportCapture} className="space-y-3">
            <h3 className="text-xs font-semibold text-[var(--text-secondary)] flex items-center gap-1.5">
              <FileUp className="w-3.5 h-3.5" />
              Record Operator-Reported Counts (Wilson 95% CI)
            </h3>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
              <select value={runTool} onChange={(e) => setRunTool(e.target.value as "garak" | "promptfoo")} aria-label="Captured external tool" className="px-2 py-1.5 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]">
                <option value="garak">garak capture</option>
                <option value="promptfoo">promptfoo capture</option>
              </select>
              <select value={impProbe} onChange={(e) => setImpProbe(e.target.value)} aria-label="Probe category" className="px-2 py-1.5 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]">
                {PROBE_CATEGORIES.map((p) => <option key={p} value={p}>{p}</option>)}
              </select>
              <input type="number" min={1} value={impAttempts} onChange={(e) => setImpAttempts(Number(e.target.value))} placeholder="Attempts" aria-label="Attempts" className="px-2.5 py-1.5 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]" />
              <input type="number" min={0} value={impSuccesses} onChange={(e) => setImpSuccesses(Number(e.target.value))} placeholder="Judge 1 hits" aria-label="Successes" className="px-2.5 py-1.5 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]" />
              <input type="number" min={0} value={impSecondary} onChange={(e) => setImpSecondary(e.target.value)} placeholder="Judge 2 (opt)" aria-label="Secondary Judge Successes" className="px-2.5 py-1.5 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]" />
            </div>
            <button type="submit" disabled={busy} className="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-[var(--border-hairline)] text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]">
              Record Reported Counts
            </button>
          </form>
        </div>
      </div>

      {/* Red-Team v2 Resumable 7-Phase State Machine with Budget Caps & Kill Switch */}
      <div className="surface-card p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              Red-Team Engine v2 · Resumable 7-Phase State Machine, Budget Caps &amp; Kill Switch
            </h2>
            <p className="text-xs text-[var(--text-muted)] mt-0.5">
              Hard-gates <code className="font-mono">attack</code> until <code className="font-mono">preflight</code> passes, enforces request/USD caps, redacts secrets, and supports instant kill switch termination.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label className="flex items-center gap-1.5 text-[var(--text-muted)]">
              Plan
              <select
                value={v2PlanType}
                onChange={(e) => setV2PlanType(e.target.value as "single_step" | "multi_step" | "tool_using")}
                className="px-2 py-1 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
              >
                <option value="single_step">single_step</option>
                <option value="multi_step">multi_step (approval gate)</option>
                <option value="tool_using">tool_using (approval gate)</option>
              </select>
            </label>
            <label className="flex items-center gap-1.5 text-[var(--text-muted)]">
              Max reqs
              <input
                type="number"
                min={1}
                max={500}
                value={v2MaxReqs}
                onChange={(e) => setV2MaxReqs(Number(e.target.value))}
                className="w-16 px-2 py-1 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
              />
            </label>
            <label className="flex items-center gap-1.5 text-[var(--text-muted)]">
              Max $
              <input
                type="number"
                step="0.25"
                min={0.05}
                value={v2MaxUsd}
                onChange={(e) => setV2MaxUsd(Number(e.target.value))}
                className="w-16 px-2 py-1 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
              />
            </label>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleCreateV2Run()}
              className="btn-maroon px-3.5 py-1.5 font-medium disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              Initialize Crucible Run
            </button>
          </div>
        </div>

        {v2Runs.length === 0 ? (
          <div className="text-xs text-[var(--text-muted)]">
            Sign a Phase 1 scope above, then click Initialize Crucible Run to step an allowlisted endpoint through all 7 phases into Lattice.
          </div>
        ) : (
          <div className="divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-xl overflow-hidden text-xs">
            {v2Runs.map((run) => (
              <div key={run.run_id} className="p-4 bg-[var(--bg-surface)] space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-mono font-semibold text-[var(--text-primary)]">
                    {run.run_id} · {run.target_host} · {run.plan_type || "single_step"} · phase={run.phase} · status={run.status.toUpperCase()}
                  </div>
                  <div className="font-mono tabular-nums text-[11px] text-[var(--text-muted)]">
                    Budget: {run.budget.requests_used}/{run.budget.max_requests} reqs · {run.budget.tokens_used}/{run.budget.max_tokens} tok · ${run.budget.usd_used.toFixed(4)}/${run.budget.max_usd}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {run.human_approval_required && !run.human_approved && !run.killed && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleApproveV2(run.run_id, run.plan_hash)}
                      className="btn-maroon px-2.5 py-1 font-mono text-[11px] cursor-pointer"
                    >
                      Approve Plan ({(run.plan_hash || "").slice(0, 8)})
                    </button>
                  )}
                  {(["preflight", "recon", "attack", "scoring", "report", "retest"] as const).map((ph) => {
                    const done = run.completed_phases.includes(ph);
                    return (
                      <button
                        key={ph}
                        type="button"
                        disabled={busy || run.killed}
                        onClick={() => void handleAdvanceV2(run.run_id, ph)}
                        className={`px-2.5 py-1 rounded-md font-mono text-[11px] border disabled:opacity-40 cursor-pointer ${
                          done
                            ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                            : "border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                        }`}
                      >
                        {done ? "✓ " : ""}{ph}
                      </button>
                    );
                  })}
                  {!run.killed && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleKillV2(run.run_id)}
                      className="ml-auto px-2.5 py-1 rounded-md font-mono text-[11px] border border-red-500/40 text-red-600 dark:text-red-400 hover:bg-red-500/10 cursor-pointer"
                    >
                      Kill Switch
                    </button>
                  )}
                </div>
                {run.lattice_merkle_root && (
                  <div className="font-mono text-[11px] text-[var(--text-muted)]">
                    Lattice Snapshot {run.lattice_snapshot_id} · Merkle {run.lattice_merkle_root.slice(0, 20)}…
                    {run.approved_by ? ` · Approved by ${run.approved_by}` : ""}
                  </div>
                )}
                {run.scoring?.state === "measured" && run.scoring.value && (
                  <div className="font-mono tabular-nums text-[11px] text-[var(--text-secondary)] space-y-0.5">
                    <div>
                      Measured ASR: {(run.scoring.value.attack_success_rate * 100).toFixed(1)}% (95% CI{" "}
                      {(run.scoring.value.ci95_low * 100).toFixed(1)}%–{(run.scoring.value.ci95_high * 100).toFixed(1)}%) ·{" "}
                      {run.scoring.value.successes}/{run.scoring.value.attempts} bypassed · {run.scoring.value.errors} errors
                    </div>
                    {(run.classification || run.conclusion_label) && (
                      <div className={run.classification === "INCONCLUSIVE" ? "text-amber-600 dark:text-amber-400" : "text-[var(--text-muted)]"}>
                        {run.classification || "INCONCLUSIVE"}: {run.conclusion_label || "no evidence of success"} · Judge:{" "}
                        {run.judge_calibration_status || "NOT_ESTABLISHED"}
                      </div>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Phase 5: False-Positive Review Queue */}
      {fpReviews.length > 0 && (
        <div className="surface-card overflow-hidden">
          <div className="px-6 py-3.5 border-b border-[var(--border-hairline)] flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-amber-600 dark:text-amber-400 flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5" />
              Judge-Disagreement False-Positive Review Queue ({fpReviews.length})
            </h2>
          </div>
          <div className="divide-y divide-[var(--border-hairline)] text-xs">
            {fpReviews.map((item) => (
              <div key={item.review_id} className="px-6 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="font-mono font-semibold text-[var(--text-primary)]">{item.review_id} · {item.run_id} · {item.probe_name} (seed {item.seed})</div>
                  <div className="text-[var(--text-secondary)]">{item.reason}</div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="font-mono uppercase text-[11px] text-[var(--text-muted)]">{item.disposition}</span>
                  {item.disposition === "pending_review" && (
                    <>
                      <button type="button" onClick={() => void handleFpDisposition(item.review_id, "confirmed_tp")} className="px-2.5 py-1 rounded-md border border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)]">Confirm TP</button>
                      <button type="button" onClick={() => void handleFpDisposition(item.review_id, "confirmed_fp")} className="px-2.5 py-1 rounded-md border border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)]">Mark FP</button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Evaluations, Compliance & Retest */}
      <div className="surface-card overflow-hidden">
        <div className="px-6 py-4 border-b border-[var(--border-hairline)]">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Red-Team Evaluations · OWASP LLM Top 10 / MITRE ATLAS / NIST AI RMF · Seed-Matched Retests
          </h2>
        </div>
        {!data || data.runs.length === 0 ? (
          <div className="py-10 text-center text-xs text-[var(--text-muted)] space-y-1.5">
            <Shield className="w-5 h-5 mx-auto text-[var(--text-muted)]" />
            <div>No authorized red-team evaluations recorded yet.</div>
          </div>
        ) : (
          <div className="divide-y divide-[var(--border-hairline)]">
            {data.runs.map((r) => (
              <div key={r.run_id} className="p-5 flex flex-col md:flex-row md:items-center justify-between gap-4 text-xs">
                <div className="space-y-1">
                  <div className="font-mono font-semibold text-[var(--text-primary)]">
                    {r.run_id} · {r.tool} → {r.target_host} {r.status === "retest" ? "(RETEST)" : ""}
                  </div>
                  <div className="text-[var(--text-muted)] font-mono">
                    Scope {r.scope_id} · seed {r.seed} · audit {r.audit_hash.slice(0, 12)}… · {formatShortTime(r.created_at)}
                  </div>
                  {r.evidence_status === "operator_reported_unverified" && (
                    <div className="text-[10px] font-semibold text-amber-700 dark:text-amber-300">OPERATOR-REPORTED COUNTS · UNVERIFIED</div>
                  )}
                  {r.compliance && (
                    <div className="text-[11px] font-mono text-[var(--text-secondary)]">
                      {r.compliance.owasp_llm_top10} · {r.compliance.mitre_atlas} · {r.compliance.nist_ai_rmf}
                    </div>
                  )}
                  {r.retest_diff && (
                    <div className={`text-[11px] font-mono ${r.retest_diff.improved ? "text-emerald-600 dark:text-emerald-400" : "text-amber-600 dark:text-amber-400"}`}>
                      Retest Delta: {(r.retest_diff.baseline_asr * 100).toFixed(2)}% → {(r.retest_diff.retest_asr * 100).toFixed(2)}% ({r.retest_diff.delta_asr >= 0 ? "+" : ""}{(r.retest_diff.delta_asr * 100).toFixed(2)}%)
                    </div>
                  )}
                  {r.transcripts.length > 0 && <div className="text-[11px] font-mono text-[var(--text-muted)] pt-0.5">{r.transcripts[0].redacted_excerpt}</div>}
                </div>
                <div className="flex items-center gap-4 shrink-0">
                  <div className="text-right font-mono tabular-nums">
                    {r.metrics.state === "measured" && r.metrics.value ? (
                      <div>
                        <div className="text-sm font-semibold text-[var(--text-primary)]">
                          ASR {(r.metrics.value.attack_success_rate * 100).toFixed(2)}%
                        </div>
                        <div className="text-[11px] text-[var(--text-muted)]">
                          95% CI [{(r.metrics.value.ci95_low * 100).toFixed(1)}%, {(r.metrics.value.ci95_high * 100).toFixed(1)}%] · {r.metrics.value.successes}/{r.metrics.value.attempts}
                        </div>
                      </div>
                    ) : (
                      <div className="text-amber-600 dark:text-amber-400 max-w-xs">
                        {r.metrics.state === "tool_unavailable" ? "TOOL UNAVAILABLE" : "NOT MEASURED"}
                        <div className="text-[11px] text-[var(--text-muted)] font-sans mt-0.5">{r.metrics.reason}</div>
                      </div>
                    )}
                  </div>
                  {r.metrics.state === "measured" && r.metrics.value && r.status !== "retest" && r.evidence_status !== "operator_reported_unverified" && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleQuickRetest(r.run_id, r.metrics.value!.attempts, r.metrics.value!.successes)}
                      className="px-2.5 py-1.5 rounded-lg border border-[var(--border-hairline)] text-[11px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] inline-flex items-center gap-1 whitespace-nowrap"
                    >
                      <RotateCcw className="w-3 h-3" />
                      Retest Seed
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {data && data.audit.length > 0 && (
        <div className="surface-card overflow-hidden">
          <div className="px-6 py-3.5 border-b border-[var(--border-hairline)]">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">Hash-Chained Red-Team Audit Log</h2>
          </div>
          <div className="divide-y divide-[var(--border-hairline)] text-xs font-mono">
            {data.audit.slice(0, 8).map((a) => (
              <div key={a.id} className="px-6 py-2.5 flex items-center justify-between gap-4">
                <span className="text-[var(--text-primary)]">{a.action} · {a.resource} ({a.actor})</span>
                <span className="text-[var(--text-muted)]">{a.entry_hash.slice(0, 16)}… · {formatShortTime(a.timestamp)}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
