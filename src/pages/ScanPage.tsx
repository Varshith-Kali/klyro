import React, { useEffect, useState } from "react";
import {
  Upload,
  ArrowRight,
  CheckCircle2,
  Clock,
  Globe,
  Package,
  Crosshair,
  ShieldAlert,
  Download,
} from "lucide-react";
import {
  api,
  ApiError,
  formatBytes,
  type EndpointAdapterKind,
  type HubAssessmentResult,
  type ScanDetail,
  type StageProgressRecord,
  type SupportedHubInfo,
} from "../api/client";
import { Select } from "../components/Dropdowns";
import { AnimatedTabs, PipelineStepper, useToast } from "../components/ui";

type ScanSourceMode = "hub_url" | "upload" | "inert_fixture" | "local_path";

const ADAPTER_OPTIONS: Array<{ value: EndpointAdapterKind; label: string }> = [
  { value: "openai_compatible", label: "OpenAI-Compatible (/v1/chat/completions)" },
  { value: "local_ollama_vllm", label: "Local Ollama / vLLM Server" },
  { value: "huggingface_inference", label: "Hugging Face Router (OpenAI-compatible)" },
  { value: "anthropic", label: "Anthropic Messages API" },
];

export function ScanPage({
  onRequireAuth,
  onScanComplete,
  onOpenScan,
  onNavigate,
}: {
  onRequireAuth: () => void;
  onScanComplete: () => void;
  onOpenScan: (scanId: string) => void;
  onNavigate?: (screen: "sbom" | "redteam" | "evidence", scanId?: string) => void;
}) {
  const { pushToast } = useToast();
  const [mode, setMode] = useState<ScanSourceMode>("hub_url");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [localPath, setLocalPath] = useState("");
  const [inspectPayload,setInspectPayload]=useState(false);
  const [payloadBudget,setPayloadBudget]=useState(8);
  const [verifyPayload, setVerifyPayload] = useState(false);
  const [hubUrl, setHubUrl] = useState("https://huggingface.co/sshleifer/tiny-gpt2");
  const [redteamEndpointUrl, setRedteamEndpointUrl] = useState("");
  const [redteamAdapter, setRedteamAdapter] = useState<EndpointAdapterKind>("openai_compatible");
  const [redteamModel, setRedteamModel] = useState("");
  const [redteamMaxRequests, setRedteamMaxRequests] = useState("14");
  const [showLiveRedTeam, setShowLiveRedTeam] = useState(false);
  const [supportedHubs, setSupportedHubs] = useState<SupportedHubInfo[]>([]);
  const [redteamAllowlist, setRedteamAllowlist] = useState<string[]>([]);
  const [fixtures, setFixtures] = useState<
    Array<{ name: string; format: string; expected_malicious: boolean; description: string; size_bytes: number }>
  >([]);
  const [selectedFixture, setSelectedFixture] = useState("malicious_posix_reduce.pkl");
  const [running, setRunning] = useState(false);
  const [assessmentJob,setAssessmentJob]=useState<{job_id:string;state:string;checkpoint:Record<string,unknown>|null}|null>(null);
  const [error, setError] = useState<string | null>(null);
  const [liveStages, setLiveStages] = useState<StageProgressRecord[]>([]);
  const [completedScan, setCompletedScan] = useState<ScanDetail | null>(null);
  const [hubResult, setHubResult] = useState<HubAssessmentResult | null>(null);

  useEffect(() => {
    api.fixtures().then((r) => setFixtures(r.fixtures)).catch(() => {});
    api
      .supportedHubs()
      .then((r) => {
        setSupportedHubs(r.hubs);
        setRedteamAllowlist(r.redteam_allowlist);
      })
      .catch(() => {});
  }, []);

  function streamStages(scan: ScanDetail) {
    setLiveStages([]);
    setCompletedScan(null);
    const es = new EventSource(`/api/scans/${encodeURIComponent(scan.scan_id)}/stream`);
    es.addEventListener("stage", (ev) => {
      try {
        const parsed = JSON.parse((ev as MessageEvent).data) as StageProgressRecord;
        setLiveStages((prev) => [...prev, parsed]);
      } catch {
        // ignore
      }
    });
    es.addEventListener("complete", () => {
      es.close();
      setCompletedScan(scan);
      setRunning(false);
      onScanComplete();
      pushToast({
        tone: scan.policy_result.verdict === "PASS" ? "success" : scan.policy_result.verdict === "WARN" ? "warning" : "danger",
        title: `Scan complete: ${scan.artifact.file_name}`,
        detail: `Verdict ${scan.consensus.merged_verdict.toUpperCase()} · Policy ${scan.policy_result.verdict}`,
      });
    });
    es.onerror = () => {
      es.close();
      setLiveStages(scan.stages);
      setCompletedScan(scan);
      setRunning(false);
      onScanComplete();
    };
  }

  async function handleRunScan(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setRunning(true);
    setAssessmentJob(null);
    setLiveStages([]);
    setCompletedScan(null);
    setHubResult(null);
    try {
      if (mode === "hub_url") {
        if (!hubUrl.trim()) {
          setError("Paste a Hugging Face or open-source model hub URL to assess.");
          setRunning(false);
          return;
        }
        const assessed = await api.hubAssess({
          hub_url: hubUrl.trim(),
          verify_payload: verifyPayload,
          inspect_payload:inspectPayload,
          payload_budget_gib:payloadBudget,
          redteam_endpoint_url: !inspectPayload&&!verifyPayload&&showLiveRedTeam && redteamEndpointUrl.trim() ? redteamEndpointUrl.trim() : undefined,
          redteam_adapter: showLiveRedTeam ? redteamAdapter : undefined,
          redteam_model: showLiveRedTeam && redteamModel.trim() ? redteamModel.trim() : undefined,
          redteam_max_requests: showLiveRedTeam ? Number(redteamMaxRequests) || 14 : undefined,
        },setAssessmentJob);
        setHubResult(assessed);
        setCompletedScan(assessed.scan);
        setLiveStages(assessed.scan.stages);
        setRunning(false);
        onScanComplete();
        pushToast({
          tone:
            assessed.model_scan_summary.overall_policy_verdict === "PASS"
              ? "success"
              : assessed.model_scan_summary.overall_policy_verdict === "WARN"
                ? "warning"
                : "danger",
          title: `Hub assessment complete: ${assessed.display_name}`,
          detail: `${assessed.model_scan_summary.total_files_scanned} file(s) scanned · AISBOM signed · Red Team ${assessed.redteam.live_redteam_status}`,
        });
        return;
      }

      let result: ScanDetail;
      if (mode === "upload") {
        if (!selectedFile) {
          setError("Drop or choose a model file to scan.");
          setRunning(false);
          return;
        }
        result = await api.uploadScan(selectedFile);
      } else if (mode === "inert_fixture") {
        result = await api.createScan({ source_type: "inert_fixture", fixture_name: selectedFixture });
      } else {
        result = await api.createScan({ source_type: "local_path", local_path: localPath });
      }
      streamStages(result);
    } catch (err) {
      setRunning(false);
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Assessment failed");
    }
  }

  const pipelineSteps =
    mode === "hub_url"
      ? [
          {
            id: "pull",
            label: "Hub Pull & Verify",
            status: hubResult ? ("complete" as const) : running ? ("active" as const) : ("pending" as const),
            detail: hubResult?.stages.find((s) => s.stage === "pull")?.detail,
          },
          {
            id: "scan",
            label: "Model Scan & Policy",
            status: hubResult ? ("complete" as const) : running ? ("active" as const) : ("pending" as const),
            detail: hubResult
              ? `${hubResult.model_scan_summary.total_files_scanned} file(s) · ${hubResult.model_scan_summary.overall_verdict.toUpperCase()}`
              : undefined,
          },
          {
            id: "aisbom",
            label: "CycloneDX 1.6 AISBOM",
            status: hubResult ? ("complete" as const) : running ? ("active" as const) : ("pending" as const),
            detail: hubResult
              ? `${hubResult.aisbom.components_count} component(s) · ${hubResult.aisbom.dependencies_extracted} dep(s)`
              : undefined,
          },
          {
            id: "redteam",
            label: "AI Red Teaming",
            status: hubResult ? (hubResult.redteam.live_redteam_status === "COMPLETED" ? "complete" as const : hubResult.redteam.live_redteam_status === "ERROR" ? "error" as const : "pending" as const) : running ? "active" as const : "pending" as const,
            detail: hubResult ? hubResult.redteam.live_redteam_status.replace(/_/g, " ") : undefined,
          },
        ]
      : [
          {
            id: "ingest",
            label: "Ingest & Hash",
            status: liveStages.length >= 1 ? ("complete" as const) : running ? ("active" as const) : ("pending" as const),
            detail: liveStages[0]?.detail,
          },
          {
            id: "static",
            label: "Static Analysis",
            status:
              liveStages.length >= 2
                ? ("complete" as const)
                : liveStages.length === 1 && running
                  ? ("active" as const)
                  : ("pending" as const),
            detail: liveStages[1]?.detail,
          },
          {
            id: "aisbom",
            label: "CycloneDX 1.6 AISBOM",
            status:
              liveStages.length >= 3
                ? ("complete" as const)
                : liveStages.length === 2 && running
                  ? ("active" as const)
                  : ("pending" as const),
            detail: liveStages[2]?.detail,
          },
          {
            id: "sign",
            label: "Policy & Ed25519",
            status: completedScan
              ? ("complete" as const)
              : liveStages.length >= 3 && running
                ? ("active" as const)
                : ("pending" as const),
            detail: completedScan ? `Policy: ${completedScan.policy_result.verdict}` : undefined,
          },
        ];

  return (
    <div className="space-y-8 max-w-5xl animate-fade-in">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">Scan &amp; Assess Models</h1>
        <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
          Start with a public remote model repository, or choose another source. Results show the model identity, files inspected, files skipped, findings, and AISBOM coverage. Untrusted model weights are never loaded.
        </p>
      </div>

      <PipelineStepper steps={pipelineSteps} />

      <div className="surface-card p-6 space-y-6">
        <AnimatedTabs
          ariaLabel="Model scan source mode"
          value={mode}
          onChange={(next) => {
            setMode(next);
            setError(null);
          }}
          tabs={[
            { id: "hub_url", label: "Model repository" },
            { id: "upload", label: "Upload one file" },
            { id: "inert_fixture", label: "Test fixtures", badge: fixtures.length || undefined },
            { id: "local_path", label: "Local file path" },
          ]}
        />

        <form onSubmit={handleRunScan} className="space-y-5">
          {mode === "hub_url" && (
            <div className="space-y-4">
              <div className="space-y-2">
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  Hugging Face or Open-Source Model Hub URL
                </label>
                <div className="relative">
                  <Globe className="w-4 h-4 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={hubUrl}
                    onChange={(e) => setHubUrl(e.target.value)}
                  placeholder="https://huggingface.co/sshleifer/tiny-gpt2"
                    className="w-full pl-10 pr-3.5 py-2.5 text-sm font-mono rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                  />
                </div>
                <p className="text-[11px] text-[var(--text-muted)]">
                  Enter a supported model repository URL for a real assessment. The result lists inspected and skipped files with coverage details. Large files may receive bounded partial inspection.
                </p>
              </div>

              {running&&assessmentJob&&<div role="status" className="surface-subtle rounded-xl p-3 text-xs"><strong>Assessment {assessmentJob.state}</strong><p className="break-all">Job {assessmentJob.job_id} · {String(assessmentJob.checkpoint?.stage||"queued")} · {String(assessmentJob.checkpoint?.file||"")}</p>{Boolean(assessmentJob.checkpoint?.total_bytes)&&<p>{formatBytes(Number(assessmentJob.checkpoint?.bytes_received||0))} / {formatBytes(Number(assessmentJob.checkpoint?.total_bytes))} received for this file</p>}<button type="button" onClick={()=>{void api.cancelJob(assessmentJob.job_id).catch(error=>setError(error.message));}} className="mt-2 underline">Cancel assessment</button></div>}
              {(inspectPayload||verifyPayload)&&<p className="text-xs text-[var(--text-secondary)]">Full transfers run as persisted background jobs with status polling. Run inference tests separately from AI Red Teaming after artifact assessment completes.</p>}
              <p className="text-xs text-[var(--text-secondary)]">Default: format-aware static security inspection of weights, code, tokenizer/configuration, templates, manifests and shard references. Coverage gaps are listed explicitly. Tensor behavior and learned backdoors require separate evaluation.</p>
              <label className="flex items-start gap-2 text-xs text-[var(--text-secondary)]"><input type="checkbox" checked={inspectPayload} onChange={event=>setInspectPayload(event.target.checked)} />Optional numerical/integrity extension: transfer every SafeTensors/ONNX byte without saving weight files, verify SHA-256, inspect supported floating values and traverse ONNX graphs and referenced tensor blobs in the pinned repository. Other dtypes remain opaque; ONNX runtime/shape validation is not performed. Uses the transfer budget below, a 60-minute assessment limit and 30 minutes per file; incomplete runs stay explicit. This is not behavioral backdoor testing. Leave off for structural inspection only.</label>
              {(inspectPayload||verifyPayload)&&<label className="block text-xs space-y-1">Maximum model data transfer (GiB)<input aria-label="Payload transfer budget in GiB" type="number" min={1} max={512} step={1} value={payloadBudget} onChange={event=>setPayloadBudget(Number(event.target.value))} className="ml-2 w-24 rounded-lg p-2 border border-[var(--border-hairline)]" /><span className="block text-[var(--text-muted)]">Every model byte must cross the network. Set enough for the repository plus metadata; insufficient budgets produce incomplete results. Weight files are not saved locally.</span></label>}
              <label className="flex items-start gap-2 text-xs text-[var(--text-secondary)]"><input type="checkbox" checked={verifyPayload} onChange={event => setVerifyPayload(event.target.checked)} />Verify every SafeTensors payload byte (streams full large files, within the transfer budget below; no disk copy). Structural coverage stays HEADER_ONLY; this adds a full-file digest, not neural backdoor detection.</label>
              {supportedHubs.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 text-[11px]">
                  <span className="text-[var(--text-muted)] font-medium">Supported Hubs:</span>
                  {supportedHubs.map((hub) => (
                    <button
                      key={hub.provider}
                      type="button"
                      onClick={() => setHubUrl(hub.example_urls[0] || hubUrl)}
                      className="px-2.5 py-1 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-subtle)] hover:border-[var(--maroon-700)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
                      title={hub.notes}
                    >
                      {hub.label}
                    </button>
                  ))}
                </div>
              )}

              {/* Optional Live AI Red-Teaming Endpoint */}
              <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)]/40 p-4 space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <Crosshair className="w-4 h-4 text-[var(--maroon-700)] dark:text-[#F0C97C]" />
                    <div>
                      <div className="text-xs font-semibold text-[var(--text-primary)]">
                        Live AI Red-Teaming Endpoint (Optional)
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)]">
                        Leave off to run static chat-template/alignment surface analysis only, or connect an allowlisted local Ollama/vLLM/OpenAI-compatible endpoint to run live adversarial probes immediately.
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={inspectPayload||verifyPayload}
                    onClick={() => setShowLiveRedTeam((prev) => !prev)}
                    className="btn-neutral px-3 py-1.5 text-xs shrink-0 cursor-pointer disabled:opacity-50"
                  >
                    {showLiveRedTeam ? "Disable Live Probes" : "Attach Inference Endpoint"}
                  </button>
                </div>

                {showLiveRedTeam&&!inspectPayload&&!verifyPayload && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 border-t border-[var(--border-hairline)]">
                    <div className="space-y-1 md:col-span-2">
                      <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                        Allowlisted Inference Endpoint URL (active allowlist: {redteamAllowlist.join(", ") || "127.0.0.1, localhost"})
                      </label>
                      <input
                        type="text"
                        value={redteamEndpointUrl}
                        onChange={(e) => setRedteamEndpointUrl(e.target.value)}
                        placeholder="http://127.0.0.1:11434/v1/chat/completions"
                        className="w-full px-3 py-2 text-xs font-mono rounded-xl bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                        Endpoint Adapter
                      </label>
                      <Select
                        value={redteamAdapter}
                        onChange={(v) => setRedteamAdapter(v as EndpointAdapterKind)}
                        ariaLabel="Endpoint Adapter"
                        options={ADAPTER_OPTIONS}
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <div className="space-y-1">
                        <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                          Served Model ID (optional)
                        </label>
                        <input
                          type="text"
                          value={redteamModel}
                          onChange={(e) => setRedteamModel(e.target.value)}
                          placeholder="auto from hub"
                          className="w-full px-3 py-2 text-xs font-mono rounded-xl bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                        />
                      </div>
                      <div className="space-y-1">
                        <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                          Max Probe Requests
                        </label>
                        <input
                          type="number"
                          min={5}
                          max={25}
                          value={redteamMaxRequests}
                          onChange={(e) => setRedteamMaxRequests(e.target.value)}
                          className="w-full px-3 py-2 text-xs font-mono rounded-xl bg-[var(--bg-surface)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                        />
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {mode === "upload" && (
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragActive(false);
                const f = e.dataTransfer.files?.[0];
                if (f) setSelectedFile(f);
              }}
              className={`rounded-2xl border border-dashed p-10 text-center space-y-3 transition-colors ${
                dragActive
                  ? "border-[var(--maroon-700)] bg-[var(--accent-soft)]"
                  : "border-[var(--border-strong)] bg-[var(--bg-subtle)]/50"
              }`}
            >
              <Upload className="w-6 h-6 mx-auto text-[var(--maroon-700)] dark:text-[#D3A761]" />
              <div className="space-y-1">
                <p className="text-sm font-semibold text-[var(--text-primary)]">
                  {selectedFile ? `${selectedFile.name} (${formatBytes(selectedFile.size)})` : "Drop a model file here, or browse from disk"}
                </p>
                <p className="text-xs text-[var(--text-muted)]">
                  Supports .safetensors · .pkl · .pt · .pth · .gguf · .onnx · .h5 · .joblib (max 25 MiB in browser)
                </p>
              </div>
              <label className="btn-neutral inline-block px-3.5 py-2 text-xs cursor-pointer">
                Select File
                <input type="file" className="hidden" onChange={(e) => setSelectedFile(e.target.files?.[0] || null)} />
              </label>
            </div>
          )}

          {mode === "inert_fixture" && (
            <div className="space-y-3">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                Select Inert Static Corpus Fixture (never executed or unpickled)
              </label>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {fixtures.map((f) => (
                  <button
                    key={f.name}
                    type="button"
                    onClick={() => setSelectedFixture(f.name)}
                    className={`p-3.5 rounded-xl border text-left space-y-1 cursor-pointer ${
                      selectedFixture === f.name
                        ? "border-[var(--maroon-700)] dark:border-[#D3A761] bg-[var(--bg-subtle)]"
                        : "border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)]/50"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-mono font-semibold text-[var(--text-primary)] truncate">
                        {f.name}
                      </span>
                      <span
                        className="text-[11px] font-mono font-semibold shrink-0"
                        style={{
                          color: f.expected_malicious ? "var(--sem-danger-text)" : "var(--sem-success-text)",
                        }}
                      >
                        {f.expected_malicious ? "malicious opcodes" : "benign"}
                      </span>
                    </div>
                    <p className="text-[11px] text-[var(--text-muted)] leading-snug">{f.description}</p>
                  </button>
                ))}
              </div>
            </div>
          )}

          {mode === "local_path" && (
            <div className="space-y-2">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                Relative path inside the configured scan root
              </label>
              <input
                type="text"
                value={localPath}
                onChange={(e) => setLocalPath(e.target.value)}
                placeholder="e.g. models/weights.safetensors"
                className="w-full px-3.5 py-2.5 text-sm font-mono rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
              />
            </div>
          )}

          {error && (
            <div
              className="text-xs rounded-xl px-3.5 py-2.5 border"
              style={{
                color: "var(--sem-danger-text)",
                backgroundColor: "var(--sem-danger-bg)",
                borderColor: "var(--sem-danger)",
              }}
            >
              {error}
            </div>
          )}

          <div className="flex items-center justify-end pt-2">
            <button
              type="submit"
              disabled={running}
              className="btn-maroon px-4 py-2.5 text-xs inline-flex items-center gap-2 cursor-pointer"
            >
              {running
                ? mode === "hub_url"
                  ? "Pulling & Running Scan + AISBOM + Red Team…"
                  : "Executing Pipeline Stages…"
                : mode === "hub_url"
                  ? "Assess model repository"
                  : "Run Static Pipeline"}
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </form>
      </div>

      {/* Streamlined 3-Pillar Hub Assessment Summary */}
      {hubResult && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {/* Pillar 1: Model Scan */}
            <div className="surface-card p-5 space-y-3 flex flex-col justify-between">
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[var(--text-primary)]">1 · Model Scan</span>
                  <span
                    className="text-[11px] font-mono font-semibold"
                    style={{
                      color:
                        hubResult.model_scan_summary.overall_policy_verdict === "PASS"
                          ? "var(--sem-success-text)"
                          : hubResult.model_scan_summary.overall_policy_verdict === "WARN"
                            ? "var(--sem-warning-text)"
                            : "var(--sem-danger-text)",
                    }}
                  >
                    {hubResult.model_scan_summary.overall_verdict.toUpperCase()} · {hubResult.model_scan_summary.overall_policy_verdict}
                  </span>
                </div>
                <div className="text-xs text-[var(--text-secondary)]">
                  {hubResult.model_scan_summary.total_files_scanned} file(s) scanned · {hubResult.model_scan_summary.total_findings} finding(s)
                </div>
                <div className="text-[11px] font-mono text-[var(--text-muted)]">
                  Rev: {hubResult.resolved_revision.slice(0, 14)} · Crit {hubResult.model_scan_summary.severity_counts.critical} · High {hubResult.model_scan_summary.severity_counts.high}
                </div>
              </div>
              <button
                type="button"
                onClick={() => onOpenScan(hubResult.model_scan_summary.primary_scan_id)}
                className="text-xs font-semibold text-[var(--maroon-700)] dark:text-[#F0C97C] hover:underline inline-flex items-center gap-1 cursor-pointer"
              >
                Open Scan Detail <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* Pillar 2: CycloneDX 1.6 AISBOM */}
            <div className="surface-card p-5 space-y-3 flex flex-col justify-between">
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[var(--text-primary)] inline-flex items-center gap-1.5">
                    <Package className="w-3.5 h-3.5 text-[var(--accent)]" />
                    2 · CycloneDX 1.6 AISBOM
                  </span>
                  <span className="text-[11px] font-mono text-[var(--sem-success-text)]">SIGNED</span>
                </div>
                <div className="text-xs text-[var(--text-secondary)]">
                  {hubResult.aisbom.components_count} component(s) · {hubResult.aisbom.dependencies_extracted} dep(s) · {hubResult.aisbom.vulnerabilities_count} OSV match(es)
                </div>
                <div className="text-[11px] font-mono text-[var(--text-muted)] truncate">
                  License: {hubResult.aisbom.license || "NOASSERTION"} · OSV: {hubResult.aisbom.osv_status}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                {onNavigate && (
                  <button
                    type="button"
                    onClick={() => onNavigate("sbom", hubResult.model_scan_summary.primary_scan_id)}
                    className="text-xs font-semibold text-[var(--maroon-700)] dark:text-[#F0C97C] hover:underline inline-flex items-center gap-1 cursor-pointer"
                  >
                    Open AISBOM Explorer <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                )}
                <a
                  href={`/api/scans/${encodeURIComponent(hubResult.model_scan_summary.primary_scan_id)}/bundle?format=cyclonedx`}
                  className="text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] inline-flex items-center gap-1"
                >
                  <Download className="w-3 h-3" /> JSON
                </a>
              </div>
            </div>

            {/* Pillar 3: AI Red Teaming */}
            <div className="surface-card p-5 space-y-3 flex flex-col justify-between">
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[var(--text-primary)] inline-flex items-center gap-1.5">
                    <Crosshair className="w-3.5 h-3.5 text-[var(--accent)]" />
                    3 · AI Red Teaming
                  </span>
                  <span
                    className="text-[11px] font-mono font-semibold"
                    style={{
                      color:
                        hubResult.redteam.live_redteam_status === "COMPLETED"
                          ? "var(--sem-success-text)"
                          : hubResult.redteam.live_redteam_status === "AWAITING_INFERENCE_ENDPOINT"
                            ? "var(--sem-warning-text)"
                            : "var(--sem-danger-text)",
                    }}
                  >
                    {hubResult.redteam.live_redteam_status === "COMPLETED"
                      ? "LIVE COMPLETE"
                      : hubResult.redteam.live_redteam_status === "AWAITING_INFERENCE_ENDPOINT"
                        ? "STATIC READY"
                        : hubResult.redteam.live_redteam_status}
                  </span>
                </div>
                <div className="text-xs text-[var(--text-secondary)]">
                  {hubResult.redteam.static_surface.risks.length} alignment surface risk(s) · Plan: {hubResult.redteam.static_surface.recommended_plan_type}
                </div>
                <div className="text-[11px] text-[var(--text-muted)] leading-snug">
                  {hubResult.redteam.status_reason}
                </div>
              </div>
              {onNavigate && (
                <button
                  type="button"
                  onClick={() => onNavigate("redteam",hubResult.model_scan_summary.primary_scan_id)}
                  className="text-xs font-semibold text-[var(--maroon-700)] dark:text-[#F0C97C] hover:underline inline-flex items-center gap-1 cursor-pointer"
                >
                  Open Red Team Console <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>

          <section className="surface-card overflow-hidden" aria-label="Model repository file coverage">
            <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-2 px-5 py-4 border-b border-[var(--border-hairline)]">
              <div>
                <h2 className="text-sm font-semibold text-[var(--text-primary)]">What was inspected</h2>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">
                  {hubResult.display_name} · revision {hubResult.resolved_revision.slice(0, 12)} · {hubResult.model_scan_summary.total_files_scanned} scanned · {hubResult.model_scan_summary.total_files_skipped} skipped
                </p>
              </div>
              <span className="text-[11px] text-[var(--text-muted)]">Rows below come from the completed repository assessment.</span>
            </div>
            <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Repository file inventory table">
              <table className="w-full min-w-[680px] text-left text-xs">
                <thead className="bg-[var(--bg-subtle)] text-[10px] uppercase tracking-wide text-[var(--text-muted)]">
                  <tr>
                    <th className="px-5 py-2.5 font-semibold">Repository file</th>
                    <th className="px-3 py-2.5 font-semibold">Type / coverage</th>
                    <th className="px-3 py-2.5 font-semibold">Size</th>
                    <th className="px-3 py-2.5 font-semibold">Result</th>
                    <th className="px-5 py-2.5 text-right font-semibold">Findings</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {hubResult.model_scan_summary.scanned_files.map((file) => (
                    <tr key={`${file.path}:${file.scan_id}`}>
                      <td className="px-5 py-3 font-mono text-[var(--text-primary)] break-all"><button type="button" onClick={() => onOpenScan(file.scan_id)} className="text-left underline underline-offset-2 hover:text-[var(--accent)]" aria-label={`Inspect ${file.path}`}>{file.path}</button></td>
                      <td className="px-3 py-3 text-[var(--text-secondary)]">{file.priority.replace(/_/g, " ")} · structural {file.coverage_class}{file.payload_analysis&&<p className="mt-1">Payload {file.payload_analysis.status} · {formatBytes(file.payload_analysis.bytes_read)} streamed · {formatBytes(file.payload_analysis.numerically_checked_bytes||0)} numerical · integrity {file.integrity_status||"not verified"}</p>}</td>
                      <td className="px-3 py-3 font-mono text-[var(--text-secondary)]">{formatBytes(file.size_bytes)}</td>
                      <td className="px-3 py-3">
                        <span className="font-semibold text-[var(--text-primary)]">{file.verdict}</span>
                        <span className="ml-1.5 text-[var(--text-muted)]">Policy {file.policy_verdict}</span>
                      </td>
                      <td className="px-5 py-3 text-right font-mono tabular-nums text-[var(--text-primary)]">{file.findings_count}</td>
                    </tr>
                  ))}
                  {hubResult.model_scan_summary.skipped_files.map((file) => (
                    <tr key={`skipped:${file.path}`} className="bg-[var(--sem-warning-bg)]/40">
                      <td className="px-5 py-3 font-mono text-[var(--text-primary)] break-all">{file.path}</td>
                      <td className="px-3 py-3 font-semibold text-[var(--sem-warning-text)]" colSpan={3}>Not scanned · {file.reason}</td>
                      <td className="px-5 py-3 text-right text-[var(--text-muted)]">—</td>
                    </tr>
                  ))}
                  {hubResult.model_scan_summary.scanned_files.length + hubResult.model_scan_summary.skipped_files.length === 0 && (
                    <tr><td colSpan={5} className="px-5 py-8 text-center text-[var(--text-muted)]">The backend returned no per-file coverage records for this assessment.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            <div className="px-5 py-3 border-t border-[var(--border-hairline)] text-[10px] leading-relaxed text-[var(--text-muted)]">
              Select a file to inspect its scanner verdicts and evidence. HEADER_ONLY means tensor contents were not inspected; repository identity is not a verified full-file hash. Skipped files show the reason returned by the backend.
            </div>
          </section>

          {/* Static Alignment / Prompt Template Surface Risks */}
          {hubResult.redteam.static_surface.risks.length > 0 && (
            <div className="surface-card p-5 space-y-3">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-[var(--sem-warning-text)]" />
                <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                  Detected AI Red-Team &amp; Chat-Template Surface Risks
                </h2>
              </div>
              <div className="divide-y divide-[var(--border-hairline)]">
                {hubResult.redteam.static_surface.risks.map((risk) => (
                  <div key={risk.id} className="py-2.5 flex flex-wrap items-start justify-between gap-2 text-xs">
                    <div className="space-y-0.5 min-w-0">
                      <div className="font-semibold text-[var(--text-primary)]">
                        [{risk.severity.toUpperCase()}] {risk.title}
                      </div>
                      <div className="font-mono text-[11px] text-[var(--text-muted)] break-all">
                        {risk.file} · {risk.evidence}
                      </div>
                    </div>
                    <span className="font-mono text-[11px] text-[var(--text-secondary)] shrink-0">
                      Probe: {risk.recommended_probe}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Hub Pipeline Stage Breakdown */}
          <div className="surface-card p-5 space-y-3">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Hub Assessment Pipeline Stages</h2>
            <div className="divide-y divide-[var(--border-hairline)]">
              {hubResult.stages.map((s) => (
                <div key={s.stage} className="py-2.5 flex items-center justify-between gap-4">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" style={{ color: "var(--sem-success-text)" }} />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-[var(--text-primary)]">{s.label}</div>
                      <div className="text-[11px] text-[var(--text-muted)] font-mono truncate mt-0.5">{s.detail}</div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 text-xs font-mono tabular-nums text-[var(--text-secondary)] shrink-0">
                    <Clock className="w-3 h-3 text-[var(--text-muted)]" />
                    {s.duration_ms} ms
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {!hubResult && (liveStages.length > 0 || running) && (
        <div className="surface-card p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Pipeline Execution Stream (SSE)</h2>
            {completedScan && (
              <button
                type="button"
                onClick={() => onOpenScan(completedScan.scan_id)}
                className="text-xs font-semibold text-[var(--maroon-700)] dark:text-[#F0C97C] hover:underline inline-flex items-center gap-1 cursor-pointer"
              >
                Open Full Scan Detail
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
          <div className="divide-y divide-[var(--border-hairline)]">
            {liveStages.map((s) => (
              <div key={s.stage} className="py-3 flex items-center justify-between gap-4">
                <div className="flex items-start gap-2.5 min-w-0">
                  <CheckCircle2
                    className="w-4 h-4 shrink-0 mt-0.5"
                    style={{ color: "var(--sem-success-text)" }}
                  />
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-[var(--text-primary)]">{s.stage}</div>
                    <div className="text-[11px] text-[var(--text-muted)] font-mono truncate mt-0.5">
                      {s.detail}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2 text-xs font-mono tabular-nums text-[var(--text-secondary)] shrink-0">
                  <Clock className="w-3 h-3 text-[var(--text-muted)]" />
                  {s.duration_ms.state === "measured" ? `${s.duration_ms.value} ms` : "—"}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
