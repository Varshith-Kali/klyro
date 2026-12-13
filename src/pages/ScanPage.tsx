import React, { useEffect, useState } from "react";
import { Upload, ArrowRight, CheckCircle2, Clock } from "lucide-react";
import { api, ApiError, formatBytes, type ScanDetail, type StageProgressRecord } from "../api/client";
import { AnimatedTabs, PipelineStepper, useToast } from "../components/ui";

type ScanSourceMode = "upload" | "inert_fixture" | "local_path" | "huggingface";

export function ScanPage({
  onRequireAuth,
  onScanComplete,
  onOpenScan,
}: {
  onRequireAuth: () => void;
  onScanComplete: () => void;
  onOpenScan: (scanId: string) => void;
}) {
  const { pushToast } = useToast();
  const [mode, setMode] = useState<ScanSourceMode>("upload");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [localPath, setLocalPath] = useState("");
  const [hfRepo, setHfRepo] = useState("google-bert/bert-base-uncased");
  const [fixtures, setFixtures] = useState<
    Array<{ name: string; format: string; expected_malicious: boolean; description: string; size_bytes: number }>
  >([]);
  const [selectedFixture, setSelectedFixture] = useState("malicious_posix_reduce.pkl");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [liveStages, setLiveStages] = useState<StageProgressRecord[]>([]);
  const [completedScan, setCompletedScan] = useState<ScanDetail | null>(null);

  useEffect(() => {
    api.fixtures().then((r) => setFixtures(r.fixtures)).catch(() => {});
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
    setLiveStages([]);
    setCompletedScan(null);
    try {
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
      } else if (mode === "local_path") {
        result = await api.createScan({ source_type: "local_path", local_path: localPath });
      } else {
        result = await api.createScan({ source_type: "huggingface", hf_repo: hfRepo });
      }
      streamStages(result);
    } catch (err) {
      setRunning(false);
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onRequireAuth();
      setError(err instanceof Error ? err.message : "Scan failed");
    }
  }

  const pipelineSteps = [
    {
      id: "ingest",
      label: "Ingest & Hash",
      status: liveStages.length >= 1 ? ("complete" as const) : running ? ("active" as const) : ("pending" as const),
      detail: liveStages[0]?.detail,
    },
    {
      id: "static",
      label: "Static Analysis",
      status: liveStages.length >= 2 ? ("complete" as const) : liveStages.length === 1 && running ? ("active" as const) : ("pending" as const),
      detail: liveStages[1]?.detail,
    },
    {
      id: "sbom",
      label: "CycloneDX 1.6 SBOM",
      status: liveStages.length >= 3 ? ("complete" as const) : liveStages.length === 2 && running ? ("active" as const) : ("pending" as const),
      detail: liveStages[2]?.detail,
    },
    {
      id: "sign",
      label: "Policy & Ed25519",
      status: completedScan ? ("complete" as const) : liveStages.length >= 3 && running ? ("active" as const) : ("pending" as const),
      detail: completedScan ? `Policy: ${completedScan.policy_result.verdict}` : undefined,
    },
  ];

  return (
    <div className="space-y-8 max-w-4xl animate-fade-in">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">Scan a Model</h1>
        <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
          Static byte-level inspection, CycloneDX 1.6 ML-BOM generation, policy evaluation, and Ed25519 signing. Untrusted model files are never executed.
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
            { id: "upload", label: "Upload Artifact" },
            { id: "inert_fixture", label: "Inert Test Corpus", badge: fixtures.length || undefined },
            { id: "local_path", label: "Allowlisted Local Path" },
            { id: "huggingface", label: "Hugging Face Hub" },
          ]}
        />

        <form onSubmit={handleRunScan} className="space-y-5">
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
                placeholder="e.g. Cargo.toml or models/weights.safetensors"
                className="w-full px-3.5 py-2.5 text-sm font-mono rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
              />
            </div>
          )}

          {mode === "huggingface" && (
            <div className="space-y-2">
              <label className="block text-xs font-medium text-[var(--text-secondary)]">
                Hugging Face Model Repository (&lt;org&gt;/&lt;model&gt;)
              </label>
              <input
                type="text"
                value={hfRepo}
                onChange={(e) => setHfRepo(e.target.value)}
                placeholder="organization/model-name@commit-or-branch"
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
              {running ? "Executing Pipeline Stages…" : "Run Static Pipeline"}
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </form>
      </div>

      {(liveStages.length > 0 || running) && (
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
            {completedScan?.hf_repository_scan && (
              <div
                role="status"
                className="mb-3 rounded-xl border px-3.5 py-3 text-xs"
                style={{
                  color: completedScan.hf_repository_scan.weight_coverage_complete ? "var(--sem-success-text)" : "var(--sem-warning-text)",
                  backgroundColor: completedScan.hf_repository_scan.weight_coverage_complete ? "var(--sem-success-bg)" : "var(--sem-warning-bg)",
                  borderColor: completedScan.hf_repository_scan.weight_coverage_complete ? "var(--sem-success)" : "var(--sem-warning)",
                }}
              >
                <div className="font-semibold">
                  Hugging Face weight coverage: {completedScan.hf_repository_scan.scanned_weight_files.length}/
                  {completedScan.hf_repository_scan.expected_weight_files} selected weight files scanned
                </div>
                <div className="mt-1">
                  Revision {completedScan.hf_repository_scan.resolved_revision}. Non-weight files are not scanned by this action.
                  {!completedScan.hf_repository_scan.weight_coverage_complete &&
                    ` ${completedScan.hf_repository_scan.skipped_weight_files.length} weight file(s) were skipped; the result is partial.`}
                </div>
              </div>
            )}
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
