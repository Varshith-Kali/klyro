import React, { useEffect, useState } from "react";
import { Download, GitCompare, Package, ShieldAlert, Database } from "lucide-react";
import { api, formatShortTime, type ProjectMlBomRecord, type ScanDetail, type ScanSummary } from "../api/client";

export function SbomPage({ scans }: { scans: ScanSummary[] }) {
  const [selectedId, setSelectedId] = useState<string>(scans[0]?.id || "");
  const [detail, setDetail] = useState<ScanDetail | null>(null);
  const [compareId, setCompareId] = useState<string>("");
  const [diff, setDiff] = useState<{
    added: string[];
    removed: string[];
    changed: Array<{ name: string; from: string; to: string }>;
  } | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [projectPath, setProjectPath] = useState("");
  const [projectBom, setProjectBom] = useState<ProjectMlBomRecord | null>(null);
  const [projectOsvFreshness, setProjectOsvFreshness] = useState<string | null>(null);
  const [projectLoading, setProjectLoading] = useState(false);
  const [projectError, setProjectError] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedId && scans.length > 0) setSelectedId(scans[0].id);
  }, [scans, selectedId]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      setLoading(false);
      setError(null);
      return;
    }
    let active = true;
    setLoading(true);
    setError(null);
    void api.scanDetail(selectedId)
      .then((result) => { if (active) setDetail(result); })
      .catch((err: unknown) => {
        if (!active) return;
        setDetail(null);
        setError(err instanceof Error ? err.message : "Unable to load this scan's AI SBOM.");
      })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [selectedId]);

  useEffect(() => {
    if (selectedId && !scans.some((scan) => scan.id === selectedId)) {
      setSelectedId(scans[0]?.id || "");
      setDetail(null);
    }
  }, [scans, selectedId]);

  const handleDiff = async () => {
    if (!selectedId || !compareId) return;
    try {
      const res = await api.sbomDiff(selectedId, compareId);
      setDiff(res.diff);
    } catch {
      setDiff(null);
      setError("Could not compare these scan SBOMs. Confirm both scans are still available in this workspace.");
    }
  };

  const handleProjectBom = async (event: React.FormEvent) => {
    event.preventDefault();
    setProjectLoading(true);
    setProjectError(null);
    try {
      const result = await api.generateProjectMlBom(projectPath.trim(), true);
      if (!result.validation.valid) {
        setProjectBom(null);
        setProjectOsvFreshness(null);
        setProjectError(`Generated CycloneDX did not validate: ${result.validation.errors.join("; ")}`);
      } else {
        setProjectBom(result.bom);
        setProjectOsvFreshness(result.osv_freshness || null);
      }
    } catch (err) {
      setProjectBom(null);
      setProjectError(err instanceof Error ? err.message : "Unable to generate a project AI SBOM.");
    } finally {
      setProjectLoading(false);
    }
  };

  const downloadProjectBom = () => {
    if (!projectBom) return;
    const href = URL.createObjectURL(new Blob([JSON.stringify(projectBom, null, 2)], { type: "application/vnd.cyclonedx+json" }));
    const anchor = document.createElement("a");
    anchor.href = href;
    anchor.download = `${projectBom.metadata.component.name}.cdx.json`;
    anchor.click();
    URL.revokeObjectURL(href);
  };

  const osvStatus = detail?.sbom.osv_cache_status;
  const projectBomProperties = new Map((projectBom?.properties || []).map(({ name, value }) => [name, value]));
  const projectModelCard = JSON.parse(projectBomProperties.get("aibom:model_card_assessment") || "{}") as { present?: boolean; score?: number };
  const projectOsvStatus = JSON.parse(projectBomProperties.get("aibom:osv_cache_status") || "{}") as { updated_at?: string; advisory_count?: number };
  const projectWarnings = (projectBom?.properties || []).filter((property) => property.name === "aibom:warning").map((property) => property.value);

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[var(--text-primary)]">
            AI SBOM Explorer
          </h1>
          <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
            Inspect the scanned model artifact's CycloneDX 1.6 BOM, SHA-256 pin, license assertion, advisory coverage, and build-to-build diffs.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          {scans.length > 0 ? <select
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            aria-label="Select AI SBOM"
            className="px-3 py-2 text-xs rounded-xl bg-[var(--bg-surface)] border border-[var(--border-hairline)]"
          >
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                {s.file_name} ({formatShortTime(s.created_at)})
              </option>
            ))}
          </select> : <span className="text-xs text-[var(--text-muted)]">No model scan BOMs recorded yet.</span>}
          {selectedId && (
            <div className="flex flex-wrap gap-2">
              <a
                href={`/api/scans/${encodeURIComponent(selectedId)}/bundle?format=cyclonedx`}
                className="px-3.5 py-2 text-xs font-medium rounded-xl bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                Export CycloneDX 1.6
              </a>
              <a
                href={`/api/scans/${encodeURIComponent(selectedId)}/bundle?format=attestation`}
                className="px-3.5 py-2 text-xs font-medium rounded-xl border border-[var(--border-hairline)] text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                Export Signed Evidence
              </a>
            </div>
          )}
        </div>
      </div>

      {error && (
        <div role="alert" className="surface-card p-4 text-xs text-[var(--sem-danger-text)]">
          {error}
        </div>
      )}
      <section className="surface-card p-5 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">Generate a Project AI SBOM</h2>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">
            Analyze real manifests, model weights, notebooks, model cards, and container definitions inside the server's configured scan directory.
          </p>
        </div>
        <form onSubmit={(event) => void handleProjectBom(event)} className="flex flex-col sm:flex-row gap-2">
          <input
            value={projectPath}
            onChange={(event) => setProjectPath(event.target.value)}
            aria-label="Project directory relative to configured scan directory"
            placeholder="Relative project directory, e.g. models/team-a"
            className="flex-1 min-w-0 px-3 py-2 text-xs rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
            required
          />
          <button type="submit" disabled={projectLoading} className="px-4 py-2 text-xs font-medium rounded-xl bg-[var(--accent)] text-white disabled:opacity-50">
            {projectLoading ? "Generating…" : "Generate Project BOM"}
          </button>
        </form>
        <p className="text-[11px] text-[var(--text-muted)]">
          Paths are restricted to the configured scan root. Symlinks and common build/cache folders are skipped.
        </p>
        {projectError && <div role="alert" className="text-xs text-[var(--sem-danger-text)]">{projectError}</div>}
        {projectBom && (
          <div className="space-y-3 border-t border-[var(--border-hairline)] pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs text-[var(--text-primary)]">
                <strong>{projectBom.metadata.component.name}</strong> · {projectBom.components.length} components · {projectBom.dependencies.length} dependency edges · {projectBom.vulnerabilities.length} offline advisory matches
              </div>
              <button type="button" onClick={downloadProjectBom} className="px-3 py-1.5 text-xs rounded-lg border border-[var(--border-hairline)] inline-flex items-center gap-1.5">
                <Download className="w-3.5 h-3.5" /> Download Project BOM
              </button>
            </div>
            <div className="text-[11px] text-[var(--text-muted)] font-mono">
              Model card completeness: {projectModelCard.present ? `${projectModelCard.score}%` : "no README model card found"} · OSV freshness:{" "}
              <strong>{(projectOsvFreshness || projectOsvStatus.updated_at || "not_queried").toUpperCase()}</strong>
              {projectOsvStatus.updated_at ? ` (updated ${projectOsvStatus.updated_at})` : ""}
            </div>
            {projectWarnings.length > 0 && (
              <div className="rounded-lg bg-[var(--bg-subtle)] p-3 text-[11px] text-[var(--text-secondary)]">
                <strong>Coverage warnings:</strong> {projectWarnings.join(" · ")}
              </div>
            )}
            <div className="max-h-72 overflow-auto divide-y divide-[var(--border-hairline)]">
              {projectBom.components.map((component) => (
                <div key={component["bom-ref"]} className="py-2.5 flex flex-wrap items-start justify-between gap-2 text-xs">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">{component.name} <span className="font-normal text-[var(--text-muted)]">· {component.type}</span></div>
                    <div className="font-mono text-[10px] text-[var(--text-muted)]">{component.version}</div>
                  </div>
                  {component.hashes[0] && <div className="max-w-full break-all font-mono text-[10px] text-[var(--text-muted)]">SHA-256 {component.hashes[0].content}</div>}
                </div>
              ))}
              {projectBom.components.length === 0 && <div className="py-3 text-xs text-[var(--text-muted)]">No supported components or dependencies found.</div>}
            </div>
          </div>
        )}
      </section>
      {loading && (
        <div role="status" className="surface-card p-8 text-center text-sm text-[var(--text-secondary)]">
          Loading the selected scan's AI SBOM…
        </div>
      )}
      {!loading && !detail && !error && selectedId && (
        <div className="surface-card p-8 text-center text-sm text-[var(--text-secondary)]">
          No SBOM data is available for this scan.
        </div>
      )}

      {detail && !loading && (
        <>
          <div className="surface-card p-4 text-xs text-[var(--text-secondary)]">
            The standalone CycloneDX download contains the model BOM. The signed evidence download includes the same BOM, the exact signed payload, and Ed25519 proof for independent verification.
          </div>
          {/* OSV Cache Freshness & Vulnerability Summary */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
            <div className="surface-card p-5 space-y-1.5">
              <div className="text-xs font-medium text-[var(--text-muted)] flex items-center gap-1.5">
                <Database className="w-3.5 h-3.5 text-[var(--accent)]" />
                OSV Advisory Cache
              </div>
              <div className="text-base font-semibold font-mono text-[var(--text-primary)]">
                {osvStatus?.status === "live_checked"
                  ? "LIVE CHECKED"
                  : osvStatus?.status === "offline_cache"
                    ? "OFFLINE CACHE"
                    : "NOT CHECKED"}
              </div>
              <div className="text-xs text-[var(--text-muted)]">
                {osvStatus?.status === "not_configured"
                  ? "This artifact-only BOM has no advisory matches."
                  : osvStatus?.updated_at
                    ? `Updated ${formatShortTime(osvStatus.updated_at)}`
                    : "No advisory feed timestamp available."}
              </div>
            </div>

            <div className="surface-card p-5 space-y-1.5">
              <div className="text-xs font-medium text-[var(--text-muted)] flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 text-amber-500" />
                Matched Vulnerabilities
              </div>
              <div className="text-2xl font-semibold tabular-nums text-[var(--text-primary)]">
                {detail.sbom.vulnerabilities.length}
              </div>
              <div className="text-xs text-[var(--text-muted)]">
                {osvStatus?.status === "not_configured" ? "No OSV query was run for this artifact BOM." : "Matched against components in this BOM"}
              </div>
            </div>

            <div className="surface-card p-5 space-y-1.5">
              <div className="text-xs font-medium text-[var(--text-muted)]">Generator Toolchain</div>
              <div className="text-sm font-mono font-medium text-[var(--text-primary)] break-words">
                {detail.sbom.generatorTools.join(", ")}
              </div>
              <div className="text-xs font-mono text-[var(--text-muted)]">
                CycloneDX v{detail.sbom.specVersion}
              </div>
            </div>
          </div>

          <div className="surface-card p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="font-mono text-[var(--text-muted)] break-all">
                {detail.sbom.serialNumber}
              </div>
              <div className="font-mono text-[var(--text-secondary)]">
                {detail.sbom.components.length} component(s)
              </div>
            </div>
            <div className="divide-y divide-[var(--border-hairline)]">
              {detail.sbom.components.map((c, idx) => (
                <div key={idx} className="py-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Package className="w-4 h-4 text-[var(--accent)]" />
                      <span className="text-sm font-semibold text-[var(--text-primary)]">{c.name}</span>
                      <span className="text-xs font-mono text-[var(--text-muted)]">{c.version}</span>
                    </div>
                    <div className="text-xs font-mono text-[var(--text-secondary)]">
                      {c.type} · License: {c.licenses.map((l) => l.id).join(", ") || "NOASSERTION"}
                    </div>
                  </div>
                  {c.purl && <div className="text-xs font-mono text-[var(--text-muted)] break-all">{c.purl}</div>}
                  <div className="flex flex-wrap gap-4 text-[11px] font-mono text-[var(--text-secondary)]">
                    {c.properties.map((p) => (
                      <span key={p.name}>
                        {p.name}=<strong>{p.value}</strong>
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Build-to-build SBOM Diff */}
          <div className="surface-card p-6 space-y-4">
            <div className="flex items-center gap-2">
              <GitCompare className="w-4 h-4 text-[var(--accent)]" />
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">Build-to-Build SBOM Diff</h2>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <select
                value={compareId}
                onChange={(e) => setCompareId(e.target.value)}
                aria-label="Compare against another scan"
                className="px-3 py-2 text-xs rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
              >
                <option value="">Select target scan to compare…</option>
                {scans
                  .filter((s) => s.id !== selectedId)
                  .map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.file_name} ({formatShortTime(s.created_at)})
                    </option>
                  ))}
              </select>
              <button
                type="button"
                onClick={() => void handleDiff()}
                disabled={!compareId}
                className="px-4 py-2 text-xs font-medium rounded-xl bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] disabled:opacity-40"
              >
                Compare SBOMs
              </button>
            </div>
            {diff && (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2 text-xs font-mono">
                <div className="surface-subtle p-4 space-y-1.5">
                  <div className="text-emerald-600 dark:text-emerald-400 font-semibold">
                    Added ({diff.added.length})
                  </div>
                  {diff.added.length === 0 ? (
                    <div className="text-[var(--text-muted)]">None</div>
                  ) : (
                    diff.added.map((a) => <div key={a}>+ {a}</div>)
                  )}
                </div>
                <div className="surface-subtle p-4 space-y-1.5">
                  <div className="text-red-600 dark:text-red-400 font-semibold">
                    Removed ({diff.removed.length})
                  </div>
                  {diff.removed.length === 0 ? (
                    <div className="text-[var(--text-muted)]">None</div>
                  ) : (
                    diff.removed.map((r) => <div key={r}>- {r}</div>)
                  )}
                </div>
                <div className="surface-subtle p-4 space-y-1.5">
                  <div className="text-amber-600 dark:text-amber-400 font-semibold">
                    Changed ({diff.changed.length})
                  </div>
                  {diff.changed.length === 0 ? (
                    <div className="text-[var(--text-muted)]">None</div>
                  ) : (
                    diff.changed.map((c) => (
                      <div key={c.name}>
                        {c.name}: {c.from} → {c.to}
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
