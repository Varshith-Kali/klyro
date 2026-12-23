import {WorkspaceLoading} from "../components/WorkspaceLoading";
import {ScanExportLink} from "../components/ScanExportLink";
import {ModelAssessmentReport} from '../components/ModelAssessmentReport';
import React, { useEffect, useRef, useState } from "react";
import { Download, GitCompare, Package, ShieldAlert, Database } from "lucide-react";
import { api, formatShortTime, type ProjectMlBomRecord, type ScanDetail, type ScanSummary } from "../api/client";
import { Select } from "../components/Dropdowns";
import {AnimatedTabs} from "../components/ui";

export function SbomPage({ scans, initialScanId,onCreated }: { scans: ScanSummary[]; initialScanId?: string;onCreated?:()=>void }) {
  const [includeArtifactInventories,setIncludeArtifactInventories]=useState(false);
  const [selectedId, setSelectedId] = useState<string>(initialScanId || scans.find(scan=>scan.format==='repository')?.id || scans[0]?.id || "");
  const [detail, setDetail] = useState<ScanDetail | null>(null);
  const [compareId, setCompareId] = useState<string>("");
  const [diff, setDiff] = useState<{
    added: string[];
    removed: string[];
    changed: Array<{ name: string; from: string; to: string }>;
  } | null>(null);
  const comparisonGeneration = useRef(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [projectPath, setProjectPath] = useState("");
  const [projectBom, setProjectBom] = useState<ProjectMlBomRecord | null>(null);
  const [projectOsvFreshness, setProjectOsvFreshness] = useState<string | null>(null);
  const [projectLoading, setProjectLoading] = useState(false);
  const [projectError, setProjectError] = useState<string | null>(null);
  const [inventoryMode,setInventoryMode]=useState(initialScanId||scans.length?"saved":"remote");
  const [repositoryUrl,setRepositoryUrl]=useState("");
  const [remoteGenerating,setRemoteGenerating]=useState(false);
  const [createdScanId,setCreatedScanId]=useState("");
  const [componentQuery, setComponentQuery] = useState("");

  useEffect(() => {
    if (initialScanId) {setSelectedId(initialScanId);setInventoryMode("saved");}
  }, [initialScanId]);

  useEffect(() => {
    if (!selectedId && scans.length > 0) setSelectedId((scans.find(scan=>scan.format==='repository')||scans[0]).id);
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
    void Promise.all([api.scanDetail(selectedId), api.repositorySbom(selectedId)])
      .then(([result, repository]) => { if (active) setDetail({ ...result, sbom: repository.sbom }); })
      .catch((err: unknown) => {
        if (!active) return;
        setDetail(null);
        setError(err instanceof Error ? err.message : "Unable to load this scan's AISBOM.");
      })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [selectedId]);

  useEffect(() => {
    if (selectedId && selectedId !== initialScanId && selectedId !== createdScanId && !scans.some((scan) => scan.id === selectedId)) {
      setSelectedId(scans.find(scan=>scan.format==='repository')?.id||scans[0]?.id||'');
      setDetail(null);
    }
  }, [scans, selectedId, initialScanId, createdScanId]);

  useEffect(() => {
    comparisonGeneration.current++;
    setDiff(null);
  }, [selectedId, compareId]);

  const handleDiff = async () => {
    if (!selectedId || !compareId) return;
    const generation = ++comparisonGeneration.current;
    setError(null);
    try {
      const res = await api.sbomDiff(selectedId, compareId);
      if (generation === comparisonGeneration.current) setDiff(res.diff);
    } catch {
      if (generation !== comparisonGeneration.current) return;
      setDiff(null);
      setError("Could not compare these scan AISBOMs. Confirm both scans are still available in this workspace.");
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
        setProjectError(`Generated CycloneDX AISBOM did not validate: ${result.validation.errors.join("; ")}`);
      } else {
        setProjectBom(result.bom);
        setProjectOsvFreshness(result.osv_freshness || null);
      }
    } catch (err) {
      setProjectBom(null);
      setProjectError(err instanceof Error ? err.message : "Unable to generate a project AISBOM.");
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
  const assessmentCoverage=detail?.sbom.assessment_coverage;
  const projectBomProperties = new Map((projectBom?.properties || []).map(({ name, value }) => [name, value]));
  const projectModelCard = JSON.parse(projectBomProperties.get("aibom:model_card_assessment") || "{}") as { present?: boolean; score?: number };
  const projectOsvStatus = JSON.parse(projectBomProperties.get("aibom:osv_cache_status") || "{}") as { updated_at?: string; advisory_count?: number };
  const projectWarnings = (projectBom?.properties || []).filter((property) => property.name === "aibom:warning").map((property) => property.value);
  const visibleComponents = (detail?.sbom.components || []).filter((component) => {
    const query = componentQuery.trim().toLowerCase();
    return !query || `${component.name} ${component.version} ${component.type} ${component.purl || ""}`.toLowerCase().includes(query);
  });
  const scanOptions=scans.filter(scan=>includeArtifactInventories||scan.format==='repository'||!scans.some(item=>item.format==='repository')).map(scan=>({value:scan.id,label:`${scan.file_name} (${formatShortTime(scan.created_at)}) · ${scan.id.slice(-6)}`}));
  if(detail&&selectedId&&!scanOptions.some(option=>option.value===selectedId))scanOptions.unshift({value:selectedId,label:`${detail.sbom.model_subject?.name||detail.artifact.file_name} · ${selectedId.slice(-6)}`});

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[var(--text-primary)]">
            AI SBOM inventory
          </h1>
          <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
            Select a completed scan to review model components, dependencies, licenses, advisory matches, and signed exports.
          </p>
        </div>
        {inventoryMode==='saved'&&<div className="flex flex-wrap items-center gap-2.5">
          {scanOptions.length > 0 ? (
            <Select
              value={selectedId}
              onChange={setSelectedId}
              ariaLabel="Select AISBOM"
              className="min-w-[220px]"
              options={scanOptions}
            />
          ) : (
            <span className="text-xs text-[var(--text-muted)]">No model scan AISBOMs recorded yet.</span>
          )}
          {selectedId && (
            <div className="flex flex-wrap gap-2">
              <ScanExportLink
                href={`/api/scans/${encodeURIComponent(selectedId)}/bundle?format=cyclonedx`}
                className="px-3.5 py-2 text-xs font-medium rounded-xl bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                Export CycloneDX 1.6 AISBOM
              </ScanExportLink>
              <ScanExportLink
                href={`/api/scans/${encodeURIComponent(selectedId)}/bundle?format=attestation`}
                className="px-3.5 py-2 text-xs font-medium rounded-xl border border-[var(--border-hairline)] text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                Export Signed Evidence
              </ScanExportLink>
            </div>
          )}
        </div>}
      </div>

      <AnimatedTabs disabled={remoteGenerating||projectLoading} ariaLabel="AISBOM source" value={inventoryMode} onChange={setInventoryMode} tabs={[{id:'saved',label:'Saved inventory'},{id:'remote',label:'New repository'},{id:'local',label:'Local project · advanced'}]}/>
      {inventoryMode==='saved'&&<details className="text-xs text-[var(--text-muted)]"><summary className="cursor-pointer">More inventory options</summary><label className="flex items-center gap-2 mt-3"><input type="checkbox" checked={includeArtifactInventories} onChange={event=>setIncludeArtifactInventories(event.target.checked)}/>Show individual artifact inventories</label></details>}
      {inventoryMode==='saved'&&!selectedId&&<div className="surface-card p-8 text-center space-y-3"><h2 className="font-semibold">No saved model inventory yet</h2><p className="text-sm text-[var(--text-secondary)]">A model scan creates its AI SBOM automatically. You can also inspect a new repository here.</p><button type="button" className="btn-maroon px-4 py-2 text-sm" onClick={()=>setInventoryMode('remote')}>Add a model repository</button></div>}
      {inventoryMode==='saved'&&detail&&!loading&&<ModelAssessmentReport key={selectedId} scanId={selectedId}/>}
      {inventoryMode==='saved'&&assessmentCoverage && (
        <section className="surface-card p-5 space-y-2 text-xs" aria-label="AI SBOM assessment coverage">
          <h2 className="text-sm font-semibold">Automatic scan → AI SBOM coverage</h2>
          <p>{assessmentCoverage.inspected_files} / {assessmentCoverage.selected_files} selected files inspected · {assessmentCoverage.excluded_files} excluded · {assessmentCoverage.inventory_complete ? "Complete repository inventory" : "Incomplete repository inventory"}</p>
          <p>Static inspection: {assessmentCoverage.status === "SELECTED_FORMAT_SCOPE_REVIEWED" ? "Completed selected format checks" : "Incomplete — review gaps"} · {assessmentCoverage.gaps.length} inspection gaps. Coverage is preserved in the signed CycloneDX export; vulnerability detection is not guaranteed.</p>
          {assessmentCoverage.tensor_mapping?.map(mapping=><p key={mapping.path}>Tensor mapping {mapping.status.toLowerCase()} · {mapping.checked_tensors.toLocaleString()} / {mapping.referenced_tensors.toLocaleString()} names checked across {mapping.checked_shards} shards{Boolean(mapping.extra_tensors)&&` · ${mapping.extra_tensors?.toLocaleString()} additional names`}</p>)}
          {assessmentCoverage.gaps.length > 0 && (
            <details>
              <summary className="cursor-pointer">Review coverage gaps</summary>
              <ul className="mt-2 space-y-1">
                {assessmentCoverage.gaps.map((gap,index) => <li key={index} className="break-words">{gap.path}: {gap.reason}</li>)}
              </ul>
            </details>
          )}
        </section>
      )}
      {error && (
        <div role="alert" className="surface-card p-4 text-xs text-[var(--sem-danger-text)]">
          {error}
        </div>
      )}
      {inventoryMode==='saved'&&detail?.sbom.model_subject&&<section className="surface-card p-5 space-y-2 text-xs" aria-label="AI SBOM subject and provenance"><h2 className="text-sm font-semibold">Model subject · {detail.sbom.model_subject.name}</h2><p className="break-all">Pinned revision: {detail.sbom.model_subject.revision}</p><p>Declared architecture: {detail.sbom.model_subject.architectures.join(", ")||"Not provided"} · task: {detail.sbom.model_subject.task||"Not provided"}</p><p className="text-[var(--text-secondary)]">Repository files and declared dependencies are inventoried. Training datasets, deployed packages and behavioral safety are not established. Publisher model-card declarations are not independent attestations. Review per-file coverage and integrity before using this BOM for a deployment decision.</p></section>}
      {inventoryMode==='saved'&&Boolean(detail?.sbom.sbom_tool_evidence?.length)&&<section className="surface-card p-5 space-y-3" aria-label="AI SBOM tool evidence"><h2 className="text-sm font-semibold">Inventory tool evidence</h2><div className="grid gap-3 md:grid-cols-2">{detail?.sbom.sbom_tool_evidence?.map(tool=><div key={tool.tool} className="rounded-xl border border-[var(--border-subtle)] p-3 text-xs space-y-1"><div className="flex justify-between gap-2"><strong>{tool.tool==='owasp-aibom'?'OWASP AI SBOM':tool.tool} {tool.version||''}</strong><span className="capitalize">{tool.status.replaceAll('_',' ')}</span></div><p className="text-[var(--text-secondary)]">{tool.tool==='owasp-aibom'?'Pinned model metadata extraction':'Dependency manifest and declared version comparison'} · {Math.round(tool.duration_ms)} ms</p>{tool.diagnostic&&<p className="break-words">{tool.diagnostic}</p>}{tool.output_sha256&&<details><summary className="cursor-pointer">Evidence digest</summary><p className="font-mono break-all">{tool.output_sha256}</p></details>}</div>)}</div></section>}

      {inventoryMode==="remote"&&<section className="surface-card p-5 space-y-4"><div><h2 className="text-base font-semibold">Generate a remote model inventory</h2><p className="text-xs text-[var(--text-secondary)] mt-1">Read a public repository, inspect relevant files and generate a signed AI SBOM. No model execution or inference key is required. Hosted model API URLs cannot reveal deployed files or dependencies.</p></div><form className="flex flex-col sm:flex-row gap-3" onSubmit={async event=>{event.preventDefault();setRemoteGenerating(true);setError(null);try{const result=await api.hubAssess({hub_url:repositoryUrl.trim()});setCreatedScanId(result.scan.scan_id);setSelectedId(result.scan.scan_id);setInventoryMode("saved");onCreated?.();}catch(err){setError(err instanceof Error?err.message:"Remote inventory failed");}finally{setRemoteGenerating(false);}}}><input aria-label="Remote AISBOM repository" required value={repositoryUrl} onChange={event=>setRepositoryUrl(event.target.value)} placeholder="https://huggingface.co/owner/model" className="flex-1 min-w-0 px-3 py-2.5 text-sm rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)]" /><button className="btn-maroon px-4 py-2.5 text-xs disabled:opacity-50" disabled={remoteGenerating||!repositoryUrl.trim()}>{remoteGenerating?"Inspecting repository…":"Generate remote AI SBOM"}</button></form><p className="text-xs text-[var(--text-muted)]">Already scanned this model? Choose its saved scan above to reuse the inventory without another repository read. Large weight files may have structural coverage only.</p></section>}
      {inventoryMode==="local"&&(<details className="surface-card group">
        <summary className="cursor-pointer list-none p-5">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">Generate inventory for a project folder</h2>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">Optional: scan manifests, model files, notebooks, and container definitions within the configured scan directory.</p>
        </summary>
        <div className="px-5 pb-5 space-y-4">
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
            {projectLoading ? "Generating…" : "Generate Project AISBOM"}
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
                <Download className="w-3.5 h-3.5" /> Download Project AISBOM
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
        </div>
      </details>)}
      {inventoryMode==='saved'&&<>
      {loading && (
        <WorkspaceLoading title="Loading model inventory…" detail="Retrieving the selected assessment’s components and provenance."/>
      )}
      {!loading && !detail && !error && selectedId && (
        <div className="surface-card p-8 text-center text-sm text-[var(--text-secondary)]">
          No AISBOM data is available for this scan.
        </div>
      )}

      {detail && !loading && (
        <details className="space-y-5"><summary className="cursor-pointer surface-card p-4 text-sm font-semibold">Technical inventory, advisory details and comparison</summary>
          <div className="surface-card p-4 text-xs text-[var(--text-secondary)]">
            The standalone CycloneDX download contains the model AISBOM. The signed evidence download preserves the original artifact evidence and includes the standards export with its own signature.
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
                  : osvStatus?.status === "partial"
                    ? "PARTIAL CHECK"
                  : osvStatus?.status === "offline_cache"
                    ? "OFFLINE CACHE"
                    : "NOT CHECKED"}
              </div>
              <div className="text-xs text-[var(--text-muted)]">
                {osvStatus?.status === "not_configured"
                  ? "No completed versioned advisory check is established. An empty list does not mean vulnerability-free."
                  : osvStatus?.updated_at
                    ? `Updated ${formatShortTime(osvStatus.updated_at)}`
                    : "No advisory feed timestamp available."}
              </div>
              {osvStatus?.declared_packages !== undefined && <div className="text-xs text-[var(--text-secondary)]">{osvStatus.completed_packages || 0}/{osvStatus.declared_packages} declared packages checked with fresh results · {osvStatus.unresolved_constraints || 0} unresolved constraints · {osvStatus.incomplete_packages || 0} incomplete checks. Hosted runtime presence is unverified.</div>}
              {osvStatus?.package_results?.some(item=>!["live_cached","no_vulnerabilities_found"].includes(item.freshness)) && <details className="text-xs text-[var(--text-secondary)]"><summary className="cursor-pointer">View advisory coverage gaps</summary>{osvStatus.package_results.filter(item=>!["live_cached","no_vulnerabilities_found"].includes(item.freshness)).map(item=><p key={`${item.ecosystem}:${item.name}@${item.version}`} className="mt-1 break-words">{item.name}@{item.version}: {item.freshness}{item.error?` — ${item.error}`:""}</p>)}</details>}
              {Boolean(osvStatus?.warnings?.length)&&<details className="text-xs text-[var(--text-secondary)]"><summary className="cursor-pointer">Dependency inventory warnings ({osvStatus?.warnings?.length})</summary>{osvStatus?.warnings?.map(warning=><p key={warning} className="mt-1 break-words">{warning}</p>)}</details>}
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
                {osvStatus?.status === "not_configured" ? "No completed OSV query is established for this BOM." : "Advisory matches for declared components; presence in a hosted runtime is not verified."}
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
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-mono text-[var(--text-secondary)]">{visibleComponents.length} / {detail.sbom.components.length} components</span>
                <input
                  type="search"
                  value={componentQuery}
                  onChange={(event) => setComponentQuery(event.target.value)}
                  aria-label="Search AISBOM components"
                  placeholder="Search components…"
                  className="w-48 px-3 py-1.5 rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
                />
              </div>
            </div>
            <div className="divide-y divide-[var(--border-hairline)]">
              {visibleComponents.map((c, idx) => (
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
                  <div className="flex flex-wrap gap-2 text-[11px] text-[var(--text-secondary)]">
                    {c.properties.filter(property => ["hub:coverage_class", "aibom:version_kind"].includes(property.name)).map(property => <span key={property.name} className="rounded-md border border-[var(--border-hairline)] px-2 py-1">{property.name === "hub:coverage_class" ? "Inspection" : "Version evidence"}: {property.value.replace(/_/g, " ").toLowerCase()}</span>)}
                  </div>
                  <details className="text-xs text-[var(--text-muted)]"><summary className="cursor-pointer">Identity and technical evidence</summary>
                    {c.purl && <div className="mt-2 font-mono break-all">{c.purl}</div>}
                    <dl className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-2">{c.properties.map((property, index) => <div key={`${property.name}-${index}`} className="min-w-0"><dt className="font-medium">{property.name}</dt><dd className="font-mono break-all mt-0.5">{property.value}</dd></div>)}</dl>
                  </details>
                </div>
              ))}
              {visibleComponents.length === 0 && <div className="py-8 text-center text-xs text-[var(--text-muted)]">No components match this search.</div>}
            </div>
          </div>

          {/* Build-to-build AISBOM Diff */}
          <details className="surface-card workspace-disclosure"><summary>Compare two inventories<span>Review added, removed and changed components</span></summary><div className="p-6 space-y-4">
            <div className="flex items-center gap-2">
              <GitCompare className="w-4 h-4 text-[var(--accent)]" />
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">Build-to-Build AISBOM Diff</h2>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Select
                value={compareId}
                onChange={setCompareId}
                ariaLabel="Compare against another scan"
                placeholder="Select target scan to compare…"
                className="min-w-[220px]"
                options={[
                  { value: "", label: "Select target scan to compare…" },
                  ...scans
                    .filter((s) => s.id !== selectedId)
                    .map((s) => ({
                      value: s.id,
                      label: `${s.file_name} (${formatShortTime(s.created_at)}) · ${s.id.slice(-6)}`,
                    })),
                ]}
              />
              <button
                type="button"
                onClick={() => void handleDiff()}
                disabled={!compareId}
                className="px-4 py-2 text-xs font-medium rounded-xl bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] disabled:opacity-40"
              >
                Compare AISBOMs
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
          </div></details>
        </details>
      )}
      </>}
    </div>
  );
}
