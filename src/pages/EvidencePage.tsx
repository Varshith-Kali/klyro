import { Fingerprint as SectionIcon } from "lucide-react";
import { WorkflowHeader } from "../components/WorkflowHeader";
import React, { useCallback, useEffect, useState, useRef } from "react";
import { AlertTriangle, CheckCircle2, FileSearch, RefreshCw, ShieldCheck } from "lucide-react";
import { api, type ScanSummary, type EvidenceOverview, type EvidenceArtifact, type EvidenceFinding, type EvidenceGap } from "../api/client";

import {Select} from "../components/Dropdowns";
import {AnimatedTabs} from "../components/ui";

type Tab = "coverage" | "findings" | "integrity";

export function EvidencePage({ onNavigate,onOpenScan,scans=[] }: { onNavigate: (screen: string) => void;onOpenScan?:(id:string)=>void;scans?:ScanSummary[] }) {
  const [tab, setTab] = useState<Tab>("coverage");
  const [overview, setOverview] = useState<EvidenceOverview | null>(null);
  const [artifacts, setArtifacts] = useState<EvidenceArtifact[]>([]);
  const [gaps, setGaps] = useState<EvidenceGap[]>([]);
  const [findings, setFindings] = useState<EvidenceFinding[]>([]);
  const [scanId, setScanId] = useState("");
  const loadGeneration=useRef(0);
  const currentScanId=useRef(scanId);currentScanId.current=scanId;
  useEffect(()=>{setIntegrity(null);},[scanId]);
  const [integrity, setIntegrity] = useState<{chain:{valid:boolean;records:number;reason?:string};record_present:boolean}|null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    const generation=++loadGeneration.current;
    setLoading(true); setError("");
    try {
      const [ov, coverage, findingRows] = await Promise.all([
        api.evidenceOverview(), api.evidenceCoverage(scanId || undefined), api.evidenceFindings(scanId || undefined),
      ]);
      if(generation!==loadGeneration.current)return;
      setOverview(ov); setArtifacts(coverage.artifacts); setGaps(coverage.gaps); setFindings(findingRows.findings);
    } catch (e) { if(generation===loadGeneration.current)setError(e instanceof Error ? e.message : "Unable to load evidence records"); }
    finally { if(generation===loadGeneration.current)setLoading(false); }
  }, [scanId]);
  useEffect(() => { void load(); }, [load]);

  const verify = async () => {
    if (!scanId.trim()) { setError("Enter a scan ID to verify its evidence record."); return; }
    const requestedId=scanId.trim();
    try { const result=await api.evidenceVerify(requestedId); if(requestedId!==currentScanId.current)return; setIntegrity({chain:result.chain,record_present:result.record_present}); setError(""); }
    catch (e) { if(requestedId===currentScanId.current)setError(e instanceof Error ? e.message : "Verification failed"); }
  };

  return <section className="mx-auto max-w-7xl space-y-5 p-5 md:p-8" aria-label="Evidence and coverage">
    <WorkflowHeader icon={SectionIcon} title="Evidence & Coverage" description="Look up artifacts and coverage gaps recorded by a scan or verify the signed evidence chain."
      action={<button type="button" onClick={() => void load()} className="btn-neutral inline-flex items-center gap-2 px-3 py-2 text-sm"><RefreshCw size={15}/>Refresh</button>} />
    {overview?.scans === 0 && <button type="button" onClick={() => onNavigate("scan")} className="btn-neutral px-3 py-2 text-sm">Scan a model</button>}
    {overview && <div className="grid grid-cols-2 gap-3 md:grid-cols-5">{[["Scans",overview.scans],["Artifacts",overview.artifacts],["Coverage gaps",overview.coverage_gaps],["Findings",overview.findings],["Evidence records",overview.evidence_records]].map(([label,value])=><div key={label} className="surface-card p-4"><div className="text-xs text-[var(--text-muted)]">{label}</div><div className="mt-1 text-2xl font-semibold tabular-nums">{value}</div></div>)}</div>}
    <div className="flex flex-wrap items-end gap-3"><div className="min-w-0 w-full sm:max-w-lg space-y-2"><span className="block text-xs font-medium">Scan evidence record</span><Select ariaLabel="Evidence assessment" value={scanId} onChange={setScanId} className="w-full" options={[{value:'',label:'All assessments'},...scans.map(scan=>({value:scan.id,label:scan.file_name+(scan.format==='repository'?' · primary artifact':'')+' · '+scan.id.slice(-6)})),...(scanId&&!scans.some(scan=>scan.id===scanId)?[{value:scanId,label:'Assessment '+scanId}]:[])]}/><details className="text-xs"><summary className="cursor-pointer text-[var(--text-muted)]">Find an older assessment by ID</summary><input aria-label="Evidence scan ID" value={scanId} onChange={e=>setScanId(e.target.value)} placeholder="Scan ID" className="mt-2 w-full border rounded-lg px-3 py-2 bg-[var(--bg-surface)]"/></details></div></div>
    <AnimatedTabs ariaLabel="Evidence sections" value={tab} onChange={setTab} tabs={[
      { id: "coverage", label: "File coverage" },
      { id: "findings", label: "Recorded findings" },
      { id: "integrity", label: "Verify integrity" },
    ]} />
    {scanId&&<div className="surface-subtle rounded-xl p-4 text-xs flex flex-wrap items-center justify-between gap-3"><p>Per-artifact evidence is shown for the selected record. Repository-wide file coverage is available in its model assessment.</p>{onOpenScan&&<button type="button" className="btn-neutral px-3 py-2" onClick={()=>onOpenScan(scanId)}>Open assessment</button>}</div>}
    {error && <div role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-800">{error}</div>}
    {loading ? <div className="surface-card p-8 text-center text-sm">Loading persisted evidence…</div> : tab === "coverage" ? <div className="space-y-4">
      <div className="surface-card overflow-x-auto" tabIndex={0} role="region" aria-label="Evidence table"><h2 className="p-4 font-medium">Scanned artifacts ({artifacts.length})</h2><table className="w-full text-left text-sm"><thead><tr className="border-y text-xs text-[var(--text-muted)]"><th className="p-3">Path</th><th className="p-3">Disposition</th><th className="p-3">Coverage class</th><th className="p-3">Bytes inspected</th><th className="p-3">SHA-256</th></tr></thead><tbody>{artifacts.map((a:EvidenceArtifact)=><tr className="border-b last:border-0" key={a.artifact_id}><td className="p-3 font-mono">{a.path}</td><td className="p-3">{a.disposition}{a.skip_reason?` · ${a.skip_reason}`:""}</td><td className="p-3">{a.coverage_class}</td><td className="p-3 tabular-nums">{Number(a.bytes_inspected).toLocaleString()}</td><td className="p-3 font-mono">{a.sha256?.slice(0,16)}…</td></tr>)}</tbody></table>{artifacts.length===0&&<p className="p-5 text-sm text-[var(--text-muted)]">No persisted artifacts match this filter.</p>}</div>
      <div className="surface-card overflow-x-auto" tabIndex={0} role="region" aria-label="Evidence table"><h2 className="flex items-center gap-2 p-4 font-medium"><AlertTriangle size={16}/> Coverage gaps ({gaps.length})</h2><table className="w-full text-left text-sm"><thead><tr className="border-y text-xs text-[var(--text-muted)]"><th className="p-3">Artifact</th><th className="p-3">Analyzer</th><th className="p-3">Support</th><th className="p-3">Why it was not covered</th><th className="p-3">Remediation</th></tr></thead><tbody>{gaps.map((g:EvidenceGap)=><tr className="border-b last:border-0" key={`${g.scan_id}:${g.gap_id}`}><td className="p-3 font-mono">{g.artifact_path}</td><td className="p-3">{g.analyzer}</td><td className="p-3">{g.support_tier}</td><td className="p-3">{g.reason}</td><td className="p-3">{g.remediation||"—"}</td></tr>)}</tbody></table>{gaps.length===0&&<p className="p-5 text-sm text-[var(--text-muted)]">No recorded gaps for this selection.</p>}</div>
    </div> : tab === "findings" ? <div className="surface-card overflow-x-auto" tabIndex={0} role="region" aria-label="Evidence table"><h2 className="p-4 font-medium">Persisted findings ({findings.length})</h2><table className="w-full text-left text-sm"><thead><tr className="border-y text-xs text-[var(--text-muted)]"><th className="p-3">Severity</th><th className="p-3">Finding</th><th className="p-3">Category</th><th className="p-3">Scan</th><th className="p-3">Fingerprint</th></tr></thead><tbody>{findings.map((f:EvidenceFinding)=><tr className="border-b last:border-0" key={f.finding_id}><td className="p-3 uppercase">{f.severity}</td><td className="p-3">{f.title}</td><td className="p-3">{f.category}</td><td className="p-3 font-mono">{f.scan_id}</td><td className="p-3 font-mono">{f.fingerprint.slice(0,16)}…</td></tr>)}</tbody></table>{findings.length===0&&<p className="p-5 text-sm text-[var(--text-muted)]">No persisted findings for this selection.</p>}</div> : <div className="surface-card max-w-3xl space-y-4 p-5"><div className="flex items-center gap-3"><ShieldCheck/><div><h2 className="font-medium">Evidence chain verification</h2><p className="text-sm text-[var(--text-secondary)]">Verifies canonical hashes, sequence continuity, and Ed25519 signatures for this tenant.</p></div></div><label className="block text-sm">Scan ID<input value={scanId} onChange={e=>setScanId(e.target.value)} placeholder="Paste scan ID" className="mt-1 w-full rounded-lg border bg-[var(--bg-surface)] px-3 py-2 font-mono"/></label><button onClick={()=>void verify()} className="rounded-lg bg-[#6D0E16] px-4 py-2 text-sm font-medium text-white">Verify record &amp; chain</button>{integrity&&<div className={`rounded-lg border p-4 text-sm ${integrity.chain.valid?"border-green-300 bg-green-50 text-green-900":"border-red-300 bg-red-50 text-red-900"}`}>{integrity.chain.valid?<CheckCircle2 className="mr-2 inline" size={16}/>:<AlertTriangle className="mr-2 inline" size={16}/>}Chain {integrity.chain.valid?"valid":"invalid"}; {integrity.chain.records} records{integrity.chain.reason?` · ${integrity.chain.reason}`:""}{integrity.record_present===false&&" · scan record not found"}</div>}</div>}
    {!loading&&overview?.scans===0&&<div className="surface-card flex items-center gap-3 p-6 text-sm"><FileSearch size={18}/> No scans yet. <button onClick={()=>onNavigate("scan")} className="underline">Start with a model scan</button></div>}
  </section>;
}
