import React from 'react';
import {ArrowRight,ScanLine,Package,Crosshair} from 'lucide-react';
import {formatShortTime,type ScanSummary} from '../api/client';

export function resultLabel(verdict:string){
  const labels:Record<string,string>={clean:'No threat detected',unknown:'Review coverage',review:'Needs review',suspicious:'Suspicious findings',malicious:'Dangerous pattern detected',error:'Inspection failed',tool_unavailable:'Inspection incomplete',not_applicable:'Not applicable'};
  return labels[verdict.toLowerCase()]||verdict.replaceAll('_',' ');
}

export function WorkspaceStart({scans,onNavigate,onOpenScan}:{scans:ScanSummary[];onNavigate:(screen:string)=>void;onOpenScan:(id:string)=>void}){
  const repositories=scans.filter(scan=>scan.format==='repository');
  const recent= repositories.length?repositories:scans;
  return <div className="space-y-6">
    <section className="grid grid-cols-1 xl:grid-cols-3 gap-4" aria-label="Security workflows">
      {[
        {screen:'scan',icon:ScanLine,title:'Model Scanning',description:'Inspect model files and see exactly what was covered.',action:'Scan a model',note:'AI SBOM generated automatically'},
        {screen:'sbom',icon:Package,title:'AI SBOM',description:'Review a saved model’s components, dependencies and provenance.',action:'Open model inventory',note:'Reuse a saved scan or add a repository'},
        {screen:'redteam',icon:Crosshair,title:'AI Red Teaming',description:'Connect an authorized endpoint and prepare a scoped security test.',action:'Set up endpoint testing',note:'Connection checks and security tests are separate'},
      ].map(({screen,icon:Icon,title,description,action,note})=><article key={screen} className="workflow-card surface-card p-6 flex flex-col gap-4">
        <span className="workflow-icon"><Icon size={21} aria-hidden="true" /></span>
        <div><h2 className="text-base font-semibold">{title}</h2><p className="mt-2 text-sm text-[var(--text-secondary)] leading-relaxed">{description}</p></div>
        <p className="text-xs text-[var(--text-muted)] mt-auto">{note}</p>
        <button type="button" className="workflow-action" onClick={()=>onNavigate(screen)}>{action}<ArrowRight size={15} aria-hidden="true" /></button>
      </article>)}
    </section>
    <section className="surface-card overflow-hidden" aria-label="Recent assessments">
      <div className="p-5 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-3"><div><h2 className="text-base font-semibold">Recent assessments</h2><p className="mt-1 text-xs text-[var(--text-muted)]">Open a run to review its findings and coverage.</p></div><button type="button" className="btn-neutral px-3 py-2 text-xs" onClick={()=>onNavigate('detail')}>View all results</button></div>
      {recent.length?<div className="overflow-x-auto" role="region" aria-label="Recent assessment table" tabIndex={0}><table className="w-full text-left text-xs"><thead className="bg-[var(--bg-subtle)] text-[var(--text-muted)]"><tr><th className="p-4">Model or artifact</th><th className="p-4">Result</th><th className="p-4 text-right">Findings</th><th className="p-4">Completed</th></tr></thead><tbody>{recent.slice(0,5).map(scan=><tr key={scan.id} className="border-t border-[var(--border-hairline)]"><td className="p-4"><button type="button" className="text-[var(--action-link)] font-semibold text-left break-all hover:underline" onClick={()=>onOpenScan(scan.id)}>{scan.file_name}</button><p className="mt-1 text-[var(--text-muted)]">{scan.format==='repository'?'Repository assessment':'Artifact scan'} · Run {scan.id.slice(-6)}</p></td><td className="p-4" title={`Recorded scanner verdict: ${scan.verdict}`}>{resultLabel(scan.verdict)}</td><td className="p-4 text-right tabular-nums">{scan.findings_count}</td><td className="p-4 whitespace-nowrap">{formatShortTime(scan.created_at)}</td></tr>)}</tbody></table></div>:<div className="p-8 space-y-3 text-center"><h3 className="font-medium">Your first assessment starts here</h3><p className="text-sm text-[var(--text-secondary)]">Scan a model repository to create a result and its AI SBOM.</p><button type="button" className="btn-maroon px-4 py-2 text-sm" onClick={()=>onNavigate('scan')}>Start a model scan</button></div>}
    </section>
  </div>;
}
