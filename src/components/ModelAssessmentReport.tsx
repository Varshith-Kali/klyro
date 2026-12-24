import {useEffect,useState} from 'react';
import {FileText,Printer} from 'lucide-react';
import {api,fetchModelReportHtml} from '../api/client';
import type {ModelReport} from '../../server/model-report';

/** Readable projection of persisted evidence, never a new clean/signed verdict. */
export function ModelAssessmentReport({scanId}:{scanId:string}){
  const [report,setReport]=useState<ModelReport|null>(null),[error,setError]=useState(''),[printing,setPrinting]=useState(false);
  useEffect(()=>{let active=true;setReport(null);setError('');void api.modelReport(scanId).then(value=>{if(active)setReport(value);}).catch((err:unknown)=>{if(active)setError(err instanceof Error?err.message:'Report unavailable');});return()=>{active=false;};},[scanId]);
  const printReport=async()=>{
    setPrinting(true);setError('');
    try{
      const html=await fetchModelReportHtml(scanId);
      const frame=document.createElement('iframe');
      frame.title='Printable model assessment';frame.setAttribute('sandbox','allow-same-origin allow-modals');
      frame.style.cssText='position:fixed;left:-10000px;width:900px;height:1100px;border:0';
      frame.onload=()=>{try{frame.contentWindow?.focus();frame.contentWindow?.print();}catch{setError('Printing is unavailable in this browser. Use the readable HTML report download.');}finally{setPrinting(false);window.setTimeout(()=>frame.remove(),60000);}};
      frame.srcdoc=html;document.body.append(frame);
    }catch(err){setError(err instanceof Error?err.message:'Report could not be printed');setPrinting(false);}
  };
  const downloadReport=async()=>{setError('');try{const html=await fetchModelReportHtml(scanId),url=URL.createObjectURL(new Blob([html],{type:'text/html'})),a=document.createElement('a');a.href=url;a.download=`klyro-${scanId}-report.html`;a.click();window.setTimeout(()=>URL.revokeObjectURL(url),1000);}catch(err){setError(err instanceof Error?err.message:'Report download failed');}};
  return <section className="surface-card p-6 space-y-5" aria-label="Readable model assessment report">
    <div className="flex flex-wrap justify-between gap-4"><div><p className="eyebrow">Model security &amp; AI SBOM</p><h2 className="text-xl font-semibold mt-1">Assessment report</h2><p className="text-xs text-[var(--text-secondary)] mt-2">A readable summary of this model’s stored assessment. Save as PDF from your browser’s print dialog.</p></div><div className="flex flex-wrap items-start gap-2"><button type="button" disabled={!report||printing} onClick={()=>void printReport()} className="btn-maroon px-4 py-2 text-xs inline-flex items-center gap-2 disabled:opacity-50"><Printer size={15}/>{printing?'Preparing report…':'Print / Save PDF'}</button><button type="button" disabled={!report} onClick={()=>void downloadReport()} className="px-3 py-2 text-xs border border-[var(--border-hairline)] rounded-xl inline-flex items-center gap-2"><FileText size={15}/>Readable HTML</button></div></div>
    {error&&<p role="alert" className="text-xs text-[var(--sem-danger-text)]">{error}</p>}
    {!report&&!error&&<p role="status" className="text-sm text-[var(--text-secondary)]">Preparing the evidence summary…</p>}
    {report&&<><div className="surface-subtle p-4 border-l-4 border-[var(--accent)] space-y-2"><h3 className="font-semibold break-words">{report.model.name}</h3><p className="text-sm">{report.conclusion}</p><p className="text-xs text-[var(--text-secondary)] break-all">Revision: {report.model.revision||'Not established'} · {report.scan_id}</p></div>
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">{[[report.counts.confirmed,'Confirmed findings'],[report.counts.review,'Need review'],[report.coverage.gaps.length,'Recorded inspection gaps']].map(([count,label])=><div className="surface-subtle p-4" key={label}><div className="text-2xl font-semibold">{count}</div><div className="text-xs text-[var(--text-secondary)] mt-1">{label}</div></div>)}</div>
      <p className="text-sm">{report.coverage.inspected_files} / {report.coverage.selected_files??'unknown'} selected files inspected · {report.coverage.excluded_files} excluded · {report.inventory.components} components.</p>
      <p className="text-xs text-[var(--text-secondary)]">{report.coverage.header_only} header/layout inspections. Structural checks do not establish numerical tensor or behavioral safety. {report.coverage.unresolved_files.length} unresolved file verdicts.</p>
      {[{title:'Confirmed findings',rows:report.confirmed},{title:'Findings requiring review',rows:report.review}].map(group=><div key={group.title}><h3 className="text-sm font-semibold">{group.title}</h3>{group.rows.length?group.rows.map((row,index)=><article key={index} className="mt-3 rounded-xl border border-[var(--border-hairline)] p-3 text-xs space-y-1"><p className="font-semibold">{row.title}</p><p className="text-[var(--text-secondary)] break-words">{row.file} · {row.severity} · {row.tool}</p><p>{row.basis}</p><p>Action: {row.remediation}</p></article>):<p className="text-xs text-[var(--text-secondary)] mt-2">No items recorded. This is not a guarantee of absence.</p>}</div>)}
      {report.coverage.gaps.length>0&&<div><h3 className="text-sm font-semibold">Unsupported or incomplete coverage</h3><ul className="mt-2 space-y-2 text-xs text-[var(--text-secondary)]">{report.coverage.gaps.map((gap,index)=><li key={index} className="break-words">{gap.path}: {gap.reason}</li>)}</ul></div>}
      <section className="space-y-2" aria-label="Declared dependency advisories">
        <h3 className="text-sm font-semibold">Dependency advisories</h3>
        <p className="text-xs text-[var(--text-secondary)]">
          {report.advisories.matches.length} matches · {({ live_checked: "Live check complete", offline_cache: "Offline cache", partial: "Partial check", not_configured: "Check unavailable" })[report.advisories.status] || report.advisories.status}.
          {report.advisories.declared_packages !== null && ` ${report.advisories.completed_packages ?? 0} of ${report.advisories.declared_packages} declared packages checked with fresh results.`}
          {" "}Hosted runtime package presence is unverified.
        </p>
        {report.advisories.matches.length > 0 && <ul className="divide-y divide-[var(--border-hairline)] rounded-xl border border-[var(--border-hairline)]">
          {report.advisories.matches.map((row, index) => <li className="space-y-1 p-3 text-xs break-words" key={`${row.id}:${row.component_name}:${index}`}>
            <div className="flex flex-wrap items-center gap-2">
              <span className="workflow-badge capitalize" data-tone={row.severity === "critical" || row.severity === "high" ? "finding" : "review"}>{row.severity}</span>
              <strong>{row.id} · {row.component_name}</strong>
            </div>
            <p>{row.summary}</p>
          </li>)}
        </ul>}
      </section>
    </>}
  </section>;
}
