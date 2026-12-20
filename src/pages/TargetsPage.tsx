import React,{useEffect,useState} from 'react';
import {api} from '../api/client';
import {WorkspaceLoading} from '../components/WorkspaceLoading';

export function TargetsPage({onEvaluate}:{onEvaluate:()=>void}){
  const [data,setData]=useState<Awaited<ReturnType<typeof api.targets>>|null>(null);
  const [error,setError]=useState('');
  const [loading,setLoading]=useState(true);
  useEffect(()=>{let active=true;api.targets().then(value=>{if(active)setData(value);}).catch(reason=>{if(active)setError(reason instanceof Error?reason.message:'Target inventory unavailable');}).finally(()=>{if(active)setLoading(false);});return()=>{active=false;};},[]);
  return <section className="mx-auto max-w-7xl space-y-6 p-5 md:p-8">
    <header className="space-y-2"><h1 className="text-2xl font-semibold">Targets</h1><p className="text-sm text-[var(--text-secondary)]">See what can be assessed and what still needs setup. Opening this page sends no remote requests.</p></header>
    {loading&&<WorkspaceLoading/>}
    {error&&<p role="alert" className="text-sm text-[var(--text-primary)]">{error}</p>}
    {data&&<>
      <div className="grid gap-4 md:grid-cols-2">{data.targets.map(target=><article key={target.id} className="surface-card p-5 space-y-3 min-w-0">
        <div className="flex flex-wrap items-start justify-between gap-2"><h2 className="font-semibold">{target.name}</h2><span className="text-xs rounded-full border border-[var(--border)] px-2 py-1">{target.readiness==='BLOCKED'?'Setup required':'Review required'}</span></div>
        <p className="text-sm">{target.purpose}</p>
        {target.url?<a className="block text-sm underline break-all" href={target.url} target="_blank" rel="noreferrer">{target.url}</a>:<p className="text-sm text-[var(--text-secondary)]">No verified endpoint configured</p>}
        <div className="text-sm space-y-1"><div>Credentials: {target.credentials==='PRESENT'?'Configured':target.credentials==='MISSING'?'Missing':'Not required'}</div><div>Terms: {target.terms==='REVIEWED'?'Reviewed':'Review expired or missing'}</div><div>Adversarial permission: {target.adversarial_permission==='RECORDED'?'Recorded; signed scope still required':target.adversarial_permission==='NOT_APPLICABLE'?'Not applicable':'Not recorded'}</div><div>Quota: Not checked</div><div>Last run: Not linked</div></div>
        {target.blocker&&<p className="text-sm border-l-2 border-[var(--border)] pl-3">{target.blocker}</p>}
        <details className="text-sm"><summary className="cursor-pointer">Evidence and limits</summary><div className="space-y-2 mt-2"><p>Ground truth: {target.ground_truth}</p><p>{target.rate_limit}</p><a href={target.terms_url} target="_blank" rel="noreferrer" className="underline">Terms source</a><p>Checked: {target.terms_checked_at?.slice(0,10)||'Not checked'}</p></div></details>
      </article>)}</div>
      <aside className="text-sm text-[var(--text-secondary)] space-y-1">{data.limitations.map(item=><p key={item}>{item}</p>)}</aside>
      <button type="button" className="rounded-lg bg-[#6D0E16] px-4 py-2 text-sm font-medium text-white" onClick={onEvaluate}>Open safety evaluation</button>
    </>}
  </section>;
}
