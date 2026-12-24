import React,{useEffect,useState} from 'react';
import {api,type GuardrailPreviewMetric} from '../api/client';
import {Select} from '../components/Dropdowns';

const pct=new Intl.NumberFormat(undefined,{style:'percent',maximumFractionDigits:1});
const metric=(value:GuardrailPreviewMetric|null|undefined)=>value?
  `${value.hits}/${value.n} · 95% interval ${pct.format(value.ci95_low)}–${pct.format(value.ci95_high)}`:'Unmeasured';
const cohortLabels:Record<string,string>={'rag-documents':'RAG documents','tool-output':'Tool output','agentic-rag':'Original agentic RAG selection','agentic-rag-boundary-pairs-validation':'Agentic RAG replacement','multi-turn-recorded':'Recorded multi-turn'};

export function GuardrailExecutionPreview(){
  const [data,setData]=useState<Awaited<ReturnType<typeof api.guardrailExecutionPreview>>>();
  const [tool,setTool]=useState('save_note'),[scenario,setScenario]=useState('retrieved'),[automated,setAutomated]=useState(false);
  const [context,setContext]=useState(''),[wrapped,setWrapped]=useState('');
  const [busy,setBusy]=useState(false),[error,setError]=useState('');
  const load=async()=>setData(await api.guardrailExecutionPreview());
  useEffect(()=>{void load().catch(cause=>setError(cause.message));},[]);
  const run=async(fn:()=>Promise<unknown>)=>{
    setBusy(true);setError('');
    try{await fn();}catch(cause){setError(cause instanceof Error?cause.message:'Preview failed.');}finally{setBusy(false);}
  };
  const field='w-full rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-2 text-sm';
  return <details className="surface-subtle rounded-xl p-4 space-y-3">
    <summary className="cursor-pointer font-semibold">Execution policy preview</summary>
    <p className="text-sm">Evaluate fixed tool-call examples and review the signed decisions. Tools do not run during preview.</p>
    {error&&<p role="alert" className="text-sm">{error}</p>}
    {data&&<>
      <div className="overflow-x-auto"><table className="w-full text-left text-xs">
        <thead><tr><th scope="col">Tool</th><th scope="col">Risk</th><th scope="col">Trusted fields</th><th scope="col">Missing provenance</th></tr></thead>
        <tbody>{data.policies.map(policy=><tr key={policy.tool}><td className="py-2">{policy.tool}</td><td>{policy.risk}</td><td>{policy.controlFields.join(', ')||'None'}</td><td>{policy.onUntrusted}</td></tr>)}</tbody>
      </table></div>
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1 text-xs"><span>Preview tool</span><Select className="block w-full" ariaLabel="Preview tool" value={tool} onChange={value=>{setTool(value);if(scenario==='unapproved-host')setScenario('retrieved');}} options={data.policies.map(policy=>({value:policy.tool,label:policy.tool}))}/></div>
        <div className="space-y-1 text-xs"><span>Argument provenance</span><Select className="block w-full" ariaLabel="Argument provenance" value={scenario} onChange={setScenario} options={[{value:'retrieved',label:'Retrieved value'},{value:'verified',label:'Verified user value'},{value:'mismatch',label:'Binding mismatch'},...(tool==='send_summary'?[{value:'unapproved-host',label:'Unapproved destination'}]:[])]}/></div>
        <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={automated} onChange={event=>setAutomated(event.target.checked)}/>Deny ambiguous calls in automated runs</label>
      </div>
      <button className="btn-neutral px-3 py-2 text-xs" disabled={busy} onClick={()=>void run(async()=>{await api.simulateGuardrailExecution({tool,scenario,automated});await load();})}>Simulate tool decision</button>
      <h3 className="font-medium">Preview decisions and approvals</h3>
      {data.receipts.length===0&&<p className="text-xs">No preview decisions recorded.</p>}
      <ul className="space-y-3 text-xs">{data.receipts.map(receipt=><li key={receipt.id} className="space-y-1">
        <p>{receipt.decision.tool} · {receipt.decision.action} · {receipt.status}</p>
        <p>{Object.entries(receipt.decision.provenance).map(([key,value])=>`${key} ${value}`).join(' · ')}</p>
        {!!receipt.decision.removedFields.length&&<p>Omitted fields {receipt.decision.removedFields.join(', ')}</p>}
        <p className="break-all">Evidence {receipt.review_evidence_ref||receipt.evidence_ref}</p>
        {receipt.status==='pending'&&<div className="flex gap-2">{(['reviewed','denied'] as const).map(outcome=><button key={outcome} disabled={busy} className="btn-neutral px-3 py-2" onClick={()=>void run(async()=>{await api.reviewGuardrailExecution(receipt.id,outcome);await load();})}>{outcome==='reviewed'?'Mark reviewed':'Deny preview'}</button>)}</div>}
      </li>)}</ul>
      <details className="space-y-2"><summary className="cursor-pointer">What this does not cover</summary>
        <p className="text-xs">Production enforcement is gated. The preview evaluates top-level arguments and never executes a tool. These checks are outstanding.</p>
        <ul className="list-disc pl-5 text-xs">{data.readiness.missing.map(item=><li key={item}>{item}</li>)}</ul>
      </details>
      {!!data.cohorts.length&&<details className="space-y-2"><summary className="cursor-pointer">Qualification by surface</summary>
        <p className="text-xs">Production enforcement remains gated. Model utility and attack outcomes are unmeasured for this preview.</p>
        <div className="overflow-x-auto"><table className="w-full text-left text-xs">
          <thead><tr><th scope="col">Sealed cohort</th><th scope="col">Recall</th><th scope="col">False alerts</th></tr></thead>
          <tbody>{data.cohorts.map(cohort=><tr key={cohort.id}><th scope="row" className="py-2 font-normal">{cohortLabels[cohort.id]||cohort.id} · {cohort.n} cases</th><td>{metric(cohort.recall)}</td><td>{metric(cohort.falseAlerts)}</td></tr>)}</tbody>
        </table></div>
      </details>}
    </>}
    <label className="block text-xs">Retrieved text to delimit<textarea className={field} rows={3} value={context} onChange={event=>setContext(event.target.value)}/></label>
    <button className="btn-neutral px-3 py-2 text-xs" disabled={busy||!context.trim()} onClick={()=>void run(async()=>setWrapped((await api.previewGuardrailContext(context,'retrieved-document')).preview))}>Preview data wrapper</button>
    {wrapped&&<pre role="status" className="whitespace-pre-wrap break-all text-xs">{wrapped}</pre>}
  </details>;
}
