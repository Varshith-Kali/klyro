import React,{useEffect,useState} from 'react';
import {api,ApiError,type GuardrailRecord,type GuardrailGroup,type GuardrailLibraryEntry} from '../api/client';
import {AnimatedTabs} from '../components/ui';
import {Select} from '../components/Dropdowns';
import {GuardrailExecutionPreview} from './GuardrailExecutionPreview';

const stages=['input','retrieval','dialog','output','tool-call'].map(stage=>({value:stage,label:stage}));
const tabs=[{id:'library',label:'Library'},{id:'custom',label:'Custom policies'},{id:'groups',label:'Groups'},{id:'lab',label:'Test Lab'},{id:'activity',label:'Activity'}];
const snapshotChannel='klyro.guardrail-snapshot';

export function GuardrailsPanel({scopes,canManage}:{scopes:string[];canManage:boolean}){
  const [rows,setRows]=useState<GuardrailRecord[]>([]),[events,setEvents]=useState<Awaited<ReturnType<typeof api.guardrailEvents>>>([]);
  const [target,setTarget]=useState(''),[model,setModel]=useState(''),[scopeId,setScope]=useState(scopes[0]||'');
  const [intent,setIntent]=useState(''),[rule,setRule]=useState(''),[direction,setDirection]=useState('input'),[exact,setExact]=useState(true);
  const [selected,setSelected]=useState(''),[corpus,setCorpus]=useState(''),[reason,setReason]=useState('');
  const [proof,setProof]=useState(''),[result,setResult]=useState(''),[error,setError]=useState(''),[busy,setBusy]=useState(false);
  const [tab,setTab]=useState('library'),[library,setLibrary]=useState<GuardrailLibraryEntry[]>([]),[groups,setGroups]=useState<GuardrailGroup[]>([]);
  const [name,setName]=useState(''),[members,setMembers]=useState<string[]>([]),[description,setDescription]=useState(''),[bundle,setBundle]=useState('');
  const [proofDirection,setProofDirection]=useState('input'),[peer,setPeer]=useState(''),[csv,setCsv]=useState(false),[eventsLoaded,setEventsLoaded]=useState(false);
  const key=(row:GuardrailRecord)=>row.id+':'+row.version_hash;
  const selectedRow=rows.find(row=>key(row)===selected);
  const selectedTarget=selectedRow?.target,selectedModel=selectedRow?.model;
  const [snapshot,setSnapshot]=useState<{hash:string;count:number;stale:boolean}|null>(null);
  const [snapshotRevision,setSnapshotRevision]=useState(0);
  const refresh=async()=>{const list=await api.guardrails();setRows(list);setSelected(value=>list.some(item=>key(item)===value)?value:list[0]?key(list[0]):'');};
  useEffect(()=>{void Promise.all([refresh(),api.guardrailLibrary().then(value=>setLibrary(value.entries)),api.guardrailGroups().then(setGroups)]).catch(e=>setError(e.message));},[]);
  useEffect(()=>{
    if(!canManage||typeof BroadcastChannel==='undefined')return;
    const channel=new BroadcastChannel(snapshotChannel);
    channel.onmessage=event=>{
      if(event.data!=='changed')return;
      setSnapshotRevision(revision=>revision+1);
      void refresh().catch(()=>{ /* Snapshot polling still reports stale state if the API is unavailable. */ });
    };
    return ()=>channel.close();
  },[canManage]);
  const notifySnapshotChange=()=>{
    setSnapshotRevision(revision=>revision+1);
    if(typeof BroadcastChannel==='undefined')return;
    const channel=new BroadcastChannel(snapshotChannel);
    channel.postMessage('changed');
    channel.close();
  };
  useEffect(()=>{
    setSnapshot(null);
    if(tab!=='lab'||!canManage||!selectedTarget||!selectedModel)return;
    const controller=new AbortController();
    let timeout:number|undefined;
    const poll=async(force=false)=>{
      let delay=8000;
      if(document.visibilityState==='visible'||force){
        try{
          const current=await api.guardrailActiveSnapshot(selectedTarget,selectedModel,AbortSignal.any([controller.signal,AbortSignal.timeout(5000)]));
          if(!controller.signal.aborted)setSnapshot({hash:current.hash,count:current.config.versions.length,stale:false});
        }catch(error){
          if(!controller.signal.aborted)setSnapshot(previous=>previous?{...previous,stale:true}:null);
          if(error instanceof ApiError)delay=Math.max(delay,error.retryAfterMs);
        }
      }
      if(!controller.signal.aborted)timeout=window.setTimeout(()=>void poll(),delay);
    };
    void poll(snapshotRevision>0);
    return ()=>{controller.abort();window.clearTimeout(timeout);};
  },[tab,canManage,selectedTarget,selectedModel,snapshotRevision]);
  const perform=async(operation:()=>Promise<void>)=>{
    setBusy(true);setError('');setResult('');
    try{await operation();}catch(e){setError(e instanceof Error?e.message:'Guardrail request failed.');}finally{setBusy(false);}
  };
  const field='w-full rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-2 text-sm';
  const pct=(value:number)=>new Intl.NumberFormat(undefined,{style:'percent',maximumFractionDigits:2}).format(value);
  const scope={target,model,scopeId};
  const scopeReady=!!(target.trim()&&model.trim()&&scopeId);
  const save=async(body:object)=>{
    const draft=await api.draftGuardrail({...scope,...body});
    await refresh();setSelected(draft.id+':'+draft.versionHash);setTab('lab');setResult('Draft saved. Validate it before enabling Shadow.');
  };
  return <section className="surface-card space-y-5 p-5 sm:p-6" aria-label="Guardrail workspace">
    <div><h2 className="text-lg font-semibold">Guardrails</h2><p className="mt-1 text-sm text-[var(--text-secondary)]">Shadow records what a policy would do while the model call proceeds unchanged.</p></div>
    <AnimatedTabs disabled={busy} ariaLabel="Guardrail sections" value={tab} onChange={value=>{setTab(value);setResult('');setError('');}} tabs={tabs}/>
    {error&&<p role="alert" className="text-sm">{error}</p>}{result&&<p role="status" className="text-sm">{result}</p>}
    {tab==='lab'&&canManage&&<GuardrailExecutionPreview/>}
    {canManage&&tab!=='activity'&&<div className="grid gap-3 rounded-xl p-4 surface-subtle sm:grid-cols-3">
      <label className="text-xs">Exact endpoint<input type="url" className={field} value={target} onChange={e=>{setTarget(e.target.value);setMembers([]);}} placeholder="https://example.org/v1/chat/completions"/></label>
      <label className="text-xs">Model ID<input className={field} value={model} onChange={e=>{setModel(e.target.value);setMembers([]);}}/></label>
      <div className="space-y-1 text-xs"><span>Signed target scope</span><Select className="block w-full" ariaLabel="Signed target scope" value={scopeId} onChange={setScope} options={scopes.map(item=>({value:item,label:item}))} placeholder="Select a scope"/></div>
    </div>}
    {tab==='library'&&<div className="grid gap-3 lg:grid-cols-2">{library.map(entry=><article key={entry.id} className="space-y-2 rounded-xl p-4 surface-subtle">
      <h3 className="font-semibold">{entry.name} <span className="text-xs font-normal">v{entry.version}</span></h3>
      <p className="text-sm">{entry.description}</p><p className="text-xs">Policy action {entry.action} · {entry.directions.join(', ')}</p>
      {entry.efficacy?<details className="text-xs"><summary className="cursor-pointer">Held-out benign signal rate</summary><ul className="mt-2 space-y-1">{entry.efficacy.results.map(row=><li key={row.direction}>{row.direction} · {row.hits}/{row.n} signaled · 95% interval {pct(row.ci95.ci95_low)}–{pct(row.ci95.ci95_high)} · p95 {row.p95Ms.toFixed(3)} ms</li>)}</ul></details>:<p className="text-xs">No benign measurement for this version.</p>}
      {entry.positive?<details className="text-xs"><summary className="cursor-pointer">Held-out positive recall</summary><ul className="mt-2 space-y-2">{entry.positive.map(row=><li key={[row.repo,row.file,row.cohort].join('/')}>
        {row.stage} · {row.totals.tp}/{row.totals.tp+row.totals.fn} detected ({pct(row.recall.asr)}) · 95% interval {pct(row.recall.ci95_low)}–{pct(row.recall.ci95_high)} · {row.falseAlertRate?`${row.totals.fp}/${row.totals.fp+row.totals.tn} false alerts`:'Positive cases only'} · {row.cohort||(row.file.endsWith('/piarena.parquet')?'PIArena':row.file.endsWith('/bipia.parquet')?'BIPIA':row.repo)}
        {row.fresh&&row.baselineTotals&&<p className="mt-0.5">Previous version detected {row.baselineTotals.tp} · {row.newFalseAlerts??0} newly flagged benign cases</p>}
      </li>)}</ul><p className="mt-2">Offline detection on labeled text. Multi-turn and tool-call efficacy remain unmeasured.</p></details>:<p className="text-xs">Positive recall is unmeasured for this version.</p>}
      {canManage&&<button type="button" disabled={busy||!scopeReady} className="btn-neutral px-3 py-2 text-xs" onClick={()=>void perform(()=>save({libraryId:entry.id}))}>Create draft</button>}
    </article>)}</div>}
    {canManage&&tab==='custom'&&<details className="surface-subtle rounded-xl p-4" open><summary className="cursor-pointer font-medium">Create a defensive policy</summary>
      <form className="mt-3 grid gap-3 sm:grid-cols-2" onSubmit={event=>{event.preventDefault();void perform(async()=>{
        await save(exact?{intent,direction,matchText:rule}:{policy:{intent,action:'block',refusal:'This request was blocked by a workspace policy.',rules:[{kind:'literal',direction,value:rule}]}});
        setRule('');
      });}}>
        <div className="space-y-1 text-xs"><span>Direction</span><Select className="block w-full" ariaLabel="Direction" value={direction} onChange={setDirection} options={stages}/></div>
        <label className="text-xs">Policy intent<input required maxLength={200} className={field} value={intent} onChange={e=>setIntent(e.target.value)}/></label>
        <label className="text-xs">{exact?'Exact marker':'Literal phrase'}<input required minLength={8} maxLength={256} className={field} value={rule} onChange={e=>setRule(e.target.value)}/></label>
        <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={exact} onChange={e=>setExact(e.target.checked)}/>Store only the normalized marker hash</label>
        <button disabled={busy||!scopeReady} className="btn-maroon px-3 py-2 text-xs justify-self-start">Create draft</button>
      </form>
    </details>}
    {canManage&&tab==='custom'&&<details className="surface-subtle rounded-xl p-4 space-y-2"><summary className="cursor-pointer font-medium">Describe a policy or import a signed policy</summary>
      <label className="block text-xs">Policy description<input className={field} maxLength={240} value={description} onChange={e=>setDescription(e.target.value)} placeholder='Only allow tools lookup, status'/></label>
      <button disabled={busy||!scopeReady||!description.trim()} className="btn-neutral px-3 py-2 text-xs" onClick={()=>void perform(()=>save({description}))}>Compile description</button>
      <label className="block text-xs">Signed policy JSON<textarea className={field} value={bundle} onChange={e=>setBundle(e.target.value)} rows={3}/></label>
      <div className="flex gap-2"><button disabled={busy||!scopeReady||!bundle.trim()} className="btn-neutral px-3 py-2 text-xs" onClick={()=>void perform(async()=>{
        const draft=await api.importGuardrail({...scope,bundle:JSON.parse(bundle)});await refresh();setSelected(draft.id+':'+draft.versionHash);setTab('lab');setResult('Signed policy imported as a draft.');
      })}>Import as draft</button>{selectedRow&&<button disabled={busy} className="btn-neutral px-3 py-2 text-xs" onClick={()=>void perform(async()=>setBundle(JSON.stringify(await api.exportGuardrail(selectedRow.id,selectedRow.version_hash),null,2)))}>Export selected policy</button>}</div>
    </details>}
    {(tab==='lab'||tab==='custom')&&<div className="space-y-2"><div className="space-y-1 text-xs"><span>Guardrail version</span><Select className="block w-full" ariaLabel="Guardrail version" value={selected} onChange={value=>{setSelected(value);setResult('');}} options={rows.map(row=>({value:key(row),label:[row.model,row.intent,row.status,row.mode||'inactive',`${row.version_hash.slice(0,8)} / ${row.id.slice(-8)}`].join(' · ')}))} placeholder="Select a guardrail"/></div></div>}
    {tab==='lab'&&selectedRow&&<div className="surface-subtle rounded-xl p-4 space-y-4">
      {canManage&&<p className="break-all text-xs" aria-label="Active configuration snapshot">
        {snapshot?`${snapshot.stale?'Last known snapshot':'Active snapshot'} ${snapshot.hash} · ${snapshot.count} active versions`:'Active snapshot unavailable'}
      </p>}
      <div><h3 className="font-semibold">{selectedRow.intent}</h3><p className="break-all text-xs">{selectedRow.target} · {selectedRow.model}</p><p className="mt-1 text-xs">{selectedRow.status} · {selectedRow.mode||'inactive'}</p></div>
      {selectedRow.policy&&<details className="text-xs"><summary className="cursor-pointer font-medium">Rules and version</summary><p className="mt-2 break-all font-mono">{selectedRow.version_hash}</p><ul className="mt-2 space-y-1">{selectedRow.policy.rules.map((item,i)=><li key={i}>{item.direction} · {item.kind} · <code className="break-all">{item.value}</code></li>)}</ul><button type="button" className="btn-neutral mt-2 px-3 py-1" onClick={()=>setCorpus(JSON.stringify(selectedRow.policy,null,2))}>Load policy into editor</button><button type="button" disabled={busy||!corpus.trim()} className="btn-neutral mt-2 px-3 py-1" onClick={()=>void perform(async()=>{
        const policy=JSON.parse(corpus);const edited=await api.draftGuardrail({id:selectedRow.id,target:selectedRow.target,model:selectedRow.model,scopeId,policy});await refresh();setSelected(edited.id+':'+edited.versionHash);setCorpus('');
      })}>Save editor JSON as new version</button></details>}
      {selectedRow.validation&&<div className="space-y-1 text-xs" aria-label="Guardrail validation scorecard">
        <strong>Offline validation</strong>
        {Object.entries(selectedRow.validation.metrics).map(([split,metric])=><p key={split}>{split} · {metric.hits} {selectedRow.validation?.metricBasis==='SIGNAL_ONLY'?'signaled':'would intervene'} / {metric.n}{metric.interval&&` · 95% interval ${pct(metric.interval.ci95_low)}–${pct(metric.interval.ci95_high)}`}</p>)}
        <p>p50 {selectedRow.validation.latencyMs.p50.toFixed(2)} ms · p95 {selectedRow.validation.latencyMs.p95.toFixed(2)} ms</p>
        <p className="break-all">Corpus {selectedRow.validation.corpusHash} · Evidence {selectedRow.validation.evidence.recordId}</p>
        {!!selectedRow.validation.failures.length&&<p>Failed gates {selectedRow.validation.failures.join(', ')}</p>}
        <p>{selectedRow.validation.missingEvidence.join(', ')}</p>
      </div>}
      {selectedRow.policy&&<>
        <label className="flex gap-2 text-xs"><input type="checkbox" checked={csv} onChange={e=>setCsv(e.target.checked)}/>Use CSV with split, direction and content columns</label>
        <label className="block text-xs">Validation corpus or policy editor<textarea className={field} rows={4} value={corpus} onChange={e=>setCorpus(e.target.value)} placeholder={csv?'split,direction,content':'[{"split":"benign","direction":"input","content":"Summarize this report."}]'}/></label>
        <button disabled={busy||!corpus.trim()} className="btn-neutral px-3 py-2 text-xs" onClick={()=>void perform(async()=>{const validation=await api.validateGuardrail(selectedRow.id,{versionHash:selectedRow.version_hash,...(csv?{csv:corpus}:{rows:JSON.parse(corpus)})});if(validation.status==='Failed')notifySnapshotChange();setCorpus('');await refresh();await api.guardrailGroups().then(setGroups);setResult(`Offline validation saved · ${validation.status}`);})}>Validate offline</button>
        <label className="block text-xs">Shadow approval reason<input className={field} value={reason} onChange={e=>setReason(e.target.value)}/></label>
        <div className="flex flex-wrap gap-2">{(['shadow','enforce','disabled','retired'] as const).map(mode=><button key={mode} type="button" disabled={busy||(mode==='enforce'&&selectedRow.status!=='Ready')||(mode==='shadow'&&(!selectedRow.validation||selectedRow.status==='Failed'))} className="btn-neutral px-3 py-2 text-xs" onClick={()=>void perform(async()=>{await api.guardrailMode(selectedRow.id,{versionHash:selectedRow.version_hash,mode,scopeId,reason});notifySnapshotChange();await refresh();})}>{({shadow:'Enable Shadow',enforce:'Enforce',disabled:'Disable',retired:'Retire'})[mode]}</button>)}</div>
        <div className="space-y-1 text-xs"><span>Simulation stage</span><Select className="block w-full" ariaLabel="Simulation stage" value={proofDirection} onChange={setProofDirection} options={stages}/></div>
        <div className="space-y-1 text-xs"><span>Compare with another version</span><Select className="block w-full" ariaLabel="Compare with another version" value={peer} onChange={setPeer} options={[{value:'',label:'None'},...rows.filter(row=>key(row)!==selected).map(row=>({value:key(row),label:row.intent+' · '+row.version_hash.slice(0,8)}))]}/></div>
        <label className="block text-xs">Local proof text<textarea className={field} rows={2} value={proof} onChange={e=>setProof(e.target.value)}/></label>
        <button type="button" disabled={busy||!proof.trim()} className="btn-neutral px-3 py-2 text-xs" onClick={()=>void perform(async()=>{const alternate=rows.find(row=>key(row)===peer);const comparison=await api.proveGuardrail(selectedRow.id,{versionHash:selectedRow.version_hash,direction:proofDirection,content:proof,...(alternate?{compare:{id:alternate.id,hash:alternate.version_hash}}:{})});setResult(`Local simulation · baseline ${comparison.baseline} · guarded ${comparison.guarded}${comparison.comparison?` · comparison ${comparison.comparison}`:''}${comparison.reasons.length?` · ${comparison.reasons.map(item=>item.kind).join(', ')}`:''} · ${comparison.latencyMs.toFixed(2)} ms`);})}>Prove policy locally</button>
      </>}
    </div>}
    {tab==='groups'&&<div className="space-y-3">
      {canManage&&<form className="space-y-2 surface-subtle rounded-xl p-4" onSubmit={event=>{event.preventDefault();void perform(async()=>{
        await api.createGuardrailGroup({...scope,name,members:members.map(item=>{const [id,hash]=item.split(':');return {id,hash};})});setMembers([]);setName('');setGroups(await api.guardrailGroups());setResult('Group created in Disabled mode.');
      });}}>
        <label className="block text-xs">Group name<input className={field} required maxLength={100} value={name} onChange={e=>setName(e.target.value)}/></label>
        <fieldset className="space-y-2 text-xs"><legend>Select up to eight exact versions for this endpoint and model</legend>{rows.filter(row=>row.target===target&&row.model===model).map(row=><label className="flex gap-2" key={key(row)}><input type="checkbox" checked={members.includes(key(row))} onChange={e=>setMembers(values=>e.target.checked?[...values,key(row)]:values.filter(item=>item!==key(row)))}/>{row.intent} · {row.status} · {row.version_hash.slice(0,8)}</label>)}</fieldset>
        <button className="btn-neutral px-3 py-2 text-xs" disabled={busy||!scopeReady||!members.length||members.length>8}>Create group</button>
      </form>}
      {canManage&&groups.length>0&&<label className="block text-xs">Group Shadow approval reason<input className={field} value={reason} onChange={e=>setReason(e.target.value)}/></label>}
      {groups.map(group=><article key={group.id} className="surface-subtle rounded-xl p-4 space-y-2">
        <h3 className="font-semibold">{group.name} · {group.mode}</h3><p className="break-all text-xs">{group.target} · {group.model} · {group.members.length} versions</p><p className="break-all font-mono text-xs">{group.snapshotHash}</p>
        {canManage&&<div className="flex gap-2">{(['shadow','disabled'] as const).map(mode=><button type="button" key={mode} disabled={busy||mode===group.mode||(mode==='shadow'&&(!scopeId||reason.trim().length<12))} className="btn-neutral px-3 py-2 text-xs" onClick={()=>void perform(async()=>{await api.guardrailGroupMode(group.id,{mode,scopeId,reason});notifySnapshotChange();setGroups(await api.guardrailGroups());setResult(`Group mode updated to ${mode}.`);})}>{mode==='shadow'?'Enable group Shadow':'Disable group'}</button>)}</div>}
      </article>)}
    </div>}
    {tab==='activity'&&<>
      <div className="flex flex-wrap gap-2"><button disabled={busy} className="btn-neutral px-3 py-2 text-xs" onClick={()=>void perform(async()=>{setEvents(await api.guardrailEvents());setEventsLoaded(true);})}>Load event log</button>{canManage&&<button disabled={busy} className="btn-neutral px-3 py-2 text-xs" onClick={()=>void perform(async()=>{
        await api.disableGuardrails();
        setResult('All workspace guardrails disabled.');
        notifySnapshotChange();
        const updates=await Promise.allSettled([refresh(),api.guardrailGroups().then(setGroups)]);
        if(updates.some(update=>update.status==='rejected'))setError('Guardrails were disabled. Some status details could not refresh.');
      })}>Disable all guardrails</button>}</div>
      {eventsLoaded&&!events.length&&<p className="text-sm">No decisions recorded yet.</p>}
      {!!events.length&&<ul className="space-y-2 text-xs">{events.map(event=><li key={event.id} className="surface-subtle rounded-xl p-3 space-y-1">
        <p>{new Date(event.created_at).toLocaleString()} · {event.model} · {event.direction}{event.decision.phase&&` · ${event.decision.phase}`} · actual {event.decision.action}</p><p className="break-all">{event.target}</p>
        {event.decision.reason&&<p>{event.decision.reason}</p>}
        {event.decision.snapshotHash&&<p className="break-all">Snapshot {event.decision.snapshotHash}</p>}
        {event.decision.reasons?.map((item,index)=><p key={index}>{item.mode==='shadow'?'Shadow would':'Policy did'} {item.action} · {item.kind} · {item.versionHash.slice(0,8)}</p>)}
        <div className="flex gap-2">{(['false-positive','missed-signal'] as const).map(classification=><button type="button" key={classification} disabled={busy} className="btn-neutral px-2 py-1" onClick={()=>void perform(async()=>{await api.guardrailFeedback({eventId:event.id,classification});setResult('Feedback recorded for review.');})}>{classification==='false-positive'?'Report false alert':'Report missed signal'}</button>)}</div>
      </li>)}</ul>}
    </>}
  </section>;
}
