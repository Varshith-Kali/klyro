import type {ResolvedHfRepo,SelectedHfFile} from './hf-resolver.ts';

/** Publisher metadata is a plan, never proof that a file was inspected. */
export function buildHfAssessmentPlan(resolved:ResolvedHfRepo,options:{inspect_payload?:boolean;verify_payload?:boolean;payload_budget_gib?:number}={}) {
  if(!/^[a-f\d]{40}$/i.test(resolved.resolved_sha))throw Error('Planning requires a resolved full repository revision');
  const deep=options.inspect_payload===true,integrity=options.verify_payload===true;
  const gib=options.payload_budget_gib??8;
  if(!Number.isSafeInteger(gib)||gib<1||gib>512)throw Error('Payload transfer budget must be an integer from 1 to 512 GiB');
  const plan=resolved.selection_plan,weightCap=deep||integrity?128:512;
  let weights=0,metadata=0;
  const selected=[...plan.selected.filter(file=>file.priority==='critical_weight').sort((a,b)=>Number(b.path.toLowerCase().endsWith('.onnx'))-Number(a.path.toLowerCase().endsWith('.onnx'))||a.path.localeCompare(b.path)),...plan.selected.filter(file=>file.priority!=='critical_weight')];
  const planned=selected.map(file=>{
    const weight=file.priority==='critical_weight';
    const admitted=weight?++weights<=weightCap:++metadata<=128;
    return {...file,planned:admitted,plan_reason:admitted?'Candidate for static inspection; result coverage is determined during the run':weight?'Weight file count exceeds run cap':'Configuration/code file count exceeds run cap'};
  });
  const bytes=(files:SelectedHfFile[])=>{
    const total=files.reduce((sum,file)=>sum+(Number.isSafeInteger(file.size)&&Number(file.size)>=0?BigInt(Number(file.size)):0n),0n);
    if(total>BigInt(Number.MAX_SAFE_INTEGER))throw Error('Declared byte total exceeds the exact integer bound');
    return {known_bytes:Number(total),unknown_size_files:files.filter(file=>!Number.isSafeInteger(file.size)||Number(file.size)<0).length};
  };
  const admitted=planned.filter(file=>file.planned);
  const inventory=[...plan.selected,...plan.skipped,...plan.rejected];
  return {scope:'PUBLISHER_INVENTORY_PLAN_NOT_SCAN_RESULT' as const,repo_id:resolved.parsed.repo_id,revision:resolved.resolved_sha,
    pinned_reference:`hf://${resolved.parsed.repo_id}@${resolved.resolved_sha}`,inventory_complete:!plan.truncated_listing,
    repository_file_count:plan.observed_file_count,selected_files:admitted.length,excluded_files:plan.skipped.length+plan.rejected.length+planned.filter(file=>!file.planned).length,
    repository_declared:bytes(inventory),planned_declared:bytes(admitted),plan_elapsed_ms:null as number|null,estimated_duration_ms:null,
    transfer_budget_bytes:deep||integrity?gib*1024**3:256*1024**2,
    analysis_mode:deep?'STATIC_WITH_NUMERICAL_EXTENSION':integrity?'STATIC_WITH_SAFETENSORS_DIGEST':'FORMAT_AWARE_STATIC',
    files:[...planned,...plan.skipped.map(file=>({...file,planned:false,plan_reason:file.reason})),...plan.rejected.map(file=>({...file,planned:false,plan_reason:file.reason}))],
    limitations:[...plan.metadata_warnings,...(plan.truncated_listing?['Publisher listing is incomplete']:[]),
      'File sizes are publisher declarations, not bytes read; numerical analysis covers supported SafeTensors/ONNX types only',
      'File/transfer/parser limits and external tensor discovery can change actual coverage during inspection',
      'No model execution, loader-equivalence verification or behavioral backdoor testing',
      'Duration is not estimated without a measured host/network baseline; excluded assets remain listed'],
    permissions:{artifact:'Requires read access to this repository; configured HF token may be used',inference:'Not included; an owned or explicitly permissioned endpoint is required separately'},
    scanned_files:0,weights_downloaded:false};
}
