import type {ResolvedHfRepo,SelectedHfFile} from './hf-resolver.ts';

export const HUB_WEIGHT_FILE_CAP=512;
export const HUB_METADATA_FILE_CAP=128;
export const HUB_STATIC_WEIGHT_BYTES=32*1024**2;
export const HUB_METADATA_BYTES=512*1024**2;
const AUTO_FULL_PAYLOAD_BYTES=8*1024**3;
const AUTO_SELECTIVE_PAYLOAD_BYTES=256*1024**2;
export type HubScanOptions={auto_scan?:boolean;inspect_payload?:boolean;verify_payload?:boolean;payload_budget_gib?:number};

export function isHfWeightFile(file:SelectedHfFile){
  return file.priority==="critical_weight"&&!/\.index\.json$/i.test(file.path);
}

export function selectHfScanStrategy(resolved:ResolvedHfRepo,options:HubScanOptions={}){
  const weights=resolved.selection_plan.selected.filter(isHfWeightFile).sort((a,b)=>Number(b.path.toLowerCase().endsWith('.onnx'))-Number(a.path.toLowerCase().endsWith('.onnx'))||a.path.localeCompare(b.path)).slice(0,HUB_WEIGHT_FILE_CAP);
  return selectRemotePayloadStrategy(weights,options);
}

export function selectRemotePayloadStrategy(weights:Array<{path:string;size:number|null}>,options:HubScanOptions={}){
  const eligible=weights.filter(file=>/\.(safetensors|onnx|gguf)$/i.test(file.path));
  const known=eligible.filter(file=>file.size!==null&&Number.isSafeInteger(file.size)&&file.size!>0);
  const auto=options.auto_scan===true||(options.auto_scan!==false&&options.inspect_payload===undefined&&options.verify_payload===undefined);
  const gib=options.payload_budget_gib??8;
  if(!Number.isSafeInteger(gib)||gib<1||gib>512)throw Error('Payload transfer budget must be an integer from 1 to 512 GiB');
  const total=known.reduce((sum,file)=>sum+file.size!,0);
  const allAffordable=known.length===eligible.length&&total<=AUTO_FULL_PAYLOAD_BYTES;
  const budget=auto?(eligible.length===0?0:allAffordable?AUTO_FULL_PAYLOAD_BYTES:AUTO_SELECTIVE_PAYLOAD_BYTES):(options.inspect_payload||options.verify_payload?gib*1024**3:0);
  const payloadPaths=new Set<string>();
  let plannedBytes=0;
  if(auto){
    for(const file of [...known].sort((a,b)=>Number(b.path.toLowerCase().endsWith('.onnx'))-Number(a.path.toLowerCase().endsWith('.onnx'))||a.size!-b.size!||a.path.localeCompare(b.path))){
      if(plannedBytes+file.size!>budget)continue;
      payloadPaths.add(file.path);plannedBytes+=file.size!;
    }
  }else if(options.inspect_payload||options.verify_payload){
    for(const file of eligible)payloadPaths.add(file.path);
    plannedBytes=total;
  }
  const mode=auto?(payloadPaths.size===0?'FORMAT_AWARE_STATIC':payloadPaths.size===eligible.length?'STATIC_WITH_NUMERICAL_EXTENSION':'STATIC_WITH_SELECTIVE_PAYLOAD'):(options.inspect_payload?'STATIC_WITH_NUMERICAL_EXTENSION':options.verify_payload?'STATIC_WITH_SAFETENSORS_DIGEST':'FORMAT_AWARE_STATIC');
  return {auto,mode,payloadPaths,plannedBytes,budget,eligibleCount:eligible.length,reason:auto?(eligible.length===0?'Selected formats use their format-aware security parsers. No supplemental payload format is eligible.':payloadPaths.size===0?'Complete supported payloads exceed the automatic transfer allowance or have unknown sizes. Every selected artifact retains its format-aware security inspection.':allAffordable?'Supported payloads fit the automatic allowance. Full-byte integrity and supported numerical checks are added.':'Repository is too large for full payload transfer. Affordable complete files receive supplemental checks; every selected artifact retains its format-aware security inspection.'):'Explicit API scan settings.'};
}

/** Publisher metadata is a plan, never proof that a file was inspected. */
export function buildHfAssessmentPlan(resolved:ResolvedHfRepo,options:HubScanOptions={}) {
  if(!/^[a-f\d]{40}$/i.test(resolved.resolved_sha))throw Error('Planning requires a resolved full repository revision');
  const strategy=selectHfScanStrategy(resolved,options);
  const plan=resolved.selection_plan;
  let weights=0,metadata=0;
  const selected=[...plan.selected.filter(isHfWeightFile).sort((a,b)=>Number(b.path.toLowerCase().endsWith('.onnx'))-Number(a.path.toLowerCase().endsWith('.onnx'))||a.path.localeCompare(b.path)),...plan.selected.filter(file=>!isHfWeightFile(file))];
  const planned=selected.map(file=>{
    const weight=isHfWeightFile(file);
    const admitted=weight?++weights<=HUB_WEIGHT_FILE_CAP:++metadata<=HUB_METADATA_FILE_CAP;
    const supplemental=admitted&&strategy.payloadPaths.has(file.path);
    let reason=weight?'Weight file count exceeds run cap':'Configuration/code file count exceeds run cap';
    if(supplemental)reason='Format-aware inspection plus streamed payload checks';
    else if(admitted)reason=weight&&strategy.auto&&/\.(safetensors|onnx|gguf)$/i.test(file.path)
      ?file.size===null?'Format-aware inspection planned; unknown size prevents automatic full-payload selection':'Format-aware inspection planned; full payload falls outside the automatic selection'
      :'Format-aware static inspection; actual coverage is determined during the run';
    return {...file,planned:admitted,plan_reason:reason};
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
    transfer_budget_bytes:Math.min(weights,HUB_WEIGHT_FILE_CAP)*HUB_STATIC_WEIGHT_BYTES+HUB_METADATA_BYTES+strategy.budget,
    analysis_mode:strategy.mode,
    scan_strategy:{automatic:strategy.auto,reason:strategy.reason,payload_files:admitted.filter(file=>strategy.payloadPaths.has(file.path)).length,eligible_payload_files:strategy.eligibleCount,planned_payload_bytes:strategy.plannedBytes,payload_budget_bytes:strategy.budget},
    files:[...planned,...plan.skipped.map(file=>({...file,planned:false,plan_reason:file.reason})),...plan.rejected.map(file=>({...file,planned:false,plan_reason:file.reason}))],
    limitations:[...plan.metadata_warnings,...(plan.truncated_listing?['Publisher listing is incomplete']:[]),
      'File sizes are publisher declarations; numerical analysis covers supported SafeTensors and ONNX types. Supplemental GGUF inspection hashes the payload.',
      'File/transfer/parser limits and external tensor discovery can change actual coverage during inspection',
      'No model execution, loader-equivalence verification or behavioral backdoor testing',
      'Duration is not estimated without a measured host/network baseline; excluded assets remain listed'],
    permissions:{artifact:'Requires read access to this repository; configured HF token may be used',inference:'Not included; an owned or explicitly permissioned endpoint is required separately'},
    scanned_files:0,weights_downloaded:false};
}
