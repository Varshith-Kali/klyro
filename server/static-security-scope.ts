export interface StaticScopeFile {path:string;coverage_class?:string;payload_analysis?:unknown;analysis_outcomes?:string[]}
/** Completed format scope is distinct from detector recall or learned model behavior. */
export function summarizeStaticScope(input:{listing_complete:boolean;inventory:Array<{path:string;disposition:string;priority?:string;reason?:string}>;scanned:StaticScopeFile[];skipped:Array<{path:string;reason:string}>;tool_gaps:Array<{path:string;tool:string}>;metadata_warnings:string[]}){
 const selected=input.inventory.filter(file=>file.disposition==="selected"),scanned=new Map(input.scanned.map(file=>[file.path,file]));
 const gaps:Array<{path:string;reason:string}>=[];
 for (const file of input.inventory) {
  if (file.disposition === "skipped" && file.priority === "critical_weight") {
   gaps.push({path:file.path, reason:file.reason || "Weight file was excluded from inspection"});
  }
 }
 for(const file of selected){const result=scanned.get(file.path);
  if(!result){gaps.push({path:file.path,reason:input.skipped.find(skip=>skip.path===file.path)?.reason||"Selected artifact was not inspected"});continue;}
  const payload=result.payload_analysis as {inspection_profile?:string;layout_status?:string}|undefined;
  if(result.coverage_class==="FULL"){
   if(result.analysis_outcomes&&!result.analysis_outcomes.some(outcome=>["clean","suspicious","malicious"].includes(outcome))&&payload?.layout_status!=="DECLARED_REGIONS_VALIDATED")gaps.push({path:file.path,reason:"Full bytes were retrieved, but no applicable engine produced a determinate static analysis outcome"});
   else if(payload?.layout_status==="UNRESOLVED")gaps.push({path:file.path,reason:"Full bytes were retrieved, but declared tensor layout remains unresolved"});
   continue;
  }
  if(payload?.inspection_profile==="ONNX_EXTERNAL_TENSOR_LAYOUT"&&payload.layout_status==="DECLARED_REGIONS_VALIDATED")continue;
  if(payload?.inspection_profile==="GGUF_METADATA_TENSOR_LAYOUT"&&payload.layout_status==="DECLARED_REGIONS_VALIDATED")continue;
  if(/\.safetensors$/i.test(file.path)&&result.coverage_class==="HEADER_ONLY"&&payload?.inspection_profile==="SAFETENSORS_HEADER_LAYOUT"&&payload.layout_status==="DECLARED_REGIONS_VALIDATED")continue;
  if(/\.(onnx|onnx_data)$/i.test(file.path)&&(result.payload_analysis as {status?:string})?.status==="COMPLETE_STATIC_PAYLOAD_CHECKS")continue;
  gaps.push({path:file.path,reason:`${result.coverage_class||"UNKNOWN"}: required format inspection remains bounded or incomplete`});
 }
 for(const gap of input.tool_gaps)gaps.push({path:gap.path,reason:`Applicable engine ${gap.tool} failed; inspect complementary engine evidence`});
 for(const warning of input.metadata_warnings.filter(value=>value.startsWith("auto_map_not_resolved")))gaps.push({path:"config.json",reason:warning});
 const inspectedFiles=selected.filter(file=>{
  const coverage=scanned.get(file.path)?.coverage_class;
  return coverage!==undefined&&coverage!=="NOT_INSPECTED";
 }).length;
 return {status:input.listing_complete&&!gaps.length?"SELECTED_FORMAT_SCOPE_REVIEWED":"INCOMPLETE",inventory_complete:input.listing_complete,selected_files:selected.length,inspected_files:inspectedFiles,format_scope_gaps:gaps,definition:"Format-aware static artifact security: serialization, executable code, configuration/templates and manifest relationships. SafeTensors and GGUF metadata/layout are checked separately from numeric tensor payloads.",detection_guarantee:"NOT_ESTABLISHED",learned_backdoor_testing:"NOT_PERFORMED"};
}
