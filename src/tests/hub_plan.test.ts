import {expect,it} from 'vitest';
import {buildHfAssessmentPlan} from '../../server/hub-plan.ts';
import {parseHfReference,selectSecurityRelevantFiles,type ResolvedHfRepo} from '../../server/hf-resolver.ts';

function metadata(files:Array<{path:string;size?:number}>):ResolvedHfRepo {
 return {parsed:parseHfReference('hf://unit/metadata'),resolved_sha:'a'.repeat(40),gated:false,private_repo:false,from_cache:false,selection_plan:selectSecurityRelevantFiles(files)};
}
it('keeps publisher sizes and unknowns separate from physical reads and actual scan coverage',()=>{
 const plan=buildHfAssessmentPlan(metadata([{path:'model.safetensors',size:5_000_000_000},{path:'config.json'},{path:'README.md',size:100},{path:'.gitattributes',size:80}]));
 expect(plan.scope).toBe('PUBLISHER_INVENTORY_PLAN_NOT_SCAN_RESULT');expect(plan.revision).toHaveLength(40);
 expect(plan.repository_declared.known_bytes).toBe(5_000_000_180);expect(plan.repository_declared.unknown_size_files).toBe(1);
 expect(plan.scanned_files).toBe(0);expect(plan.weights_downloaded).toBe(false);expect(plan.estimated_duration_ms).toBe(null);
 expect(plan.excluded_files).toBeGreaterThan(0);expect(plan.pinned_reference).toContain('@'+'a'.repeat(40));
});
it('matches static/deep file caps and keeps unplanned files in the inventory',()=>{
 const source=metadata(Array.from({length:514},(_,index)=>({path:`model-${String(index).padStart(4,'0')}.safetensors`,size:10})));
 const basic=buildHfAssessmentPlan(source,{inspect_payload:false}),deep=buildHfAssessmentPlan(source,{inspect_payload:true,payload_budget_gib:9});
 expect(basic.selected_files).toBe(512);expect(basic.excluded_files).toBe(2);
 expect(deep.selected_files).toBe(512);expect(deep.excluded_files).toBe(2);expect(deep.files).toHaveLength(514);
 expect(deep.scan_strategy.payload_budget_bytes).toBe(9*1024**3);
});
it('automatically streams affordable complete weights while retaining every structural candidate',()=>{
 const small=buildHfAssessmentPlan(metadata([{path:'model.safetensors',size:5*1024**3},{path:'config.json',size:64}]));
 expect(small.analysis_mode).toBe('STATIC_WITH_NUMERICAL_EXTENSION');expect(small.scan_strategy).toMatchObject({automatic:true,payload_files:1,planned_payload_bytes:5*1024**3});
 const giant=buildHfAssessmentPlan(metadata([...Array.from({length:96},(_,i)=>({path:`model-${i}.safetensors`,size:16*1024**3})),{path:'config.json',size:512}]));
 expect(giant.analysis_mode).toBe('FORMAT_AWARE_STATIC');expect(giant.scan_strategy.payload_files).toBe(0);expect(giant.selected_files).toBe(97);
 const mixed=buildHfAssessmentPlan(metadata([{path:'large.safetensors',size:16*1024**3},{path:'small.safetensors',size:64*1024**2},{path:'config.json',size:512}]));
 expect(mixed.analysis_mode).toBe('STATIC_WITH_SELECTIVE_PAYLOAD');expect(mixed.scan_strategy.payload_files).toBe(1);expect(mixed.selected_files).toBe(3);
});
it('keeps a small checkpoint shard eligible for streaming without selecting oversized or unknown payloads',()=>{
 const plan=buildHfAssessmentPlan(metadata([
   {path:'model-1.safetensors',size:148030088},
   {path:'model-2.safetensors',size:1323837624},
   {path:'model-3.safetensors',size:15*1024**3},
   {path:'model-4.safetensors'},
 ]));
 expect(plan.scan_strategy).toMatchObject({payload_files:1,eligible_payload_files:4,planned_payload_bytes:148030088,payload_budget_bytes:256*1024**2});
 expect(plan.files.every(file=>file.planned)).toBe(true);
 expect(plan.files.find(file=>file.path==='model-4.safetensors')?.plan_reason).toContain('unknown size');
});
it('never hides truncated listing, malformed revision or impossible declared sizes',()=>{
 const source=metadata([{path:'config.json',size:20}]);source.selection_plan.truncated_listing=true;
 expect(buildHfAssessmentPlan(source).inventory_complete).toBe(false);
 expect(()=>buildHfAssessmentPlan({...source,resolved_sha:'main'})).toThrow('revision');
 expect(()=>buildHfAssessmentPlan(source,{payload_budget_gib:0})).toThrow('budget');
 const overflow=metadata([{path:'model.safetensors',size:Number.MAX_SAFE_INTEGER},{path:'config.json',size:50}]);
 expect(()=>buildHfAssessmentPlan(overflow)).toThrow('integer bound');
});
