import {describe,it,expect} from 'vitest';
import {buildModelReport,renderModelReportHtml,type ModelReportSource} from '../../server/model-report.ts';
const source=():ModelReportSource=>({scan_id:'report-contract',timestamp:'2026-12-22T00:00:00Z',artifact:{file_name:'LICENSE',format:'unknown',sha256:'generated-contract'},consensus:{merged_verdict:'unknown',per_tool:[]},findings:[],sbom:{components:[],vulnerabilities:[]}});
describe('readable reports preserve evidence qualifications',()=>{
 it('uses repository findings rather than the representative LICENSE artifact and does not promote unqualified findings',()=>{
  const input=source();input.repository_result={status:'FINDINGS_REQUIRE_REVIEW',missing_files:[],unresolved_files:[],findings:[{title:'Review source operation',severity:'high',tool:'native',file_name:'model.py',validation_tier:'Confirmed',blocking_qualified:false,validation_basis:'Generated contract, independent validation absent'}]};
  input.hf_repository_scan={repo_id:'owner/model',resolved_revision:'pinned',repository_listing_complete:true,repository_file_count:3,security_scope:{status:'SELECTED_FORMAT_SCOPE_REVIEWED',selected_files:2,inspected_files:2,format_scope_gaps:[]},scanned_weight_files:[{path:'model.safetensors',coverage_class:'HEADER_ONLY'}],skipped_files:[{path:'image.png',reason:'Documentation image'}]};
  const report=buildModelReport(input);expect(report.model.name).toBe('owner/model');expect(report.counts).toMatchObject({confirmed:0,review:1});expect(report.coverage).toMatchObject({inspected_files:2,header_only:1,excluded_files:1,incomplete:false});expect(report.review[0].file).toBe('model.py');
  input.repository_result.repository_findings_count=1;
  input.hf_repository_scan.shard_index_audits=[{path:'model.safetensors.index.json',findings:[{code:'missing',title:'Referenced shard missing',severity:'high'}]}];
  const withIndex=buildModelReport(input);
  expect(withIndex.counts).toMatchObject({confirmed:0,review:2});
  expect(withIndex.review[1]).toMatchObject({file:'model.safetensors.index.json',title:'Referenced shard missing'});
  expect(withIndex.coverage.gaps).toEqual([]);
  input.repository_result.unresolved_files=['model.safetensors'];
  const unresolved=buildModelReport(input);
  expect(unresolved.conclusion).toBe('Findings need review · verdicts remain unresolved');
  expect(unresolved.coverage).toMatchObject({incomplete:false,unresolved_files:['model.safetensors']});
 });
 it('makes unsupported assessments incomplete and escapes malicious model names and findings in print HTML',()=>{
  const input=source();input.artifact.file_name='<script>alert(1)</script>';const report=buildModelReport(input),html=renderModelReportHtml(report);
  expect(report.conclusion).toBe('Assessment incomplete');expect(report.coverage.gaps[0].reason).toContain('Unsupported');expect(html).not.toContain('<script>');expect(html).toContain('&lt;script&gt;');expect(html).toContain('Declared dependencies; deployed runtime presence is not verified');
 });
 it('highlights high-severity observations and incomplete coverage together without promoting them',()=>{
  const input=source();
  input.findings=[{title:'Lower-priority signal',severity:'low',tool:'native'},{title:'High-priority signal',severity:'high',tool:'native'}];
  const report=buildModelReport(input);
  expect(report.conclusion).toBe('Findings need review · assessment incomplete');
  expect(report.confirmed).toEqual([]);
  expect(report.review.map(row=>row.severity)).toEqual(['high','low']);
 });
});
