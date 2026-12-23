import {describe,it,expect} from 'vitest';
import {repositoryResult} from '../../server/repository-result.ts';
import {providerFailure,remoteCheckFailure} from '../../server/remote-check-error.ts';
import {OpenRouterQuotaError} from '../../server/openrouter-ai.ts';

describe('Repository read projection (generated regression controls, not scanner accuracy)',()=>{
  const files=[{scan_id:'license',path:'LICENSE',verdict:'unknown',findings_count:0},{scan_id:'readme',path:'README.md',verdict:'clean',findings_count:1}];
  const coverage={scanned_weight_files:[],scanned_non_weight_files:files,security_scope:{status:'SELECTED_FORMAT_SCOPE_REVIEWED'}};
  const records=[{scan_id:'license',findings:[],consensus:{merged_verdict:'unknown',per_tool:[{outcome:'unknown'},{outcome:'not_applicable'}]}},{scan_id:'readme',findings:[{id:'signal',severity:'info'}],consensus:{merged_verdict:'clean',per_tool:[{outcome:'clean'}]}}];
  it('includes findings outside the representative file and preserves original records',()=>{
    const before=JSON.stringify(records);
    const result=repositoryResult(coverage,id=>records.find(r=>r.scan_id===id));
    expect(result.status).toBe('VERDICT_UNRESOLVED');
    expect(result.informational_findings_count).toBe(1);
    expect(result.actionable_findings_count).toBe(0);
    expect(result.findings).toEqual(records[1].findings);
    expect(result.unresolved_files).toEqual(['LICENSE']);
    expect(result.completed_engine_runs).toBe(1);
    expect(result.applicable_engine_runs).toBe(2);
    expect(JSON.stringify(records)).toBe(before);
  });
  it('fails closed for missing file records, missing scope and count discrepancies',()=>{
    expect(repositoryResult(coverage,()=>undefined).status).toBe('COVERAGE_INCOMPLETE');
    expect(repositoryResult({...coverage,security_scope:undefined},id=>records.find(r=>r.scan_id===id)).status).toBe('COVERAGE_INCOMPLETE');
    expect(repositoryResult(coverage,id=>{const r=records.find(r=>r.scan_id===id);return r?{...r,findings:[]}:undefined;}).status).toBe('COVERAGE_INCOMPLETE');
  });
  it('does not promote zero-finding unsupported files to clean',()=>{
    const result=repositoryResult({...coverage,scanned_non_weight_files:[files[0]]},()=>records[0]);
    expect(result.status).toBe('VERDICT_UNRESOLVED');
  });
  it('includes repository consistency findings in the summary decision',()=>{
    const result=repositoryResult({...coverage,scanned_non_weight_files:[{...files[1],findings_count:0}],shard_index_audits:[{findings:[{title:'Missing shard'}]}]},()=>({...records[1],findings:[]}));
    expect(result.status).toBe('FINDINGS_REQUIRE_REVIEW');
    expect(result.repository_findings_count).toBe(1);
  });
});
describe('Remote failure status and cooldown (generated transport controls)',()=>{
  it('preserves upstream 429 and Retry-After instead of masking it as 502',()=>{
    const error=providerFailure('OpenRouter',new Response('',{status:429,headers:{'Retry-After':'120'}}),'Capacity limited');
    expect(remoteCheckFailure(error)).toEqual({status:429,retryAfterMs:120000});
  });
  it('preserves local quota blocks and distinguishes generic errors',()=>{
    expect(remoteCheckFailure(new OpenRouterQuotaError('Cooldown',60000))).toEqual({status:429,retryAfterMs:60000});
    expect(remoteCheckFailure(new Error('Failure'))).toEqual({status:502,retryAfterMs:0});
  });
  it('does not tell users to retry before the local ledger cooldown expires',()=>{
    const error=providerFailure('OpenRouter',new Response('',{status:429,headers:{'Retry-After':'5'}}),'Capacity limited');
    expect(remoteCheckFailure(error)).toEqual({status:429,retryAfterMs:60000});
  });
});
