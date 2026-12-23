/** Read-only projection. Original per-file records and signed bundles remain authoritative. */
export function repositoryResult<T extends {scan_id:string;findings:unknown[];consensus:{merged_verdict:string;per_tool?:Array<{outcome:string}>}}>(
  coverage:{scanned_weight_files:Array<{scan_id:string;path:string;verdict:string;findings_count:number}>;scanned_non_weight_files?:Array<{scan_id:string;path:string;verdict:string;findings_count:number}>;security_scope?:{status:string};tool_execution_gaps?:unknown[];shard_index_audits?:Array<{findings:unknown[]}>},
  load:(id:string)=>T|undefined,
){
  const members=[...coverage.scanned_weight_files,...(coverage.scanned_non_weight_files||[])];
  const seen=new Set<string>(),findings:T['findings']=[],missing:string[]=[],unresolved:string[]=[];
  let completed=0,applicable=0,expectedFindings=0;
  for(const member of members){
    if(seen.has(member.scan_id))continue;
    seen.add(member.scan_id);expectedFindings+=member.findings_count;
    const record=load(member.scan_id);
    if(!record){missing.push(member.path);continue;}
    findings.push(...record.findings);
    if(!['clean','not_applicable'].includes(record.consensus.merged_verdict))unresolved.push(member.path);
    for(const tool of record.consensus.per_tool||[]){
      if(tool.outcome==='not_applicable')continue;
      applicable++;
      if(!['error','tool_unavailable','unknown','unsupported'].includes(tool.outcome))completed++;
    }
  }
  const incomplete=seen.size===0||missing.length>0||expectedFindings!==findings.length||coverage.security_scope?.status!=='SELECTED_FORMAT_SCOPE_REVIEWED'||Boolean(coverage.tool_execution_gaps?.length);
  const auditFindings=(coverage.shard_index_audits||[]).flatMap(audit=>audit.findings);
  const repository_findings_count=auditFindings.length;
  const informational_findings_count=[...findings,...auditFindings].filter(finding=>Boolean(finding&&typeof finding==='object'&&'severity' in finding&&finding.severity==='info')).length;
  const actionable_findings_count=findings.length+repository_findings_count-informational_findings_count;
  const status=incomplete?'COVERAGE_INCOMPLETE':actionable_findings_count?'FINDINGS_REQUIRE_REVIEW':unresolved.length?'VERDICT_UNRESOLVED':'NO_FINDINGS_IN_COMPLETED_SCOPE';
  return {status,findings,repository_findings_count,informational_findings_count,actionable_findings_count,missing_files:missing,unresolved_files:unresolved,completed_engine_runs:completed,applicable_engine_runs:applicable,file_count:seen.size,scope:'Static artifact inspection only; model behavior and learned backdoors are not assessed.'};
}
