import type {OsvBatchResult} from "./osv-client.ts";

/** A repository dependency declaration is not evidence of a deployed runtime. */
export function summarizeAdvisoryCoverage(declared: number, unresolvedConstraints: number, result: OsvBatchResult | null,manifestWarnings:string[]=[]) {
  const completed=result?.results.filter(item=>["live_cached","no_vulnerabilities_found"].includes(item.freshness)).length||0;
  const queried=result?.queried_count||0;
  const incomplete=Math.max(0,declared-unresolvedConstraints-completed);
  const status=manifestWarnings.length?"partial":queried===0?"not_configured":incomplete>0||unresolvedConstraints>0?"partial":result?.freshness==="live_cached"||result?.freshness==="no_vulnerabilities_found"?"live_checked":"offline_cache";
  return {
    status:status as "not_configured"|"partial"|"live_checked"|"offline_cache",
    updated_at:result?.fetched_at||null,
    advisory_count:result?.results.reduce((sum,item)=>sum+item.advisories.length,0)||0,
    query_scope:"DECLARED_DEPENDENCY_VERSIONS_NOT_DEPLOYED_RUNTIME" as const,
    declared_packages:declared,queried_packages:queried,completed_packages:completed,
    unresolved_constraints:unresolvedConstraints,incomplete_packages:incomplete,
    package_results:result?.results.map(item=>({ecosystem:item.ecosystem,name:item.name,version:item.version,freshness:item.freshness,...(item.error?{error:item.error}:{})}))||[],
    warnings:[...new Set([...(result?.warnings||[]),...manifestWarnings])],
  };
}
