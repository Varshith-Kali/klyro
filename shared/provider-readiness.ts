export interface ProviderReadinessInput {provider:string;configured:boolean;ready:boolean;error:string|null;budget?:unknown}
export function usageRefreshAllowed(row:ProviderReadinessInput){
  const budget=row.budget&&typeof row.budget==='object'?row.budget as Record<string,unknown>:{};
  return !(typeof budget.requests==='number'&&budget.requests>0);
}
export function providerReadiness(row:ProviderReadinessInput,now=Date.now()){
  const budget=row.budget&&typeof row.budget==='object'?row.budget as Record<string,unknown>:{};
  const retryAt=typeof budget.blocked_until==='number'?budget.blocked_until:0;
  if(!row.configured)return {title:'Add credentials',detail:'Add the provider credentials privately to the server .env file, then discover providers again.'};
  if(row.ready)return {title:'Ready for a connection check',detail:'Available budget was checked. Each request is checked again before it is sent.'};
  if(retryAt>now)return {title:'Provider cooling down',detail:`Retry after ${new Date(retryAt).toLocaleTimeString()}. Refresh readiness after that time. Failed requests remain counted.`};
  if(budget.halted===true)return {title:'Provider halted',detail:'Review quota, access or billing diagnostics before sending more requests.'};
  if(/today|yesterday|USAGE_DATE|prior usage|quota record/i.test(row.error||''))return {title:"Confirm today's usage",detail:row.provider==='openrouter'?'Refresh daily usage from OpenRouter. This reads request counts without sending inference.':"Use Confirm today's usage to enter verified usage without editing .env. Provider setup explains the existing limits. Usage by other apps must be included."};
  if(typeof budget.remaining_requests==='number'&&budget.remaining_requests<=0)return {title:'Daily budget reached',detail:'The configured request allowance is exhausted. Wait for the next UTC day and verify usage again.'};
  return {title:'Setup needs attention',detail:'Open provider diagnostics below for the exact failure. No inference will be sent until readiness is verified.'};
}
