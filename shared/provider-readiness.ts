export interface ProviderReadinessInput {provider:string;configured:boolean;ready:boolean;error:string|null;budget?:unknown}
export function usageRefreshAllowed(row:ProviderReadinessInput){
  const budget=row.budget&&typeof row.budget==='object'?row.budget as Record<string,unknown>:{};
  return !(typeof budget.requests==='number'&&budget.requests>0);
}
export function providerBudgetSummary(provider:string,budget:unknown){
  if(!budget||typeof budget!=='object')return null;
  const values=budget as Record<string,unknown>;
  if(provider==='groq'&&typeof values.max_requests_today==='number')return `${values.max_requests_today.toLocaleString()} estimated connection checks within Klyro's remaining daily budget`;
  if(provider==='cloudflare'&&typeof values.remaining_neurons==='number')return `${values.remaining_neurons.toLocaleString()} Neurons remaining in Klyro's conservative budget`;
  if(provider==='openrouter'&&typeof values.remaining_requests==='number')return `${values.remaining_requests.toLocaleString()} requests remaining in Klyro's conservative budget`;
  return null;
}
export function providerReadiness(row:ProviderReadinessInput,now=Date.now()){
  const budget=row.budget&&typeof row.budget==='object'?row.budget as Record<string,unknown>:{};
  const retryAt=typeof budget.blocked_until==='number'?budget.blocked_until:0;
  if(!row.configured)return {title:'Add credentials',detail:'Add the provider credentials privately to the server .env file, then discover providers again.'};
  if(row.ready)return {title:'Ready for a connection check',detail:'Available budget was checked. Each request is checked again before it is sent.'};
  if(budget.halted===true)return {title:'Provider halted',detail:'Review quota, access or billing diagnostics before sending more requests.'};
  if(retryAt>now)return {title:'Provider cooling down',detail:`Retry after ${new Date(retryAt).toLocaleString()}. Refresh readiness after that time. Failed requests remain counted.`};
  if(/daily request allowance exhausted/i.test(row.error||''))return {title:'Daily budget reached',detail:'The live provider counter reports no remaining free requests. Refresh after the next UTC day.'};
  if(/daily Neuron allowance exhausted/i.test(row.error||''))return {title:'Daily budget reached',detail:'Cloudflare analytics reports no remaining free Neurons. Refresh after the next UTC day.'};
  if(/live OpenRouter usage has reached/i.test(row.error||''))return {title:'Daily budget reached',detail:'Live usage has reached the configured request cap. Refresh after the next UTC day.'};
  if(/live OpenRouter quota unavailable/i.test(row.error||''))return {title:'Live quota unavailable',detail:'Refresh providers to check the current OpenRouter allowance. A catalog response alone does not verify quota.'};
  if(/today|yesterday|USAGE_DATE|prior usage|quota record/i.test(row.error||''))return {title:row.provider==='openrouter'?'Daily quota sync needed':'Daily quota unverified',detail:row.provider==='openrouter'?'Klyro synchronizes the live OpenRouter request counter during discovery. Refresh providers if synchronization failed.':'The provider did not supply enough information to verify the current daily quota. Connection checks stay unavailable until usage is verified.'};
  if(typeof budget.remaining_requests==='number'&&budget.remaining_requests<=0)return {title:'Daily budget reached',detail:'The configured request allowance is exhausted. Wait for the next UTC day and verify usage again.'};
  if(typeof budget.remaining_neurons==='number'&&budget.remaining_neurons<=0)return {title:'Daily budget reached',detail:'The configured Neuron budget is exhausted. Refresh after the next UTC day.'};
  if(typeof budget.requests==='number'&&typeof budget.request_cap==='number'&&budget.requests>=budget.request_cap)return {title:'Daily budget reached',detail:'The configured request allowance is exhausted. Refresh after the next UTC day.'};
  return {title:'Setup needs attention',detail:'Open provider diagnostics below for the exact failure. No inference will be sent until readiness is verified.'};
}
