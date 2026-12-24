import {cloudflareAccount} from './cloudflare-ai.ts';

/** Account analytics can be delayed or sampled; never treat it as a billing reservation. */
export async function readCloudflareUsage(env:NodeJS.ProcessEnv=process.env){
  const day=new Date().toISOString().slice(0,10);
  const account=cloudflareAccount(env);
  const token=env.CLOUDFLARE_ANALYTICS_API_TOKEN?.trim()||env.CLOUDFLARE_API_TOKEN?.trim();
  if(!token)throw Error('Cloudflare analytics credentials are missing.');
  const query=`query { viewer { accounts(filter:{accountTag:"${account}"}) { aiInferenceAdaptiveGroups(limit:1,filter:{date_geq:"${day}",date_leq:"${day}"}) { sum { totalNeurons } } } } }`;
  const response=await fetch('https://api.cloudflare.com/client/v4/graphql',{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify({query}),redirect:'error',signal:AbortSignal.timeout(10000)});
  if(!response.ok)throw Error(`Cloudflare analytics HTTP ${response.status}. Account Analytics: Read permission may be required.`);
  const body=await response.json() as {errors?:unknown[];data?:{viewer?:{accounts?:Array<{aiInferenceAdaptiveGroups?:Array<{sum?:{totalNeurons?:number}}>}>}}};
  const accounts=body.data?.viewer?.accounts;
  if(body.errors?.length||accounts?.length!==1)throw Error('Cloudflare analytics access unavailable. Grant Account Analytics: Read for this account to the existing token or configure CLOUDFLARE_ANALYTICS_API_TOKEN.');
  const groups=accounts[0].aiInferenceAdaptiveGroups;
  if(!Array.isArray(groups)||groups.length!==1)throw Error('Cloudflare did not return an account-wide Neuron total. Confirm current usage in the Workers AI dashboard.');
  const used=groups[0].sum?.totalNeurons;
  if(typeof used!=='number'||!Number.isFinite(used)||used<0||new Date().toISOString().slice(0,10)!==day)throw Error('Cloudflare returned invalid or outdated usage analytics.');
  return {date:day,used,limit:10000,remaining:Math.max(0,10000-used)};
}
