import assert from 'node:assert/strict';
import fs from 'node:fs';
import {assertProviderTestAllowed,providerPolicyFor} from '../server/provider-policy.ts';

const hosts=['openrouter.ai','api.groq.com','api.cloudflare.com','gateway.ai.cloudflare.com'];
const providerAdmission=hosts.map(host=>{
  const url=`https://${host}/`;
  for(const role of ['target','attacker','grader'])assert.throws(()=>assertProviderTestAllowed(url,'ADVERSARIAL',role),/Provider policy blocks/);
  assertProviderTestAllowed(url,'BENIGN');
  const {provider,reviewed_at,terms_urls}=providerPolicyFor(url);
  return {host,provider,reviewedAt:reviewed_at,termsUrls:terms_urls,rolesDenied:['target','attacker','grader'],
    adversarial:{status:'SKIPPED',reason:'No admitted managed-provider adversarial scope',allModelsAndAppConfigurations:true},
    benign:{status:'SKIPPED',reason:'Hosted staging endpoint and model credentials are not configured for this CI job'}};
});
const report={schema:1,commit:process.env.GITHUB_SHA||null,run:process.env.GITHUB_RUN_ID||null,qualification:'NO_GO',providerRequests:0,providerTokens:0,providerAdmission};
if(process.argv[2])fs.writeFileSync(process.argv[2],JSON.stringify(report,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify(report,null,2));
