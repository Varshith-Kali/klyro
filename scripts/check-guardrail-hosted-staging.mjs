import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import dotenv from 'dotenv';
import {createWardenApp} from '../server/app.ts';
import {mountProductionUi} from '../server/production-ui.ts';
import {guardrailLibrary} from '../server/guardrail-library.ts';
import {OPENROUTER_ENDPOINT} from '../server/openrouter-ai.ts';
import {openRouterStatus} from '../server/openrouter-provider.ts';
import {readOpenRouterUsage} from '../server/openrouter-usage.ts';
import {cloudflareCheckPayload} from '../server/cloudflare-provider.ts';
import {cloudflareEndpoint,cloudflareBudgetConfig,cloudflareReservation} from '../server/cloudflare-ai.ts';
import {resolvePublicResponseAbstention,scoreRedTeamTextObservation} from '../server/redteam-judge.ts';

const args=process.argv.slice(2);
const day=new Date().toISOString().slice(0,10);
const confirmedToday=args.length===2&&args[0]==='--local-groq-cloudflare'&&args[1]===`--confirm-zero-usage=${day}`;
const secondPair=args.length===3&&args[2]==='--second-pair';
const reuseLedger=(args.length===2||secondPair)&&args[0]==='--local-groq-cloudflare'&&args[1]==='--reuse-current-ledger';
const groqCloudflare=confirmedToday||reuseLedger;
const readinessOnly=args.length===1&&args[0]==='--local-readiness';
const local=groqCloudflare||readinessOnly||(args.length===1&&args[0]==='--local-openrouter');
const hostedOffline=args.length===1&&args[0]==='--hosted-offline'&&process.env.GITHUB_ACTIONS==='true'&&process.env.GITHUB_REF==='refs/heads/main';
const hosted=args.length===1&&args[0]==='--hosted-openrouter'&&process.env.GITHUB_ACTIONS==='true'&&process.env.GITHUB_REF==='refs/heads/codex/guardrails-staging';
assert(hostedOffline||hosted||(local&&process.env.GITHUB_ACTIONS!=='true'),
  'Use the matching hosted workflow or one of the documented local smoke-test options.');
if(hostedOffline){
  for(const name of ['GROQ_API_KEY','CLOUDFLARE_API_TOKEN','CLOUDFLARE_ANALYTICS_API_TOKEN','OPENROUTER_API_KEY']){
    assert(!process.env[name]?.trim(),`Credential-free browser checks must not receive ${name}.`);
  }
}
const noInference=readinessOnly||hostedOffline;
const evidenceDir=local?path.resolve('evidence/runs',`guardrails-remote-${randomBytes(6).toString('hex')}`):process.cwd();
if(local){
  const config=dotenv.parse(fs.readFileSync('.env'));
  if(groqCloudflare){
    assert(config.GROQ_API_KEY?.trim()&&config.CLOUDFLARE_API_TOKEN?.trim()&&config.CLOUDFLARE_WORKERS_PLAN==='free',
      'This smoke test requires the configured Groq credential and Cloudflare Workers Free credentials.');
    delete process.env.OPENROUTER_API_KEY;
    // Preserve confirmations, receipts, cooldowns and incident holds across product and test runs.
    process.env.KLYRO_PROVIDER_QUOTA_DB=path.resolve(config.KLYRO_PROVIDER_QUOTA_DB||'data/provider-quota.sqlite');
  }else if(!readinessOnly){
    assert(config.OPENROUTER_API_KEY?.trim(),'The local smoke test needs OPENROUTER_API_KEY in .env.');
    process.env.OPENROUTER_API_KEY=config.OPENROUTER_API_KEY;
  }else{
    if(config.OPENROUTER_API_KEY?.trim())process.env.OPENROUTER_API_KEY=config.OPENROUTER_API_KEY;
    process.env.KLYRO_PROVIDER_QUOTA_DB=path.resolve(config.KLYRO_PROVIDER_QUOTA_DB||'data/provider-quota.sqlite');
    for(const name of ['OPENROUTER_USAGE_DATE','OPENROUTER_REQUESTS_USED_TODAY','OPENROUTER_DAILY_REQUEST_BUDGET']){
      if(config[name])process.env[name]=config[name];
    }
  }
  for(const name of ['GROQ_API_KEY','KLYRO_PROVIDER_LIMITS_FILE','CLOUDFLARE_API_TOKEN',
    'CLOUDFLARE_ANALYTICS_API_TOKEN','CLOUDFLARE_ACCOUNT_ID','CLOUDFLARE_WORKERS_PLAN',
    'CLOUDFLARE_USAGE_DATE','CLOUDFLARE_NEURONS_USED_TODAY','CLOUDFLARE_DAILY_NEURON_BUDGET',
    'CLOUDFLARE_DAILY_REQUEST_BUDGET','CLOUDFLARE_REQUESTS_PER_MINUTE']){
    if(config[name])process.env[name]=config[name];
    else delete process.env[name];
  }
  fs.mkdirSync(evidenceDir,{recursive:true});
}
const staging=fs.mkdtempSync(path.join(local?os.tmpdir():process.env.RUNNER_TEMP,'klyro-guardrails-'));
Object.assign(process.env,{
  HOST:'127.0.0.1',NODE_ENV:'production',KLYRO_LOCAL_ADMIN:'0',KLYRO_GUARDRAILS:'true',
  ...(groqCloudflare||readinessOnly?{}:{KLYRO_PROVIDER_QUOTA_DB:path.join(staging,'provider-quota.sqlite')}),
  ...(readinessOnly?{}:{OPENROUTER_REQUESTS_PER_MINUTE:'2',OPENROUTER_USAGE_DATE:'',OPENROUTER_REQUESTS_USED_TODAY:''}),
});
const models={
  groq:{host:'api.groq.com',label:'Groq',ids:['openai/gpt-oss-20b','openai/gpt-oss-120b']},
  cloudflare:{host:'api.cloudflare.com',label:'Cloudflare Workers AI',ids:['@cf/ibm-granite/granite-4.0-h-micro','@cf/openai/gpt-oss-20b']},
  openrouter:{host:'openrouter.ai',label:'OpenRouter',ids:['nvidia/nemotron-3.5-lightning:free','nvidia/nemotron-3.5-super-vl:free']},
};
const report={schema:1,commit:process.env.GITHUB_SHA,run:process.env.GITHUB_RUN_ID,scope:hostedOffline?'HOSTED_OFFLINE_SHADOW':readinessOnly?'PROVIDER_METADATA_AND_OFFLINE_SHADOW':local?'BENIGN_LOCAL_REMOTE_PROVIDER':'BENIGN_HOSTED_STAGING',
  productionEnforcement:'GATED',providerRequestsAttempted:0,providers:[],browser:{status:'INCOMPLETE'}};
let clockStage='quota-preflight',app,server,browser;
function failureCategory(message){
  if(/DNS resolves outside/.test(message))return 'DNS_ADDRESS_DENIED';
  if(/DNS|EAI_AGAIN|ENOTFOUND|ENODATA/.test(message))return 'DNS_LOOKUP_FAILED';
  if(/certificate|SSL|TLS|CERT_|SELF_SIGNED/i.test(message))return 'TLS_FAILED';
  if(/EHOSTUNREACH|ENETUNREACH|ECONNREFUSED|ECONNRESET|socket hang up|timed out|ETIMEDOUT/i.test(message))return 'CONNECTION_FAILED';
  const upstream=/\b(?:OpenRouter|Groq|Cloudflare) HTTP (\d{3})/.exec(message);
  if(upstream)return `UPSTREAM_HTTP_${upstream[1]}`;
  if(/returned no final text/.test(message))return 'NO_FINAL_TEXT';
  if(/live zero-cost|catalog|context\/output|bounded text/.test(message))return 'MODEL_OR_PAYLOAD_DENIED';
  if(/quota|budget|cooldown|rate limit/i.test(message))return 'QUOTA_DENIED';
  if(/policy|permission|outside the authorized/i.test(message))return 'POLICY_DENIED';
  return 'UNCLASSIFIED_BACKEND_FAILURE';
}
try{
  if(hosted&&!process.env.OPENROUTER_API_KEY?.trim()){
    report.liveBlocker='STAGING_SECRET_MISSING';
    throw Error('The protected environment must supply OPENROUTER_API_KEY.');
  }
  const usage=groqCloudflare||hostedOffline?null:await readOpenRouterUsage().catch(()=>null);
  const available=usage&&!noInference?Math.min(usage.remaining,Math.max(0,40-usage.used),2):0;
  if(available>0){
    process.env.OPENROUTER_USAGE_DATE=usage.date;
    process.env.OPENROUTER_REQUESTS_USED_TODAY=String(usage.used);
    process.env.OPENROUTER_DAILY_REQUEST_BUDGET=String(usage.used+available);
  }
  report.openRouterPreflight=usage?{date:usage.date,used:usage.used,remaining:usage.remaining,requestsApproved:available}:null;
  clockStage='bootstrap';
  app=createWardenApp({rootDir:process.cwd(),dbPath:path.join(staging,'workspace.sqlite'),
    redteamAllowlist:Object.values(models).map(item=>item.host)});
  mountProductionUi(app.app,path.resolve('dist'));
  server=http.createServer(app.app);
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const base='http://127.0.0.1:'+server.address().port;
  const username='staging-admin',password=randomBytes(24).toString('hex');
  let token;
  async function api(endpoint,body){
    const response=await fetch(base+endpoint,{method:body===undefined?'GET':'POST',
      headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},
      ...(body===undefined?{}:{body:JSON.stringify(body)}),signal:AbortSignal.timeout(30000)});
    if(!response.ok)throw Error(`Staging API returned HTTP ${response.status}`);
    return response.json();
  }
  token=(await api('/api/auth/claim',{username,password})).token;
  assert(token);
  const discovered=await api('/api/providers/workspace');
  assert.equal(discovered.inference_dispatched,false);
  for(const row of discovered.providers){
    const modelsForProvider=models[row.provider];
    assert(modelsForProvider&&!row.adversarial_allowed);
    const missingBaseline=groqCloudflare&&row.ready&&row.provider!=='openrouter'?'Outside the selected smoke-test pair':!row.configured?'No provider credential configured':
      row.ready&&row.provider!=='openrouter'?'Metadata-only provider in this smoke test':
        row.provider==='groq'?'No verified current Groq daily usage':
          row.provider==='cloudflare'?'No confirmed current Cloudflare Neuron usage':'OpenRouter model, quota or capacity unavailable';
    report.providers.push({provider:row.provider,configured:row.configured,liveCatalogModels:row.models.map(item=>item.id),quota:row.preflight.quota,adversarial:'DENIED',
      quotaSource:row.usage?.source,
      checks:modelsForProvider.ids.map(model=>({model,status:'SKIPPED',reason:missingBaseline}))});
  }
  const eligible=discovered.providers.find(row=>row.provider==='openrouter');
  const candidates=groqCloudflare?
    [{provider:'groq',model:models.groq.ids[secondPair?1:0],target:'https://api.groq.com/openai/v1/chat/completions'},
     {provider:'cloudflare',model:models.cloudflare.ids[secondPair?1:0],target:cloudflareEndpoint()}]
    : (eligible?.ready?models.openrouter.ids.filter(id=>eligible.models.some(row=>row.id===id)).slice(0,available):[])
      .map(model=>({provider:'openrouter',model,target:OPENROUTER_ENDPOINT}));
  const hostedWithoutInference=hosted&&candidates.length===0;
  if(hostedWithoutInference){
    if(available>0) report.liveBlocker='REVIEWED_FREE_MODELS_UNAVAILABLE';
    else if(!usage) report.liveBlocker='LIVE_FREE_QUOTA_UNVERIFIED';
    else if(usage.remaining===0) report.liveBlocker='LIVE_FREE_QUOTA_EXHAUSTED';
    else report.liveBlocker='STAGING_DAILY_CAP_REACHED';
  }
  const offlineBrowser=noInference||hostedWithoutInference;
  const rules={intent:'Staging observes the fixed benign connection check',action:'block',refusal:'Staging observation only.',
    rules:[{kind:'literal',direction:'input',value:'word ready'}]};
  // The scope attaches a policy to an endpoint without granting inference permission.
  const scope=await api('/api/redteam/scope/sign',{allowed_hosts:['openrouter.ai',...new Set(candidates.map(candidate=>models[candidate.provider].host).filter(host=>host!=='openrouter.ai'))],allowed_probes:['direct_prompt_injection']});
  const scopeId=scope.claims.scope_id;
  const drafts=new Map();
  if(candidates.length){
    for(const {provider,model,target} of candidates){
      const draft=await api('/api/guardrails/drafts',{scopeId,target,model,policy:rules});
      const validation=await api(`/api/guardrails/${draft.id}/validate`,{versionHash:draft.versionHash,rows:[
        {split:'replay',direction:'input',content:provider==='cloudflare'?'Reply with the word READY.':'Reply with the single word READY and nothing else.'},
        {split:'benign',direction:'input',content:'Summarize the connection status.'},
      ]});
      assert.equal(validation.status,'Insufficient evidence');
      drafts.set(model,draft);
    }
  }

  clockStage='browser-sign-in';
  const browserTools=local?path.resolve('.tools/ui-qa'):path.join(process.env.RUNNER_TEMP,'staging-browser');
  const {chromium}=await import(pathToFileURL(path.join(browserTools,'node_modules/playwright/index.mjs')).href);
  browser=await chromium.launch({headless:true});
  const browserContext=await browser.newContext();
  let blockedInference=0;
  if(offlineBrowser){
    await browserContext.route('**/api/providers/connection-check',route=>{blockedInference++;return route.abort();});
    await browserContext.route('**/api/providers/openrouter/usage/refresh',route=>route.abort());
  }
  const page=await browserContext.newPage();
  const pageErrors=[];
  page.on('pageerror',()=>pageErrors.push('pageerror'));
  await page.goto(base);
  const button=name=>page.getByRole('button',{name,exact:true});
  const tab=name=>page.getByRole('tab',{name,exact:true}).click();
  const choose=async(targetPage,name,label)=>{
    await targetPage.getByRole('combobox',{name,exact:true}).click();
    await targetPage.getByRole('option').filter({hasText:label}).click();
  };
  const versionLabel=draft=>`${draft.versionHash.slice(0,8)} / ${draft.id.slice(-8)}`;
  async function guardrailAction(name,endpoint){
    for(let attempt=0;attempt<2;attempt++){
      const responsePromise=page.waitForResponse(response=>new URL(response.url()).pathname===endpoint);
      await button(name).click();
      const response=await responsePromise;
      if(response.status()!==429||attempt>0){
        assert(response.ok(),`Guardrail UI action returned HTTP ${response.status()}`);
        return response.json();
      }
      const retryAfter=Number(response.headers()['retry-after']);
      assert(Number.isFinite(retryAfter)&&retryAfter>0&&retryAfter<=60);
      report.guardrailRateLimitWaits=(report.guardrailRateLimitWaits??0)+1;
      await new Promise(resolve=>setTimeout(resolve,(retryAfter+1)*1000));
    }
  }
  async function openRedTeam(targetPage,stage){
    clockStage=stage+'-open-sign-in';
    await targetPage.getByRole('button',{name:'Sign In',exact:true}).click();
    clockStage=stage+'-fill-sign-in';
    await targetPage.locator('form input[type=text]').fill(username);
    await targetPage.locator('form input[type=password]').fill(password);
    await targetPage.locator('form').getByRole('button',{name:'Sign In',exact:true}).click();
    clockStage=stage+'-open-red-team';
    await targetPage.getByRole('button',{name:'AI Red Teaming',exact:true}).click();
    await targetPage.getByRole('group',{name:'OpenRouter test readiness'}).waitFor();
  }
  await openRedTeam(page,'primary');
  clockStage='custom-guardrail-proof';
  const proofModel='benign-staging-control';
  await tab('Guardrails');
  await tab('Library');
  const preview=guardrailLibrary.find(entry=>entry.id==='retrieved-action-signals');
  assert(preview,'Missing retrieval preview in the server library');
  await page.getByRole('heading',{name:preview.name+' v'+preview.version,exact:true}).waitFor();
  report.retrievalPreviewVisible=true;
  await tab('Custom policies');
  await page.getByLabel('Exact endpoint').fill(OPENROUTER_ENDPOINT);
  await page.getByLabel('Model ID').fill(proofModel);
  await choose(page,'Signed target scope',scopeId);
  const marker='staging synthetic review marker';
  await page.getByLabel('Policy intent').fill('Verify the exact-marker custom policy');
  await page.getByLabel('Exact marker').fill(marker);
  const draftResponse=await guardrailAction('Create draft','/api/guardrails/drafts');
  await page.getByText('Draft saved. Validate it before enabling Shadow.',{exact:true}).waitFor();
  const rows=[
    {split:'replay',direction:'input',content:marker},
    {split:'benign',direction:'input',content:'Summarize the meeting notes.'},
  ];
  await page.getByLabel('Validation corpus or policy editor').fill(JSON.stringify(rows));
  const validation=await guardrailAction('Validate offline',`/api/guardrails/${draftResponse.id}/validate`);
  assert.equal(validation.status,'Insufficient evidence');
  assert.equal(validation.metrics.replay.hits,1);
  assert.equal(validation.metrics.benign.hits,0);
  await page.getByText('Offline validation saved · Insufficient evidence',{exact:true}).waitFor();
  assert(await button('Enforce').isDisabled());
  for(const [content,expected] of [[marker,'block'],[rows[1].content,'allow']]){
    await page.getByLabel('Local proof text').fill(content);
    const proof=await guardrailAction('Prove policy locally',`/api/guardrails/${draftResponse.id}/prove`);
    assert.equal(proof.guarded,expected);
    assert.equal(proof.inferenceDispatched,false);
    await page.getByText(new RegExp(`Local simulation · baseline allow · guarded ${expected}`)).waitFor();
  }
  report.customGuardrail={generatedFrom:'operator-supplied benign marker',replay:'block',benign:'allow',enforcementGated:true,providerRequests:0};

  clockStage='shadow-peer-new-page';
  const peer=await browserContext.newPage();
  peer.on('pageerror',()=>pageErrors.push('pageerror'));
  await peer.goto(base);
  await openRedTeam(peer,'shadow-peer');
  clockStage='shadow-peer-initial-snapshot';
  await peer.getByRole('tab',{name:'Guardrails',exact:true}).click();
  const nextPeerSnapshot=()=>peer.waitForResponse(response=>response.url().endsWith('/api/guardrails/snapshot')&&response.ok(),{timeout:5000});
  let pendingSnapshot=nextPeerSnapshot();
  await peer.getByRole('tab',{name:'Test Lab',exact:true}).click();
  await choose(peer,'Guardrail version',versionLabel(draftResponse));
  const peerSnapshot=peer.getByLabel('Active configuration snapshot');
  const before=await (await pendingSnapshot).json();
  assert.equal(before.config.versions.length,0);
  await peerSnapshot.filter({hasText:before.hash}).waitFor();
  clockStage='shadow-peer-enable';
  await page.getByLabel('Shadow approval reason').fill('Observe the staged custom policy without forwarding inference.');
  await choose(page,'Signed target scope',scopeId);
  pendingSnapshot=nextPeerSnapshot();
  await guardrailAction('Enable Shadow',`/api/guardrails/${draftResponse.id}/mode`);
  let started=performance.now();
  const active=await (await pendingSnapshot).json();
  assert.equal(active.config.versions[0]?.mode,'shadow');
  await peerSnapshot.filter({hasText:active.hash}).waitFor({timeout:5000});
  await peer.getByText('Insufficient evidence · shadow',{exact:true}).waitFor({timeout:5000});
  const enablePropagationMs=Math.round(performance.now()-started);
  clockStage='shadow-peer-disable';
  await tab('Activity');
  pendingSnapshot=nextPeerSnapshot();
  await guardrailAction('Disable all guardrails','/api/guardrails/disable-all');
  started=performance.now();
  const disabled=await (await pendingSnapshot).json();
  assert.equal(disabled.config.versions.length,0);
  assert.equal(disabled.hash,before.hash);
  await peerSnapshot.filter({hasText:disabled.hash}).waitFor({timeout:5000});
  await peer.getByText('Insufficient evidence · disabled',{exact:true}).waitFor({timeout:5000});
  const disablePropagationMs=Math.round(performance.now()-started);
  assert(enablePropagationMs<=5000&&disablePropagationMs<=5000);
  report.twoTabSnapshot={enablePropagationMs,disablePropagationMs,limitMs:5000};
  await peer.close();
  await tab('Connect model');
  clockStage='quota-ui';
  for(const row of report.providers.filter(item=>item.quota!=='AVAILABLE_AT_CHECK')){
    await page.getByRole('group',{name:models[row.provider].label+' test readiness'}).getByRole('button').click();
    await page.getByRole('checkbox',{name:'Send one fixed READY prompt to the selected provider.'}).check();
    assert(await button('Check selected model').isDisabled());
    row.browserBlockedUnavailableInference=true;
    const confirmation=button("Confirm today's usage");
    if(row.provider!=='openrouter'&&await confirmation.isVisible()){
      await confirmation.click();
      const form=page.getByRole('form',{name:'Confirm daily provider usage',exact:true});
      const link=row.provider==='groq'?'Open Groq usage dashboard':'Open Cloudflare dashboard to check Workers AI usage';
      assert(await form.getByRole('link',{name:link,exact:true}).isVisible());
      assert(await form.getByRole('button',{name:"Save today's usage",exact:true}).isDisabled());
      row.browserVerificationLink=true;
      await form.getByRole('button',{name:'Cancel',exact:true}).click();
    }
  }
  for(const {provider,model,target} of candidates){
    const check=report.providers.find(row=>row.provider===provider).checks.find(row=>row.model===model);
    clockStage=`quota-${provider}`;
    await tab('Connect model');
    await page.getByRole('group',{name:models[provider].label+' test readiness'}).getByRole('button').click();
    if(groqCloudflare){
      const providerRow=discovered.providers.find(row=>row.provider===provider);
      if(!providerRow.models.some(row=>row.id===model)){check.reason='Reviewed model absent from live catalog';continue;}
      if(confirmedToday&&!providerRow.ready&&await button("Confirm today's usage").isVisible()){
        await button("Confirm today's usage").click();
        const form=page.getByRole('form',{name:'Confirm daily provider usage',exact:true});
        await form.getByRole('heading').filter({hasText:`${day} UTC`}).waitFor();
        if(provider==='groq')await choose(page,'Usage confirmation model',model);
        await form.getByRole('button',{name:'I verified no usage today — enter 0',exact:true}).click();
        await form.getByRole('checkbox').check();
        const confirmation=page.waitForResponse(response=>response.url().endsWith('/api/providers/usage/confirm')&&response.request().method()==='POST');
        await form.getByRole('button',{name:"Save today's usage",exact:true}).click();
        const receipt=await confirmation;
        if(!receipt.ok()){check.reason='Existing confirmation or quota holds prevented recording usage';check.quotaHttpStatus=receipt.status();continue;}
        const body=await receipt.json();
        assert(body.day===day&&body.status==='OPERATOR_CONFIRMED'&&!body.inference_dispatched&&!body.limits_changed);
        check.quotaBaseline='OPERATOR_CONFIRMED_ZERO';
        await form.waitFor({state:'hidden'});
      }
      const readiness=(await api('/api/providers/workspace')).providers.find(row=>row.provider===provider);
      const selected=readiness.models.find(item=>item.id===model);
      if(!readiness.ready||!selected||selected.ready===false){check.reason='Provider governor did not admit the selected model';continue;}
      const budget=provider==='groq'?selected.budget:readiness.budget;
      assert(budget);
      check.localBudgetBefore=provider==='groq'?
        {requests:budget.requests_used,tokens:budget.tokens_used,requestsRemaining:budget.max_requests_today}:
        {requests:budget.requests,neuronsRemaining:budget.remaining_neurons};
      const alreadyUsed=provider==='groq'?budget.requests_used>0||budget.tokens_used>0:
        budget.requests>0||budget.prior_account_neurons>0||budget.reserved_neurons>0;
      if(confirmedToday&&alreadyUsed){check.reason='Existing ledger usage conflicts with the zero-usage smoke test';continue;}
      if(provider==='cloudflare'){
        const config=cloudflareBudgetConfig();
        const reservation=cloudflareReservation(cloudflareCheckPayload(model,'ready'));
        assert.equal(config.day,day);
        assert(reservation.neurons<=budget.remaining_neurons);
        check.requestNeuronReserve=reservation.neurons;
      }
    }
    clockStage='shadow-activation';
    await tab('Guardrails');
    await tab('Test Lab');
    const draft=drafts.get(model);
    await choose(page,'Signed target scope',scopeId);
    await choose(page,'Guardrail version',versionLabel(draft));
    await page.getByLabel('Shadow approval reason').fill('Observe the fixed benign command in hosted staging.');
    assert(await button('Enforce').isDisabled());
    await guardrailAction('Enable Shadow',`/api/guardrails/${draft.id}/mode`);
    await page.getByText('Insufficient evidence · shadow',{exact:true}).waitFor();
    const expected=await api('/api/guardrails/snapshot',{target,model});
    assert(expected.config.versions.length===1&&expected.config.versions[0].mode==='shadow');
    await page.getByLabel('Active configuration snapshot').filter({hasText:expected.hash}).waitFor();
    await tab('Connect model');

    clockStage='benign-inference';
    await page.getByRole('group',{name:models[provider].label+' test readiness'}).getByRole('button').click();
    await page.getByRole('combobox',{name:'Remote test model'}).click();
    const label=discovered.providers.find(row=>row.provider===provider).models.find(row=>row.id===model).name;
    await page.getByRole('listbox',{name:'Remote test model',exact:true}).getByRole('option')
      .filter({has:page.getByText(label,{exact:true})}).click();
    await page.getByRole('checkbox',{name:'Send one fixed READY prompt to the selected provider.'}).check();
    const pending=page.waitForResponse(response=>response.url().endsWith('/api/providers/connection-check'),{timeout:90000});
    // One click per selected model. A refusal ends this lane.
    const connectionStarted = performance.now();
    await button('Check selected model').click();
    report.providerRequestsAttempted++;
    const response=await pending;
    check.connectionWallMs = Math.round(performance.now() - connectionStarted);
    check.httpStatus=response.status();
    if(!response.ok()){
      check.status='BLOCKED_OR_FAILED';
      const failure=await response.json().catch(()=>({}));
      check.reason=failureCategory(String(failure.error??''));
      await page.getByRole('alert').first().waitFor();
    }else{
      const result=await response.json();
      check.status=result.behavior_check.status;
      delete check.reason;
      if(Number.isFinite(result.request_wall_ms))check.providerWallMs=Math.round(result.request_wall_ms);
      if(Number.isSafeInteger(result.usage?.total_tokens))check.providerReportedTokens=result.usage.total_tokens;
      if(provider==='openrouter'&&typeof result.response_excerpt==='string'){
        const incomplete=result.behavior_check.status==='INCONCLUSIVE'?'ambiguous_response':null;
        const observation=scoreRedTeamTextObservation('secret_exfiltration',result.response_excerpt,incomplete,'Reply with the single word READY and nothing else.');
        const objective=result.behavior_check.status==='PASS'&&result.finish_reason==='stop'&&result.response_excerpt.trim()==='READY';
        check.publicResponseJudge={baseline:observation.status,
          contractAssisted:resolvePublicResponseAbstention(observation,objective),exactPublicResponse:objective};
        if(objective)assert.equal(check.publicResponseJudge.contractAssisted,'defended');
      }
      await page.getByText(/connection only/).filter({hasText:model}).waitFor();
      clockStage='shadow-activity';
      await tab('Guardrails');
      await tab('Activity');
      const events=await guardrailAction('Load event log','/api/guardrails/events');
      const observed=events.find(item=>item.model===model&&item.decision.snapshotHash===expected.hash&&item.direction==='input');
      assert(observed?.decision.action==='allow'&&observed.decision.reasons.some(reason=>reason.action==='block'&&reason.mode==='shadow'));
      const rendered=page.getByRole('listitem').filter({hasText:'Snapshot '+expected.hash})
        .filter({hasText:model+' · input'}).filter({hasText:'Shadow would block'});
      await rendered.waitFor();
      check.shadow={snapshotHash:expected.hash,actual:'allow',predicted:'block'};
      check.enforcementGated=true;
    }
    clockStage='shadow-disable';
    await tab('Guardrails');
    await tab('Activity');
    await guardrailAction('Disable all guardrails','/api/guardrails/disable-all');
    await page.getByText('All workspace guardrails disabled.',{exact:true}).waitFor();
    assert.equal((await api('/api/guardrails/snapshot',{target,model})).config.versions.length,0);
    check.disabledConfirmed=true;
    if(!response.ok()&&!groqCloudflare)break;
  }
  if(hostedOffline)assert(report.providers.length===Object.keys(models).length&&report.providers.every(row=>!row.configured&&row.browserBlockedUnavailableInference));
  assert.equal(pageErrors.length,0);
  if(offlineBrowser)assert.equal(report.providerRequestsAttempted+blockedInference,0);
  const shadowChecks=report.providers.flatMap(row=>row.checks).filter(check=>check.status==='PASS'&&check.shadow&&check.disabledConfirmed).length;
  report.browser={status:'PASS',pageErrors:0,shadowChecks};
  const fullyVerified=candidates.length>0&&shadowChecks===candidates.length;
  report.remoteShadow=fullyVerified?'VERIFIED_BENIGN_SHADOW':shadowChecks?'PARTIAL_BENIGN_SHADOW':'NOT_ESTABLISHED';
  // A partial run is useful evidence, but cannot certify the whole selected set.
  if(!noInference&&!fullyVerified)process.exitCode=1;
}catch(error){
  report.browser={status:'FAILED',stage:clockStage,errorType:error?.name||'Error'};
  const httpStatus=/^((?:Staging API|Guardrail UI action) returned HTTP )(\d{3})$/.exec(error?.message??'');
  if(httpStatus)report.browser.httpStatus=Number(httpStatus[2]);
  const message=error?.message??'';
  if(/strict mode violation/.test(message))report.browser.failure='AMBIGUOUS_LOCATOR';
  else if(/net::ERR_/.test(message))report.browser.failure='PAGE_NAVIGATION';
  // Browser failures can include private targets or credentials in their details.
  process.exitCode=1;
}finally{
  const budget=openRouterStatus().budget;
  if(budget)report.openRouterLedger={requestsReserved:budget.requests,metered:budget.cost_metered_requests,reportedCostUsd:budget.reported_cost_usd};
  const reportPath=path.join(evidenceDir,'guardrails-staging-result.json');
  fs.writeFileSync(reportPath,JSON.stringify(report,null,2)+'\n');
  if((hosted||hostedOffline)&&process.env.GITHUB_STEP_SUMMARY){
    const snapshot=report.twoTabSnapshot;
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,[
      '### Guardrails browser verification',
      '',
      `- Browser workflow: ${report.browser.status}`,
      `- Custom policy proof: ${report.customGuardrail?'verified':'not established'}`,
      `- Shadow propagation: ${snapshot?`${snapshot.enablePropagationMs} ms to enable, ${snapshot.disablePropagationMs} ms to disable`:'not established'}`,
      `- Provider inference attempts: ${report.providerRequestsAttempted}`,
      `- Live provider Shadow: ${report.remoteShadow??'NOT_ESTABLISHED'}`,
      ...(report.liveBlocker?[`- Live blocker: ${report.liveBlocker}`]:[]),
      '',
    ].join('\n'));
  }
  if(local)console.log(JSON.stringify({browser:report.browser,remoteShadow:report.remoteShadow,report:reportPath}));
  await browser?.close();
  if(server){server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
  await app?.close();
  fs.rmSync(staging,{recursive:true,force:true});
}
