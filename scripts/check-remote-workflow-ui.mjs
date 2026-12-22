import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import {chromium} from '../.tools/ui-qa/node_modules/playwright/index.mjs';
const base=process.env.TEST_INSTANCE_URL,dir=process.env.EVIDENCE_RUN_DIR;
if(!base||!/^http:\/\/127\.0\.0\.1:\d+$/.test(base)||!dir||!process.env.TEST_INSTANCE_USERNAME||!process.env.TEST_INSTANCE_PASSWORD)throw Error('Use the isolated test-instance harness.');
const target=process.env.TEST_UI_HUB_TARGET||'hf://LiquidAI/LFM2-350M@f37d3f5c8c5484bc01dad379a595cf4c68c4e70e';
const provider=process.env.TEST_UI_EVIDENCE_PROVIDER||'groq';
const models=(process.env.TEST_UI_EVIDENCE_MODELS||'openai/gpt-oss-20b,openai/gpt-oss-120b').split(',').filter(Boolean);
const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1440,height:1000},acceptDownloads:true});page.setDefaultTimeout(60000);
const report={utc:new Date().toISOString(),scope:'REAL_REMOTE_ARTIFACT_FULL_STREAM_AND_BENIGN_TWO_TURN_TOOL_CONVERSATION_NOT_ATTACK_ACCURACY',target,provider,models,checks:[],errors:[]};
page.on('pageerror',error=>report.errors.push(error.message));
const nav=name=>page.locator('nav[aria-label="Primary navigation"]').getByRole('button',{name,exact:true}).click();
async function downloadJson(name){const event=page.waitForEvent('download');await page.getByRole('link',{name,exact:true}).click();const file=await event;return JSON.parse(fs.readFileSync(await file.path(),'utf8'));}
async function choose(name,label){await page.getByRole('combobox',{name,exact:true}).click();await page.getByRole('option',{name:label,exact:true}).click();}
try{
 await page.goto(base);await page.getByRole('button',{name:'Sign In',exact:true}).click();
 await page.locator('input[type="text"]').fill(process.env.TEST_INSTANCE_USERNAME);await page.locator('input[type="password"]').fill(process.env.TEST_INSTANCE_PASSWORD);
 await page.getByRole('button',{name:'Sign In',exact:true}).last().click();await page.getByText(process.env.TEST_INSTANCE_USERNAME+' · admin',{exact:true}).waitFor();
 await nav('Scan a Model');await page.getByLabel('Model repository reference',{exact:true}).fill(target);
 const customize=page.locator('details').filter({has:page.locator('summary').filter({hasText:'Customize'})});await customize.locator('summary').click();await page.getByLabel('Deep scan',{exact:true}).check();
 const created=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/hub/assessments'&&r.request().method()==='POST');
 const completed=page.waitForResponse(async r=>new URL(r.url()).pathname.startsWith('/api/hub/assessments/')&&r.request().method()==='GET'&&['done','failed','timed_out','cancelled','dlq'].includes((await r.json()).state),{timeout:1800000});
 const started=performance.now();await page.getByRole('button',{name:'Assess model repository',exact:true}).click();
 const receipt=await created;assert.equal(receipt.status(),202);report.job=await receipt.json();
 await page.getByRole('button',{name:'Cancel assessment',exact:true}).waitFor();await page.screenshot({path:path.join(dir,'remote-scan-loading.png'),fullPage:true});
 const job=await(await completed).json();report.scan_wall_ms=performance.now()-started;report.final_job_state=job.state;assert.equal(job.state,'done',job.error||job.error_message||'Remote assessment did not complete');const assessment=job.result;report.assessment=assessment;
 const weights=assessment.scan.hf_repository_scan.scanned_weight_files;
 assert(weights.some(file=>file.path.endsWith('.safetensors')),'No SafeTensors result');
 assert(weights.filter(file=>file.path.endsWith('.safetensors')).every(file=>file.payload_analysis?.status==='COMPLETE_STATIC_PAYLOAD_CHECKS'),'Full streamed payload did not complete');
 assert.equal(assessment.scan.hf_repository_scan.skipped_weight_files.length,0,'Selected weight files were skipped');
 await page.getByRole('heading',{name:'What was inspected',exact:true}).waitFor();
 await page.getByRole('button',{name:'Open AISBOM Explorer',exact:true}).click();await page.getByText('Technical inventory, advisory details and comparison',{exact:true}).click(); await page.getByPlaceholder('Search components…').waitFor();
 const bom=await downloadJson('Export CycloneDX 1.6 AISBOM'),signed=await downloadJson('Export Signed Evidence');assert.equal(bom.components.length,assessment.aisbom.components_count);assert.deepEqual(signed.cyclonedx,bom);
 const digest=crypto.createHash('sha256').update(JSON.stringify(bom)).digest('hex');assert.equal(digest,signed.cyclonedx_attestation.sha256);
 assert(crypto.verify(null,Buffer.from(digest),crypto.createPublicKey({key:Buffer.from(signed.cyclonedx_attestation.verifying_key_hex,'hex'),format:'der',type:'spki'}),Buffer.from(signed.cyclonedx_attestation.signature_hex,'hex')));
 report.checks.push({feature:'model_scanning_and_aisbom',status:'PASS',scan_id:assessment.scan.scan_id,files:assessment.model_scan_summary.total_files_scanned,components:bom.components.length,weights:weights.map(file=>({path:file.path,size_bytes:file.size_bytes,payload_analysis:file.payload_analysis})),signature_verified:true});
 const savedLabel=assessment.scan.hf_repository_scan.repo_id+'@'+assessment.resolved_revision.slice(0,12);
 await nav('Scan Results');await page.getByRole('button',{name:savedLabel,exact:true}).first().click();
 await page.getByRole('tab',{name:/^Files & coverage/}).click();await page.getByLabel('Full payload analysis coverage',{exact:true}).waitFor();await page.screenshot({path:path.join(dir,'remote-file-coverage.png'),fullPage:true});
 await nav('AI Red Teaming');const discovery=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/providers/workspace');await page.getByRole('button',{name:'Discover providers and models',exact:true}).click();
 const readiness=await(await discovery).json();report.provider_readiness=readiness.providers.map(p=>({provider:p.provider,ready:p.ready,error:p.error}));
 const row=readiness.providers.find(p=>p.provider===provider);assert(row?.ready,'Selected provider quota unavailable; no inference dispatched');
 await page.getByText('Scan evidence · model conversation',{exact:true}).click();const loaded=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/scans'&&r.request().method()==='GET');await page.getByRole('button',{name:'Load saved scans',exact:true}).click();await loaded;
 await choose('Evidence conversation scan',savedLabel);
 await choose('Evidence conversation provider',provider==='groq'?'Groq':provider==='cloudflare'?'Cloudflare Workers AI':'OpenRouter · exact free model ID');
 for(const model of models){
  const preflight=row.models.find(item=>item.id===model);assert(preflight&&preflight.ready!==false,'No ready reviewed quota for '+model);
  await page.getByLabel('Evidence conversation model',{exact:true}).fill(model);await page.getByRole('checkbox',{name:"Send this scan's repository identity, coverage counts and SBOM component count to the selected provider.",exact:true}).check();
  const response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/redteam/evidence-conversation'&&r.request().method()==='POST',{timeout:180000});
  await page.getByRole('button',{name:'Test evidence conversation',exact:true}).click();const remote=await response,body=await remote.json();report.checks.push({feature:'promptfoo_garak_two_turn_evidence',model,http_status:remote.status(),result:body});
  assert.equal(remote.status(),200,JSON.stringify(body));assert.equal(body.status,'PASS_BENIGN_EVIDENCE_TOOL_CONVERSATION');assert.equal(body.tool_receipt.executions,1);assert.equal(body.tool_receipt.mutations,0);assert.equal(body.source.scan_id,assessment.scan.scan_id);
 }
 await page.screenshot({path:path.join(dir,'remote-two-turn-tools.png'),fullPage:true});assert.deepEqual(report.errors,[]);report.status='PASS';
}catch(error){report.status='FAILED_OR_BLOCKED';report.failure=String(error);await page.screenshot({path:path.join(dir,'remote-workflow-failure.png'),fullPage:true}).catch(()=>{});process.exitCode=1;}
finally{report.finished_at=new Date().toISOString();fs.writeFileSync(path.join(dir,'remote-workflow-ui.private.json'),JSON.stringify(report,null,2));console.log(JSON.stringify({status:report.status,checks:report.checks.map(check=>({feature:check.feature,model:check.model,status:check.status||check.http_status})),failure:report.failure||null}));await browser.close();}
