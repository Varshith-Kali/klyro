import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {chromium} from '../.tools/ui-qa/node_modules/playwright/index.mjs';

const base=process.env.TEST_INSTANCE_URL,dir=process.env.EVIDENCE_RUN_DIR,token=process.env.TEST_INSTANCE_TOKEN;
if(!base||!/^http:\/\/127\.0\.0\.1:\d+$/.test(base)||!dir||!token)throw Error('Run through an isolated authenticated test instance');
const target='hf://sshleifer/tiny-gpt2@5f91d94bd9cd7190a9f3216ff93cd1dd95f2c7be';
const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1440,height:1100}});
const report={scope:'AUTOMATED_REAL_UI_TASKS_NOT_HUMAN_USABILITY_OR_ACCURACY',target,tasks:[],errors:[],inference_calls:0};
const headers={Authorization:'Bearer '+token,'Content-Type':'application/json'};
page.on('pageerror',error=>report.errors.push(error.message));
let releaseDetail;
try {
  const anonymous=await fetch(base+'/api/hub/plan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({hub_url:target})});
  assert([401,403].includes(anonymous.status));
  const invalid=await fetch(base+'/api/hub/plan',{method:'POST',headers,body:JSON.stringify({hub_url:'http://127.0.0.1/private'})});assert.equal(invalid.status,400);
  const badBudget=await fetch(base+'/api/hub/plan',{method:'POST',headers,body:JSON.stringify({hub_url:target,payload_budget_gib:0})});assert.equal(badBudget.status,400);
  report.access_control={anonymous:anonymous.status,invalid_reference:invalid.status,invalid_budget:badBudget.status};
  await page.goto(base);await page.getByRole('button',{name:'Sign In',exact:true}).click();
  await page.locator('input[type="text"]').fill(process.env.TEST_INSTANCE_USERNAME);await page.locator('input[type="password"]').fill(process.env.TEST_INSTANCE_PASSWORD);
  await page.getByRole('button',{name:'Sign In',exact:true}).last().click();await page.getByText(`${process.env.TEST_INSTANCE_USERNAME} · admin`,{exact:true}).waitFor();
  await page.locator('nav[aria-label="Primary navigation"]').getByRole('button',{name:'Scan a Model',exact:true}).click();
  const previewResponse=page.waitForResponse(response=>response.url().endsWith('/api/hub/plan')&&response.request().method()==='POST',{timeout:60000});
  let started=performance.now();await page.getByLabel('Model repository reference',{exact:true}).fill(target);
  const response=await previewResponse;assert.equal(response.status(),200);const plan=await response.json();
  assert.equal(plan.scanned_files,0);assert.equal(plan.weights_downloaded,false);assert(plan.repository_declared.known_bytes>0);assert.equal(plan.estimated_duration_ms,null);
  const preview=page.getByRole('region',{name:'Repository scope preview'});await preview.waitFor();
  assert((await preview.innerText()).includes(`${plan.selected_files} / ${plan.repository_file_count}`));
  report.tasks.push({task:'paste_and_resolve_real_scope',status:'PASS',wall_ms:performance.now()-started,selected_files:plan.selected_files,repository_files:plan.repository_file_count,excluded_files:plan.excluded_files,declared_bytes:plan.repository_declared,revision:plan.revision,metadata_plan_ms:plan.plan_elapsed_ms});
  await preview.locator('summary').first().click();
  for(const file of plan.files.filter(file=>!file.planned))assert((await preview.innerText()).includes(file.path));
  await page.screenshot({path:path.join(dir,'scope-preview-real.png'),fullPage:true});
  assert.equal(response.request().postDataJSON().auto_scan,true);assert.equal(plan.scan_strategy.automatic,true);
  await page.getByLabel('Selected scan strategy',{exact:true}).waitFor();assert.equal(await page.getByLabel('Deep scan',{exact:true}).count(),0);
  report.tasks.push({task:'automatic_scan_strategy_without_fetching_weights',status:'PASS',analysis_mode:plan.analysis_mode,planned_payload_bytes:plan.scan_strategy.planned_payload_bytes});
  await page.addScriptTag({path:path.resolve('.tools/ui-qa/node_modules/axe-core/axe.min.js')});
  const accessibility=await page.evaluate(async()=>{const result=await window.axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa']}});return result.violations.map(item=>({id:item.id,impact:item.impact,nodes:item.nodes.length}));});
  report.expanded_accessibility=accessibility;assert.equal(accessibility.length,0);
  const createdResponse=page.waitForResponse(response=>response.url().endsWith('/api/hub/assessments')&&response.request().method()==='POST',{timeout:30000});
  started=performance.now();await page.getByRole('button',{name:'Assess model repository',exact:true}).click();const created=await createdResponse;assert.equal(created.status(),202);
  assert.equal(created.request().postDataJSON().hub_url,plan.pinned_reference);const queued=await created.json();
  assert.equal(created.request().postDataJSON().auto_scan,true);
  await page.getByRole('region',{name:'Assessment decision and next action'}).waitFor({timeout:180000});
  const jobResponse=await fetch(base+queued.status_url,{headers});assert(jobResponse.ok);const job=await jobResponse.json();assert.equal(job.state,'done');
  const result=job.result;assert.equal(result.resolved_revision,plan.revision);
  const task={task:'run_previewed_revision_from_ui_and_verify_real_signed_sbom',status:'SCAN_COMPLETED_PROOF_PENDING',wall_ms:performance.now()-started,scan_id:result.model_scan_summary.primary_scan_id,files_scanned:result.model_scan_summary.total_files_scanned,components:result.aisbom.components_count,signature_verified:false,verdict:result.model_scan_summary.overall_verdict,live_redteam_status:result.redteam.live_redteam_status};
  report.tasks.push(task);
  const bundleResponse=await fetch(base+'/api/scans/'+result.model_scan_summary.primary_scan_id+'/bundle?format=attestation',{headers});assert(bundleResponse.ok);const bundle=await bundleResponse.json();
  const proof=bundle.cyclonedx_attestation,digest=crypto.createHash('sha256').update(JSON.stringify(bundle.cyclonedx)).digest('hex');assert.equal(proof.sha256,digest);
  assert(crypto.verify(null,Buffer.from(digest),crypto.createPublicKey({key:Buffer.from(proof.verifying_key_hex,'hex'),format:'der',type:'spki'}),Buffer.from(proof.signature_hex,'hex')));
  task.status='PASS';task.signature_verified=true;task.wall_ms=performance.now()-started;
  await page.screenshot({path:path.join(dir,'scope-result-real.png'),fullPage:true});
  await page.getByRole('region',{name:'Assessment outputs',exact:true}).getByRole('button',{name:'Open Red Team Console',exact:false}).waitFor({state:'visible'});
  await page.getByRole('button',{name:'Review findings and coverage',exact:true}).click();await page.getByRole('tab',{name:/^Files & coverage/}).click();await page.getByLabel('Static security inspection scope',{exact:true}).waitFor({timeout:30000});
  report.tasks.push({task:'open_saved_coverage_and_findings_next_action',status:'PASS'});
  for (const theme of ['light','dark']) {
    if (theme==='dark') await page.getByRole('button',{name:'Toggle color appearance'}).click();
    await page.getByRole('tab',{name:'Summary',exact:true}).click();
    await page.getByRole('region',{name:'Scan summary',exact:true}).getByText('Inspection scope',{exact:true}).waitFor();
    await page.getByRole('tab',{name:'Technical evidence',exact:true}).click();
    const diagnostics=page.locator('summary').filter({hasText:'Scanner details'});
    await diagnostics.click();
    assert(await diagnostics.evaluate(summary=>summary.parentElement.open));
    await page.getByRole('tab',{name:'Summary',exact:true}).click();
    await page.getByRole('button',{name:"Open this model's AI SBOM",exact:true}).click();
    const inventory=page.getByRole('combobox',{name:'Select AISBOM',exact:true});
    const exports=page.getByRole('group',{name:'Export inventory and evidence'});
    await exports.getByRole('link',{name:'Export CycloneDX 1.6 AISBOM',exact:true}).waitFor();
    const [signedDownload]=await Promise.all([
      page.waitForEvent('download'),exports.getByRole('link',{name:'Export Signed Evidence',exact:true}).click(),
    ]);
    const signedExport=JSON.parse(fs.readFileSync(await signedDownload.path(),'utf8'));
    assert.deepEqual(signedExport.cyclonedx,bundle.cyclonedx);
    const downloadProof=signedExport.cyclonedx_attestation;
    assert.equal(downloadProof.sha256,digest);
    assert(crypto.verify(null,Buffer.from(digest),crypto.createPublicKey({key:Buffer.from(downloadProof.verifying_key_hex,'hex'),format:'der',type:'spki'}),Buffer.from(downloadProof.signature_hex,'hex')));
    await inventory.press('ArrowDown');
    const options=page.getByRole('listbox',{name:'Select AISBOM',exact:true});
    await options.getByRole('option',{selected:true}).waitFor();
    assert(await inventory.getAttribute('aria-activedescendant'));
    await inventory.press('Escape');
    assert.equal(await inventory.getAttribute('aria-expanded'),'false');
    await page.getByRole('region',{name:'AI SBOM subject and provenance'}).getByText(plan.revision,{exact:true}).waitFor({state:'visible'});
    await page.locator('summary').filter({hasText:/^Technical inventory/}).click();
    await page.getByPlaceholder('Search components…').waitFor();
    const [download]=await Promise.all([
      page.waitForEvent('download'),page.getByRole('button',{name:'Readable HTML',exact:true}).click(),
    ]);
    assert.equal(await download.failure(),null);
    const html=fs.readFileSync(await download.path(),'utf8');
    assert(html.includes(plan.revision)&&html.includes('tiny-gpt2'));
    const layout=await page.evaluate(async()=>({
      dark:document.documentElement.classList.contains('dark'),
      overflow:document.documentElement.scrollWidth>innerWidth,
      violations:(await window.axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa']}})).violations.map(row=>({id:row.id,nodes:row.nodes.map(node=>({target:node.target,summary:node.failureSummary}))})),
    }));
    assert.equal(layout.dark,theme==='dark');
    assert.equal(layout.overflow,false);
    assert.deepEqual(layout.violations,[]);
    report.tasks.push({task:'populated_scan_sbom_and_export',status:'PASS',theme,layout});
    await page.getByRole('navigation',{name:'Primary navigation'}).getByRole('button',{name:'Scan Results',exact:true}).click();
    await page.getByRole('region',{name:'Repository scan inventory table',exact:true}).getByRole('button').first().click();
    await page.getByRole('tab',{name:'Summary',exact:true}).waitFor();
  }
  // Hold an actual authenticated response; do not invent scan data. Signing out
  // must clear local views and prevent that old response restoring private data.
  const nav=page.locator('nav[aria-label="Primary navigation"]');
  await nav.getByRole('button',{name:'Scan Results',exact:true}).click();
  await page.getByLabel('Search saved scans',{exact:true}).fill(task.scan_id);
  let signalDetail;
  const detailStarted=new Promise(resolve=>{signalDetail=resolve;});
  const detailReleased=new Promise(resolve=>{releaseDetail=resolve;});
  await page.route('**/api/scans/'+task.scan_id,async route=>{const actual=await route.fetch();signalDetail();await detailReleased;await route.fulfill({response:actual});});
  await page.getByRole('region',{name:'Repository scan inventory table',exact:true}).getByRole('button').first().click();
  let timer;try{await Promise.race([detailStarted,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Real detail request did not start')),30000);})]);}finally{clearTimeout(timer);}
  await page.getByRole('button',{name:'Sign out',exact:true}).click();await page.getByRole('button',{name:'Sign In',exact:true}).waitFor();
  await nav.getByRole('button',{name:'Scan Results',exact:true}).click();
  const lateResponse=page.waitForResponse(response=>response.url().endsWith('/api/scans/'+task.scan_id));releaseDetail();await lateResponse;
  await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  assert.equal(await page.getByLabel('Static security inspection scope',{exact:true}).count(),0);
  assert.equal(await page.getByRole('region',{name:'Repository scope preview'}).count(),0);
  await page.unrouteAll({behavior:'wait'});
  report.tasks.push({task:'logout_discards_private_state_and_late_real_detail_response',status:'PASS'});
  assert.deepEqual(report.errors,[]);
}catch(error){report.errors.push(error.message);await page.screenshot({path:path.join(dir,'scope-task-failure.png'),fullPage:true}).catch(()=>{});throw error;}
finally {releaseDetail?.();await browser.close();fs.writeFileSync(path.join(dir,'scope-preview-ui.json'),JSON.stringify(report,null,2)+'\n');}
console.log(JSON.stringify({status:'PASS_REAL_REMOTE_SCOPE_AND_UI_SCAN',tasks:report.tasks,access_control:report.access_control,errors:report.errors}));
