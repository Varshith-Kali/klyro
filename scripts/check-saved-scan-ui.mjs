import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import assert from "node:assert/strict";
import {chromium} from "../.tools/ui-qa/node_modules/playwright/index.mjs";
import {scannerAgreement,scannerVerdictCount} from "../shared/scanner-execution.ts";
const base=process.env.TEST_INSTANCE_URL,dir=process.env.EVIDENCE_RUN_DIR;
if(!base||!/^http:\/\/127\.0\.0\.1:\d+$/.test(base)||!dir)throw Error("Use the isolated test harness");
const summaries=process.argv.slice(2).map(file=>JSON.parse(fs.readFileSync(file,"utf8")));
assert(summaries.length,"A real completed scan summary is required");
const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1440,height:1100},acceptDownloads:true}),errors=[],observations=[];
page.on("pageerror",error=>errors.push(error.message));
try{
 await page.goto(base);await page.getByRole("button",{name:"Sign In",exact:true}).click();await page.locator('input[type="text"]').fill(process.env.TEST_INSTANCE_USERNAME);await page.locator('input[type="password"]').fill(process.env.TEST_INSTANCE_PASSWORD);await page.getByRole("button",{name:"Sign In",exact:true}).last().click();await page.getByText(`${process.env.TEST_INSTANCE_USERNAME} · admin`,{exact:true}).waitFor();
 for(const summary of summaries){
  await page.locator('nav[aria-label="Primary navigation"]').getByRole("button",{name:"Scan Results",exact:true}).click();
  await page.getByLabel("Search saved scans",{exact:true}).waitFor();
  const search=page.getByLabel("Search saved scans",{exact:true});
  const outcome=page.getByRole("combobox",{name:"Filter scan outcomes",exact:true});
  const results=page.getByRole("region",{name:"Repository scan inventory table",exact:true});
  await search.fill(summary.scan_id);
  await results.getByRole("button").waitFor();
  const row=results.getByRole("row").filter({hasText:summary.scan_id});
  const displayedFindings=Number(await row.locator("td").nth(3).innerText());
  await outcome.click();
  await page.getByRole("option",{name:"Has recorded findings",exact:true}).click();
  if(displayedFindings>0)await row.waitFor();
  else await page.getByText("No saved scans match these filters.",{exact:true}).waitFor();
  await outcome.click();
  await page.getByRole("option",{name:"All outcomes",exact:true}).click();
  await results.getByRole("button").click();
  await page.getByRole("tab",{name:/^Files & coverage/}).click();
  const coverage=page.getByLabel("Full payload analysis coverage",{exact:true});await coverage.waitFor();const text=await coverage.innerText(),expected=summary.payload_analysis_summary;
  assert(text.includes(`${expected.complete_files} / ${expected.eligible_files}`));
  const savedResponse=await fetch(base+"/api/scans/"+summary.scan_id,{headers:{Authorization:"Bearer "+process.env.TEST_INSTANCE_TOKEN}});assert(savedResponse.ok);
  const saved=await savedResponse.json(),scope=saved.hf_repository_scan?.security_scope;
  if(scope){const staticCoverage=await page.getByLabel("Static security inspection scope",{exact:true}).innerText();assert(staticCoverage.includes(`${scope.inspected_files} / ${scope.selected_files}`));}
  if(summary.payload_analysis_summary?.automatic){
   for(const file of [...saved.hf_repository_scan.scanned_weight_files,...saved.hf_repository_scan.scanned_non_weight_files]){
    const row=page.locator("[data-inspected-file]").filter({has:page.getByText(file.path,{exact:true})});
    assert.match(await row.locator("[data-file-bytes]").innerText(),new RegExp(file.bytes_read.toLocaleString("en-US")+" B"));
    const scannerText=await row.locator("[data-file-scanners]").innerText();
    for(const engine of file.scanner_results)assert(scannerText.includes(engine.tool+":"));
   }
   for(const file of saved.hf_repository_scan.skipped_files){
    const row=page.locator("[data-skipped-file]").filter({has:page.getByText(file.path,{exact:true})});
    assert((await row.innerText()).includes(file.reason));
   }
   await page.getByRole("tab",{name:"Technical evidence",exact:true}).click();
   const scanners=saved.consensus.per_tool;
   const text=`${scannerVerdictCount(scanners)} of ${scanners.length} engines returned a verdict · ${scannerAgreement(scanners,saved.consensus.tools_agreed)}`;
   await page.getByText(text,{exact:true}).waitFor();
   await page.getByRole("tab",{name:/^Files & coverage/}).click();
  }

  if(summary.artifacts.some(artifact=>artifact.path.endsWith(".onnx_data"))){const external=page.getByLabel("ONNX external tensor coverage",{exact:true});await external.waitFor();await external.locator("summary").click();assert(!await external.innerText().then(text=>text.includes("NOT_INSPECTED")));}
  for(const artifact of summary.artifacts.filter(artifact=>artifact.payload_analysis?.nodes_inspected!==undefined))assert(await page.getByText(new RegExp(`ONNX:.*${artifact.payload_analysis.nodes_inspected} nodes`)).count()>0,"ONNX graph counters missing from UI");
  for(const artifact of summary.artifacts.filter(artifact=>artifact.payload_analysis?.inspection_profile==="GGUF_METADATA_TENSOR_LAYOUT"))assert(await page.getByText(new RegExp(`GGUF: ${artifact.payload_analysis.metadata_entries_inspected}/${artifact.payload_analysis.metadata_entries_declared} metadata entries.*${artifact.payload_analysis.tensors_inspected}/${artifact.payload_analysis.tensors_declared} tensor descriptors`)).count()>0,"GGUF layout counters missing from UI");
  for(const artifact of summary.artifacts.filter(artifact=>artifact.payload_analysis)){
    const label=page.locator("[data-payload-file]").filter({hasText:artifact.path}).first();const bounds=await label.boundingBox();assert(bounds&&bounds.width>=160,"Payload filename column collapsed");
  }
  await page.screenshot({path:path.join(dir,summary.scan_id+"-saved-coverage.png"),fullPage:true});
  await page.getByRole("tab",{name:"Summary",exact:true}).click();
  await page.getByRole("button",{name:"Open this model's AI SBOM",exact:true}).click();
  const report=page.getByRole("region",{name:"Readable model assessment report"});
  await report.getByRole("heading",{name:summary.target.split("@")[0],exact:true}).waitFor();
  const htmlDownload=page.waitForEvent("download");
  await report.getByRole("button",{name:"Readable HTML",exact:true}).click();
  const html=fs.readFileSync(await (await htmlDownload).path(),"utf8");
  assert(html.includes(summary.scan_id)&&html.includes("Confirmed findings"),"Saved report did not export the selected scan");
  if(summary.aisbom_tool_evidence){const region=page.locator('details[aria-label="AI SBOM tool evidence"]');await region.locator(":scope > summary").click();const toolText=await region.innerText();assert(toolText.includes("cdxgen")&&toolText.includes("OWASP AI SBOM")&&html.includes("Inventory tool evidence"),"Saved AI SBOM omitted tool evidence");}
  await page.getByText("Technical inventory, advisory details and comparison",{exact:true}).click(); await page.getByPlaceholder("Search components…").waitFor();
  await page.getByText("Export inventory and evidence",{exact:true}).click();
  const download=page.waitForEvent("download");await page.getByRole("link",{name:"Export Signed Evidence",exact:true}).click();const file=await download,bundle=JSON.parse(fs.readFileSync(await file.path(),"utf8"));
  const proof=bundle.cyclonedx_attestation,digest=crypto.createHash("sha256").update(JSON.stringify(bundle.cyclonedx)).digest("hex");assert.equal(proof.sha256,digest);assert(crypto.verify(null,Buffer.from(digest),crypto.createPublicKey({key:Buffer.from(proof.verifying_key_hex,"hex"),format:"der",type:"spki"}),Buffer.from(proof.signature_hex,"hex")));
  assert.equal(bundle.cyclonedx.components.length,summary.aisbom_components);assert(bundle.cyclonedx.metadata.component.name.includes(summary.target.split("@")[0]));
  await page.screenshot({path:path.join(dir,summary.scan_id+"-saved-aisbom.png"),fullPage:true});
  const nav=page.getByRole("navigation",{name:"Primary navigation",exact:true});
  const admin=nav.getByRole("button",{name:"Review & administration",exact:true});
  if(await admin.getAttribute("aria-expanded")==="false")await admin.click();
  await nav.getByRole("button",{name:"Policies",exact:true}).click();
  await page.getByRole("combobox",{name:"Select scan for policy dry-run",exact:true}).click();
  const scanLabel=saved.hf_repository_scan.repo_id+"@"+saved.hf_repository_scan.resolved_revision.slice(0,12);
  await page.getByRole("option").filter({hasText:scanLabel}).first().click();
  const policyReply=page.waitForResponse(response=>new URL(response.url()).pathname==="/api/policies/dry-run"&&response.request().method()==="POST");
  await page.getByRole("button",{name:"Dry-Run Policy",exact:true}).click();
  const policyResponse=await policyReply;
  assert(policyResponse.ok(),"Policy preview failed");
  const policy=await policyResponse.json();
  assert.equal(policy.scan_id,summary.scan_id);
  await page.getByText("Dry-Run on",{exact:false}).waitFor();
  await nav.getByRole("button",{name:"Evidence & Coverage",exact:true}).click();
  await page.getByRole("tab",{name:"Verify integrity",exact:true}).click();
  await page.getByPlaceholder("Paste scan ID",{exact:true}).fill(summary.scan_id);
  const evidenceReply=page.waitForResponse(response=>new URL(response.url()).pathname==="/api/evidence/verify/"+summary.scan_id);
  await page.getByRole("button",{name:"Verify record & chain",exact:true}).click();
  const evidenceResponse=await evidenceReply;
  assert(evidenceResponse.ok(),"Evidence verification failed");
  const evidence=await evidenceResponse.json();
  assert.equal(evidence.record_present,true);
  assert.equal(evidence.chain.valid,true);
  await page.getByText(/Chain valid/).waitFor();
  observations.push({scan_id:summary.scan_id,target:summary.target,coverage_text:text,security_scope:scope,components:bundle.cyclonedx.components.length,signature_verified:true,policy_preview:policy.result.verdict,evidence_chain_verified:true});
 }
 assert.deepEqual(errors,[]);
}catch(error){errors.push(error.message);await page.screenshot({path:path.join(dir,"saved-scan-ui-failure.png"),fullPage:true}).catch(()=>{});throw error;}finally{await browser.close();fs.writeFileSync(path.join(dir,"saved-scan-ui.json"),JSON.stringify({evidence_class:"REAL_UI_SAVED_REMOTE_SCAN",observations,errors},null,2));}
console.log(JSON.stringify({status:"PASS_REAL_UI_COVERAGE_AND_AISBOM",scans:observations.length,errors}));
