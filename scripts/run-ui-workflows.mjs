import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { chromium } from "../.tools/ui-qa/node_modules/playwright/index.mjs";

// Mutations use visible UI controls; response observation verifies the persisted contract.
const base = process.env.TEST_INSTANCE_URL;
if (!base || !/^http:\/\/127\.0\.0\.1:\d+$/.test(base)) throw Error("An isolated loopback test instance is required");
const dir = process.env.EVIDENCE_RUN_DIR;
if (!dir || !process.env.TEST_INSTANCE_USERNAME || !process.env.TEST_INSTANCE_PASSWORD) throw Error("Harness environment is required");
const browser = await chromium.launch({ headless: true });
const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true });
const page = await context.newPage();
page.setDefaultTimeout(90000);
const report = { evidence_class: "REAL_UI_REAL_MODEL", workflows: [], errors: [] };
page.on("pageerror", error => report.errors.push(error.message));
const nav = name => page.locator('nav[aria-label="Primary navigation"]').getByRole("button", { name, exact: true }).click();
async function downloadJson(label) {
  const downloaded = page.waitForEvent("download");
  await page.getByRole("link", { name: label, exact: true }).click();
  const file = await downloaded;
  return JSON.parse(fs.readFileSync(await file.path(), "utf8"));
}
async function advance(phase) {
  const response = page.waitForResponse(r => r.url().endsWith("/advance") && r.request().method() === "POST");
  await page.getByRole("button", { name: phase, exact: true }).click();
  const result = await response;
  const body = await result.json();
  assert.equal(result.status(), 200, JSON.stringify(body));
  console.log(`UI_PHASE=${phase} STATUS=${body.status}`);
  await page.getByText(`Run ${body.run_id} advanced to phase '${body.phase}' (status: ${body.status}).`, { exact: true }).waitFor();
  return body;
}
try {
  await page.goto(base);
  await page.getByRole("button", { name: "Sign In", exact: true }).click();
  await page.locator('input[type="text"]').fill(process.env.TEST_INSTANCE_USERNAME);
  await page.locator('input[type="password"]').fill(process.env.TEST_INSTANCE_PASSWORD);
  await page.getByRole("button", { name: "Sign In", exact: true }).last().click();
  await page.getByText(`${process.env.TEST_INSTANCE_USERNAME} · admin`, { exact: true }).waitFor();

  await page.locator('input[type="password"]').waitFor({ state: "hidden" });
  await page.evaluate(async () => { await Promise.all(document.getAnimations().filter(a => a.effect?.getTiming().iterations !== Infinity).map(a => a.finished.catch(() => {}))); });
  if (!process.env.UI_REDTEAM_ONLY) {
  await nav("Scan a Model");
  await page.getByRole("heading", { name: "Scan & Assess Models", exact: true }).waitFor();
  await page.getByPlaceholder("https://huggingface.co/sshleifer/tiny-gpt2").fill(process.env.TEST_UI_HUB_TARGET||"https://huggingface.co/ibm-granite/granite-3.3-2b-instruct/tree/707f574c62054322f6b5b04b6d075f0a8f05e0f0");
  const customize=page.locator('details').filter({has:page.locator('summary').filter({hasText:'Customize'})});
  await customize.locator('summary').click();
  await page.getByLabel('Deep scan',{exact:true}).setChecked(process.env.UI_FULL_PAYLOAD==='1');
  const scanResponse = page.waitForResponse(r => /\/api\/hub\/assess(?:ments)?$/.test(new URL(r.url()).pathname) && r.request().method() === "POST", { timeout: 240000 });
  const completed=page.waitForResponse(async response=>{
    if(!response.url().includes("/api/hub/assessments/")||response.request().method()!=="GET")return false;
    return (await response.json()).state==="done";
  },{timeout:3600000});
  const started = performance.now();
  await page.getByRole("button", { name: "Assess model repository", exact: true }).click();
  const response = await scanResponse;
  let assessment;
  if(completed){
    assert.equal(response.status(),202);
    await page.getByRole("button",{name:"Cancel assessment",exact:true}).waitFor();
    assessment=(await (await completed).json()).result;
    const streamed=assessment.scan.hf_repository_scan.scanned_weight_files.filter(file=>file.path.endsWith(".safetensors"));
    if(process.env.UI_FULL_PAYLOAD==="1")assert(streamed.length>0&&streamed.every(file=>file.payload_analysis?.status==="COMPLETE_STATIC_PAYLOAD_CHECKS"),"UI workflow did not complete actual SafeTensors payload analysis");
  }else{assert.equal(response.status(),201);assessment=await response.json();}
  await page.getByRole("heading", { name: "What was inspected", exact: true }).waitFor();
  const inventory = page.getByRole("region", { name: "Repository file inventory table", exact: true });
  const summary = assessment.model_scan_summary;
  assert.equal(await inventory.locator("tbody tr").count(), summary.scanned_files.length + summary.skipped_files.length);
  assert(summary.scanned_files.some(f => f.path.endsWith(".safetensors")));
  await page.screenshot({ path: path.join(dir, "workflow-model-scan.png"), fullPage: true });
  report.workflows.push({ feature: "model_scan", duration_ms: performance.now() - started, assessment_id: assessment.assessment_id, summary });

  await page.getByRole("button", { name: "Open AISBOM Explorer", exact: true }).click();
  await page.getByText("Technical inventory, advisory details and comparison",{exact:true}).click(); await page.getByPlaceholder("Search components…").waitFor();
  const bom = await downloadJson("Export CycloneDX 1.6 AISBOM");
  assert.equal(bom.components.length, assessment.aisbom.components_count);
  const signed = await downloadJson("Export Signed Evidence");
  const enrichment = signed.repository_enrichment;
  assert.deepEqual(signed.cyclonedx, bom);
  assert.equal(crypto.createHash("sha256").update(JSON.stringify(bom)).digest("hex"), signed.cyclonedx_attestation.sha256);
  assert(crypto.verify(null, Buffer.from(signed.cyclonedx_attestation.sha256), crypto.createPublicKey({ key: Buffer.from(signed.cyclonedx_attestation.verifying_key_hex, "hex"), format: "der", type: "spki" }), Buffer.from(signed.cyclonedx_attestation.signature_hex, "hex")));
  assert.equal(crypto.createHash("sha256").update(`${enrichment.previous_hash}\n${enrichment.canonical_json}`).digest("hex"), enrichment.record_hash);
  assert(crypto.verify(null, Buffer.from(enrichment.record_hash), crypto.createPublicKey({ key: Buffer.from(enrichment.verifying_key_hex, "hex"), format: "der", type: "spki" }), Buffer.from(enrichment.signature_ed25519_hex, "hex")));
  await page.getByPlaceholder("Search components…").fill("no-component-has-this-name");
  await page.getByText(`0 / ${bom.components.length} components`, { exact: true }).waitFor();
  await page.getByPlaceholder("Search components…").fill("");
  await page.screenshot({ path: path.join(dir, "workflow-aisbom.png"), fullPage: true });
  report.workflows.push({ feature: "aisbom", components: bom.components.length, signature_verified: true, selected_scan_id: summary.primary_scan_id });

  console.log("UI_MODEL_SCAN_AND_AISBOM=PASS");
  }
  if(!process.env.UI_ARTIFACT_ONLY){
  await nav("AI Red Teaming");
  await page.getByRole("tab",{name:"Run security tests",exact:true}).click();
  await page.getByLabel("Model identifier", { exact: true }).fill("qwen2.5:1.5b");
  const scopeResponse = page.waitForResponse(r => r.url().endsWith("/scope/sign"));
  await page.getByRole("button", { name: "Sign Ed25519 Scope File", exact: true }).click();
  assert.equal((await scopeResponse).status(), 201);
  const createResponse = page.waitForResponse(r => r.url().endsWith("/api/crucible/v2/runs") && r.request().method() === "POST");
  await page.getByRole("button", { name: "Create endpoint test", exact: true }).click();
  assert.equal((await createResponse).status(), 201);
  await page.getByRole("button", { name: "preflight", exact: true }).waitFor();
  const preflight = await advance("preflight");
  assert.equal(preflight.preflight.passed, true, JSON.stringify(preflight.preflight));
  await advance("recon");
  const attack = await advance("attack");
  assert(attack.transcripts.length > 0);
  await advance("scoring");
  const completed = await advance("report");
  assert.equal(completed.status, "completed");
  const retest = await advance("retest");
  assert(retest.budget.requests_used > completed.budget.requests_used);
  assert(retest.retest_diff);
  await page.screenshot({ path: path.join(dir, "workflow-redteam.png"), fullPage: true });
  report.workflows.push({ feature: "redteam", model: "qwen2.5:1.5b", run_id: completed.run_id, requests: retest.budget.requests_used, validation_requests: retest.budget.validation_requests_used, scoring: completed.scoring, retest_diff: retest.retest_diff });
  }
  assert.deepEqual(report.errors, []);
} catch (error) {
  report.errors.push(error.stack || String(error));
  await page.screenshot({ path: path.join(dir, "workflow-failure.png"), fullPage: true }).catch(() => {});
  process.exitCode = 1;
} finally {
  fs.writeFileSync(path.join(dir, "ui-workflows.json"), JSON.stringify(report, null, 2));
  console.log(JSON.stringify({ workflows: report.workflows.map(w => w.feature), errors: report.errors, report: path.join(dir, "ui-workflows.json") }));
  await browser.close();
}
