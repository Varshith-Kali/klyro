import crypto from "node:crypto";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { execFileSync } from "node:child_process";
import net from "node:net";
import dotenv from "dotenv";
import { Pool } from "pg";
import { createWardenApp } from "../server/app.ts";
import { mountProductionUi } from "../server/production-ui.ts";
import { DEFENSIVE_DETECTOR_MODELS } from "../server/prompt-injection-detector.ts";

const root = process.cwd();
const [nodeMajor, nodeMinor] = process.versions.node.split(".").map(Number);
if (nodeMajor !== 24 || nodeMinor < 15) {
  throw new Error(`Node ${process.version} is outside the package's supported range (>=24.15.0 <25).`);
}
const args = process.argv.slice(2);
const credentialSlot=args.find(arg=>arg.startsWith("--credential-slot="))?.slice("--credential-slot=".length);
if(credentialSlot&&!/^[a-z0-9-]{1,20}$/.test(credentialSlot))throw new Error("Invalid isolated credential slot");
const envFile = path.join(root, credentialSlot?`.env.test-${credentialSlot}`:".env.test");
if (fs.existsSync(envFile)) throw new Error("Refusing to overwrite existing isolated test credentials.");
const runAssessment = args.includes("--assessment");
const runOllamaAssessment = args.includes("--ollama-assessment");
const runEndpointTools = args.includes("--endpoint-tools");
const runUiWorkflows = args.includes("--ui-workflows");
const runRemoteWorkflowUi=args.includes('--ui-remote-workflow');
const runUiAudit = args.includes("--ui-audit");
const runUiScopePreview=args.includes('--ui-scope-preview');
const collectApiRoutes = args.includes('--observe-api-routes');
const apiRoutes = new Map();
const routeObserver = collectApiRoutes ? { observeApiRoute({ method, template, status }) {
  const key = JSON.stringify([method, template, status]);
  const observation = apiRoutes.get(key) || { method, template, status, count: 0 };
  observation.count++;
  apiRoutes.set(key, observation);
} } : {};
const remoteAssessment = args.find(arg => arg.startsWith("--remote-assessment="))?.slice("--remote-assessment=".length);
const runHubSmoke = args.includes("--hub-smoke");
const runHubCorpus = args.includes("--hub-corpus");
const runEvidenceApiBenchmark = args.includes("--evidence-api-benchmark");
const hubTargets = args.filter((arg) => arg.startsWith("--hub-target=")).map(arg=>arg.slice("--hub-target=".length));
const hubTarget = hubTargets[0];
const unifiedTargets=args.filter(arg=>arg.startsWith("--hub-unified=")).map(arg=>arg.slice("--hub-unified=".length));
const verifyRecovery=args.includes("--verify-recovery");
if(verifyRecovery&&!unifiedTargets.length)throw new Error("--verify-recovery requires a pinned --hub-unified target and real saved assessment.");
const evidenceProvider=args.find(arg=>arg.startsWith("--evidence-provider="))?.slice("--evidence-provider=".length);
const evidenceModel=args.find(arg=>arg.startsWith("--evidence-model="))?.slice("--evidence-model=".length);
const remoteUiChecks=args.includes("--remote-ui-checks");
const uiDetectorModel=args.find(arg=>arg.startsWith("--ui-detector-model="))?.slice("--ui-detector-model=".length);
if(uiDetectorModel!==undefined&&(!runUiAudit||!DEFENSIVE_DETECTOR_MODELS.includes(uiDetectorModel)))throw new Error("--ui-detector-model requires --ui-audit and an exact supported Groq detector.");
const uiContextAware=args.includes("--ui-context-aware");
if(uiContextAware&&uiDetectorModel!=="qwen/qwen3.8-27b")throw new Error("--ui-context-aware requires the exact Qwen 27B detector.");
if(evidenceProvider||remoteUiChecks||runRemoteWorkflowUi||uiDetectorModel){
  if(evidenceProvider&&(!["groq","cloudflare","openrouter"].includes(evidenceProvider)||!evidenceModel||!unifiedTargets.length))throw new Error("Evidence inference opt-in requires an explicit provider, model and pinned unified target.");
  const privateConfig=dotenv.parse(fs.readFileSync(path.join(root,".env")));
  for(const [name,value]of Object.entries(privateConfig)){
    const shared=["GROQ_API_KEY","KLYRO_PROVIDER_LIMITS_FILE","KLYRO_PROVIDER_QUOTA_DB"].includes(name);
    const otherProvider=(evidenceProvider||remoteUiChecks||runRemoteWorkflowUi)&&(name.startsWith("OPENROUTER_")||name.startsWith("CLOUDFLARE_"));
    if((shared||otherProvider)&&process.env[name]===undefined)process.env[name]=value;
  }
}
const hubCorpusResume = args.find((arg) => arg.startsWith("--hub-corpus-resume="))?.slice("--hub-corpus-resume=".length);
const suiteArg = args.find((arg) => arg.startsWith("--suite="))?.slice("--suite=".length) || "test";
if (runEvidenceApiBenchmark && !runHubSmoke && !runHubCorpus) {
  throw new Error("--evidence-api-benchmark requires --hub-smoke or --hub-corpus to seed real scan records.");
}
if (!new Set(["test", "core", "test:host", "none"]).has(suiteArg)) {
  throw new Error("Supported suites: core, test, test:host, none.");
}

// Concurrent packages must never share transcripts or frontend build directories.
const runId = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z") + '-' + crypto.randomUUID().slice(0,8);
const evidenceDir = path.join(root, "evidence", "runs", runId, "test-instance");
fs.mkdirSync(evidenceDir, { recursive: true });
const rawPath = path.join(evidenceDir, "instance.raw.txt");
const raw = fs.createWriteStream(rawPath, { flags: "wx" });
const log = (line) => {
  const entry = `${new Date().toISOString()} ${line}\n`;
  raw.write(entry);
  process.stdout.write(entry);
};

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "platform-test-instance-"));
const dbPath = path.join(tempRoot, "test-instance.sqlite");
const scanDir = path.join(tempRoot, "scan-data");
fs.mkdirSync(scanDir, { recursive: true });
let warden;
let server;
let suiteChild;
let pgStarted = false;
let pgDataDir = "";
let pgCtlPath = "";
let postgresUrl = "postgres://postgres@127.0.0.1:1/postgres";
let instanceUrl = "";
let credentials = null;
let inheritedApiKeys = null;
let exitCode = 0;

function runCommand(command, args, env, label, { capture = true } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: root, env, stdio: capture ? ["ignore", "pipe", "pipe"] : "ignore" });
    let stdout = "";
    let stderr = "";
    if (capture) {
      child.stdout.on("data", (chunk) => {
        const text = chunk.toString();
        stdout += text;
        raw.write(text);
        process.stdout.write(text);
      });
      child.stderr.on("data", (chunk) => {
        const text = chunk.toString();
        stderr += text;
        raw.write(text);
        process.stderr.write(text);
      });
    }
    child.once("error", reject);
    child.once("close", (code, signal) => {
      log(`${label}_EXIT_CODE=${code ?? "null"} SIGNAL=${signal || "none"}`);
      resolve({ code: code ?? 1, stdout, stderr });
    });
    if (["SUITE", "UI_AUDIT", "UI_SCOPE_PREVIEW", "ASSESSMENT", "HUB_SMOKE", "HUB_CORPUS", "EVIDENCE_API_BENCHMARK"].includes(label)) suiteChild = child;
  });
}

function runNode(args, env, label) {
  return runCommand(process.execPath, args, env, label);
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const address = probe.address();
      if (!address || typeof address === "string") return reject(new Error("Could not determine an ephemeral port."));
      const port = address.port;
      probe.close((error) => error ? reject(error) : resolve(port));
    });
  });
}

async function waitForReady(url, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = "not attempted";
  while (Date.now() < deadline) {
    if (Date.now() > deadline) break;
    try {
      const response = await fetch(`${url}/api/health`, { signal: AbortSignal.timeout(1_500) });
      if (response.ok) return await response.json();
      lastError = `HTTP ${response.status}`;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(`Fresh test API failed readiness: ${lastError}`);
}

async function requestJson(url, init) {
  const response = await fetch(url, init);
  const text = await response.text();
  let body;
  try { body = JSON.parse(text); } catch { body = { raw: text.slice(0, 500) }; }
  return { response, body };
}

async function startPortablePostgres() {
  if (process.env.TEST_INSTANCE_POSTGRES_URL) {
    const override = new URL(process.env.TEST_INSTANCE_POSTGRES_URL);
    if (!["127.0.0.1", "localhost", "[::1]"].includes(override.hostname)) {
      throw new Error("TEST_INSTANCE_POSTGRES_URL must point to loopback; shared or remote databases are not allowed.");
    }
    postgresUrl = process.env.TEST_INSTANCE_POSTGRES_URL;
    log(`POSTGRES_STATUS=EXTERNAL_LOOPBACK_URL CONFIGURED`);
    return;
  }

  const pgRoot = path.join(root, ".tools", "postgres15", "native", "bin");
  const initdbPath = path.join(pgRoot, "initdb.exe");
  pgCtlPath = path.join(pgRoot, "pg_ctl.exe");
  const postgresPath = path.join(pgRoot, "postgres.exe");
  if (![initdbPath, pgCtlPath, postgresPath].every(fs.existsSync)) {
    log(`POSTGRES_STATUS=NOT_AVAILABLE REASON=portable PostgreSQL 15 binaries not found under ${pgRoot}`);
    return;
  }

  pgDataDir = path.join(tempRoot, "postgres-data");
  const port = await getFreePort();
  const version = await runCommand(postgresPath, ["--version"], process.env, "POSTGRES_VERSION");
  if (version.code !== 0) throw new Error("Could not identify the portable PostgreSQL version.");
  const init = await runCommand(initdbPath, ["-D", pgDataDir, "-U", "postgres", "--auth-local=trust", "--auth-host=trust", "--no-instructions"], process.env, "POSTGRES_INITDB");
  if (init.code !== 0) {
    log("POSTGRES_STATUS=NOT_AVAILABLE REASON=initdb failed; exact diagnostics are in the raw transcript.");
    pgDataDir = "";
    return;
  }

  const logFile = path.join(evidenceDir, "postgres-server.log");
  const options = `-h 127.0.0.1 -p ${port} -c listen_addresses=127.0.0.1`;
  const start = await runCommand(pgCtlPath, ["-D", pgDataDir, "-l", logFile, "-o", options, "-w", "-t", "30", "start"], process.env, "POSTGRES_START", { capture: false });
  if (start.code !== 0) {
    log("POSTGRES_STATUS=NOT_AVAILABLE REASON=pg_ctl failed; exact diagnostics are in the raw transcript.");
    pgDataDir = "";
    return;
  }
  pgStarted = true;
  postgresUrl = `postgres://postgres@127.0.0.1:${port}/postgres`;
  const pool = new Pool({ connectionString: postgresUrl, connectionTimeoutMillis: 5000 });
  try {
    const result = await pool.query("SELECT version() AS version");
    log(`POSTGRES_STATUS=READY VERSION=${String(result.rows[0].version).replace(/\s+/g, " ")}`);
  } catch (error) {
    log(`POSTGRES_STATUS=NOT_AVAILABLE REASON=loopback connection failed: ${error instanceof Error ? error.message : String(error)}`);
    const stop = await runCommand(pgCtlPath, ["-D", pgDataDir, "-m", "fast", "-w", "stop"], process.env, "POSTGRES_STOP_AFTER_PROBE", { capture: false });
    pgStarted = false;
    pgDataDir = "";
    if (stop.code !== 0) throw new Error("PostgreSQL did not start and could not be stopped cleanly; see transcript.");
    return;
  } finally {
    await pool.end();
  }
}

try {
  log(`RUN_ID=${runId}`);
  log(`UTC=${new Date().toISOString()}`);
  log(`HOST=${os.hostname()} PLATFORM=${process.platform} ARCH=${process.arch} NODE=${process.version}`);
  log(`CPU_MODEL=${os.cpus()[0]?.model || "unknown"} CPU_CORES=${os.cpus().length} TOTAL_MEMORY_BYTES=${os.totalmem()}`);
  log(`COMMAND=${process.execPath} scripts/test-instance.mjs ${args.join(" ")}`);
  log(`EVIDENCE_CLASS=REAL_TOOL INSTANCE_CLASS=FRESH_LOCAL_APP`);

  const targetGuard = await runNode(["scripts/check-assessment-targets.mjs"], process.env, "ASSESSMENT_TARGET_GUARD");
  if (targetGuard.code !== 0) throw new Error("Assessment target isolation guard failed; see raw transcript.");

  const typecheck = await runNode(["node_modules/typescript/bin/tsc", "--noEmit"], process.env, "API_TYPECHECK");
  if (typecheck.code !== 0) throw new Error("API TypeScript check failed; see raw transcript.");
  // Each run owns its built assets. Concurrent checks must not delete lazy chunks
  // from another browser session or replace the user's running frontend.
  const uiBuildDir=path.join(evidenceDir,'ui-build');
  const build = await runNode(["node_modules/vite/bin/vite.js", "build",'--outDir',uiBuildDir], process.env, "UI_BUILD");
  if (build.code !== 0) throw new Error("Fresh UI build failed; see raw transcript.");

  await startPortablePostgres();

  const port = await getFreePort();
  instanceUrl = `http://127.0.0.1:${port}`;
  inheritedApiKeys = { KLYRO_API_KEY: process.env.KLYRO_API_KEY, WARDEN_API_KEY: process.env.WARDEN_API_KEY };
  delete process.env.KLYRO_API_KEY;
  delete process.env.WARDEN_API_KEY;
  warden = createWardenApp({ rootDir: root, dbPath, scanBaseDir: scanDir, redteamAllowlist: ["127.0.0.1", "localhost"], ...routeObserver });
  mountProductionUi(warden.app,uiBuildDir);
  server = http.createServer(warden.app);
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  log(`TEST_INSTANCE_URL=${instanceUrl}`);
  log(`TEST_DATA_DIR=${tempRoot}`);

  const health = await waitForReady(instanceUrl);
  const ui = await fetch(instanceUrl, { signal: AbortSignal.timeout(5_000) });
  const html = await ui.text();
  if (!ui.ok || !html.includes("<title>")) throw new Error("Fresh production UI did not return an HTML document.");
  log(`HEALTH_STATUS=${health.status} SERVICE=${health.service} UI_STATUS=${ui.status}`);

  const username = `test-admin-${crypto.randomBytes(8).toString("hex")}`;
  const password = crypto.randomBytes(32).toString("base64url");
  const claim = await requestJson(`${instanceUrl}/api/auth/claim`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
    signal: AbortSignal.timeout(10_000),
  });
  if (claim.response.status !== 201 || typeof claim.body.token !== "string") {
    throw new Error(`Normal first-run admin claim failed with HTTP ${claim.response.status}.`);
  }
  const [missingApi,missingAsset]=await Promise.all([
    fetch(`${instanceUrl}/api/__missing_route__`,{headers:{Authorization:`Bearer ${claim.body.token}`},signal:AbortSignal.timeout(5_000)}),
    fetch(`${instanceUrl}/assets/__missing_chunk__.js`,{signal:AbortSignal.timeout(5_000)}),
  ]);
  if(missingApi.status!==404||!(missingApi.headers.get("content-type")||"").includes("application/json")||missingAsset.status!==404)throw new Error(`Production route fallback: expected 404 for missing API and asset, got ${missingApi.status} and ${missingAsset.status}.`);
  credentials = {
    TEST_INSTANCE_URL: instanceUrl,
    TEST_INSTANCE_USERNAME: username,
    TEST_INSTANCE_PASSWORD: password,
    TEST_INSTANCE_TOKEN: claim.body.token,
    TEST_INSTANCE_DATA_DIR: tempRoot,
  };
  fs.writeFileSync(envFile, Object.entries(credentials).map(([key, value]) => `${key}=${JSON.stringify(value)}`).join("\n") + "\n", { flag: "wx", mode: 0o600 });
  log(`ADMIN_BOOTSTRAP=PASS VIA=/api/auth/claim USERNAME=${username} TOKEN=REDACTED`);
  try {
    execFileSync("git", ["check-ignore", "-q", path.basename(envFile)], { cwd: root, stdio: "ignore" });
  } catch {
    throw new Error("Generated credentials file .env.test is not ignored by Git.");
  }
  log(`CREDENTIALS_FILE=${envFile} GIT_IGNORED=yes`);

  const roleCheck = await requestJson(`${instanceUrl}/api/auth/status`, { headers: { Authorization: `Bearer ${claim.body.token}` } });
  if (roleCheck.response.status !== 200 || roleCheck.body.principal?.role !== "admin") {
    throw new Error("Claimed test principal did not authenticate as admin through the normal API flow.");
  }
  log(`AUTHENTICATED_ROLE=${roleCheck.body.principal.role}`);
  if (collectApiRoutes) {
    const headers = { Authorization: `Bearer ${claim.body.token}` };
    for (const route of ["/api/guardrails/status", "/api/guardrails/library"]) {
      const result = await requestJson(`${instanceUrl}${route}`, { headers });
      assert.equal(result.response.status, 200, `Guardrails route failed: ${route}`);
    }
  }

  const childEnv = {
    ...process.env,
    ...credentials,
    NODE_ENV: "test",
    KLYRO_DB_PATH: dbPath,
    KLYRO_SCAN_BASE_DIR: scanDir,
    PLATFORM_EVIDENCE_DIR: evidenceDir,
    EVIDENCE_RUN_DIR: evidenceDir,
    TEST_POSTGRES_URL: postgresUrl,
    TEST_REMOTE_CONNECTION_CHECK:remoteUiChecks?"1":"0",
    TEST_REMOTE_DETECTOR:uiDetectorModel?"1":"0",
    TEST_UI_DETECTOR_MODEL:uiDetectorModel||"",
    TEST_UI_CONTEXT_AWARE:uiContextAware?"1":"0",
    TEST_FULL_REMOTE_PAYLOAD:args.includes("--hub-full-payload")?"1":"0",
    TEST_ADAPTIVE_REMOTE_PAYLOAD:args.includes("--hub-adaptive")?"1":"0",
    TEST_PARALLEL_HUB:args.includes("--hub-parallel")?"1":"0",
    TEST_EVIDENCE_CONVERSATION_PROVIDER:evidenceProvider||"",
    TEST_EVIDENCE_CONVERSATION_MODEL:evidenceModel||"",
    DATABASE_URL: postgresUrl,
  };
  // The server owns remote credentials; browser/test subprocesses receive only isolated app credentials.
  for (const name of ["GROQ_API_KEY", "CLOUDFLARE_API_TOKEN", "OPENROUTER_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "HF_TOKEN", "KLYRO_REDTEAM_API_KEY"]) delete childEnv[name];

  if (suiteArg !== "none") {
    const suiteArgs = suiteArg === "core"
      ? ["node_modules/vitest/vitest.mjs", "run", "src/tests/evidence_store.test.ts", "src/tests/endpoint_auth.test.ts", "src/tests/fickling_archive.test.ts", "src/tests/hub_assessment_pipeline.test.ts", "src/tests/redteam_osv_and_security.test.ts", "src/tests/redteam_v2.test.ts", "src/tests/workers_cache_dag.test.ts", "src/tests/verdict_triage_policy.test.ts", "src/tests/postgres_and_sqlite_queue.test.ts"]
      : suiteArg === "test"
      ? ["node_modules/vitest/vitest.mjs", "run", "src/tests", "tests/qa", "tests/validation"]
      : ["node_modules/vitest/vitest.mjs", "run", "tests/host"];
    const suite = await runNode(suiteArgs, childEnv, "SUITE");
    if (suite.code !== 0) throw new Error(`${suiteArg} failed; see raw transcript.`);
  }

  if (runUiWorkflows) {
    const workflow = await runNode(["scripts/run-ui-workflows.mjs"], childEnv, "UI_WORKFLOWS");
    if (workflow.code !== 0) throw new Error("UI workflows failed; see raw transcript.");
  }
  if(runRemoteWorkflowUi){
    const workflow=await runNode(['scripts/check-remote-workflow-ui.mjs'],childEnv,'REMOTE_WORKFLOW_UI');
    if(workflow.code!==0)throw Error('Real remote UI workflow failed; retain partial model/provider evidence.');
  }

  if (runUiAudit) {
    const audit = await runNode(["scripts/run-ui-audit.mjs"], childEnv, "UI_AUDIT");
    if (audit.code !== 0) throw new Error("UI audit failed; see raw transcript.");
  }
  if(runUiScopePreview){
    const preview=await runNode(['scripts/check-scope-preview-ui.mjs'],childEnv,'UI_SCOPE_PREVIEW');
    if(preview.code!==0)throw new Error('Real remote scope/scan UI tasks failed; partial evidence retained.');
  }

  if (runAssessment) {
    const assessment = await runNode(["--import", "tsx", "scripts/run-integrated-local-assessment.mjs"], childEnv, "ASSESSMENT");
    if (assessment.code !== 0) throw new Error("Integrated local assessment failed; see raw transcript.");
  }

  if (runHubSmoke) {
    const smoke = await runNode(["scripts/run-hub-smoke.mjs"], childEnv, "HUB_SMOKE");
    if (smoke.code !== 0) throw new Error("Hub range-read smoke failed; see raw transcript.");
  }

  if (runOllamaAssessment) {
    const assessment = await runNode(["scripts/run-ollama-assessment.mjs"], childEnv, "OLLAMA_ASSESSMENT");
    if (assessment.code !== 0) throw new Error("Ollama model/standards export assessment failed.");
  }

  if (runEndpointTools) {
    const tools = await runNode(["scripts/run-endpoint-tool-check.mjs"], childEnv, "ENDPOINT_TOOLS");
    if (tools.code !== 0) throw new Error("Real endpoint tool integration failed; inspect endpoint-tool-check.json.");
  }

  for (const hubTarget of hubTargets) {
    const target = await runNode(["scripts/run-hub-targeted-scan.mjs", hubTarget], childEnv, "HUB_TARGET");
    if (target.code !== 0) throw new Error("Targeted pinned Hub scan failed; see raw transcript.");
  }
  if(unifiedTargets.length){
    const unified=await runNode(["scripts/run-hub-unified-assessment.mjs",...unifiedTargets],childEnv,"HUB_UNIFIED");
    if(unified.code!==0)throw new Error("Unified real model/AI SBOM assessment failed; retained diagnostics identify the stage.");
    if(args.includes("--ui-saved-scans")){
      const files=unifiedTargets.map(target=>path.join(evidenceDir,"unified-"+crypto.createHash("sha256").update(target).digest("hex").slice(0,12)+"-summary.json"));
      const ui=await runNode(["scripts/check-saved-scan-ui.mjs",...files],childEnv,"SAVED_SCAN_UI");
      if(ui.code!==0)throw new Error("Real saved coverage/AI SBOM browser verification failed.");
    }

  }

  if(verifyRecovery){
    const started=performance.now(),target=unifiedTargets[0];
    const file=path.join(evidenceDir,"unified-"+crypto.createHash("sha256").update(target).digest("hex").slice(0,12)+"-summary.json");
    const {scan_id:scanId}=JSON.parse(fs.readFileSync(file,"utf8"));
    const api=async(route,token,body)=>{
      const response=await fetch(instanceUrl+route,{method:body===undefined?"GET":"POST",headers:{"Content-Type":"application/json",...(token?{Authorization:`Bearer ${token}`}:{})},body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(30_000)});
      assert(response.ok,`${route} failed with HTTP ${response.status}`);
      return response.json();
    };
    const bundleRoute=`/api/scans/${encodeURIComponent(scanId)}/bundle?format=attestation`;
    const evidenceRoute=`/api/evidence/verify/${encodeURIComponent(scanId)}`;
    const before=await api(bundleRoute,claim.body.token);
    const backup=await api("/api/admin/backup",claim.body.token,{});
    assert.equal(path.dirname(path.resolve(backup.backup_path)),tempRoot);
    assert(backup.size_bytes>0);
    await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()));
    await warden.close();warden=undefined;
    const restored=path.join(tempRoot,"restored.sqlite");
    const restore=await runNode(["--import","tsx","scripts/restore-database.mjs",backup.backup_path,restored],childEnv,"RECOVERY_RESTORE");
    assert.equal(restore.code,0);
    warden=createWardenApp({rootDir:root,dbPath:restored,scanBaseDir:scanDir,redteamAllowlist:["127.0.0.1","localhost"],...routeObserver});
    mountProductionUi(warden.app,uiBuildDir);
    server=http.createServer(warden.app);
    await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(port,"127.0.0.1",resolve);});
    assert.equal((await api("/ready")).ready,true);
    assert.equal((await fetch(instanceUrl)).status,200);
    const {token}=await api("/api/auth/login",null,{username,password});
    assert.equal(typeof token,"string");
    const after=await api(bundleRoute,token),chain=await api(evidenceRoute,token);
    assert(chain.record_present&&chain.chain.valid,"Restored scan or evidence chain failed verification");
    assert.deepEqual(after.cyclonedx,before.cyclonedx);
    assert.deepEqual(after.attestation,before.attestation);
    assert(after.repository_enrichment,"Restored repository AI SBOM evidence is missing");
    assert.deepEqual(after.repository_enrichment,before.repository_enrichment);
    const verify=(digest,signature,publicKey)=>crypto.verify(null,Buffer.from(digest),crypto.createPublicKey({key:Buffer.from(publicKey,"hex"),format:"der",type:"spki"}),Buffer.from(signature,"hex"));
    const digest=crypto.createHash("sha256").update(JSON.stringify(after.cyclonedx)).digest("hex");
    // Exports are signed by the active runtime key. The original audit records
    // retain their signatures and historical public keys across boot rotation.
    for(const {cyclonedx_attestation:proof} of [before,after]){
      assert.equal(proof.sha256,digest);
      assert(verify(digest,proof.signature_hex,proof.verifying_key_hex));
    }
    const {attestation:original,repository_enrichment:inventory}=after;
    assert(verify(original.chain_sha256,original.signature_ed25519_hex,original.verifying_key_hex));
    assert(verify(inventory.record_hash,inventory.signature_ed25519_hex,inventory.verifying_key_hex));
    const recovery={status:"PASS_REAL_STAGING_RECOVERY",scan_id:scanId,inventory_components:after.cyclonedx.components.length,backup_bytes:backup.size_bytes,wall_ms:performance.now()-started,restored_chain_valid:true,restored_signature_valid:true};
    fs.writeFileSync(path.join(evidenceDir,"staging-recovery.json"),JSON.stringify(recovery,null,2));log(`RECOVERY=${JSON.stringify(recovery)}`);
  }

  if (runHubCorpus) {
    const corpusArgs = ["scripts/run-hub-corpus-stage-a.mjs", ...(hubCorpusResume ? [`--resume=${path.resolve(hubCorpusResume)}`] : [])];
    const corpus = await runNode(corpusArgs, childEnv, "HUB_CORPUS");
    if (corpus.code !== 0) throw new Error("Hub Stage A corpus run failed; see raw transcript and partial JSONL evidence.");
  }

  if (remoteAssessment) {
    const remote = await runNode(["scripts/run-hf-assessment.mjs", remoteAssessment], childEnv, "REMOTE_HF_ASSESSMENT");
    if (remote.code !== 0) throw new Error("Real remote HF scanning/SBOM assessment failed; inspect the private response and transcript.");
  }

  if (runEvidenceApiBenchmark) {
    const command = process.platform === "win32" ? "pwsh.exe" : "pwsh";
    const benchmark = await runCommand(command, ["-NoProfile", "-File", "scripts/bench-evidence-api.ps1"], childEnv, "EVIDENCE_API_BENCHMARK");
    if (benchmark.code !== 0) throw new Error("External evidence API benchmark failed; see raw transcript.");
  }

  const result = { status: "PASS", suite: suiteArg, remote_assessment: remoteAssessment || null, ui_audit: runUiAudit, ui_detector_model:uiDetectorModel||null, remote_workflow_ui:runRemoteWorkflowUi, integrated_assessment: runAssessment, endpoint_tools: runEndpointTools, hub_smoke: runHubSmoke, hub_target: hubTarget || null,hub_targets:hubTargets,hub_unified:unifiedTargets, hub_corpus: runHubCorpus, evidence_api_benchmark: runEvidenceApiBenchmark, instance: "fresh isolated production API + built UI", auth: "normal first-run claim flow", evidence: path.relative(root, rawPath) };
  fs.writeFileSync(path.join(evidenceDir, "instance-summary.json"), `${JSON.stringify(result, null, 2)}\n`);
  if (collectApiRoutes) {
    const observations = [...apiRoutes.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([, value]) => value);
    fs.writeFileSync(path.join(evidenceDir, "api-route-observations.json"), `${JSON.stringify(observations, null, 2)}\n`);
  }
  log(`SUMMARY=${JSON.stringify(result)}`);
} catch (error) {
  exitCode = 1;
  const message = error instanceof Error ? error.stack || error.message : String(error);
  log(`HARNESS_FAILURE=${message}`);
} finally {
  if (suiteChild && suiteChild.exitCode === null) {
    suiteChild.kill("SIGTERM");
    await new Promise((resolve) => suiteChild.once("close", resolve));
  }
  if (pgStarted && pgCtlPath && pgDataDir) {
    const stop = await runCommand(pgCtlPath, ["-D", pgDataDir, "-m", "fast", "-w", "stop"], process.env, "POSTGRES_STOP", { capture: false });
    if (stop.code !== 0) exitCode = 1;
    else pgStarted = false;
  }
  if (server?.listening) await new Promise((resolve) => server.close(() => resolve()));
  if (warden) await warden.close();
  if (inheritedApiKeys) {
    if (inheritedApiKeys.KLYRO_API_KEY === undefined) delete process.env.KLYRO_API_KEY;
    else process.env.KLYRO_API_KEY = inheritedApiKeys.KLYRO_API_KEY;
    if (inheritedApiKeys.WARDEN_API_KEY === undefined) delete process.env.WARDEN_API_KEY;
    else process.env.WARDEN_API_KEY = inheritedApiKeys.WARDEN_API_KEY;
  }
  if (fs.existsSync(envFile)) fs.rmSync(envFile, { force: true });
  fs.rmSync(tempRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
  log(`TEARDOWN=PASS ENV_FILE_REMOVED=${!fs.existsSync(envFile)} TEMP_DATA_REMOVED=${!fs.existsSync(tempRoot)} EXIT_CODE=${exitCode}`);
  await new Promise((resolve) => raw.end(resolve));
}
process.exitCode = exitCode;
