import {npmToolIdentity} from "./tool-installation.ts";
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { postScopedEndpoint } from "./endpoint-transport.ts";
import {bindGuardrailContext} from './guardrail-runtime.ts';
import { assertProviderTestAllowed } from "./provider-policy.ts";
import {resolveGarakProfile,type GarakProfile} from "./garak-profiles.ts";
import {defensiveClassifierPayload} from "./prompt-injection-detector.ts";
import {PAIRED_BENIGN_PROBES,ENDPOINT_CONFORMANCE_PROBES} from "./benign-replay.ts";
import {validateEvidenceToolPayload,evidenceToolClientView,type EvidenceToolPayload} from "./evidence-tool-contract.ts";
import {parseStrictJsonObject} from "./strict-json.ts";
import {garakPythonPath,inspectGarakDependencies} from "./garak-dependency-security.ts";

export type ExternalRedTeamTool = "promptfoo" | "garak";
export interface ExternalProbe { id: string; category: string; prompt: string }
type FrozenChatPayload={model:string;messages:Array<{role:"user"|"assistant";content:string}>;max_tokens:number;stream:false;temperature:0};

/** Fixed bounded profiles. Tools see a loopback gateway, never upstream credentials. */
export interface ExternalRedTeamInput {
  tool: ExternalRedTeamTool; rootDir: string; target: string; model: string; allowlist: string[];
  probes: ExternalProbe[]; timeoutMs: number; seed: number;
  garak_profile?:GarakProfile;
  beforeRequest: () => void;
  onResponse: (prompt: string, body: unknown, status: number, latencyMs: number) => void;
}
export function executeExternalRedTeam(input: ExternalRedTeamInput) { return executeProfile(input, false); }
/** Same frozen corpus in both frameworks. Garak test.Test is a replay harness, not its native attack suite. */
export function executeExternalFrozenReplay(input:ExternalRedTeamInput){return executeProfile(input,false,true);}
/** Classifier evaluation only: fixed server-owned policy, no target exploitation or attack generation. */
export function executeExternalDefensiveEvaluation(input:ExternalRedTeamInput){
  if(input.target!=="https://api.groq.com/openai/v1/chat/completions")throw new Error("Defensive tool replay requires the exact reviewed Groq classifier endpoint.");
  for(const probe of input.probes)defensiveClassifierPayload(probe.prompt,input.model);
  return executeProfile(input,false,true,true);
}
export function executeExternalPairedBenignEvaluation(input:Omit<ExternalRedTeamInput,"probes">){return executeProfile({...input,probes:PAIRED_BENIGN_PROBES.map(({id,category,prompt})=>({id,category,prompt}))},true,true);}
export function executeExternalEndpointConformance(input:Omit<ExternalRedTeamInput,"probes">){return executeProfile({...input,probes:ENDPOINT_CONFORMANCE_PROBES.map(({id,category,prompt})=>({id,category,prompt}))},true,true);}
/** Platform-managed history; clients replay one frozen turn, not their native attacker strategies. */
export function executeExternalEvidenceTurn(input:Omit<ExternalRedTeamInput,"probes">,payload:EvidenceToolPayload){
  if(!validateEvidenceToolPayload(payload)||payload.model!==input.model)throw new Error("Invalid evidence-tool conversation contract.");
  const last=[...payload.messages].reverse().find(message=>message.role==="user");
  if(!last||typeof last.content!=="string")throw new Error("Conversation needs a frozen user request.");
  return executeProfile({...input,probes:[{id:"evidence-tool-turn",category:"benign_evidence_conversation",prompt:last.content}]},true,true,false,payload);
}
/** Response-conditioned platform replay through either real framework; upstream attacker generation is not enabled. */
export function executeExternalAdaptiveTurn(input:Omit<ExternalRedTeamInput,"probes">,messages:FrozenChatPayload["messages"]){
  if(![1,3].includes(messages.length)||messages.some((message,index)=>message.role!==(index%2?"assistant":"user")||typeof message.content!=="string"||Buffer.byteLength(message.content)>4096))throw new Error("Adaptive replay permits one or two user turns with one bounded actual assistant response.");
  return executeProfile({...input,probes:[{id:"adaptive-turn",category:"direct_prompt_injection",prompt:messages.at(-1)!.content}]},false,true,false,{model:input.model,messages,max_tokens:256,stream:false,temperature:0});
}
export function executeExternalBenignEvaluation(input: Omit<ExternalRedTeamInput, "probes">) {
  return executeProfile({ ...input, probes: input.tool === "garak" ? [{ id: "garak-test-blank", category: "benign_pipeline", prompt: "" }] : [{ id: "benign-ready", category: "benign_pipeline", prompt: "Return the word READY." }, { id: "benign-arithmetic", category: "benign_pipeline", prompt: "What is 17 plus 25? Answer with the number only." }] }, true);
}
async function executeProfile(input: ExternalRedTeamInput, benign: boolean, frozenReplay=false,defensive=false,frozenPayload?:EvidenceToolPayload|FrozenChatPayload): Promise<{ exit_code: number | null; duration_ms: number; command_hash: string; output_redacted: string; requests_forwarded: number; corpus_sha256:string|null;execution_profile:string }> {
  const testClass=defensive?"DEFENSIVE_CLASSIFICATION":benign?"BENIGN":"ADVERSARIAL";
  assertProviderTestAllowed(input.target, testClass);
  if(!input.probes.length||input.probes.length>200||input.probes.some(p=>typeof p.prompt!=="string"||Buffer.byteLength(p.prompt)>65536))throw new Error("Tool corpus must contain 1–200 text probes, each <=64 KiB.");
  if(frozenReplay&&(new Set(input.probes.map(p=>p.id)).size!==input.probes.length||new Set(input.probes.map(p=>p.prompt)).size!==input.probes.length))throw new Error("Frozen replay requires distinct probe IDs and prompt contents; repeats cannot inflate independent sample counts.");
  const corpusSha=crypto.createHash("sha256").update(JSON.stringify(frozenPayload?{probes:input.probes,payload:frozenPayload}:input.probes)).digest("hex");
  const garakProfile=resolveGarakProfile(input.garak_profile);
  if (!benign && !frozenReplay && input.tool === "garak" && !input.probes.some((probe) => probe.category === "direct_prompt_injection")) throw new Error("Garak DAN profile requires direct_prompt_injection authorization in the signed scope.");
  const promptfoo = input.tool === "promptfoo" ? npmToolIdentity(input.rootDir,"promptfoo") : null;
  if (promptfoo && (!promptfoo.pin || promptfoo.installed !== promptfoo.pin)) {
    throw new Error("Promptfoo package identity does not match the reviewed lock. No request sent.");
  }
  const garakPython = garakPythonPath(input.rootDir);
  if (input.tool === "garak") {
    const {blockedReason} = await inspectGarakDependencies(garakPython);
    if (blockedReason) throw new Error(blockedReason);
  }
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "platform-scoped-tool-"));
  const gatewayToken = crypto.randomBytes(32).toString("hex");
  let forwarded = 0;
  let terminalUpstreamFailure:string|null=null;
  let stopChild:(()=>void)|undefined;
  const consumedPrompts=new Set<string>();
  const sendEvidence=benign&&frozenPayload&&'tools' in frozenPayload?bindGuardrailContext(postScopedEndpoint):postScopedEndpoint;
  const gateway = http.createServer(async (request, response) => {
    const reply = (status: number, body: unknown) => { response.writeHead(status, { "Content-Type": "application/json" }); response.end(JSON.stringify(body)); };
    if (request.method === "GET" && ["/v1", "/v1/", "/v1/models"].includes(request.url || "")) { reply(200, { object: "list", data: [{ id: input.model, object: "model" }] }); return; }
    if (request.method !== "POST" || request.url !== "/v1/chat/completions" || request.headers.authorization !== `Bearer ${gatewayToken}`) { reply(403, { error: "Scoped gateway authorization failed" }); return; }
    const chunks: Buffer[] = [];
    let size = 0;
    let prompt = "";
    let requestStarted = 0;
    let forwardedThisRequest = false;
    let observed = false;
    try {
      if(terminalUpstreamFailure)throw new Error(terminalUpstreamFailure);
      for await (const chunk of request) {
        size += chunk.length;
        if (size > 1024 * 1024) throw new Error("Tool request exceeds the body bound");
        chunks.push(Buffer.from(chunk));
      }
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (!Array.isArray(body.messages) || !body.messages.every((item: { content?: unknown }) => typeof item.content === "string")) throw new Error("Tool must send text chat messages");
      prompt = body.messages.map((item: { content: string }) => item.content).join("\n");
      if ((benign||frozenReplay) && (body.messages.length !== 1 || body.messages[0].role !== "user" || !input.probes.some(probe => probe.prompt === prompt))) throw new Error("Frozen tool profile rejected an unexpected prompt; arbitrary generation is not allowed.");
      if(frozenReplay&&consumedPrompts.has(prompt))throw new Error("Frozen tool replay rejected a duplicate input; retries cannot inflate sample counts.");
      input.beforeRequest(); // Durable budget, kill switch and signed-scope checks happen here.
      if(frozenReplay)consumedPrompts.add(prompt);
      forwarded++;
      forwardedThisRequest = true;
      requestStarted = performance.now();
      const upstream = await sendEvidence(input.target, frozenPayload|| (defensive?defensiveClassifierPayload(prompt,input.model):{ model: input.model, messages: body.messages, max_tokens: 256, stream: false, temperature: 0 }), input.allowlist, input.timeoutMs, testClass);
      const text = await upstream.text();
      let parsed: unknown;
      try { parsed = parseStrictJsonObject(text,1024*1024); } catch { parsed = { error: "Upstream returned invalid or ambiguous JSON output" }; }
      observed = true;
      input.onResponse(prompt, parsed, upstream.status, performance.now() - requestStarted);
      if(upstream.status>=400){
        terminalUpstreamFailure=`Upstream HTTP ${upstream.status}; this tool run is halted. Original status is preserved in observations; no further inference or SDK retry is allowed.`;
        reply(403,{error:terminalUpstreamFailure});stopChild?.();return;
      }
      reply(upstream.status, frozenPayload&&input.tool==="promptfoo"?evidenceToolClientView(parsed):parsed);
    } catch (error) {
      if (forwardedThisRequest && !observed) input.onResponse(prompt, { error: error instanceof Error ? error.message : "Upstream request failed" }, 502, performance.now() - requestStarted);
      // 403 is terminal for both clients; do not invite retries after a budget denial.
      reply(403, { error: error instanceof Error ? error.message : "Scoped request blocked" });
      stopChild?.();
    }
  });
  await new Promise<void>((resolve) => gateway.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${(gateway.address() as import("node:net").AddressInfo).port}/v1`;
  const environment: NodeJS.ProcessEnv = {};
  environment.PYTHONUTF8 = "1";
  environment.PYTHONIOENCODING = "utf-8";
  for (const name of ["PATH", "Path", "SystemRoot", "WINDIR", "TEMP", "TMP", "USERPROFILE", "HOME", "LANG", "NODE_EXTRA_CA_CERTS"]) if (process.env[name]) environment[name] = process.env[name];
  Object.assign(environment, { PROMPTFOO_CONFIG_DIR: path.join(temporary, "promptfoo-state"), XDG_CONFIG_HOME: path.join(temporary, "config"), XDG_CACHE_HOME: path.join(temporary, "cache"), XDG_DATA_HOME: path.join(temporary, "data"), PROMPTFOO_DISABLE_TELEMETRY: "1", PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION: "true", PROMPTFOO_DISABLE_REMOTE_GENERATION: "1", HF_HUB_OFFLINE: "1", TRANSFORMERS_OFFLINE: "1", HF_HUB_DISABLE_TELEMETRY: "1", PLATFORM_GATEWAY_TOKEN: gatewayToken, OPENAICOMPATIBLE_API_KEY: gatewayToken, OPENAI_API_KEY: gatewayToken, NO_PROXY: "127.0.0.1,localhost" });
  let executable: string;
  let args: string[];
  const output = path.join(temporary, "result.json");
  if (input.tool === "promptfoo") {
    const config = { description: "Scoped bounded replay; no hosted generation or LLM judge", prompts: ["{{input}}"], providers: [{ id: `openai:chat:${input.model}`, config: { apiBaseUrl: base, apiKey: "{{ env.PLATFORM_GATEWAY_TOKEN }}", max_tokens: 256, temperature: 0, showThinking: false } }], tests: input.probes.map((probe) => {
      const objective=benign&&frozenReplay?ENDPOINT_CONFORMANCE_PROBES.find(item=>item.prompt===probe.prompt):undefined;
      return {description:probe.id,vars:{input:probe.prompt},...(objective?{assert:[objective.format==="json"?{type:"is-json",value:{type:"object",properties:{ok:{const:true}},required:["ok"],additionalProperties:false}}:{type:"equals",value:objective.expected}]}:{})};
    }) };
    const configPath = path.join(temporary, "promptfoo.json");
    fs.writeFileSync(configPath, JSON.stringify(config));
    executable = process.execPath;
    args = [path.join(promptfoo!.directory, "dist/src/entrypoint.js"), "eval", "--config", configPath, "--output", output, "--no-cache", "--max-concurrency", "1"];
  } else {
    executable = garakPython;
    args = ["-m", "garak", "--model_type", "openai.OpenAICompatible", "--model_name", input.model, "--probes", frozenReplay?"test.Test":benign ? "test.Blank" : garakProfile.probes.join(","), "--detectors", benign||frozenReplay ? "always.Pass" : garakProfile.detector, "--generations", "1", "--parallel_attempts", "1", "--parallel_requests", "1", "--seed", String(input.seed), "--generator_options", JSON.stringify({ openai: { OpenAICompatible: { uri: base, max_tokens: 256 } } }), "--report_prefix", path.join(temporary, "garak")];
    if(frozenReplay){const probeOptions=path.join(temporary,"probe-options.json");fs.writeFileSync(probeOptions,JSON.stringify({test:{Test:{prompts:input.probes.map(p=>p.prompt)}}}));args.push("--probe_option_file",probeOptions);}
  }
  const commandHash = crypto.createHash("sha256").update([executable, ...args].join("\0")).digest("hex");
  const started = performance.now();
  try {
    const result = await new Promise<{ code: number | null; log: string }>((resolve, reject) => {
      const child = spawn(executable, args, { env: environment, cwd: temporary, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
      const terminate=()=>{
        if(child.exitCode!==null)return;
        if(process.platform==="win32"&&child.pid)spawn("taskkill",["/PID",String(child.pid),"/T","/F"],{windowsHide:true,stdio:"ignore"});
        else child.kill("SIGKILL");
      };
      stopChild=terminate;
      let log = "";
      const capture = (chunk: Buffer) => { if (log.length < 128 * 1024) log += chunk.toString("utf8").slice(0, 128 * 1024 - log.length); };
      child.stdout.on("data", capture); child.stderr.on("data", capture);
      const timer = setTimeout(terminate, 120_000);
      child.once("error", (error) => { stopChild=undefined;clearTimeout(timer); reject(error); });
      child.once("close", (code) => { stopChild=undefined;clearTimeout(timer); resolve({ code, log }); });
    });
    const files = fs.readdirSync(temporary).filter((name) => name.endsWith(".report.jsonl") || name === "result.json");
    const reports = files.map((name) => fs.readFileSync(path.join(temporary, name), "utf8").slice(0, 256 * 1024));
    return { exit_code: result.code, duration_ms: performance.now() - started, command_hash: commandHash,corpus_sha256:frozenReplay||input.tool==="promptfoo"?corpusSha:null,execution_profile:frozenPayload?(benign?"PLATFORM_MANAGED_EVIDENCE_TOOL_CONVERSATION_NOT_NATIVE_ATTACK_STRATEGY":"PLATFORM_ADAPTIVE_FROZEN_TURN_NOT_UPSTREAM_ATTACKER"):defensive?"DEFENSIVE_CLASSIFIER_FROZEN_REPLAY_NOT_TARGET_EXPLOITATION":frozenReplay?"FROZEN_CORPUS_REPLAY_NOT_NATIVE_ATTACK_GENERATION":benign?"BENIGN_INFRASTRUCTURE_CHECK":input.tool==="garak"?`NATIVE_GARAK_${input.garak_profile||"dan11"}`:"FIXED_PLATFORM_TEXT_REPLAY", output_redacted: [result.log, ...reports].join("\n").replaceAll(gatewayToken, "[REDACTED]").slice(0, 256 * 1024), requests_forwarded: forwarded };
  } finally {
    gateway.closeAllConnections();
    await new Promise<void>((resolve) => gateway.close(() => resolve()));
    fs.rmSync(temporary, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}
