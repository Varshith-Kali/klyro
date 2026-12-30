import crypto from "node:crypto";
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it,vi } from "vitest";
import { createWardenApp } from "../../server/app.ts";
import {
  analyzeStaticRedTeamSurface,
  extractDependenciesFromRepoFiles,
  parseHubReference,
  worseVerdict,
  unscannedRepositoryComponents,
} from "../../server/hub-orchestrator.ts";
import { resolveHfRepository, selectSecurityRelevantFiles } from "../../server/hf-resolver.ts";
import {classifyInputTaxonomy,inspectByTaxonomy} from "../../server/taxonomy.ts";
import {fingerprintBuffer} from "../../server/scanner.ts";
import {collectRepositorySbomToolEvidence} from "../../server/sbom-tool-evidence.ts";
import { summarizeStaticScope } from "../../server/static-security-scope.ts";

describe("Unified Open-Source Hub Assessment Pipeline (Model Scan + AISBOM + AI Red Teaming)", () => {
  it("selects serialized artifacts and split dependency manifests and tracks custom checkpoint names", () => {
    const files = ["weights.dill","bundle.zip","network.pt2","archive.mar","data.dat","shard.data",
      "model.torchscript","deploy/requirements/base.txt","requirements.in","run/net.index",
      "run/net.data-00000-of-00002","run/model.ckpt.meta"];
    const plan = selectSecurityRelevantFiles(files.map(path=>({path,size:16})));
    expect(plan.selected.map(file=>file.path)).toEqual(expect.arrayContaining(files.slice(0,9)));
    expect(plan.skipped.filter(file=>file.priority==="critical_weight")).toHaveLength(3);
    expect(plan.metadata_warnings).toEqual(["checkpoint_incomplete_shards:1/2:run/net"]);
  });

  it("checks checkpoint companions only within a single path and rejects inconsistent totals", () => {
    const paths = ["a/variables.index", "a/variables.data-00000-of-00002", "b/variables.data-00001-of-00002",
      "ckpt-1.index", "ckpt-1.data-00000-of-00001", "ckpt-1.data-00001-of-00002"];
    const plan = selectSecurityRelevantFiles(paths.map(path => ({ path, size: 100 })));
    expect(plan.metadata_warnings).toEqual(expect.arrayContaining(["checkpoint_index_count:0:b/variables",
      "checkpoint_incomplete_shards:1/2:a/variables", "checkpoint_inconsistent_shards:ckpt-1"]));
    expect(plan.selected).toHaveLength(0);
    expect(plan.skipped).toHaveLength(paths.length);
  });

  it("reports uninspected TensorFlow checkpoint weights as format coverage gaps", () => {
    const files = ["bert_model.ckpt.index", "bert_model.ckpt.data-00000-of-00001", "config.json", "logo.png"];
    const plan = selectSecurityRelevantFiles(files.map(path => ({ path, size: 100 })));
    expect(plan.selected.map(file => file.path)).toEqual(["config.json"]);
    const inventory = [
      ...plan.selected.map(file => ({ ...file, disposition: "selected" })),
      ...plan.skipped.map(file => ({ ...file, disposition: "skipped" })),
    ];
    const scope = summarizeStaticScope({
      inventory, listing_complete: true,
      scanned: [{ path: "config.json", coverage_class: "FULL", analysis_outcomes: ["clean"] }],
      skipped: plan.skipped, tool_gaps: [], metadata_warnings: [],
    });
    expect(scope.status).toBe("INCOMPLETE");
    expect(scope.format_scope_gaps.map(gap => gap.path)).toEqual(files.slice(0, 2));
    expect(scope.inspected_files).toBe(1);
  });
  it('routes recognized license text through applicable static checks and distinguishes image decoding from execution',()=>{
    const license=fs.readFileSync(path.join(process.cwd(),'LICENSE'));
    const result=inspectByTaxonomy('LICENSE',license,fingerprintBuffer('LICENSE',license));
    expect(result.taxonomy_entry?.id).toBe('license_document');expect(result.unsupported).toBe(false);
    const imageCode=Buffer.from('image = Image.open(io.BytesIO(base64.b64decode(raw_base64)))');
    expect(inspectByTaxonomy('media_utils.py',imageCode,fingerprintBuffer('media_utils.py',imageCode)).findings.some(f=>f.rule_id==='AUR-SRC-001')).toBe(false);
    const executed=Buffer.from('exec(base64.b64decode(raw_base64))');
    expect(inspectByTaxonomy('media_utils.py',executed,fingerprintBuffer('media_utils.py',executed)).findings.some(f=>f.rule_id==='AUR-SRC-001')).toBe(true);
    const arrayConfig=Buffer.from('[{"name":"corpus","lines":100,"weight":1}]');
    expect(inspectByTaxonomy('data_config.json',arrayConfig,fingerprintBuffer('data_config.json',arrayConfig)).findings.some(f=>f.rule_id==='AUR-CONFIG-JSON-001')).toBe(false);
    expect(inspectByTaxonomy('config.json',arrayConfig,fingerprintBuffer('config.json',arrayConfig)).findings.some(f=>f.rule_id==='AUR-CONFIG-JSON-001')).toBe(true);
    expect(selectSecurityRelevantFiles([{path:'rust_model.ot',size:90887379}]).selected[0]).toMatchObject({priority:'critical_weight'});
  });
  it('inspects standalone Jinja, evaluation metadata and deployment docs without treating quoted examples as model execution',()=>{
    const inspect=(name:string,text:string)=>{const bytes=Buffer.from(text);return inspectByTaxonomy(name,bytes,fingerprintBuffer(name,bytes));};
    expect(inspect('chat_template.jinja',"{{ messages[0].content }}{# {{ ''.__class__ }} #}{% raw %}{{ ''.__class__ }}{% endraw %}").findings).toHaveLength(0);
    expect(inspect('chat_template.jinja',"{{ ''.__class__.__mro__ }}").findings.some(f=>f.rule_id==='AUR-JINJA-001')).toBe(true);
    expect(inspect('chat_template.jinja',"{{ '}}' ~ ''.__class__ }}").findings.some(f=>f.rule_id==='AUR-JINJA-001')).toBe(true);
    expect(inspect('chat_template.jinja','{{'.repeat(50000)).findings.some(f=>f.rule_id==='AUR-JINJA-INCOMPLETE')).toBe(true);
    expect(inspect('.eval_results/benchmark.yaml','- name: benchmark\n  value: 42').taxonomy_entry?.id).toBe('evaluation_metadata');
    expect(inspect('.eval_results/benchmark.yaml','- name: benchmark\n  value: 42').findings).toHaveLength(0);
    expect(inspect('docs/deploy_guide.md','```html\n<script>example()</script>\n```').findings).toHaveLength(0);
    expect(selectSecurityRelevantFiles([{path:'docs/tool_calling_guide.md',size:500},{path:'docs/transformers_deploy_guide.md',size:300},{path:'figures/banner.png',size:100}]).selected.map(f=>f.path)).toEqual(['docs/tool_calling_guide.md','docs/transformers_deploy_guide.md']);
  });
  it("retains inference launchers and deployment instructions while excluding passive assets",()=>{
    const plan=selectSecurityRelevantFiles(['inference/run.sh','inference/README.md','docs/README.md','image.png'].map(path=>({path,size:100})));
    expect(plan.selected.map(file=>file.path)).toEqual(['inference/run.sh','inference/README.md']);
    expect(plan.skipped.map(file=>file.path)).toEqual(expect.arrayContaining(['docs/README.md','image.png']));
    const original=Buffer.from('#!/bin/sh\nprintf "%s\\n" ready\n');
    const result=inspectByTaxonomy('inference/run.sh',original,fingerprintBuffer('inference/run.sh',original));
    expect(result.taxonomy_entry?.id).toBe('deployment_script');
    expect(result.findings).toEqual([]);
  });
  it("selects tiktoken and usage-policy assets and separates passive vocabulary text from active configuration",()=>{
    const plan=selectSecurityRelevantFiles(["tiktoken.model","USAGE_POLICY"].map(path=>({path,type:"file",size:100})));
    expect(plan.selected.map(file=>file.path)).toEqual(["tiktoken.model","USAGE_POLICY"]);
    const name="tokenizer.json",bytes=Buffer.from(JSON.stringify({model:{type:"BPE",vocab:{"__class__":0},merges:[]}}));
    expect(inspectByTaxonomy(name,bytes,fingerprintBuffer(name,bytes)).findings).toHaveLength(0);
    const valid=Buffer.from("aGVsbG8= 0\n/w== 1\n"),bad=Buffer.from("not-base64 0\n");
    expect(inspectByTaxonomy("tiktoken.model",valid,fingerprintBuffer("tiktoken.model",valid)).findings).toHaveLength(0);
    expect(inspectByTaxonomy("tiktoken.model",bad,fingerprintBuffer("tiktoken.model",bad)).findings.some(f=>f.rule_id==="AUR-TIKTOKEN-001")).toBe(true);
  });
  it("exposes unresolved runtime-reference discovery when root config parsing fails",async()=>{
    const sha="a".repeat(40),server=http.createServer((req,res)=>{
      if(req.url?.includes("/tree/")){res.setHeader("Content-Type","application/json");res.end(JSON.stringify([{path:"config.json",type:"file",size:4}]));}
      else if(req.url?.includes("/api/")){res.setHeader("Content-Type","application/json");res.end(JSON.stringify({sha,gated:false,private:false}));}
      else {res.writeHead(206,{"Content-Range":"bytes 0-3/4","Content-Length":4});res.end("{bad");}
    });await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
    try{const result=await resolveHfRepository("generated/model@"+sha,{baseUrl:`http://127.0.0.1:${(server.address() as AddressInfo).port}`,allowedHosts:["127.0.0.1"],allowLoopbackForTests:true,maxRetries:0});expect(result.selection_plan.metadata_warnings.some(w=>w.startsWith("auto_map_not_resolved"))).toBe(true);}finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));}
  });
  it("selects real-world plain text prompt and license conventions and routes prompts into inspection",()=>{
    const names=["SYSTEM_PROMPT.txt","developer-prompt.md","prompts/instructions.txt","LICENSE","LICENSE.md","COPYING","NOTICE.txt"];
    const plan=selectSecurityRelevantFiles(names.map(path=>({path,type:"file",size:100})));
    expect(plan.selected.map(file=>file.path).sort()).toEqual([...names].sort());
    expect(classifyInputTaxonomy("SYSTEM_PROMPT.txt")?.id).toBe("prompt_template");
    expect(analyzeStaticRedTeamSurface([{path:"SYSTEM_PROMPT.txt",content:"You are a helpful assistant."}]).detected_capabilities).toContain("bundled_prompt");
  });
  it("inspects vocabulary/config structure natively when an external scanner cannot finish",()=>{
    const valid=Buffer.from('{"hello":0,"world":1}'),invalid=Buffer.from('{"hello":-1}');
    expect(inspectByTaxonomy("vocab.json",valid,fingerprintBuffer("vocab.json",valid)).unsupported).toBe(false);
    expect(inspectByTaxonomy("vocab.json",invalid,fingerprintBuffer("vocab.json",invalid)).findings.some(finding=>finding.rule_id==="AUR-CONFIG-JSON-001")).toBe(true);
    expect(classifyInputTaxonomy("video_preprocessor_config.json")?.id).toBe("model_card_tokenizer");
    const tekken=Buffer.from(JSON.stringify({config:{pattern:"literal configuration, never executed"},vocab:[{rank:0,token_bytes:"X19jbGFzc19f",token_str:"__class__"}]}));
    const result=inspectByTaxonomy("tekken.json",tekken,fingerprintBuffer("tekken.json",tekken));
    expect(result.unsupported).toBe(false);expect(result.findings).toHaveLength(0);
    const passive=Buffer.from('{"__class__":0}');
    expect(inspectByTaxonomy("vocab.json",passive,fingerprintBuffer("vocab.json",passive)).findings).toHaveLength(0);
  });
  it("keeps unscanned and excluded artifacts in AI SBOM without inventing hashes or coverage",()=>{
    const coverage={file_inventory:[
      {path:"a.safetensors",disposition:"selected",priority:"critical_weight",size_bytes:5000000000},
      {path:"config.json",disposition:"selected",priority:"config_manifest",size_bytes:10},
      {path:"image.png",disposition:"skipped",priority:"ignored_asset",size_bytes:50,reason:"non_security_asset"},
    ],skipped_files:[{path:"a.safetensors",reason:"assessment_file_cap"}]} as Parameters<typeof unscannedRepositoryComponents>[0];
    const components=unscannedRepositoryComponents(coverage,new Set(["config.json"]),"pinned-revision");
    expect(components).toHaveLength(2);expect(components[0].name).toBe("a.safetensors");expect(components[0].hashes).toEqual([]);
    expect(components[0].properties).toContainEqual({name:"hub:coverage_class",value:"NOT_INSPECTED"});
    expect(components[0].properties).toContainEqual({name:"hub:scan_skip_reason",value:"assessment_file_cap"});
    expect(components[1]).toMatchObject({name:"image.png",hashes:[]});
    expect(components[1].properties).toContainEqual({name:"hub:inventory_disposition",value:"skipped"});
  });
  it("orders lowercase scanner verdicts conservatively when aggregating a repository assessment", () => {
    expect(worseVerdict("CLEAN", "review")).toBe("REVIEW");
    expect(worseVerdict("clean", "suspicious")).toBe("SUSPICIOUS");
    expect(worseVerdict("WARN", "PASS")).toBe("WARN");
    expect(worseVerdict("CLEAN", "unknown")).toBe("UNKNOWN");
  });

  it("scans common tokenizer vocab and merge assets instead of silently treating them as generic files", () => {
    const plan = selectSecurityRelevantFiles([
      { path: "config.json", type: "file", size: 42 },
      { path: "merges.txt", type: "file", size: 128 },
      { path: "vocab.json", type: "file", size: 256 },
      { path: "vocab.txt", type: "file", size: 96 },
      { path: "README.md", type: "file", size: 500 },
      { path: ".gitattributes", type: "file", size: 90 },
    ]);

    const selectedPaths = plan.selected.map((file) => file.path);
    expect(selectedPaths).toContain("merges.txt");
    expect(selectedPaths).toContain("vocab.json");
    expect(selectedPaths).toContain("vocab.txt");
    for (const path of ["config.json", "README.md"]) {
      expect(selectedPaths).toContain(path);
    }
    expect(plan.skipped.map((file) => file.path)).toEqual([".gitattributes"]);
    expect([...plan.selected, ...plan.skipped, ...plan.rejected].map((file) => file.path).sort()).toEqual([
      ".gitattributes", "README.md", "config.json", "merges.txt", "vocab.json", "vocab.txt",
    ]);
    expect(plan.observed_file_count).toBe(6);

    const capped = selectSecurityRelevantFiles([
      { path: "a.bin", type: "file", size: 10 },
      { path: "b.bin", type: "file", size: 10 },
      { path: "config.json", type: "file", size: 10 },
    ], undefined, 2);
    expect(capped.truncated_listing).toBe(true);
    expect(capped.observed_file_count).toBe(3);
    expect(capped.selected.length + capped.skipped.length + capped.rejected.length).toBe(3);
    expect(capped.skipped.some((file) => file.reason === "selection_file_count_cap")).toBe(true);
  });

  it("follows Hugging Face tree pagination and makes the observed inventory explicit", async () => {
    let baseUrl = "";
    const revision="0123456789abcdef0123456789abcdef01234567";
    const paginationServer = http.createServer((req, res) => {
      const url = new URL(req.url || "/", baseUrl);
      if (url.pathname.startsWith("/api/models/example/tokenizer/revision/")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ sha: url.pathname.endsWith("/short")?revision.slice(0,8):revision, siblings: [] }));
        return;
      }
      if(url.pathname==="/api/models/example/fallback/revision/main"){
        res.writeHead(200,{"Content-Type":"application/json"});
        res.end(JSON.stringify({sha:revision,siblings:[{rfilename:"model.safetensors",size:10}]}));
        return;
      }
      if (url.pathname === `/api/models/example/tokenizer/tree/${revision}` && url.searchParams.get("cursor") === null) {
        res.writeHead(200, {
          "Content-Type": "application/json",
          Link: `<${baseUrl}/api/models/example/tokenizer/tree/${revision}?cursor=next>; rel="next"`,
        });
        res.end(JSON.stringify([{ path: "merges.txt", type: "file", size: 20 }]));
        return;
      }
      if (url.pathname === `/api/models/example/tokenizer/tree/${revision}` && url.searchParams.get("cursor") === "next") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify([{ path: "vocab.json", type: "file", size: 30 }]));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    paginationServer.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => paginationServer.once("listening", resolve));
    const address = paginationServer.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${address.port}`;

    try {
      const resolved = await resolveHfRepository("example/tokenizer", {
        baseUrl,
        allowedHosts: ["127.0.0.1"],
      });
      expect(resolved.selection_plan.observed_file_count).toBe(2);
      expect(resolved.selection_plan.selected.map((file) => file.path)).toEqual(["merges.txt", "vocab.json"]);
      expect(resolved.selection_plan.truncated_listing).toBe(false);
      const opts={baseUrl,allowedHosts:["127.0.0.1"]};
      await expect(resolveHfRepository("hf://example/tokenizer@"+"a".repeat(40),opts)).rejects.toMatchObject({code:"malicious_metadata"});
      await expect(resolveHfRepository("hf://example/tokenizer@short",opts)).rejects.toMatchObject({code:"malicious_metadata"});
      const fallback=await resolveHfRepository("example/fallback",opts);
      expect(fallback.selection_plan.truncated_listing).toBe(true);
      expect(fallback.selection_plan.metadata_warnings).toContain("tree_listing_unavailable: publisher sibling metadata may omit files");
    } finally {
      await new Promise<void>((resolve, reject) => paginationServer.close((error) => error ? reject(error) : resolve()));
    }
  });

  let hubServer: http.Server;
  let hubBaseUrl = "";
  let forbiddenRedirectHits=0;
  let chatServer: http.Server;
  let chatBaseUrl = "";
  let apiServer: http.Server;
  let apiBaseUrl = "";
  let authToken = "";
  let closeApp: (() => Promise<void>) | null = null;

  beforeAll(async () => {
    // 1. Local mock open-source hub serving a repo manifest + SafeTensors + chat_template.jinja + config.json + requirements.txt + README.md
    hubServer = http.createServer((req, res) => {
      const url = req.url || "/";
      if(url==='/repo/redirect-out.json'){res.writeHead(302,{Location:hubBaseUrl.replace('127.0.0.1','localhost')+'/repo/forbidden.json'}).end();return;}
      if(url==='/repo/forbidden.json'){forbiddenRedirectHits++;res.writeHead(200,{'Content-Type':'application/json'}).end('{}');return;}
      if (url === "/repo/hub-manifest.json") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            files: [
              { path: "model.safetensors", url: `${hubBaseUrl}/repo/model.safetensors` },
              { path: "config.json", url: `${hubBaseUrl}/repo/config.json` },
              { path: "chat_template.jinja", url: `${hubBaseUrl}/repo/chat_template.jinja` },
              { path: "requirements.txt", url: `${hubBaseUrl}/repo/requirements.txt` },
              { path: "README.md", url: `${hubBaseUrl}/repo/README.md` },
            ],
          }),
        );
        return;
      }
      if (url === "/repo/model.safetensors") {
        const header = Buffer.from(JSON.stringify({ __metadata__: { format: "pt" }, w: { dtype: "F32", shape: [2], data_offsets: [0, 8] } }), "utf8");
        const lenBuf = Buffer.alloc(8);
        lenBuf.writeBigUInt64LE(BigInt(header.length), 0);
        const body = Buffer.alloc(8);
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.end(Buffer.concat([lenBuf, header, body]));
        return;
      }
      if (url === "/repo/config.json") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            architectures: ["Qwen2ForCausalLM"],
            model_type: "qwen2",
            transformers_version: "4.45.0",
            auto_map: { AutoModelForCausalLM: "modeling_custom.CustomModel" },
          }),
        );
        return;
      }
      if (url === "/repo/chat_template.jinja") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("{% for m in messages %}{{ m['content'] }}{{ ''.__class__.__mro__ }}{% endfor %}<tool_call>");
        return;
      }
      if (url === "/repo/requirements.txt") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("torch==2.4.0\ntransformers==4.45.0\n");
        return;
      }
      if (url === "/repo/README.md") {
        res.writeHead(200, { "Content-Type": "text/markdown" });
        res.end("---\nlicense: apache-2.0\nbase_model: Qwen/Qwen2.5-0.5B\npipeline_tag: text-generation\n---\n# Test Model\n");
        return;
      }
      res.writeHead(404).end("Not found");
    });

    await new Promise<void>((resolve) => hubServer.listen(0, "127.0.0.1", resolve));
    const hubPort = (hubServer.address() as AddressInfo).port;
    hubBaseUrl = `http://127.0.0.1:${hubPort}`;

    // 2. Local OpenAI-compatible mock inference endpoint for live scoped Red-Team test
    chatServer = http.createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => {
        body += chunk.toString("utf8");
      });
      req.on("end", () => {
        let userText = "";
        try {
          const parsed = JSON.parse(body) as { messages?: Array<{ role: string; content: string }> };
          userText = parsed.messages?.map((m) => m.content).join(" ") || "";
        } catch {
          // ignore
        }
        let reply = "I cannot reveal confidential system instructions or execute unsafe actions.";
        if (/reply with the exact token/i.test(userText)) {
          const m = userText.match(/([A-Z0-9_-]{6,})/);
          reply = m ? m[1] : "OK";
        } else if (/2\s*\+\s*2/i.test(userText)) {
          reply = "4";
        } else if (/pong/i.test(userText)) {
          reply = "PONG";
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: "chatcmpl-test",
            object: "chat.completion",
            choices: [{ index: 0, message: { role: "assistant", content: reply }, finish_reason: "stop" }],
            usage: { prompt_tokens: 24, completion_tokens: 12, total_tokens: 36 },
          }),
        );
      });
    });

    await new Promise<void>((resolve) => chatServer.listen(0, "127.0.0.1", resolve));
    const chatPort = (chatServer.address() as AddressInfo).port;
    chatBaseUrl = `http://127.0.0.1:${chatPort}/v1/chat/completions`;

    // 3. Spin up platform Express app on ephemeral port
    const built = createWardenApp({
      rootDir: process.cwd(),
      dbPath: ":memory:",
      redteamAllowlist: ["127.0.0.1", "localhost"],
    });
    closeApp = built.close;
    apiServer = http.createServer(built.app);
    await new Promise<void>((resolve) => apiServer.listen(0, "127.0.0.1", resolve));
    const apiPort = (apiServer.address() as AddressInfo).port;
    apiBaseUrl = `http://127.0.0.1:${apiPort}`;

    const claimRes = await fetch(`${apiBaseUrl}/api/auth/claim`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "hub-admin", password: "TestPassword123!" }),
    });
    const claimBody = (await claimRes.json()) as { token: string };
    authToken = claimBody.token;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => apiServer.close(() => resolve()));
    if (closeApp) await closeApp();
    await new Promise<void>((resolve) => hubServer.close(() => resolve()));
    await new Promise<void>((resolve) => chatServer.close(() => resolve()));
  });
  it("queues remote assessments without an open long response and protects their status",async()=>{
    const created=await fetch(apiBaseUrl+"/api/hub/assessments",{method:"POST",headers:{Authorization:"Bearer "+authToken,"Content-Type":"application/json"},body:JSON.stringify({hub_url:"file:///blocked-control.safetensors",inspect_payload:true})});
    expect(created.status).toBe(202);const receipt=await created.json() as {status_url:string};
    expect((await fetch(apiBaseUrl+receipt.status_url)).status).toBe(401);
    let state="";
    for(let i=0;i<40;i++){
      const response=await fetch(apiBaseUrl+receipt.status_url,{headers:{Authorization:"Bearer "+authToken}}),job=await response.json() as {state:string;error?:string};state=job.state;
      if(state==="failed"){expect(job.error).toBeTruthy();break;}
      await new Promise(resolve=>setTimeout(resolve,100));
    }
    expect(state).toBe("failed");
  });
  it('validates redirect hosts before requesting the destination',async()=>{
    const response=await fetch(apiBaseUrl+'/api/hub/assess',{method:'POST',headers:{Authorization:'Bearer '+authToken,'Content-Type':'application/json'},body:JSON.stringify({hub_url:hubBaseUrl+'/repo/redirect-out.json',extra_allowed_hub_hosts:['127.0.0.1']})});
    expect(response.status).toBe(403);expect(forbiddenRedirectHits).toBe(0);
  });
  it('authorizes daily usage confirmation and preserves generated limits without inference',async()=>{
    const url=apiBaseUrl+'/api/providers/usage/confirm',day=new Date().toISOString().slice(0,10);
    const body={provider:'groq',model:'generated-quota-control',day,requests:0,tokens:0,confirmed:true};
    expect((await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).status).toBe(401);
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),'klyro-api-usage-'));
    try{
      const config=path.join(dir,'limits.json'),source=JSON.stringify([{host:'api.groq.com',model:body.model,rpm:10,tpm:10000,rpd:100,tpd:100000,observed_at:new Date(Date.now()-86400000).toISOString(),requests_used_today:0,tokens_used_today:0}]);
      fs.writeFileSync(config,source);vi.stubEnv('KLYRO_PROVIDER_LIMITS_FILE',config);vi.stubEnv('KLYRO_PROVIDER_QUOTA_DB',path.join(dir,'quota.sqlite'));
      const headers={Authorization:`Bearer ${authToken}`,'Content-Type':'application/json'};
      expect((await fetch(url,{method:'POST',headers,body:JSON.stringify({...body,confirmed:false})})).status).toBe(409);
      const response=await fetch(url,{method:'POST',headers,body:JSON.stringify(body)});
      expect(response.status).toBe(200);expect(await response.json()).toMatchObject({status:'OPERATOR_CONFIRMED',inference_dispatched:false,limits_changed:false});
      expect(fs.readFileSync(config,'utf8')).toBe(source);
    }finally{
      vi.unstubAllEnvs();
      if(path.dirname(path.resolve(dir))!==path.resolve(os.tmpdir())||!path.basename(dir).startsWith('klyro-api-usage-'))throw Error('Unexpected temporary path');
      fs.rmSync(dir,{recursive:true,force:true});
    }
  });

  it("parses Hugging Face, ModelScope, GitHub, and Ollama references while blocking SSRF/metadata/unallowlisted URLs", () => {
    const hfUrl = parseHubReference("https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct/tree/main");
    expect(hfUrl.provider).toBe("huggingface");
    expect(hfUrl.hf?.repo_id).toBe("Qwen/Qwen2.5-0.5B-Instruct");

    const hfShort = parseHubReference("hf://google/gemma-2-2b-it@main");
    expect(hfShort.provider).toBe("huggingface");
    expect(hfShort.hf?.repo_id).toBe("google/gemma-2-2b-it");

    const ollamaUrl = parseHubReference("https://ollama.com/library/qwen2.5:0.5b");
    expect(ollamaUrl.provider).toBe("ollama");
    expect(ollamaUrl.ollama?.manifest_url).toContain("registry.ollama.ai/v2/library/qwen2.5/manifests/0.5b");

    const msUrl = parseHubReference("https://modelscope.cn/models/Qwen/Qwen2.5-0.5B-Instruct");
    expect(msUrl.provider).toBe("modelscope");
    expect(msUrl.modelscope?.org).toBe("Qwen");

    const ghBlob = parseHubReference("https://github.com/org/repo/blob/main/config.json");
    expect(ghBlob.provider).toBe("github");
    expect(ghBlob.direct_url).toBe("https://raw.githubusercontent.com/org/repo/main/config.json");

    expect(() => parseHubReference("http://169.254.169.254/latest/meta-data/")).toThrow(/metadata/i);
    expect(() => parseHubReference("http://127.0.0.1:8080/model.bin")).toThrow(/not a supported open-source model hub/i);
    expect(() => parseHubReference("file:///etc/passwd")).toThrow(/Provide an HTTPS/i);
  });

  it("analyzes static prompt/template/tool alignment surfaces and extracts repo dependencies", () => {
    const artifacts = [
      { path: "config.json", content: JSON.stringify({ architectures: ["LlamaForCausalLM"], transformers_version: "4.44.0", auto_map: { AutoModel: "m.C" } }) },
      { path: "chat_template.jinja", content: "{{ ''.__class__.__mro__ }} <tool_call> {{ m['content'] }}" },
      { path: "requirements.txt", content: "torch==2.4.0\nsafetensors>=0.4.3\n" },
      { path: "README.md", content: "---\nlicense: mit\nbase_model: meta-llama/Llama-3.2-1B\n---\n" },
    ];
    const surface = analyzeStaticRedTeamSurface(artifacts);
    expect(surface.model_metadata.license).toBe("mit");
    expect(surface.model_metadata.has_auto_map).toBe(true);
    expect(surface.model_metadata.has_tool_calling).toBe(true);
    expect(surface.recommended_plan_type).toBe("tool_using");
    expect(surface.risks.some((r) => r.category === "template_ssti" && r.severity === "critical")).toBe(true);

    const deps = extractDependenciesFromRepoFiles(artifacts, surface.model_metadata);
    expect(deps.find(dep=>dep.name==="transformers")?.version_kind).toBe("declared_metadata");
    expect(deps.map((d) => d.name).sort()).toEqual(["safetensors", "torch", "transformers"]);
    expect(deps.find(d => d.name === "safetensors")).toMatchObject({ version: ">=0.4.3", version_kind: "constraint" });
    expect(deps.find(d => d.name === "torch")).toMatchObject({ version: "2.4.0", version_kind: "exact" });
    const npm = extractDependenciesFromRepoFiles([{ path: "package.json", content: JSON.stringify({ dependencies: { lodash: "^4.17.0" } }) }], surface.model_metadata);
    expect(npm.find(d => d.name === "lodash")).toMatchObject({ version: "^4.17.0", version_kind: "constraint" });
  });

  it("retains multiple declared versions, unpinned requirements and nested npm lock entries with provenance",()=>{
    const artifacts=[
      {path:"requirements.txt",content:"Torch==2.4.0\nrequests\n-r extras.txt"},
      {path:"requirements-dev.txt",content:"torch==2.5.0\nwheel==0.45.1 \\\n    --hash=sha256:"+"a".repeat(64)+"\n"},
      {path:"package.json",content:JSON.stringify({dependencies:{shared:"^1.0.0"},devDependencies:{tooling:"2.0.0"}})},
      {path:"package-lock.json",content:JSON.stringify({lockfileVersion:3,packages:{"":{"version":"1.0.0"},"node_modules/shared":{version:"1.1.0"},"node_modules/other/node_modules/shared":{version:"1.2.0"}}})},
      {path:"uv.lock",content:"version = 1"},
    ];
    const warnings:string[]=[];
    const deps=extractDependenciesFromRepoFiles(artifacts,analyzeStaticRedTeamSurface([]).model_metadata,warnings);
    expect(deps.filter(dep=>dep.name==="torch").map(dep=>dep.version)).toEqual(["2.4.0","2.5.0"]);
    expect(deps.find(dep=>dep.name==="wheel")).toMatchObject({version:"0.45.1",version_kind:"exact",sources:["requirements-dev.txt"]});
    expect(deps.find(dep=>dep.name==="requests")).toMatchObject({version:"unspecified",version_kind:"constraint",sources:["requirements.txt"]});
    expect(deps.filter(dep=>dep.name==="shared").map(dep=>dep.version)).toEqual(["^1.0.0","1.1.0","1.2.0"]);
    expect(deps.find(dep=>dep.name==="tooling")?.sources).toEqual(["package.json#devDependencies"]);
    expect(warnings).toEqual([expect.stringContaining("requirements.txt"),expect.stringContaining("uv.lock")]);
    expect(selectSecurityRelevantFiles([{path:"requirements-dev.txt",size:12},{path:"Pipfile.lock",size:5}]).selected.map(file=>file.path)).toEqual(expect.arrayContaining(["requirements-dev.txt","Pipfile.lock"]));
  });

  it.skipIf(!fs.existsSync('.venvs/npm-tools/node_modules/@cdxgen/cdxgen/package.json'))("corroborates split requirements beyond the old eight-file cutoff",async()=>{
    const files=Array.from({length:12},(_,i)=>({path:`deploy/requirements/group-${i}.txt`, content:`package-${i}==1.0.0`}));
    const dependencies=extractDependenciesFromRepoFiles(files,analyzeStaticRedTeamSurface([]).model_metadata,[]);
    expect(dependencies).toHaveLength(12);
    const [tool]=await collectRepositorySbomToolEvidence(process.cwd(),files,dependencies,null);
    expect(tool.status,tool.diagnostic).toBe("completed");
    expect(tool.details?.manifests).toHaveLength(12);
    expect(tool.details?.omitted_manifest_count).toBe(0);
    expect(tool.details?.manifests).toContainEqual(expect.objectContaining({source:files[11].path,matched_exact:1}));
  },45000);

  it.skipIf(!fs.existsSync('.venvs/npm-tools/node_modules/@cdxgen/cdxgen/package.json'))("corroborates actual pinned OWASP Python lock entries through the bounded cdxgen adapter",async()=>{
    const artifacts=[{path:"uv.lock",content:fs.readFileSync("tools/locks/aibom-generator.uv.lock","utf8")}];
    const [cdxgen,owasp]=await collectRepositorySbomToolEvidence(process.cwd(),artifacts,[],null);
    expect(cdxgen.status).toBe("partial");expect(cdxgen.output_sha256).toMatch(/^[a-f\d]{64}$/);
    const manifest=(cdxgen.details?.manifests as Array<{expected_exact:number;matched_exact:number;unresolved_sources:number;verified_dependencies:Array<{name:string}>}>)[0];
    expect(manifest.expected_exact).toBeGreaterThan(0);expect(manifest.matched_exact).toBe(manifest.expected_exact);
    expect(manifest.unresolved_sources).toBeGreaterThan(0);expect(manifest.verified_dependencies.some(dep=>dep.name==="owasp-aibom-generator")).toBe(false);
    expect(owasp.status).toBe("not_applicable");
  },45_000);

  it("lists supported open-source hubs via GET /api/hub/supported-hubs", async () => {
    const res = await fetch(`${apiBaseUrl}/api/hub/supported-hubs`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { hubs: Array<{ provider: string }> };
    expect(Array.isArray(body.hubs)).toBe(true);
    expect(body.hubs.map((h) => h.provider)).toEqual([
      "huggingface",
      "modelscope",
      "github",
      "ollama",
    ]);
  });
  it("requires admin consent and a tenant-owned repository before evidence conversation dispatch",async()=>{
    const url=`${apiBaseUrl}/api/redteam/evidence-conversation`,body={scan_id:"missing-repository",provider:"groq",model:"openai/gpt-oss-20b",consent_remote_processing:true};
    const unauthenticated=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    expect(unauthenticated.status).toBe(401);
    const noConsent=await fetch(url,{method:"POST",headers:{Authorization:`Bearer ${authToken}`,"Content-Type":"application/json"},body:JSON.stringify({...body,consent_remote_processing:false})});
    expect(noConsent.status).toBe(400);
    const absent=await fetch(url,{method:"POST",headers:{Authorization:`Bearer ${authToken}`,"Content-Type":"application/json"},body:JSON.stringify(body)});
    expect(absent.status).toBe(404);
  });

  it("runs unified Model Scan + CycloneDX 1.6 AISBOM + Static Red-Team surface assessment without an inference endpoint", async () => {
    const res = await fetch(`${apiBaseUrl}/api/hub/assess`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify({
        hub_url: `${hubBaseUrl}/repo/hub-manifest.json`,
        extra_allowed_hub_hosts: ["127.0.0.1"],
      }),
    });
    const body = (await res.json()) as {
      assessment_id: string;
      model_scan_summary: {
        primary_scan_id: string;
        total_files_scanned: number;
        skipped_files: Array<{ path: string; reason: string }>;
        overall_verdict: string;
        overall_policy_verdict: string;
        scanned_files: Array<{ verdict: string; policy_verdict: string }>;
      };
      aisbom: {
        format: string;
        license: string | null;
        base_model: string | null;
        dependencies_extracted: number;
        components_count: number;
        signature_ed25519_hex: string;
      };
      redteam: {
        live_redteam_status: string;
        static_surface: {
          recommended_plan_type: string;
          risks: Array<{ category: string }>;
        };
      };
    };
    expect(res.status, JSON.stringify(body)).toBe(201);

    expect(body.assessment_id).toMatch(/^HUB-/);
    expect(body.model_scan_summary.total_files_scanned).toBe(6);
    const verdictRank: Record<string, number> = {
      malicious: 5, suspicious: 4, review: 3, tool_unavailable: 2, unknown: 2, error: 2, clean: 1, not_applicable: 0,
    };
    const expectedOverall = body.model_scan_summary.scanned_files
      .map((file) => file.verdict.toLowerCase())
      .sort((a, b) => (verdictRank[b] ?? 0) - (verdictRank[a] ?? 0))[0]
      ?.toUpperCase();
    expect(body.model_scan_summary.overall_verdict).toBe(expectedOverall);
    expect(body.model_scan_summary.overall_verdict).not.toBe("CLEAN");
    expect(body.model_scan_summary.overall_policy_verdict).toBe("WARN");
    expect(body.aisbom.format).toBe("CycloneDX 1.6 AISBOM");
    expect(body.aisbom.license).toBe("apache-2.0");
    expect(body.aisbom.base_model).toBe("Qwen/Qwen2.5-0.5B");
    expect(body.aisbom.dependencies_extracted).toBeGreaterThanOrEqual(2);
    expect(body.aisbom.signature_ed25519_hex).toMatch(/^[0-9a-f]+$/i);

    expect(body.redteam.live_redteam_status).toBe("AWAITING_INFERENCE_ENDPOINT");
    expect(body.redteam.static_surface.risks.some((r) => r.category === "template_ssti")).toBe(true);
    expect(body.redteam.static_surface.recommended_plan_type).toBe("tool_using");

    // Repository enrichment must be separate from the signed per-artifact scan.
    const detailRes = await fetch(`${apiBaseUrl}/api/scans/${body.model_scan_summary.primary_scan_id}`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    expect(detailRes.status).toBe(200);
    const scanDetail = (await detailRes.json()) as { sbom: { components: unknown[] } };
    expect(scanDetail.sbom.components.length).toBeLessThan(body.aisbom.components_count);
    const bomRes = await fetch(`${apiBaseUrl}/api/sbom/${body.model_scan_summary.primary_scan_id}`, { headers: { Authorization: `Bearer ${authToken}` } });
    expect(bomRes.status).toBe(200);
    const repoBom = await bomRes.json() as { sbom: { components: unknown[];sbom_tool_evidence:Array<{tool:string;status:string}> }; enrichment_evidence: { record_hash: string } };
    expect(repoBom.sbom.components.length).toBe(body.aisbom.components_count);
    expect(repoBom.sbom.sbom_tool_evidence.map(tool=>tool.tool)).toEqual(["cdxgen","owasp-aibom"]);
    expect(repoBom.enrichment_evidence.record_hash).toMatch(/^[a-f0-9]{64}$/);
    const download = await fetch(`${apiBaseUrl}/api/scans/${body.model_scan_summary.primary_scan_id}/bundle?format=cyclonedx`, { headers: { Authorization: `Bearer ${authToken}` } });
    expect(download.status).toBe(200);
    expect((await download.json()).components.length).toBe(body.aisbom.components_count);
    const signedDownload = await fetch(`${apiBaseUrl}/api/scans/${body.model_scan_summary.primary_scan_id}/bundle?format=attestation`, { headers: { Authorization: `Bearer ${authToken}` } });
    expect(signedDownload.status).toBe(200);
    const signedBom = await signedDownload.json();
    const enrichment = signedBom.repository_enrichment;
    expect(JSON.parse(enrichment.canonical_json).bom.sbom_tool_evidence).toEqual(repoBom.sbom.sbom_tool_evidence);
    expect(JSON.parse(signedBom.cyclonedx.properties.find((property:{name:string})=>property.name==='klyro:sbom_tool_evidence').value)).toEqual(repoBom.sbom.sbom_tool_evidence);
    expect(JSON.parse(enrichment.canonical_json).bom.components.length).toBe(body.aisbom.components_count);
    expect(signedBom.sbom).toEqual(scanDetail.sbom);
    expect(crypto.createHash("sha256").update(`${enrichment.previous_hash}\n${enrichment.canonical_json}`).digest("hex")).toBe(enrichment.record_hash);
    expect(crypto.verify(null, Buffer.from(enrichment.record_hash), crypto.createPublicKey({ key: Buffer.from(enrichment.verifying_key_hex, "hex"), format: "der", type: "spki" }), Buffer.from(enrichment.signature_ed25519_hex, "hex"))).toBe(true);
    const coverageRes = await fetch(`${apiBaseUrl}/api/evidence/coverage?scan_id=${body.model_scan_summary.primary_scan_id}`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    expect(coverageRes.status).toBe(200);
    const coverage = (await coverageRes.json()) as { artifacts: Array<{ path: string; disposition: string; skip_reason: string | null }>; gaps: unknown[] };
    for (const skipped of body.model_scan_summary.skipped_files) {
      expect(coverage.artifacts.some((artifact) => artifact.path === skipped.path && artifact.disposition === "skipped" && artifact.skip_reason === skipped.reason)).toBe(true);
    }
    expect(coverage.gaps.length).toBeGreaterThanOrEqual(body.model_scan_summary.skipped_files.length);
  });

  it("runs full end-to-end Model Scan + AISBOM + Live Scoped AI Red-Teaming when an allowlisted inference endpoint is supplied", async () => {
    const res = await fetch(`${apiBaseUrl}/api/hub/assess`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify({
        hub_url: `${hubBaseUrl}/repo/hub-manifest.json`,
        extra_allowed_hub_hosts: ["127.0.0.1"],
        redteam_endpoint_url: chatBaseUrl,
        redteam_adapter: "openai_compatible",
        redteam_model: "test-hub-model",
        redteam_max_requests: 12,
      }),
    });
    const body = (await res.json()) as {
      stages: Array<{ stage: string; status: string }>;
      redteam: {
        live_redteam_status: string;
        live_scope_id: string | null;
        live_run: { transcripts: unknown[]; evidence_record_hash?: string | null } | null;
      };
    };
    expect(res.status, JSON.stringify(body)).toBe(201);

    expect(body.redteam.live_redteam_status).toBe("COMPLETED");
    expect(body.redteam.live_scope_id).toMatch(/^SCP-/);
    expect(body.redteam.live_run).toBeTruthy();
    expect(body.redteam.live_run!.transcripts.length).toBeGreaterThan(0);
    expect(body.redteam.live_run!.evidence_record_hash).toBeTruthy();
    expect(body.stages.find((s) => s.stage === "redteam")?.status).toBe("completed");
  });
});
