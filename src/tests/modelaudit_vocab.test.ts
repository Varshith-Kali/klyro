import fs from "node:fs";
import path from "node:path";
import {execFileSync} from "node:child_process";
import {describe,it,expect} from "vitest";
import {executeExternalScanner,probeExternalTools} from "../../server/scanner.ts";
const root=process.cwd(),python=path.join(root,".venvs","venv-scan",process.platform==="win32"?"Scripts/python.exe":"bin/python");
describe.skipIf(!fs.existsSync(python))("real installed ModelAudit vocabulary adapter on generated controls",()=>{
 it("uses upstream validated-format routing even when Windows expands a temporary path",()=>{
  const output=execFileSync(python,["-c", "import sys,tempfile,pathlib,json;sys.path.insert(0,'tools');import modelaudit_vocab_scan as adapter;import modelaudit.scanners.base as base;base.validate_file_type=lambda p: (_ for _ in ()).throw(RuntimeError('unexpected generic parser'));d=tempfile.TemporaryDirectory();p=pathlib.Path(d.name)/'vocab.json';p.write_text('{\"hello\":0}',encoding='utf-8');r=adapter.inspect(p);print(json.dumps({'success':r['success']}));d.cleanup()"],{encoding:"utf8",timeout:10000});
  expect(JSON.parse(output).success).toBe(true);
 });
 it("runs upstream privacy detection on original vocabulary and reports schema failures as errors",async()=>{
  const health=(await probeExternalTools(root,"modelaudit"))[0];expect(health.status).toBe("available");
  const scan=(source:string,name="vocab.json")=>executeExternalScanner("modelaudit",health,Buffer.from(source),name,"generated-format-control");
  const informational=await scan(JSON.stringify({["abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"]:0}));expect(informational.findings.length).toBeGreaterThan(0);expect(informational.findings.every(f=>f.severity==="info")).toBe(true);expect(informational.verdict.outcome).toBe("clean");
  const clean=await scan(JSON.stringify({hello:0,world:1}));expect(clean.verdict.outcome,clean.verdict.diagnostic).toBe("clean");expect(clean.verdict.diagnostic).toContain("token_observations=2");
  const review=await scan(JSON.stringify({"generated-control@example.invalid":0}));expect(review.findings.some(f=>f.title.includes("email address"))).toBe(true);expect(review.verdict.outcome).not.toBe("clean");
  const duplicate=await scan('{"hello":0,"hello":1}');expect(duplicate.verdict.outcome).toBe("error");expect(duplicate.verdict.diagnostic).toContain("Duplicate");
  const config=await scan('{"vocab":{"nested":1}}');expect(config.verdict.outcome).toBe("error");
  const tekken=await scan(JSON.stringify({config:{},vocab:[{rank:0,token_bytes:Buffer.from("hello").toString("base64"),token_str:"hello"},{rank:1,token_bytes:"/w=="}],special_tokens:[],image:{image_patch_size:14,max_image_size:1540,spatial_merge_size:2}}),"tekken.json");expect(tekken.verdict.outcome,tekken.verdict.diagnostic).toBe("clean");
 },30000);
});
