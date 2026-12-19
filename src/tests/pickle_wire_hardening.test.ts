import {describe,it,expect} from "vitest";
import {inspectPickleWire} from "../../server/pickle-wire.ts";
import {analyzePickleBytesStatic} from "../../server/pickle-engine.ts";
import {staticInspectBytesV2} from "../../server/verdict.ts";
import {fingerprintBuffer,probeExternalTools,executeExternalScanner} from "../../server/scanner.ts";
import {execFileSync} from "node:child_process";
import path from "node:path";
const text=(value:string)=>Buffer.concat([Buffer.from([0x8c,Buffer.byteLength(value)]),Buffer.from(value)]);
describe("static pickle wire, callable and actual installed-engine regressions; never payload execution",()=>{
 it("matches CPython-generated primitive controls across protocols 0–5 without treating quoted opcode bytes as calls",()=>{
  const python=path.resolve(".venvs/picklescan",process.platform==="win32"?"Scripts/python.exe":"bin/python");
  const corpus=JSON.parse(execFileSync(python,["tools/pickle_conformance.py"],{encoding:"utf8",timeout:10000,maxBuffer:2*1024*1024,windowsHide:true}));
  expect(corpus.rows).toHaveLength(144);
  for(const row of corpus.rows){const bytes=Buffer.from(row.bytes_hex,"hex");expect(inspectPickleWire(bytes).valid,row.id).toBe(true);expect(staticInspectBytesV2(fingerprintBuffer(row.id+".pkl",bytes),bytes),row.id).toHaveLength(0);}
 });
 it("rejects truncated operands, unknown padding, oversized frames and missing STOP",()=>{
  const controls=[Buffer.from([0x80]),Buffer.from([0x80,6,0x4e,0x2e]),Buffer.from([0x58,10,0,0,0,65,0x2e]),Buffer.from('cmod\nmissing'),Buffer.from([0x80,4,0xff,0x4e,0x2e]),Buffer.from([0x95,255,0,0,0,0,0,0,0,0x2e]),Buffer.from([0x80,4,0x4e])];
  for(const bytes of controls){const parsed=analyzePickleBytesStatic(bytes);expect(inspectPickleWire(bytes).valid).toBe(false);expect(parsed.structural_safe_globals_ok).toBe(false);expect(parsed.findings.some(f=>f.code==="PKL-PARSE-INCOMPLETE")).toBe(true);expect(parsed.severity_ladder).not.toBe("CLEAN");}
 });
 it("bounds generated truncation mutations and treats each incomplete operand as failed analysis",()=>{
  const valid=Buffer.concat([Buffer.from([0x80,4]),text("generated data"),Buffer.from([0x94,0x2e])]);
  expect(inspectPickleWire(valid).valid).toBe(true);
  for(let end=0;end<valid.length;end++)expect(inspectPickleWire(valid.subarray(0,end)).valid,`prefix ${end}`).toBe(false);
  expect(inspectPickleWire(Buffer.concat([valid,valid])).streams).toBe(2);
  expect(inspectPickleWire(valid,2).valid).toBe(false);
 });
 it("records unknown constructors and BUILD targets instead of assuming safe reconstruction",()=>{
  const bytes=Buffer.from('cmy_package\nCustom\n)R}b.');const result=analyzePickleBytesStatic(bytes);
  expect(result.call_sites.map(c=>c.opcode)).toEqual(["REDUCE","BUILD"]);expect(result.findings.some(f=>f.code==="PKL-UNVERIFIED-CALL")).toBe(true);expect(result.structural_safe_globals_ok).toBe(false);
 });
 it("does not treat a string named like an allowlisted callable or external buffers as safe",()=>{
  const stringCall=Buffer.concat([Buffer.from([0x80,4]),text("collections.OrderedDict"),Buffer.from([0x29,0x52,0x2e])]);
  expect(analyzePickleBytesStatic(stringCall).structural_safe_globals_ok).toBe(false);
  const external=analyzePickleBytesStatic(Buffer.from([0x80,5,0x97,0x2e]));expect(external.structural_safe_globals_ok).toBe(false);expect(external.findings.some(f=>f.code==="PKL-EXTERNAL-CONTEXT")).toBe(true);
 });
 it("symbolically resolves declared import/getattr chains without importing any target module",()=>{
  const bytes=Buffer.concat([Buffer.from('cbuiltins\ngetattr\ncbuiltins\n__import__\n'),text("logging.config"),Buffer.from([0x85,0x52]),text("dictConfig"),Buffer.from([0x86,0x52,0x29,0x52,0x2e])]);
  const result=analyzePickleBytesStatic(bytes);expect(result.call_sites.map(c=>c.callable)).toContain("logging.config.dictConfig");expect(result.risk_list_version).toBeTruthy();
  const integrated=staticInspectBytesV2(fingerprintBuffer("chain.pkl",bytes),bytes);expect(integrated.some(f=>f.tool==="warden-native-pickle-vm"&&f.evidence.some(e=>e.includes("logging.config.dictConfig")))).toBe(true);
 });
 it("runs actual pinned upstream Picklescan and distinguishes supported findings from parse failure",async()=>{
  const health=(await probeExternalTools(process.cwd(),"picklescan")).find(tool=>tool.tool==="picklescan");expect(health?.status).toBe("available");expect(health?.version).toContain("1.0.5");
  const controls=[{name:"plain.pkl",bytes:Buffer.from([0x80,4,0x4e,0x2e]),outcome:"clean"},{name:"risk.pkl",bytes:Buffer.from('cos\nsystem\n(S\'GENERATED_NEVER_EXECUTED\'\ntR.'),outcome:"suspicious"},{name:"truncated.pkl",bytes:Buffer.from([0x80,4,0x58]),outcome:"error"}];
  for(const item of controls){const result=await executeExternalScanner("picklescan",health,item.bytes,item.name,fingerprintBuffer(item.name,item.bytes).sha256);expect(result.verdict.outcome,item.name).toBe(item.outcome);expect(result.verdict.tool_version).toContain("1.0.5");}
 },30000);
});
