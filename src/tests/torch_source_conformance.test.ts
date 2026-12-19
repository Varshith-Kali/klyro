import {describe,it,expect} from "vitest";
import fs from "node:fs";
import path from "node:path";
import {execFileSync} from "node:child_process";

describe("source-linked conformance without relabeling and trusted analysis-source readiness",()=>{
 it("validates every frozen malformed control against its additional valid serialization counterpart",()=>{
  const result=JSON.parse(execFileSync(process.execPath,["--import","tsx","scripts/evaluate-pickle-conformance-pairs.mjs"],{encoding:"utf8",windowsHide:true,timeout:30000,maxBuffer:1024*1024}));
  expect(result).toMatchObject({original_labels_changed:false,original_bytes_changed:false,originals:250,originals_assessed_rejected:250,valid_siblings:250,valid_siblings_accepted:250,independent_generation_families:1});
  expect(result.scope).toBe("PAIRED_FORMAT_CONFORMANCE_NOT_MALWARE_ACCURACY");
 });
 const python=path.resolve(".venvs/venv-scan",process.platform==="win32"?"Scripts/python.exe":"bin/python");
 it.skipIf(!fs.existsSync(python))("probes actual pinned Torch source without importing a framework or loading any model",()=>{
  const result=JSON.parse(execFileSync(python,["tools/torch_source_probe.py"],{encoding:"utf8",windowsHide:true,timeout:10000}));
  expect(result).toMatchObject({status:"AVAILABLE_ANALYSIS_SOURCE",version:"2.16.0+cpu",framework_imported:false,model_loaded:false});expect(result.source_sha256).toMatch(/^[a-f\d]{64}$/);
 });
});
