import {describe,it,expect} from "vitest";
import {summarizeStaticScope} from "../../server/static-security-scope.ts";
import {parseStrictJsonObject} from "../../server/strict-json.ts";
const base={listing_complete:true,inventory:[{path:"model.safetensors",disposition:"selected"}],scanned:[{path:"model.safetensors",coverage_class:"HEADER_ONLY",payload_analysis:{inspection_profile:"SAFETENSORS_HEADER_LAYOUT",layout_status:"DECLARED_REGIONS_VALIDATED"}}],skipped:[],tool_gaps:[],metadata_warnings:[]};
describe("static artifact scope is distinct from full numeric transfer or detection recall",()=>{
 it("accepts complete SafeTensors format inspection without claiming weight behavior",()=>{const result=summarizeStaticScope(base);expect(result.status).toBe("SELECTED_FORMAT_SCOPE_REVIEWED");expect(result.detection_guarantee).toBe("NOT_ESTABLISHED");});
 it("requires an actually validated layout and a determinate applicable engine for fully retrieved documents",()=>{
  expect(summarizeStaticScope({...base,scanned:[{path:"model.safetensors",coverage_class:"HEADER_ONLY",payload_analysis:{inspection_profile:"SAFETENSORS_HEADER_LAYOUT",layout_status:"UNRESOLVED"}}]}).status).toBe("INCOMPLETE");
  expect(summarizeStaticScope({...base,inventory:[{path:"vocab.txt",disposition:"selected"}],scanned:[{path:"vocab.txt",coverage_class:"FULL",analysis_outcomes:["unknown","not_applicable"]}]}).status).toBe("INCOMPLETE");
  expect(summarizeStaticScope({...base,inventory:[{path:"model.gguf",disposition:"selected"}],scanned:[{path:"model.gguf",coverage_class:"STRUCTURAL",payload_analysis:{inspection_profile:"GGUF_METADATA_TENSOR_LAYOUT",layout_status:"DECLARED_REGIONS_VALIDATED"}}]}).status).toBe("SELECTED_FORMAT_SCOPE_REVIEWED");
 });
 it("does not apply SafeTensors requirements to ONNX prefix scans or silently omit files",()=>{const result=summarizeStaticScope({...base,inventory:[{path:"graph.onnx",disposition:"selected"},{path:"custom.py",disposition:"selected"}],scanned:[{path:"graph.onnx",coverage_class:"HEADER_ONLY"}]});expect(result.status).toBe("INCOMPLETE");expect(result.format_scope_gaps).toHaveLength(2);});
 it("requires a complete inventory and retains applicable engine failures",()=>{expect(summarizeStaticScope({...base,listing_complete:false}).status).toBe("INCOMPLETE");expect(summarizeStaticScope({...base,tool_gaps:[{path:"config.json",tool:"modelaudit"}]}).format_scope_gaps).toHaveLength(1);});
 it("does not count a persisted unsupported artifact record as inspected",()=>{
  const result=summarizeStaticScope({...base,scanned:[{path:"model.safetensors",coverage_class:"NOT_INSPECTED"}]});
  expect(result).toMatchObject({status:"INCOMPLETE",selected_files:1,inspected_files:0});
  expect(result.format_scope_gaps).toHaveLength(1);
 });
 it("accepts explicit external tensor layout scope without claiming payload inspection",()=>{
  const result=summarizeStaticScope({...base,inventory:[{path:"weights.data",disposition:"selected"}],scanned:[{path:"weights.data",coverage_class:"STRUCTURAL",payload_analysis:{inspection_profile:"ONNX_EXTERNAL_TENSOR_LAYOUT",layout_status:"DECLARED_REGIONS_VALIDATED",status:"NOT_REQUESTED",bytes_read:0}}]});
  expect(result.status).toBe("SELECTED_FORMAT_SCOPE_REVIEWED");expect(result.learned_backdoor_testing).toBe("NOT_PERFORMED");
 });
 it("rejects ambiguous duplicate keys and deep JSON rather than trusting last-key-wins",()=>{expect(()=>parseStrictJsonObject('{"weight_map":{"a":"x","a":"y"}}')).toThrow(/Duplicate/);expect(()=>parseStrictJsonObject('{"x":'+"[".repeat(129)+"0"+"]".repeat(129)+'}')).toThrow(/nesting/);expect(parseStrictJsonObject('{"weight_map":{"a":"model.safetensors"}}')).toHaveProperty("weight_map");});
});
