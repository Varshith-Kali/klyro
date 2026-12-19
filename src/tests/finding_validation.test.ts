import {describe,it,expect} from "vitest";
import {findingMayBlock,findingValidationTier} from "../../shared/finding-validation.ts";
import {evaluatePolicyV2,parsePolicyV2,DEFAULT_POLICY_V2_YAML} from "../../server/policies.ts";
import {buildInertCorpus,fingerprintBuffer,staticInspectBytes,renderSarif21} from "../../server/scanner.ts";
describe("finding confirmation and qualified policy gates, generated contract controls",()=>{
 it("does not silently promote historical severe findings into confirmed outcomes",()=>{
  expect(findingValidationTier({severity:"critical"})).toBe("Needs-review");expect(findingValidationTier({severity:"info"})).toBe("Informational");
  expect(findingMayBlock({severity:"critical",validation_tier:"Confirmed",validation_basis:"Reviewed structural evidence"})).toBe(false);
 });
 it("requires confirmation, explicit qualification and proof basis together",()=>{
  const item=buildInertCorpus().find(item=>item.name==="malicious_posix_reduce.pkl")!,bytes=item.bytes;
  const fp=fingerprintBuffer(item.name,bytes),finding=staticInspectBytes(fp,bytes)[0],policy=parsePolicyV2(DEFAULT_POLICY_V2_YAML);if(!policy.ok)throw Error(policy.error);
  for(const update of [{},{validation_tier:"Needs-review" as const},{validation_tier:"Confirmed" as const,blocking_qualified:false,validation_basis:"Generated review"}])expect(evaluatePolicyV2(policy.policy,[{...finding,...update}],{sbomSigned:true}).verdict).toBe("WARN");
  const qualified={...finding,validation_tier:"Confirmed" as const,blocking_qualified:true,validation_basis:"GENERATED_POLICY_CONTRACT_PROOF_NOT_REAL_MODEL_CALIBRATION"};
  expect(evaluatePolicyV2(policy.policy,[qualified],{sbomSigned:true}).verdict).toBe("FAIL");
  const properties=JSON.parse(renderSarif21(fp,[qualified])).runs[0].results[0].properties;expect(properties).toMatchObject({validation_tier:"Confirmed",blocking_qualified:true});
 });
});
