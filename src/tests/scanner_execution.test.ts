import {expect,it} from "vitest";
import {scannerAgreement,scannerExecutionLabel,scannerVerdictCount} from "../../shared/scanner-execution";

it("does not infer multiple verdicts or agreement from an unsupported native result",()=>{
  const results=[
    {tool:"warden-native-static",outcome:"unknown"},
    {tool:"modelaudit",outcome:"clean",execution:"ran" as const},
    ...["modelscan","fickling","picklescan"].map(tool=>({tool,outcome:"not_applicable",execution:"not_run" as const})),
  ];
  expect(scannerVerdictCount(results)).toBe(1);
  expect(scannerAgreement(results,true)).toBe("Agreement not measured");
  expect(results.map(scannerExecutionLabel)).toEqual(["Execution not recorded","Ran","Not run","Not run","Not run"]);
});

it("keeps launch failures, completed inconclusive checks and measured disagreement distinct",()=>{
  expect(scannerExecutionLabel({tool:"external",outcome:"error",execution:"launch_failed"})).toBe("Launch failed");
  expect(scannerExecutionLabel({tool:"external",outcome:"unknown",execution:"ran"})).toBe("Ran");
  const results=[{tool:"native",outcome:"clean"},{tool:"external",outcome:"suspicious"}];
  expect(scannerAgreement(results,false)).toBe("Scanner disagreement");
});
