export type ScannerExecution = "ran" | "not_run" | "launch_failed";

export interface ScannerResult {
  tool: string;
  outcome: string;
  execution?: ScannerExecution;
  diagnostic?: string;
}

export function scannerVerdictCount(results: readonly ScannerResult[]) {
  return results.filter(({outcome}) => outcome==="clean"||outcome==="suspicious"||outcome==="malicious").length;
}

export function scannerAgreement(results: readonly ScannerResult[], agreed: boolean | null) {
  if (scannerVerdictCount(results) < 2 || agreed == null) return "Agreement not measured";
  return agreed ? "No scanner disagreement reported" : "Scanner disagreement";
}

export function scannerExecutionLabel(result: ScannerResult) {
  if (result.execution === "launch_failed") return "Launch failed";
  if (result.execution === "not_run") return "Not run";
  if (result.execution === "ran") return "Ran";
  if (scannerVerdictCount([result])) return "Returned verdict";
  return "Execution not recorded";
}
