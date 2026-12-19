export type FindingValidationTier="Confirmed"|"Likely"|"Needs-review"|"Informational";
export interface FindingValidation {
  validation_tier?:FindingValidationTier;
  validation_basis?:string;
  blocking_qualified?:boolean;
}
/** Legacy signed observations are projected conservatively, never rewritten. */
export function findingValidationTier(finding:FindingValidation&{severity:string}):FindingValidationTier{
  return finding.validation_tier||(finding.severity==="info"?"Informational":"Needs-review");
}
export function findingMayBlock(finding:FindingValidation&{severity:string}):boolean{
  return findingValidationTier(finding)==="Confirmed"&&finding.blocking_qualified===true&&Boolean(finding.validation_basis?.trim());
}
