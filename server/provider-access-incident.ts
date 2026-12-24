/** HTTP denials for access, billing, authorization or regulatory permission. */
export function isProviderAccessIncident(status:number):boolean {
  return [401,402,403,423,451].includes(status);
}
