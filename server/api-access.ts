/** Exact public exceptions; every other API route is authenticated by default. */
export const PUBLIC_API_ROUTES = new Set([
  "GET /brand", "GET /health", "GET /auth/status",
  "POST /auth/claim", "POST /auth/login",
  "GET /hub/supported-hubs", "GET /scans/taxonomy", "GET /openapi.json",
]);

export function isPublicApiRequest(method:string,pathname:string):boolean {
  const canonical=pathname.length>1?pathname.replace(/\/$/,""):pathname;
  return PUBLIC_API_ROUTES.has(`${method==="HEAD"?"GET":method} ${canonical}`);
}
