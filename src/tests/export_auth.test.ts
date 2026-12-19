import {afterEach,describe,it,expect,vi} from "vitest";
import {fetchScanExport,setAuthToken} from "../api/client.ts";
afterEach(()=>{setAuthToken(null);vi.unstubAllGlobals();});
describe("private export transport",()=>{
 it("sends the login credential only in a header, encodes scan identity and refuses redirects",async()=>{
  setAuthToken("generated-test-session");
  const call=vi.fn(async()=>new Response('{"signed":"control"}',{headers:{"Content-Type":"application/json"}}));vi.stubGlobal("fetch",call);
  expect(await(await fetchScanExport("scan/with spaces","attestation")).text()).toContain("signed");
  const [url,init]=call.mock.calls[0] as unknown as [string,RequestInit];
  expect(url).toBe("/api/scans/scan%2Fwith%20spaces/bundle?format=attestation");expect(url).not.toContain("generated-test-session");expect(new Headers(init.headers).get("Authorization")).toBe("Bearer generated-test-session");expect(init.redirect).toBe("error");
 });
 it("rejects unauthenticated errors and unsupported formats without creating an error-file download",async()=>{
  const call=vi.fn(async()=>new Response("unauthorized",{status:401}));vi.stubGlobal("fetch",call);
  await expect(fetchScanExport("scan","json")).rejects.toThrow("Sign in again");
  await expect(fetchScanExport("scan","https://untrusted.invalid")).rejects.toThrow("supported export");expect(call).toHaveBeenCalledTimes(1);
 });
});
