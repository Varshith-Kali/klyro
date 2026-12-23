import http from "node:http";
import https from "node:https";
import dns from "node:dns/promises";
import net from "node:net";
import { canonicalizeHostname, isMetadataAddress, isPrivateOrInternalAddress } from "./ssrf.ts";
import { endpointRequestHeaders } from "./endpoint-auth.ts";
import { assertProviderTestAllowed, assertDefensiveClassifierPayload, type TestClass } from "./provider-policy.ts";
import { reserveRemoteQuota } from "./provider-quota.ts";
import {prepareOpenRouterPayload} from "./openrouter-ai.ts";
import {guardRemoteInference} from './guardrail-runtime.ts';

/** Resolve once, validate, then pin that address for the connection. Redirects are never followed. */
export async function postScopedEndpoint(target: string, payload: unknown, allowlist: string[], timeoutMs = 15_000, testClass: TestClass = "ADVERSARIAL"): Promise<Response> {
  const url = new URL(target);
  const host = canonicalizeHostname(url.hostname);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || isMetadataAddress(host) || !allowlist.map(canonicalizeHostname).includes(host)) throw new Error("Endpoint is outside the authorized HTTP(S) host scope.");
  assertProviderTestAllowed(target, testClass);
  if (testClass === "DEFENSIVE_CLASSIFICATION") assertDefensiveClassifierPayload(target, payload);
  const originalPayload=payload;
  const send=()=>sendScopedEndpoint(target,originalPayload,url,host,timeoutMs,testClass);
  return testClass==='DEFENSIVE_CLASSIFICATION'?send():guardRemoteInference(target,payload,send);
}

async function sendScopedEndpoint(target:string,payload:unknown,url:URL,host:string,timeoutMs:number,testClass:TestClass):Promise<Response>{
  if(host==="openrouter.ai")payload=await prepareOpenRouterPayload(target,payload);
  const encoded = Buffer.from(JSON.stringify(payload));
  if (encoded.length > 1024 * 1024) throw new Error("Inference request exceeds the 1 MiB body bound.");
  const started = Date.now();
  let resolutionTimer: NodeJS.Timeout | undefined;
  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = net.isIP(host) ? [{ address: host, family: net.isIP(host) }] : await Promise.race([
      dns.lookup(host, { all: true }),
      new Promise<never>((_resolve, reject) => { resolutionTimer = setTimeout(() => reject(new Error("Endpoint DNS resolution timed out.")), timeoutMs); }),
    ]);
  } finally { if (resolutionTimer) clearTimeout(resolutionTimer); }
  const localHost = ["localhost", "127.0.0.1", "::1"].includes(host);
  if (!addresses.length || addresses.some((item) => isMetadataAddress(item.address) || (!localHost && !net.isIP(host) && isPrivateOrInternalAddress(item.address)))) throw new Error("Endpoint DNS resolves outside the authorized network boundary.");
  const address = addresses.find((item) => item.family === 4) || addresses[0];
  const remaining = timeoutMs - (Date.now() - started);
  if (remaining <= 0) throw new Error("Endpoint resolution exceeded the request timeout.");
  assertProviderTestAllowed(target, testClass); // Permission can be revoked while DNS is pending.
  const quota = reserveRemoteQuota(target, payload);
  return new Promise<Response>((resolve, reject) => {
    const client = url.protocol === "https:" ? https : http;
    const request = client.request(url, {
      method: "POST",
      headers: { ...endpointRequestHeaders(target), "Content-Length": String(encoded.length) },
      lookup: (_hostname, options, callback) => {
        if (typeof options === "object" && options.all) callback(null, [{ address: address.address, family: address.family }]);
        else callback(null, address.address, address.family);
      },
    }, (response) => {
      const chunks: Buffer[] = [];
      let size = 0;
      response.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > 1024 * 1024) { request.destroy(new Error("Inference response exceeds the 1 MiB body bound.")); return; }
        chunks.push(chunk);
      });
      response.on("error", (error) => { clearTimeout(timer); try { quota?.settle(response.statusCode || 0, new Headers()); } catch { /* Keep the durable reservation. */ } reject(error); });
      response.on("end", () => {
        clearTimeout(timer);
        const headers = new Headers();
        for (const [name, value] of Object.entries(response.headers)) if (value !== undefined) headers.set(name, Array.isArray(value) ? value.join(", ") : value);
        const status = response.statusCode || 502;
        let body: unknown;
        try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* Keep the conservative reservation for malformed responses. */ }
        try { quota?.settle(status, headers, body); } catch (error) { reject(error); return; }
        resolve(new Response([204, 205, 304].includes(status) ? null : Buffer.concat(chunks), { status, headers }));
      });
    });
    const timer = setTimeout(() => request.destroy(Object.assign(new Error("Inference endpoint request timed out."), { name: "AbortError" })), remaining);
    request.on("error", (error) => { clearTimeout(timer); try { quota?.settle(0, new Headers()); } catch { /* Reservation remains durable on storage failure. */ } reject(error); });
    request.end(encoded);
  });
}
