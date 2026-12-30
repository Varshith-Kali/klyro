import http from "node:http";
import { fingerprintBuffer, staticInspectBytes } from "../../server/scanner.ts";
import fs from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { inspectRemoteSafeTensorsHeader, readHttpRange, RangeReadError } from "../../server/range-scan.ts";
import {inspectRemotePayload} from "../../server/remote-payload.ts";
import { inspectByTaxonomy } from "../../server/taxonomy.ts";
import { startVirtualRegistry, type VirtualRegistryHandle } from "../../tests/fixtures/virtual_registry.ts";

const servers: VirtualRegistryHandle[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => server.close()));
});

function virtualLargeSafeHeader(totalBytes: number) {
  let tensorBytes = totalBytes - 128;
  let header: Record<string, unknown> = {};
  for (let i = 0; i < 8; i++) {
    const elements = Math.floor(tensorBytes / 4);
    header = { weight: { dtype: "F32", shape: [elements], data_offsets: [0, elements * 4] } };
    const headerBytes = Buffer.byteLength(JSON.stringify(header));
    const next = totalBytes - 8 - headerBytes;
    if (next === tensorBytes) break;
    tensorBytes = next;
  }
  return header;
}

const loopback = { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true, maxBytes: 16 * 1024 * 1024 };

it("respects long cooldowns and keeps custom credentials on the registry origin", async () => {
  let received: http.IncomingHttpHeaders = {};
  const cdn = http.createServer((req, res) => {
    received = req.headers;
    res.writeHead(206, { "Content-Range": "bytes 0-3/4" }).end("test");
  });
  const listen = async (server: http.Server) => {
    await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
    return "http://127.0.0.1:" + (server.address() as {port:number}).port;
  };
  const destination = await listen(cdn);
  const registry = http.createServer((req, res) => {
    if (req.url === "/file") res.writeHead(302, { Location: destination }).end();
    else res.writeHead(429, { "Retry-After": req.url === "/date" ? new Date(Date.now()+60000).toUTCString() : "60" }).end();
  });
  try {
    const origin = await listen(registry);
    const requestCounter = { count: 0 };
    const options = { ...loopback, requestCounter, max429Retries: 2,
      headers: { Cookie: "private", Authorization: "private", "X-Api-Key": "private" } };
    for (const path of ["/date", "/seconds"]) {
      await expect(readHttpRange(origin+path, 0, 3, options)).rejects.toMatchObject({code:"RATE_LIMITED"});
    }
    expect(requestCounter.count).toBe(2);
    await readHttpRange(origin+"/file", 0, 3, options);
    expect(requestCounter.count).toBe(4);
    expect(received.range).toBe("bytes=0-3");
    for (const key of ["authorization","cookie","x-api-key"]) expect(received[key]).toBeUndefined();
  } finally {
    await Promise.all([registry, cdn].map(server => new Promise<void>(resolve => server.close(() => resolve()))));
  }
});

it("retries a payload header timeout once without counting or processing the same bytes twice",async()=>{
  const ranges:(string|undefined)[]=[];
  const server=http.createServer((request,response)=>{
    ranges.push(request.headers.range);
    if(ranges.length===1)return;
    response.writeHead(206,{"Content-Range":"bytes 0-3/4"}).end("test");
  });
  await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
  try{
    const address=server.address() as {port:number};
    const budget={used:0,limit:4},chunks:string[]=[];
    const result=await inspectRemotePayload(`http://127.0.0.1:${address.port}/model`,4,{...loopback,timeoutMs:100,byteBudget:budget},(bytes,offset)=>chunks.push(`${offset}:${bytes}`));
    expect(ranges).toEqual(["bytes=0-3","bytes=0-3"]);
    expect(chunks).toEqual(["0:test"]);
    expect(result).toMatchObject({bytes_processed:4,range_requests:2});
    expect(budget.used).toBe(4);
  }finally{
    server.closeAllConnections();
    await new Promise<void>(resolve=>server.close(()=>resolve()));
  }
});

describe("bounded remote SafeTensors header scan", () => {
  it("applies tensor shape and dtype integrity checks to local files", () => {
    const header = Buffer.from(JSON.stringify({ weight: { dtype: "F32", shape: [2], data_offsets: [0, 4] } }));
    const prefix = Buffer.alloc(8); prefix.writeBigUInt64LE(BigInt(header.length));
    const bytes = Buffer.concat([prefix, header, Buffer.alloc(4)]);
    const findings = staticInspectBytes(fingerprintBuffer("bad.safetensors", bytes), bytes);
    expect(findings.some(f => f.evidence.some(e => e.includes("tensor_offsets_invalid")))).toBe(true);
  });

  it("inspects a 140 GB virtual file using header ranges only and reports coverage", async () => {
    const totalBytes = 140_000_000_000;
    const server = await startVirtualRegistry({ totalBytes, header: virtualLargeSafeHeader(totalBytes) });
    servers.push(server);
    const result = await inspectRemoteSafeTensorsHeader(server.url, loopback);
    expect(result.verdict).toBe("clean");
    expect(result.coverage_class).toBe("HEADER_ONLY");
    expect(result.bytes_inspected).toBe(server.bytes_served());
    expect(result.bytes_inspected).toBeLessThan(1024);
    expect(result.bytes_skipped).toBe(totalBytes - result.bytes_inspected);
    expect(result.findings).toEqual([]);
    expect(server.request_count()).toBe(2);
  });

  it('reuses an adaptive prefix without changing header integrity findings or overstating payload inspection',async()=>{
    const totalBytes=140_000_000_000,header=virtualLargeSafeHeader(totalBytes);
    const server=await startVirtualRegistry({totalBytes,header});servers.push(server);
    const baseline=await inspectRemoteSafeTensorsHeader(server.url,loopback,totalBytes);
    const before=server.bytes_served();
    const fast=await inspectRemoteSafeTensorsHeader(server.url,{...loopback,safeTensorProbeBytes:65536},totalBytes);
    expect(fast).toMatchObject({verdict:baseline.verdict,findings:baseline.findings,header_sha256:baseline.header_sha256,bytes_inspected:baseline.bytes_inspected,coverage_class:'HEADER_ONLY',range_requests:1});
    expect(server.bytes_served()-before).toBe(65536);
    const partialProbe=await inspectRemoteSafeTensorsHeader(server.url,{...loopback,safeTensorProbeBytes:16},totalBytes);
    expect(partialProbe).toMatchObject({header_sha256:baseline.header_sha256,bytes_inspected:baseline.bytes_inspected,range_requests:2});
  });

  it("flags lying tensor offsets without reading tensor bytes", async () => {
    const server = await startVirtualRegistry({
      totalBytes: 4096,
      header: { weight: { dtype: "F32", shape: [4], data_offsets: [0, 32] } },
    });
    servers.push(server);
    const result = await inspectRemoteSafeTensorsHeader(server.url, loopback);
    expect(result.verdict).toBe("suspicious");
    expect(result.findings).toContain("tensor_offsets_invalid:weight");
    expect(server.bytes_served()).toBeLessThan(4096);
  });

  it.each([
    ["ignore-range", "RANGE_UNSUPPORTED"],
    ["wrong-content-range", "CONTENT_RANGE_MISMATCH"],
    ["redirect", "REDIRECT_BLOCKED"],
  ] as const)("rejects hostile registry mode %s", async (mode, code) => {
    const server = await startVirtualRegistry({ totalBytes: 4096, header: { weight: { dtype: "F32", shape: [1], data_offsets: [0, 4] } }, mode });
    servers.push(server);
    await expect(inspectRemoteSafeTensorsHeader(server.url, loopback)).rejects.toMatchObject({ code });
  });

  const localRealModelFile = "data/real-models/tiny-random-bert/model.safetensors";
  const hasLocalRealModel = fs.existsSync(localRealModelFile);

  it.skipIf(!hasLocalRealModel)(
    "matches the full-file verdict for the local real SafeTensors model [HOST_ONLY: skipped when data/real-models/ is absent; run npm run test:host]",
    async () => {
      const bytes = fs.readFileSync(localRealModelFile);
      const headerLength = Number(bytes.readBigUInt64LE(0));
      const modelHeader = JSON.parse(bytes.subarray(8, 8 + headerLength).toString("utf8")) as Record<string, unknown>;
      const reserializedLength=Buffer.byteLength(JSON.stringify(modelHeader));
      const server = await startVirtualRegistry({ totalBytes: bytes.length+reserializedLength-headerLength, header: modelHeader });
      servers.push(server);
      const range = await inspectRemoteSafeTensorsHeader(server.url, loopback);
      const full = inspectByTaxonomy("model.safetensors", bytes);
      expect(range.verdict).toBe(full.verdict);
      expect(range.coverage_class).toBe("HEADER_ONLY");
      expect(range.bytes_inspected).toBeLessThan(bytes.length);
    },
  );

  it("fails closed for disallowed hosts and unsafe URL forms", async () => {
    await expect(inspectRemoteSafeTensorsHeader("http://example.com/model.safetensors", loopback)).rejects.toBeInstanceOf(RangeReadError);
    await expect(inspectRemoteSafeTensorsHeader("http://user:pass@127.0.0.1/model.safetensors", loopback)).rejects.toMatchObject({ code: "INVALID_URL" });
  });
});

// Generated HTTP transport control, not a model benchmark.
it("aborts an ignored Range response instead of draining a large model body",async()=>{
 let sent=0;const server=http.createServer((_req,res)=>{res.writeHead(200,{"Content-Length":32*1024*1024});const timer=setInterval(()=>{sent+=65536;res.write(Buffer.alloc(65536));if(sent>=32*1024*1024){clearInterval(timer);res.end();}},2);res.once("close",()=>clearInterval(timer));});
 await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
 try{const port=(server.address() as {port:number}).port;await expect(readHttpRange(`http://127.0.0.1:${port}/model`,0,7,loopback)).rejects.toMatchObject({code:"RANGE_UNSUPPORTED"});await new Promise(resolve=>setTimeout(resolve,25));expect(sent).toBeLessThan(32*1024*1024);}finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));}
});
