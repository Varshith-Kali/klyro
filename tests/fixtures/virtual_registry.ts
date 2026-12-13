import http from "node:http";

export interface VirtualRegistryOptions {
  totalBytes: number;
  header: Record<string, unknown>;
  mode?: "range" | "ignore-range" | "wrong-content-range" | "redirect";
}

export interface VirtualRegistryHandle {
  url: string;
  bytes_served: () => number;
  request_count: () => number;
  close: () => Promise<void>;
}

/** Test-only range server. It synthesizes bytes on demand and never creates a file. */
export async function startVirtualRegistry(options: VirtualRegistryOptions): Promise<VirtualRegistryHandle> {
  const headerJson = Buffer.from(JSON.stringify(options.header), "utf8");
  const prefix = Buffer.alloc(8);
  prefix.writeBigUInt64LE(BigInt(headerJson.length));
  const headerEnvelope = Buffer.concat([prefix, headerJson]);
  const totalBytes = options.totalBytes;
  if (!Number.isSafeInteger(totalBytes) || totalBytes < headerEnvelope.length) throw new Error("Virtual registry total length is invalid.");
  let bytesServed = 0;
  let requestCount = 0;

  const server = http.createServer((req, res) => {
    requestCount++;
    if (options.mode === "redirect") {
      res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" });
      res.end();
      return;
    }
    const range = req.headers.range;
    const match = typeof range === "string" ? range.match(/^bytes=(\d+)-(\d+)$/) : null;
    if (!match && options.mode !== "ignore-range") { res.writeHead(400); res.end(); return; }
    if (options.mode === "ignore-range") {
      const body = Buffer.alloc(Math.min(totalBytes, 1024));
      body.set(headerEnvelope.subarray(0, Math.min(body.length, headerEnvelope.length)));
      bytesServed += body.length;
      res.writeHead(200, { "Content-Length": String(body.length) });
      res.end(body);
      return;
    }
    const start = Number(match![1]);
    const end = Number(match![2]);
    if (start > end || end >= totalBytes || end - start + 1 > 16 * 1024 * 1024) { res.writeHead(416); res.end(); return; }
    const body = Buffer.alloc(end - start + 1);
    const copyStart = Math.max(start, 0);
    const copyEnd = Math.min(end + 1, headerEnvelope.length);
    if (copyEnd > copyStart) headerEnvelope.copy(body, copyStart - start, copyStart, copyEnd);
    bytesServed += body.length;
    const contentStart = options.mode === "wrong-content-range" ? start + 1 : start;
    res.writeHead(206, {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(body.length),
      "Content-Range": `bytes ${contentStart}-${end}/${totalBytes}`,
      "Accept-Ranges": "bytes",
    });
    res.end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address() as { port: number };
  return {
    url: `http://127.0.0.1:${address.port}/model.safetensors`,
    bytes_served: () => bytesServed,
    request_count: () => requestCount,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => err ? reject(err) : resolve())),
  };
}
