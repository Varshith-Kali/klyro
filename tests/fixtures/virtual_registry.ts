import http from "node:http";

export interface VirtualRegistryOptions {
  totalBytes: number;
  header: Record<string, unknown> | Buffer;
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
  // Preserve padding in real headers. Re-encoding changes the payload offset.
  const headerJson = Buffer.isBuffer(options.header) ? options.header : Buffer.from(JSON.stringify(options.header), "utf8");
  const prefix = Buffer.alloc(8);
  prefix.writeBigUInt64LE(BigInt(headerJson.length));
  const headerEnvelope = Buffer.concat([prefix, headerJson]);
  const totalBytes = options.totalBytes;
  if (!Number.isSafeInteger(totalBytes) || totalBytes < headerEnvelope.length) {
    throw new Error("Virtual registry total length is invalid.");
  }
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
    if (!match && options.mode !== "ignore-range") {
      res.writeHead(400);
      res.end();
      return;
    }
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
    if (start > end || end >= totalBytes || end - start + 1 > 16 * 1024 * 1024) {
      res.writeHead(416);
      res.end();
      return;
    }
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
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

/**
 * Expanded Multi-Format Zero-Disk Virtual Registry (Workstream 2.6, SYNTHETIC)
 *
 * Serves arbitrary virtual objects (up to 50 GB+ without allocating disk or
 * full-file RAM) via exact byte ranges, plus hostile registry behaviors:
 *   - 429 burst recovery
 *   - slow-loris timeout
 *   - ignored Range / wrong Content-Range / disallowed SSRF redirect
 *   - sparse regions (prefix/tail/injected offsets synthesized on demand)
 */
export interface VirtualObjectSpec {
  totalBytes: number;
  regions: Array<{ offset: number; data: Buffer }>;
  mode?: "range" | "ignore-range" | "wrong-content-range" | "redirect" | "slow-loris" | "burst-429";
  fail429Count?: number;
  slowDelayMs?: number;
}

export interface MultiFormatVirtualRegistryHandle {
  baseUrl: string;
  urlFor: (pathName: string) => string;
  bytes_served: () => number;
  request_count: () => number;
  close: () => Promise<void>;
}

export async function startMultiFormatVirtualRegistry(
  objects: Record<string, VirtualObjectSpec>,
): Promise<MultiFormatVirtualRegistryHandle> {
  let bytesServed = 0;
  let requestCount = 0;
  const attemptsByPath = new Map<string, number>();

  const server = http.createServer((req, res) => {
    requestCount++;
    const reqPath = (req.url || "/").replace(/^\/+/, "").split("?")[0];
    const spec = objects[reqPath];
    if (!spec) {
      res.writeHead(404);
      res.end("not found");
      return;
    }

    const attempts = (attemptsByPath.get(reqPath) ?? 0) + 1;
    attemptsByPath.set(reqPath, attempts);

    if (spec.mode === "burst-429" && attempts <= (spec.fail429Count ?? 2)) {
      res.writeHead(429, { "Retry-After": "0" });
      res.end("rate limited");
      return;
    }

    if (spec.mode === "redirect") {
      res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" });
      res.end();
      return;
    }

    if (spec.mode === "slow-loris") {
      const timer = setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(206, { "Content-Range": `bytes 0-7/${spec.totalBytes}` });
          res.end(Buffer.alloc(8));
        }
      }, spec.slowDelayMs ?? 4_000);
      req.on("close", () => clearTimeout(timer));
      return;
    }

    const range = req.headers.range;
    const match = typeof range === "string" ? range.match(/^bytes=(\d+)-(\d+)$/) : null;
    if (spec.mode === "ignore-range") {
      const body = Buffer.alloc(Math.min(spec.totalBytes, 512));
      bytesServed += body.length;
      res.writeHead(200, { "Content-Length": String(body.length) });
      res.end(body);
      return;
    }
    if (!match) {
      res.writeHead(400);
      res.end();
      return;
    }

    const start = Number(match[1]);
    const end = Number(match[2]);
    if (start > end || end >= spec.totalBytes || end - start + 1 > 16 * 1024 * 1024) {
      res.writeHead(416);
      res.end();
      return;
    }

    const body = Buffer.alloc(end - start + 1, 0);
    for (const region of spec.regions) {
      const regStart = region.offset;
      const regEnd = region.offset + region.data.length;
      const overlapStart = Math.max(start, regStart);
      const overlapEnd = Math.min(end + 1, regEnd);
      if (overlapEnd > overlapStart) {
        region.data.copy(body, overlapStart - start, overlapStart - regStart, overlapEnd - regStart);
      }
    }

    bytesServed += body.length;
    const contentStart = spec.mode === "wrong-content-range" ? start + 1 : start;
    res.writeHead(206, {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(body.length),
      "Content-Range": `bytes ${contentStart}-${end}/${spec.totalBytes}`,
      "Accept-Ranges": "bytes",
    });
    res.end(body);
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    urlFor: (p: string) => `${baseUrl}/${p.replace(/^\/+/, "")}`,
    bytes_served: () => bytesServed,
    request_count: () => requestCount,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

/**
 * Helper to synthesize valid ZIP / PyTorch ZIP byte layouts in memory (including
 * optional duplicate entries, central-vs-local mismatch, lying sizes, or ZIP64).
 */
export function buildVirtualZipArchive(
  entries: Array<{
    name: string;
    data: Buffer;
    lfhNameOverride?: string;
    lfhCompOverride?: number;
    uncompSizeOverride?: number;
    unixMode?: number;
  }>,
  opts: { virtualPaddingBeforeCd?: number; useZip64?: boolean } = {},
): VirtualObjectSpec {
  const regions: Array<{ offset: number; data: Buffer }> = [];
  const cdParts: Buffer[] = [];
  let offset = 0;

  for (const e of entries) {
    const lfhNameBuf = Buffer.from(e.lfhNameOverride ?? e.name, "utf8");
    const cdNameBuf = Buffer.from(e.name, "utf8");
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt32LE(e.lfhCompOverride ?? e.data.length, 18);
    lfh.writeUInt32LE(e.uncompSizeOverride ?? e.data.length, 22);
    lfh.writeUInt16LE(lfhNameBuf.length, 26);

    const entryBlock = Buffer.concat([lfh, lfhNameBuf, e.data]);
    regions.push({ offset, data: entryBlock });

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x031e, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt32LE(e.data.length, 20);
    cdh.writeUInt32LE(e.uncompSizeOverride ?? e.data.length, 24);
    cdh.writeUInt16LE(cdNameBuf.length, 28);
    cdh.writeUInt32LE(((e.unixMode ?? 0o100644) << 16) >>> 0, 38);
    cdh.writeUInt32LE(offset > 0xffffffff ? 0xffffffff : offset, 42);
    cdParts.push(cdh, cdNameBuf);

    offset += entryBlock.length;
  }

  const cdOffset = offset + (opts.virtualPaddingBeforeCd ?? 0);
  const cdBuf = Buffer.concat(cdParts);

  const tailParts: Buffer[] = [cdBuf];
  const eocdOffset = cdOffset + cdBuf.length;

  if (opts.useZip64 || cdOffset > 0xffffffff) {
    const z64 = Buffer.alloc(56);
    z64.writeUInt32LE(0x06064b50, 0);
    z64.writeBigUInt64LE(44n, 4);
    z64.writeUInt16LE(45, 12);
    z64.writeUInt16LE(45, 14);
    z64.writeBigUInt64LE(BigInt(entries.length), 24);
    z64.writeBigUInt64LE(BigInt(entries.length), 32);
    z64.writeBigUInt64LE(BigInt(cdBuf.length), 40);
    z64.writeBigUInt64LE(BigInt(cdOffset), 48);

    const z64Loc = Buffer.alloc(20);
    z64Loc.writeUInt32LE(0x07064b50, 0);
    z64Loc.writeBigUInt64LE(BigInt(eocdOffset), 8);
    z64Loc.writeUInt32LE(1, 16);

    tailParts.push(z64, z64Loc);
  }

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(cdOffset > 0xffffffff ? 0xffffffff : cdOffset, 16);
  tailParts.push(eocd);

  const tailBlock = Buffer.concat(tailParts);
  regions.push({ offset: cdOffset, data: tailBlock });

  return {
    totalBytes: cdOffset + tailBlock.length,
    regions,
  };
}
