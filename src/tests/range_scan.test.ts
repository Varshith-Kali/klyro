import { fingerprintBuffer, staticInspectBytes } from "../../server/scanner.ts";
import fs from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { inspectRemoteSafeTensorsHeader, RangeReadError } from "../../server/range-scan.ts";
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
