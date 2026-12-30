import fs from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { inspectRemoteSafeTensorsHeader } from "../../server/range-scan.ts";
import { inspectByTaxonomy } from "../../server/taxonomy.ts";
import { startVirtualRegistry, type VirtualRegistryHandle } from "../fixtures/virtual_registry.ts";

const servers: VirtualRegistryHandle[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => server.close()));
});

const loopback = { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true, maxBytes: 16 * 1024 * 1024 };

describe("host-only real-model range scan parity (UNVERIFIED_LOCAL in cloud)", () => {
  it("matches the full-file verdict for the local real SafeTensors model", async () => {
    const file = "data/real-models/tiny-random-bert/model.safetensors";
    if (!fs.existsSync(file)) {
      throw new Error(
        `Host-only test requires local real model at '${file}'. Run scripts/verify-host.ps1 on the target host.`,
      );
    }
    const bytes = fs.readFileSync(file);
    const headerLength = Number(bytes.readBigUInt64LE(0));
    const modelHeader = bytes.subarray(8, 8 + headerLength);
    const server = await startVirtualRegistry({ totalBytes: bytes.length, header: modelHeader });
    servers.push(server);
    const range = await inspectRemoteSafeTensorsHeader(server.url, loopback);
    const full = inspectByTaxonomy("model.safetensors", bytes);
    expect(range.verdict).toBe(full.verdict);
    expect(range.coverage_class).toBe("HEADER_ONLY");
    expect(range.bytes_inspected).toBe(8 + headerLength);
    expect(server.bytes_served()).toBe(range.bytes_inspected);
    expect(range.bytes_inspected).toBeLessThan(bytes.length);
  });
});
