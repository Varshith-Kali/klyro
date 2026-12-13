import { describe, expect, it } from "vitest";
import crypto from "node:crypto";
import { Readable } from "node:stream";
import { streamInspectReadable } from "../../server/streaming.ts";

describe("B10: Streaming Performance & 64 MiB Bounded-Memory Proof", () => {
  it("streams 64 MiB in 64 KiB chunks with exact SHA-256, catches chunk-boundary pickle opcode, and bounds heap growth", async () => {
    const TOTAL_BYTES = 64 * 1024 * 1024; // 64 MiB
    const CHUNK_SIZE = 64 * 1024; // 64 KiB
    const TOTAL_CHUNKS = TOTAL_BYTES / CHUNK_SIZE;

    // Plant an inert pickle GLOBAL os.system right across the boundary between chunk 511 and chunk 512!
    const marker = Buffer.from("\x80\x04cos\nsystem\nR.", "latin1");
    const splitIndex = 6; // Splits right inside "cos\nsy" | "stem\nR."
    const markerPartA = marker.subarray(0, splitIndex);
    const markerPartB = marker.subarray(splitIndex);

    const zeroChunk = Buffer.alloc(CHUNK_SIZE, 0x41); // 'A'
    const refHash = crypto.createHash("sha256");

    let produced = 0;
    const stream = new Readable({
      read() {
        if (produced >= TOTAL_CHUNKS) {
          this.push(null);
          return;
        }
        let chunk: Buffer;
        if (produced === 511) {
          chunk = Buffer.from(zeroChunk);
          markerPartA.copy(chunk, CHUNK_SIZE - markerPartA.length);
        } else if (produced === 512) {
          chunk = Buffer.from(zeroChunk);
          markerPartB.copy(chunk, 0);
        } else {
          chunk = zeroChunk;
        }
        refHash.update(chunk);
        produced++;
        this.push(chunk);
      },
    });

    const heapBefore = process.memoryUsage().heapUsed;
    const t0 = performance.now();
    const res = await streamInspectReadable("large_64mib_model.pkl", stream);
    const elapsedMs = performance.now() - t0;
    const heapAfter = process.memoryUsage().heapUsed;
    const expectedSha = refHash.digest("hex");

    const heapDeltaMiB = (heapAfter - heapBefore) / (1024 * 1024);
    const throughputMiBs = 64 / Math.max(0.001, elapsedMs / 1000);

    expect(res.fingerprint.size_bytes).toBe(TOTAL_BYTES);
    expect(res.fingerprint.sha256).toBe(expectedSha);
    expect(res.chunks_processed).toBe(TOTAL_CHUNKS);
    expect(res.findings.length).toBe(1);
    expect(res.findings[0].rule_id).toBe("WDN-PKL-001");
    expect(res.findings[0].title).toContain("os.system");
    // Bounded memory proof: streaming 64 MiB must NOT retain the 64 MiB payload on the JS heap
    expect(heapDeltaMiB).toBeLessThan(48);

    console.info(
      `[B10 MEASURED] 64 MiB stream: elapsed=${elapsedMs.toFixed(1)}ms throughput=${throughputMiBs.toFixed(1)} MiB/s heapDelta=${heapDeltaMiB.toFixed(2)} MiB`,
    );
  }, 30_000);
});
