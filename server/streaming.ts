import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Readable } from "node:stream";
import {
  detectModelFormat,
  escapeLogControlChars,
  WARDEN_VERSION,
  type ArtifactFingerprint,
  type Severity,
} from "./scanner.ts";
import { computeFindingFingerprint, type ExtendedFinding } from "./verdict.ts";

const UNSAFE_GLOBALS_STREAM: Array<[string, string, Severity]> = [
  ["os", "system", "critical"],
  ["posix", "system", "critical"],
  ["nt", "system", "critical"],
  ["subprocess", "Popen", "critical"],
  ["subprocess", "call", "critical"],
  ["subprocess", "run", "critical"],
  ["subprocess", "check_output", "critical"],
  ["builtins", "eval", "critical"],
  ["builtins", "exec", "critical"],
];

/**
 * Bounded-memory streaming SHA-256, Shannon entropy, magic format detection,
 * and sliding-window pickle GLOBAL opcode scanner.
 * Processes arbitrary multi-GB streams in 64 KiB chunks with O(1) memory overhead.
 */
export async function streamInspectReadable(
  fileName: string,
  stream: Readable,
  opts: { chunkOverlapBytes?: number; sourceRef?: string } = {},
): Promise<{
  fingerprint: ArtifactFingerprint;
  findings: ExtendedFinding[];
  chunks_processed: number;
}> {
  const overlapLen = Math.max(256, opts.chunkOverlapBytes ?? 512);
  const hash = crypto.createHash("sha256");
  const byteCounts = new Float64Array(256);
  let totalBytes = 0;
  let chunksProcessed = 0;
  let headerBytes: Buffer = Buffer.alloc(0);
  let tailOverlap: Buffer = Buffer.alloc(0);
  let sawReduce = false;

  const matchedHits: Array<{ mod: string; fn: string; sev: Severity; offset: number }> = [];
  const seenKeys = new Set<string>();

  for await (const rawChunk of stream) {
    const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
    chunksProcessed++;
    hash.update(chunk);

    if (headerBytes.length < 128) {
      const needed = 128 - headerBytes.length;
      headerBytes = Buffer.concat([headerBytes, chunk.subarray(0, needed)]);
    }

    for (let i = 0; i < chunk.length; i++) {
      byteCounts[chunk[i]]++;
    }
    if (!sawReduce && chunk.includes(0x52)) {
      sawReduce = true;
    }

    // Sliding window across chunk boundary to catch opcodes spanning chunk edges
    const windowBuf = tailOverlap.length > 0 ? Buffer.concat([tailOverlap, chunk]) : chunk;
    const windowBaseOffset = totalBytes - tailOverlap.length;

    for (let i = 0; i < windowBuf.length; i++) {
      if (windowBuf[i] === 0x63) {
        const nl1 = windowBuf.indexOf(0x0a, i + 1);
        if (nl1 > i + 1 && nl1 - (i + 1) <= 64) {
          const nl2 = windowBuf.indexOf(0x0a, nl1 + 1);
          if (nl2 > nl1 + 1 && nl2 - (nl1 + 1) <= 64) {
            const mod = windowBuf.subarray(i + 1, nl1).toString("ascii");
            const fn = windowBuf.subarray(nl1 + 1, nl2).toString("ascii");
            for (const [badMod, badFn, sev] of UNSAFE_GLOBALS_STREAM) {
              if (mod === badMod && fn === badFn) {
                const absOffset = windowBaseOffset + i;
                const key = `${mod}.${fn}:${absOffset}`;
                if (!seenKeys.has(key)) {
                  seenKeys.add(key);
                  matchedHits.push({ mod, fn, sev, offset: absOffset });
                }
              }
            }
          }
        }
      }
    }

    totalBytes += chunk.length;
    tailOverlap =
      windowBuf.length > overlapLen
        ? Buffer.from(windowBuf.subarray(windowBuf.length - overlapLen))
        : Buffer.from(windowBuf);
  }

  let entropy = 0;
  if (totalBytes > 0) {
    for (let i = 0; i < 256; i++) {
      if (byteCounts[i] > 0) {
        const p = byteCounts[i] / totalBytes;
        entropy -= p * Math.log2(p);
      }
    }
  }
  const roundedEntropy = Math.round(entropy * 1000) / 1000;
  const sha256 = hash.digest("hex");

  const fp: ArtifactFingerprint = {
    file_name: escapeLogControlChars(path.basename(fileName)),
    sha256,
    size_bytes: totalBytes,
    format: detectModelFormat(fileName, headerBytes),
    shannon_entropy: roundedEntropy,
    entropy_anomaly: totalBytes > 4096 && roundedEntropy > 7.98,
    cache_hit: false,
    source_ref: opts.sourceRef,
  };

  const findings: ExtendedFinding[] = matchedHits.map((hit) => {
    const title = `Unsafe pickle operator: ${hit.mod}.${hit.fn}`;
    return {
      id: `FND-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`,
      rule_id: "WDN-PKL-001",
      detector: "pickle_global",
      fingerprint: computeFindingFingerprint(sha256, "deserialization", title, "WDN-PKL-001"),
      severity: hit.sev,
      category: "deserialization",
      title,
      tool: "warden-native-streaming",
      tool_version: WARDEN_VERSION,
      artifact_hash: sha256,
      evidence: [`GLOBAL ${hit.mod}.${hit.fn} at byte offset ${hit.offset} (REDUCE present: ${sawReduce})`],
      remediation: "Convert weights to SafeTensors (.safetensors) and prohibit untrusted pickle deserialization.",
      owasp_llm_top10: "LLM05: Supply Chain Vulnerabilities",
      mitre_atlas: "AML.T0010: ML Supply Chain Compromise",
      cwe: "CWE-502: Deserialization of Untrusted Data",
    };
  });

  return { fingerprint: fp, findings, chunks_processed: chunksProcessed };
}

export async function streamInspectFile(filePath: string, sourceRef?: string) {
  const rs = fs.createReadStream(filePath, { highWaterMark: 64 * 1024 });
  return streamInspectReadable(path.basename(filePath), rs, { sourceRef });
}
