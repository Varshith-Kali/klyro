import {parseStrictJsonObject} from "./strict-json.ts";
import {inspectGgufLayout} from "./gguf-layout.ts";
import crypto from "node:crypto";
import {inspectRemotePayload} from "./remote-payload.ts";
import {OnnxStreamAnalyzer} from "./onnx-stream-analysis.ts";
import {TensorStreamAnalyzer} from "./tensor-stream-analysis.ts";
import path from "node:path";
import zlib from "node:zlib";
import { analyzePickleBytesStatic, type SeverityLadderLevel } from "./pickle-engine.ts";
import {
  inspectRemoteSafeTensorsHeader,
  readHttpRange,
  type RangeReadOptions,
} from "./range-scan.ts";
import type { WorkerFinding } from "./workers/tool-worker-protocol.ts";

/**
 * Production Tiered Large-Model Range Scanner (Workstream 2.1–2.5)
 *
 * Inspects multi-GB remote model artifacts via bounded HTTP Range requests
 * with ZERO scratch disk growth and explicit per-file coverage classes:
 *   - FULL: every byte inspected
 *   - STRUCTURAL: archive directory + all executable/code/pickle members inspected, tensor blobs skipped
 *   - HEADER_ONLY: bounded format header/metadata/graph inspected, weight payload skipped
 *   - PARTIAL: streamed scan halted at configured time/byte budget
 *   - NOT_INSPECTED: unsupported or refused format
 *
 * Policy invariant: HEADER_ONLY and PARTIAL NEVER masquerade as an unqualified
 * full CLEAN scan; `undetectable_classes` is always explicitly surfaced.
 */

export type CoverageClass = "FULL" | "STRUCTURAL" | "HEADER_ONLY" | "PARTIAL" | "NOT_INSPECTED";

export type IntegrityStatus = "matched" | "mismatched" | "not_verifiable";

export interface TieredScanFinding {
  code: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  category: string;
  title: string;
  evidence: string[];
}

export interface TieredFileScanResult {
  file_name: string;
  format:
    | "safetensors"
    | "pytorch_zip"
    | "gguf"
    | "onnx"
    | "onnx_external_data"
    | "keras_zip"
    | "keras_h5"
    | "tf_savedmodel"
    | "config_code"
    | "legacy_pickle"
    | "unknown";
  tier_used: 0 | 1 | 2 | 3;
  coverage_class: CoverageClass;
  severity_ladder: SeverityLadderLevel;
  bytes_inspected: number;
  bytes_skipped: number;
  total_bytes: number;
  range_requests: number;
  coverage_reason: string;
  undetectable_classes: string[];
  integrity: {
    status: IntegrityStatus;
    algorithm: "sha256" | "git_blob_sha1" | "none";
    expected: string | null;
    computed: string | null;
    note: string;
  };
  findings: TieredScanFinding[];
  metadata?: Record<string, unknown>;
}

const DEFAULT_UNDETECTABLE_HEADER = [
  "weight_level_neural_backdoors",
  "data_poisoning_inside_float_tensors",
  "steganographic_payloads_inside_unscanned_tensor_blobs",
];

function computeGitBlobSha1(bytes: Buffer): string {
  const header = Buffer.from(`blob ${bytes.length}\0`, "ascii");
  return crypto.createHash("sha1").update(header).update(bytes).digest("hex");
}

export function verifyArtifactIntegrity(
  fullBytes: Buffer | null,
  meta: { expectedSha256?: string | null; expectedGitBlobSha1?: string | null; isXetOpaqueEtag?: boolean },
): TieredFileScanResult["integrity"] {
  if (!fullBytes) {
    return {
      status: "not_verifiable",
      algorithm: meta.expectedSha256 ? "sha256" : meta.expectedGitBlobSha1 ? "git_blob_sha1" : "none",
      expected: meta.expectedSha256 || meta.expectedGitBlobSha1 || null,
      computed: null,
      note: "Range-only scan did not download full file payload; digest requires full-file read or Hub LFS metadata.",
    };
  }
  if (meta.expectedSha256 && /^[0-9a-f]{64}$/i.test(meta.expectedSha256)) {
    const computed = crypto.createHash("sha256").update(fullBytes).digest("hex");
    const matched = computed === meta.expectedSha256.toLowerCase();
    return {
      status: matched ? "matched" : "mismatched",
      algorithm: "sha256",
      expected: meta.expectedSha256.toLowerCase(),
      computed,
      note: matched ? "SHA-256 verified against Hub LFS/file metadata." : "SHA-256 MISMATCH against expected metadata!",
    };
  }
  if (meta.expectedGitBlobSha1 && /^[0-9a-f]{40}$/i.test(meta.expectedGitBlobSha1)) {
    const computed = computeGitBlobSha1(fullBytes);
    const matched = computed === meta.expectedGitBlobSha1.toLowerCase();
    return {
      status: matched ? "matched" : "mismatched",
      algorithm: "git_blob_sha1",
      expected: meta.expectedGitBlobSha1.toLowerCase(),
      computed,
      note: matched ? "Non-LFS git-blob SHA-1 verified." : "Git-blob SHA-1 MISMATCH!",
    };
  }
  const computed = crypto.createHash("sha256").update(fullBytes).digest("hex");
  return {
    status: "not_verifiable",
    algorithm: "sha256",
    expected: null,
    computed,
    note: meta.isXetOpaqueEtag
      ? "Hub Xet ETag is opaque and does not equal byte SHA-256; computed local SHA-256 only."
      : "No authoritative content digest published in registry metadata; computed local SHA-256 only.",
  };
}

function workerFindingsToTiered(wf: WorkerFinding[]): TieredScanFinding[] {
  return wf.map((f) => ({
    code: f.code,
    severity: f.severity,
    category: f.category,
    title: f.title,
    evidence: f.evidence,
  }));
}

function ladderFromFindings(findings: TieredScanFinding[], fallback: SeverityLadderLevel = "CLEAN"): SeverityLadderLevel {
  if (findings.some((f) => f.severity === "critical")) return "MALICIOUS";
  if (findings.some((f) => f.severity === "high")) return "SUSPICIOUS";
  if (findings.some((f) => f.severity === "medium")) return "REVIEW";
  if (findings.some((f) => f.severity === "low" || f.severity === "info")) return "INFO";
  return fallback;
}

/**
 * 2.2a — SafeTensors sharded index audit (missing, extra, inconsistent shards across any count)
 */
export interface TensorNameInventory {count:number;sha256:string;names?:ReadonlySet<string>}
export function tensorNameInventory(names:string[],retainNames=false):TensorNameInventory{
  return {count:names.length,sha256:crypto.createHash('sha256').update(JSON.stringify([...names].sort())).digest('hex'),...(retainNames?{names:new Set(names)}:{})};
}
export function auditSafeTensorsShardIndex(
  indexJsonText: string,
  presentShards: string[],
  headerInventories?:Map<string,TensorNameInventory>,
): {
  valid: boolean;
  referenced_shards: string[];
  missing_shards: string[];
  extra_shards: string[];
  inconsistent_paths: string[];
  findings: TieredScanFinding[];
  tensor_mapping?:{status:'MATCHED'|'MISMATCHED'|'PARTIAL';referenced_tensors:number;checked_tensors:number;checked_shards:number;mismatched_shards:string[];unverified_shards:string[];extra_tensors:number};
} {
  const findings: TieredScanFinding[] = [];
  let parsed: { weight_map?: Record<string, unknown> };
  try {
    parsed = parseStrictJsonObject(indexJsonText) as { weight_map?: Record<string, unknown> };
  } catch (err) {
    findings.push({
      code: "ST-IDX-INVALID-JSON",
      severity: "high",
      category: "artifact_integrity",
      title: "Malformed SafeTensors shard index JSON",
      evidence: [err instanceof Error ? err.message : String(err)],
    });
    return {
      valid: false,
      referenced_shards: [],
      missing_shards: [],
      extra_shards: [],
      inconsistent_paths: [],
      findings,
    };
  }

  const weightMap = parsed?.weight_map;
  if (!weightMap || typeof weightMap !== "object" || Array.isArray(weightMap)||Object.keys(weightMap).length===0) {
    findings.push({
      code: "ST-IDX-NO-WEIGHT-MAP",
      severity: "high",
      category: "artifact_integrity",
      title: "SafeTensors index missing weight_map object",
      evidence: ["missing_field=weight_map"],
    });
    return {
      valid: false,
      referenced_shards: [],
      missing_shards: [],
      extra_shards: [],
      inconsistent_paths: [],
      findings,
    };
  }

  const referencedSet = new Set<string>();
  const inconsistent: string[] = [];
  const expectedNames=new Map<string,string[]>();
  for (const [tensor, shard] of Object.entries(weightMap)) {
    if (typeof shard !== "string" || !shard.trim()) {
      inconsistent.push(tensor);
      continue;
    }
    if (shard.includes("..") || shard.startsWith("/") || shard.includes("\\")) {
      inconsistent.push(`${tensor}->${shard}`);
      findings.push({
        code: "ST-IDX-TRAVERSAL",
        severity: "critical",
        category: "artifact_integrity",
        title: `Shard index references traversal/unsafe path: ${shard}`,
        evidence: [`tensor=${tensor}`, `shard=${shard}`],
      });
    }
    referencedSet.add(shard);
    const names=expectedNames.get(shard)||[];names.push(tensor);expectedNames.set(shard,names);
  }

  const presentSet = new Set(presentShards);
  const referenced = Array.from(referencedSet).sort();
  const missing = referenced.filter((s) => !presentSet.has(s));
  const extra = Array.from(presentSet)
    .filter((s) => s.endsWith(".safetensors") && !referencedSet.has(s))
    .sort();

  if (missing.length > 0) {
    findings.push({
      code: "ST-IDX-MISSING-SHARDS",
      severity: "high",
      category: "artifact_integrity",
      title: `Sharded SafeTensors index is missing ${missing.length} referenced shard(s)`,
      evidence: [`missing=${missing.slice(0, 10).join(",")}`, `referenced_total=${referenced.length}`],
    });
  }
  if (extra.length > 0) {
    findings.push({
      code: "ST-IDX-EXTRA-SHARDS",
      severity: "info",
      category: "artifact_integrity",
      title: `Repository contains ${extra.length} unreferenced SafeTensors file(s); these may be alternative model variants and need separate inspection`,
      evidence: [`extra=${extra.slice(0, 10).join(",")}`],
    });
  }

  let tensorMapping:ReturnType<typeof auditSafeTensorsShardIndex>['tensor_mapping'];
  if(headerInventories){
    const mismatched:string[]=[],unverified:string[]=[];
    let checkedTensors=0,checkedShards=0,extraTensors=0;
    for(const [shard,names]of expectedNames){
      const actual=headerInventories.get(shard);
      if(!actual){unverified.push(shard);continue;}
      const expected=tensorNameInventory(names);checkedTensors+=expected.count;checkedShards++;
      if(actual.count!==expected.count||actual.sha256!==expected.sha256){
        if(actual.names&&names.every(name=>actual.names!.has(name)))extraTensors+=actual.count-expected.count;
        else mismatched.push(shard);
      }
    }
    if(mismatched.length)findings.push({code:'ST-IDX-TENSOR-MAP-MISMATCH',severity:'medium',category:'artifact_integrity',title:`SafeTensors index tensor names differ from ${mismatched.length} validated shard header(s)`,evidence:[`shards=${mismatched.slice(0,10).join(',')}`,'Mapped tensor names could not all be matched to their declared header; review the index before loading.']});
    if(unverified.length)findings.push({code:'ST-IDX-TENSOR-MAP-UNVERIFIED',severity:'medium',category:'coverage_gap',title:`Tensor mapping could not be checked for ${unverified.length} referenced shard(s)`,evidence:[`shards=${unverified.slice(0,10).join(',')}`]});
    if(extraTensors>0)findings.push({code:'ST-IDX-EXTRA-TENSORS',severity:'info',category:'artifact_integrity',title:`Validated shard headers contain ${extraTensors} additional tensor names outside the index`,evidence:['All mapped tensor names in these shards exist; additional tensors may be intentionally unreferenced.']});
    tensorMapping={status:mismatched.length?'MISMATCHED':unverified.length?'PARTIAL':'MATCHED',referenced_tensors:Object.keys(weightMap).length,checked_tensors:checkedTensors,checked_shards:checkedShards,mismatched_shards:mismatched,unverified_shards:unverified,extra_tensors:extraTensors};
  }

  return {
    valid: missing.length === 0 && inconsistent.length === 0 && (!tensorMapping||tensorMapping.status==='MATCHED'),
    referenced_shards: referenced,
    missing_shards: missing,
    extra_shards: extra,
    inconsistent_paths: inconsistent,
    findings,
    ...(tensorMapping?{tensor_mapping:tensorMapping}:{}),
  };
}

/**
 * 2.2b — PyTorch ZIP / Keras ZIP range inspection:
 * Reads EOCD (tail 64 KiB) + ZIP64 EOCD + Central Directory via HTTP range requests,
 * validates duplicate entries, zip-slip, symlinks, nested archives, central-vs-local
 * header mismatches, and lying sizes, then range-fetches ONLY pickle members (or
 * config.json for .keras) into memory with ZERO temp files.
 */
interface ParsedCdEntry {
  name: string;
  compressionMethod: number;
  compSize: number;
  uncompSize: number;
  localHeaderOffset: number;
  unixMode: number;
}

function parseZip64Extra(extra: Buffer, needUncomp: boolean, needComp: boolean, needOffset: boolean) {
  let pos = 0;
  let uncomp: number | null = null;
  let comp: number | null = null;
  let lfhOff: number | null = null;
  while (pos + 4 <= extra.length) {
    const tag = extra.readUInt16LE(pos);
    const size = extra.readUInt16LE(pos + 2);
    pos += 4;
    if (pos + size > extra.length) break;
    if (tag === 0x0001) {
      let cur = pos;
      if (needUncomp && cur + 8 <= pos + size) {
        uncomp = Number(extra.readBigUInt64LE(cur));
        cur += 8;
      }
      if (needComp && cur + 8 <= pos + size) {
        comp = Number(extra.readBigUInt64LE(cur));
        cur += 8;
      }
      if (needOffset && cur + 8 <= pos + size) {
        lfhOff = Number(extra.readBigUInt64LE(cur));
      }
      break;
    }
    pos += size;
  }
  return { uncomp, comp, lfhOff };
}

export async function scanRemoteZipModel(
  url: string,
  fileName: string,
  totalBytes: number,
  options: RangeReadOptions,
  kind: "pytorch_zip" | "keras_zip" = "pytorch_zip",
): Promise<TieredFileScanResult> {
  const findings: TieredScanFinding[] = [];
  let bytesInspected = 0;
  let rangeRequests = 0;

  if (totalBytes < 22) {
    findings.push({
      code: "ZIP-TRUNCATED",
      severity: "high",
      category: "artifact_integrity",
      title: "ZIP archive smaller than 22-byte EOCD minimum",
      evidence: [`total_bytes=${totalBytes}`],
    });
    return {
      file_name: fileName,
      format: kind,
      tier_used: 0,
      coverage_class: "HEADER_ONLY",
      severity_ladder: "SUSPICIOUS",
      bytes_inspected: 0,
      bytes_skipped: totalBytes,
      total_bytes: totalBytes,
      range_requests: 0,
      coverage_reason: "Truncated ZIP archive",
      undetectable_classes: DEFAULT_UNDETECTABLE_HEADER,
      integrity: verifyArtifactIntegrity(null, {}),
      findings,
    };
  }

  // Step 1: Fetch tail window (up to 64 KiB + 22) to locate EOCD & ZIP64 locator
  const tailLen = Math.min(totalBytes, 65_557);
  const tailStart = totalBytes - tailLen;
  const tailRes = await readHttpRange(url, tailStart, totalBytes - 1, options);
  rangeRequests++;
  bytesInspected += tailRes.bytes.length;
  const tail = tailRes.bytes;

  let eocdPos = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === 0x06054b50) {
      eocdPos = i;
      break;
    }
  }

  if (eocdPos === -1) {
    findings.push({
      code: "ZIP-MISSING-EOCD",
      severity: "high",
      category: "artifact_integrity",
      title: "ZIP archive missing End-of-Central-Directory (EOCD) record",
      evidence: [`tail_scanned=${tail.length}`],
    });
    return {
      file_name: fileName,
      format: kind,
      tier_used: 0,
      coverage_class: "HEADER_ONLY",
      severity_ladder: "SUSPICIOUS",
      bytes_inspected: bytesInspected,
      bytes_skipped: Math.max(0, totalBytes - bytesInspected),
      total_bytes: totalBytes,
      range_requests: rangeRequests,
      coverage_reason: "Missing EOCD record",
      undetectable_classes: DEFAULT_UNDETECTABLE_HEADER,
      integrity: verifyArtifactIntegrity(null, {}),
      findings,
    };
  }

  let cdSize = tail.readUInt32LE(eocdPos + 12);
  let cdOffset = tail.readUInt32LE(eocdPos + 16);

  // Check ZIP64 EOCD Locator (20 bytes immediately preceding EOCD)
  if (eocdPos >= 20 && tail.readUInt32LE(eocdPos - 20) === 0x07064b50) {
    const zip64EocdOffsetBig = tail.readBigUInt64LE(eocdPos - 12);
    if (zip64EocdOffsetBig > BigInt(totalBytes - 56)) {
      findings.push({
        code: "ZIP64-OOB-OFFSET",
        severity: "high",
        category: "artifact_integrity",
        title: "ZIP64 EOCD locator points outside archive bounds",
        evidence: [`zip64_offset=${zip64EocdOffsetBig.toString()}`, `total_bytes=${totalBytes}`],
      });
    } else {
      const z64Off = Number(zip64EocdOffsetBig);
      let z64Buf: Buffer;
      if (z64Off >= tailStart && z64Off + 56 <= totalBytes) {
        z64Buf = tail.subarray(z64Off - tailStart, z64Off - tailStart + 56);
      } else {
        const z64Res = await readHttpRange(url, z64Off, z64Off + 55, options);
        rangeRequests++;
        bytesInspected += z64Res.bytes.length;
        z64Buf = z64Res.bytes;
      }
      if (z64Buf.length >= 56 && z64Buf.readUInt32LE(0) === 0x06064b50) {
        cdSize = Number(z64Buf.readBigUInt64LE(40));
        cdOffset = Number(z64Buf.readBigUInt64LE(48));
      }
    }
  }

  const MAX_CD_BYTES = 16 * 1024 * 1024;
  if (!Number.isSafeInteger(cdOffset) || !Number.isSafeInteger(cdSize) || cdSize <= 0 || cdSize > MAX_CD_BYTES || cdOffset + cdSize > totalBytes) {
    findings.push({
      code: "ZIP-CD-BOUNDS",
      severity: "high",
      category: "artifact_integrity",
      title: "ZIP Central Directory offset/size exceeds archive bounds or 16 MiB safety cap",
      evidence: [`cd_offset=${cdOffset}`, `cd_size=${cdSize}`, `total_bytes=${totalBytes}`],
    });
    return {
      file_name: fileName,
      format: kind,
      tier_used: 1,
      coverage_class: "HEADER_ONLY",
      severity_ladder: "SUSPICIOUS",
      bytes_inspected: bytesInspected,
      bytes_skipped: Math.max(0, totalBytes - bytesInspected),
      total_bytes: totalBytes,
      range_requests: rangeRequests,
      coverage_reason: "Central Directory bounds violated",
      undetectable_classes: DEFAULT_UNDETECTABLE_HEADER,
      integrity: verifyArtifactIntegrity(null, {}),
      findings,
    };
  }

  // Step 2: Obtain Central Directory bytes (reuse tail if already covered)
  let cdBuf: Buffer;
  if (cdOffset >= tailStart && cdOffset + cdSize <= totalBytes) {
    cdBuf = tail.subarray(cdOffset - tailStart, cdOffset - tailStart + cdSize);
  } else {
    const cdRes = await readHttpRange(url, cdOffset, cdOffset + cdSize - 1, options);
    rangeRequests++;
    bytesInspected += cdRes.bytes.length;
    cdBuf = cdRes.bytes;
  }

  // Step 3: Walk Central Directory entries statically
  const entries: ParsedCdEntry[] = [];
  const seenNames = new Map<string, number>();
  let pos = 0;
  while (pos + 46 <= cdBuf.length && entries.length < 16_384) {
    if (cdBuf.readUInt32LE(pos) !== 0x02014b50) break;
    const compMethod = cdBuf.readUInt16LE(pos + 10);
    let compSize = cdBuf.readUInt32LE(pos + 20);
    let uncompSize = cdBuf.readUInt32LE(pos + 24);
    const nameLen = cdBuf.readUInt16LE(pos + 28);
    const extraLen = cdBuf.readUInt16LE(pos + 30);
    const commentLen = cdBuf.readUInt16LE(pos + 32);
    const extAttr = cdBuf.readUInt32LE(pos + 38);
    let localOff = cdBuf.readUInt32LE(pos + 42);
    const nameStart = pos + 46;
    const nameEnd = nameStart + nameLen;
    if (nameEnd + extraLen + commentLen > cdBuf.length) break;

    const name = cdBuf.subarray(nameStart, nameEnd).toString("utf8");
    const extra = cdBuf.subarray(nameEnd, nameEnd + extraLen);
    if (uncompSize === 0xffffffff || compSize === 0xffffffff || localOff === 0xffffffff) {
      const z64 = parseZip64Extra(extra, uncompSize === 0xffffffff, compSize === 0xffffffff, localOff === 0xffffffff);
      if (z64.uncomp !== null) uncompSize = z64.uncomp;
      if (z64.comp !== null) compSize = z64.comp;
      if (z64.lfhOff !== null) localOff = z64.lfhOff;
    }

    const unixMode = (extAttr >>> 16) & 0xf000;
    entries.push({ name, compressionMethod: compMethod, compSize, uncompSize, localHeaderOffset: localOff, unixMode });

    // Security checks on Central Directory metadata
    const count = (seenNames.get(name) ?? 0) + 1;
    seenNames.set(name, count);
    if (count === 2) {
      findings.push({
        code: "ZIP-DUPLICATE-ENTRY",
        severity: "high",
        category: "archive_security",
        title: `Duplicate ZIP entry detected (parser-differential evasion risk): ${name}`,
        evidence: [`entry=${name}`],
      });
    }
    if (name.includes("..") || name.startsWith("/") || name.startsWith("\\") || /^[a-zA-Z]:/.test(name)) {
      findings.push({
        code: "ZIP-SLIP",
        severity: "critical",
        category: "archive_security",
        title: `Zip-Slip path traversal entry detected: ${name}`,
        evidence: [`entry=${name}`],
      });
    }
    if (unixMode === 0xa000) {
      findings.push({
        code: "ZIP-SYMLINK",
        severity: "high",
        category: "archive_security",
        title: `POSIX symlink entry inside archive: ${name}`,
        evidence: [`entry=${name}`, `unix_mode=0${((extAttr >>> 16) & 0xffff).toString(8)}`],
      });
    }
    if (/\.(zip|tar|tgz|tar\.gz|7z|rar)$/i.test(name)) {
      findings.push({
        code: "ZIP-NESTED-ARCHIVE",
        severity: "medium",
        category: "archive_security",
        title: `Nested archive inside model package: ${name}`,
        evidence: [`entry=${name}`],
      });
    }
    if (compSize > 0 && uncompSize / compSize > 100 && uncompSize > 50 * 1024 * 1024) {
      findings.push({
        code: "ZIP-BOMB",
        severity: "high",
        category: "archive_security",
        title: `Suspicious decompression ratio (${Math.round(uncompSize / compSize)}x) on entry: ${name}`,
        evidence: [`entry=${name}`, `comp=${compSize}`, `uncomp=${uncompSize}`],
      });
    }
    if (localOff < 0 || localOff + 30 + compSize > totalBytes) {
      findings.push({
        code: "ZIP-LYING-SIZE",
        severity: "high",
        category: "archive_security",
        title: `ZIP member declares out-of-bounds offset or size: ${name}`,
        evidence: [`entry=${name}`, `offset=${localOff}`, `comp=${compSize}`, `total=${totalBytes}`],
      });
    }

    pos = nameEnd + extraLen + commentLen;
  }

  // Step 4: Range-fetch ONLY security-relevant members (pickle members or Keras config.json) in memory!
  const targetMembers = entries.filter((e) => {
    const low = e.name.toLowerCase();
    if (kind === "keras_zip") return low.endsWith("config.json") || low.endsWith(".pkl") || low.endsWith(".pickle");
    return low.endsWith(".pkl") || low.endsWith(".pickle") || low.endsWith(".py");
  });

  const pickleBuffers: Buffer[] = [];
  const MAX_MEMBER_FETCH = 8 * 1024 * 1024;
  for (const member of targetMembers) {
    if (member.compSize > MAX_MEMBER_FETCH || member.localHeaderOffset + 30 > totalBytes) {
      findings.push({
        code: "ZIP-MEMBER-TOO-LARGE",
        severity: "medium",
        category: "archive_security",
        title: `Security-relevant member exceeds 8 MiB in-memory range cap: ${member.name}`,
        evidence: [`member=${member.name}`, `comp_size=${member.compSize}`],
      });
      continue;
    }

    // Fetch local file header + member data in ONE bounded range request
    const lfhHeaderEnd = Math.min(totalBytes - 1, member.localHeaderOffset + 30 + member.name.length + 256 + member.compSize - 1);
    const lfhRes = await readHttpRange(url, member.localHeaderOffset, lfhHeaderEnd, options);
    rangeRequests++;
    bytesInspected += lfhRes.bytes.length;
    const buf = lfhRes.bytes;

    if (buf.length < 30 || buf.readUInt32LE(0) !== 0x04034b50) {
      findings.push({
        code: "ZIP-LOCAL-HEADER-INVALID",
        severity: "high",
        category: "archive_security",
        title: `Missing or corrupt Local File Header for member: ${member.name}`,
        evidence: [`member=${member.name}`, `offset=${member.localHeaderOffset}`],
      });
      continue;
    }

    const lfhMethod = buf.readUInt16LE(8);
    const lfhComp = buf.readUInt32LE(18);
    const lfhUncomp = buf.readUInt32LE(22);
    const lfhNameLen = buf.readUInt16LE(26);
    const lfhExtraLen = buf.readUInt16LE(28);
    const lfhName = buf.subarray(30, 30 + lfhNameLen).toString("utf8");

    // Central vs Local header mismatch check (anti-evasion!)
    if (
      lfhName !== member.name ||
      lfhMethod !== member.compressionMethod ||
      (lfhComp !== 0 && lfhComp !== 0xffffffff && lfhComp !== member.compSize) ||
      (lfhUncomp !== 0 && lfhUncomp !== 0xffffffff && lfhUncomp !== member.uncompSize)
    ) {
      findings.push({
        code: "ZIP-HEADER-MISMATCH",
        severity: "high",
        category: "archive_security",
        title: `Central-directory vs Local-header mismatch (evasion attempt) on member: ${member.name}`,
        evidence: [
          `cd_name=${member.name}`,
          `lfh_name=${lfhName}`,
          `cd_comp=${member.compSize}`,
          `lfh_comp=${lfhComp}`,
        ],
      });
    }

    const dataStart = 30 + lfhNameLen + lfhExtraLen;
    let rawMember = buf.subarray(dataStart, dataStart + member.compSize);
    if (dataStart + member.compSize > buf.length) {
      // Extra field was larger than 256B estimate; fetch exact payload slice
      const exactStart = member.localHeaderOffset + dataStart;
      const exactRes = await readHttpRange(url, exactStart, exactStart + member.compSize - 1, options);
      rangeRequests++;
      bytesInspected += exactRes.bytes.length;
      rawMember = exactRes.bytes;
    }

    let payloadBytes: Buffer;
    if (member.compressionMethod === 0) {
      payloadBytes = rawMember;
    } else if (member.compressionMethod === 8) {
      try {
        payloadBytes = zlib.inflateRawSync(rawMember, { maxOutputLength: MAX_MEMBER_FETCH });
      } catch (err) {
        findings.push({
          code: "ZIP-DECOMPRESS-ERROR",
          severity: "high",
          category: "archive_security",
          title: `Failed to decompress member ${member.name} within 8 MiB ceiling`,
          evidence: [err instanceof Error ? err.message : String(err)],
        });
        continue;
      }
      if (member.uncompSize > 0 && payloadBytes.length !== member.uncompSize) {
        findings.push({
          code: "ZIP-LYING-UNCOMP-SIZE",
          severity: "high",
          category: "archive_security",
          title: `Member ${member.name} actual decompressed size (${payloadBytes.length}) mismatches header (${member.uncompSize})`,
          evidence: [`actual=${payloadBytes.length}`, `declared=${member.uncompSize}`],
        });
      }
    } else {
      findings.push({
        code: "ZIP-UNSUPPORTED-COMP",
        severity: "medium",
        category: "archive_security",
        title: `Unsupported ZIP compression method ${member.compressionMethod} on ${member.name}`,
        evidence: [`method=${member.compressionMethod}`],
      });
      continue;
    }

    if (member.name.toLowerCase().endsWith("config.json")) {
      const cfgText = payloadBytes.toString("utf8");
      if (/"class_name"\s*:\s*"Lambda"|marshal\.loads|__reduce__|eval\(|exec\(|os\.system/i.test(cfgText)) {
        findings.push({
          code: "KERAS-LAMBDA-EXEC",
          severity: "critical",
          category: "deserialization",
          title: `Keras config.json contains executable Lambda / unsafe deserialization construct`,
          evidence: [`member=${member.name}`],
        });
      }
    } else if (member.name.toLowerCase().endsWith(".py")) {
      const pyText = payloadBytes.toString("utf8");
      if (/\b(os\.system|subprocess\.|eval\(|exec\(|__import__)\b/.test(pyText)) {
        findings.push({
          code: "ZIP-CODE-EXEC",
          severity: "high",
          category: "custom_code",
          title: `Embedded Python member ${member.name} invokes dangerous execution primitive`,
          evidence: [`member=${member.name}`],
        });
      }
    } else {
      pickleBuffers.push(payloadBytes);
      const pklRes = analyzePickleBytesStatic(payloadBytes);
      findings.push(...workerFindingsToTiered(pklRes.findings));
    }
  }

  // Split-pickle cross-member check (concatenated fragments across multiple .pkl members)
  if (pickleBuffers.length > 1) {
    const combined = Buffer.concat(pickleBuffers);
    const combinedRes = analyzePickleBytesStatic(combined);
    const existingTitles = new Set(findings.map((f) => f.title));
    for (const f of workerFindingsToTiered(combinedRes.findings)) {
      if (!existingTitles.has(f.title)) {
        findings.push({
          ...f,
          code: "PKL-SPLIT-MEMBER",
          title: `Split-pickle across archive members: ${f.title}`,
        });
      }
    }
  }

  const coverage: CoverageClass = bytesInspected >= totalBytes ? "FULL" : "STRUCTURAL";
  return {
    file_name: fileName,
    format: kind,
    tier_used: 1,
    coverage_class: coverage,
    severity_ladder: ladderFromFindings(findings),
    bytes_inspected: Math.min(totalBytes, bytesInspected),
    bytes_skipped: Math.max(0, totalBytes - bytesInspected),
    total_bytes: totalBytes,
    range_requests: rangeRequests,
    coverage_reason:
      coverage === "FULL"
        ? "All archive bytes inspected"
        : `Inspected EOCD, Central Directory (${entries.length} entries), and ${targetMembers.length} pickle/config member(s) in memory; tensor storage blobs skipped.`,
    undetectable_classes: coverage === "FULL" ? [] : DEFAULT_UNDETECTABLE_HEADER,
    integrity: verifyArtifactIntegrity(null, {}),
    findings,
    metadata: { entries_count: entries.length, members_inspected: targetMembers.map((m) => m.name) },
  };
}

/**
 * GGUF metadata, chat-template indicators and tensor storage layout over bounded HTTP ranges.
 */
export async function scanRemoteGguf(
  url: string,
  fileName: string,
  totalBytes: number,
  options: RangeReadOptions,
  expectedSha256?:string|null,
): Promise<TieredFileScanResult> {
  const available=options.byteBudget?options.byteBudget.limit-options.byteBudget.used:32*1024*1024;
  const cap=Math.max(0,Math.min(totalBytes,available,32*1024*1024));
  let prefix:Buffer=Buffer.alloc(0),requests=0;
  let layout=inspectGgufLayout(prefix,totalBytes);
  let transportError:string|null=null;
  while(layout.status==="NEEDS_MORE_BYTES"&&prefix.length<cap&&layout.required_bytes!<=cap){
    const next=Math.min(cap,Math.max(prefix.length?prefix.length*2:256*1024,layout.required_bytes!));
    try{
      const chunks:Buffer[]=[prefix];
      for(let offset=prefix.length;offset<next;){
        const length=Math.min(4*1024*1024,options.maxBytes||4*1024*1024,next-offset);
        const result=await readHttpRange(url,offset,offset+length-1,options);requests++;
        if(result.total_bytes!==totalBytes)throw Error("GGUF file length differs from the pinned repository inventory");
        chunks.push(result.bytes);offset+=result.bytes.length;
      }
      prefix=Buffer.concat(chunks);layout=inspectGgufLayout(prefix,totalBytes);
    }catch(error){transportError=error instanceof Error?error.message:"GGUF metadata range read failed";break;}
  }
  const findings=[...layout.findings];
  const validated=layout.status==="VALIDATED"&&!transportError;
  if(layout.status==="NEEDS_MORE_BYTES"||transportError)findings.push({code:"GGUF-METADATA-INCOMPLETE",severity:"medium",category:"coverage_gap",title:"GGUF metadata or tensor directory inspection is incomplete",evidence:[transportError||`Metadata requires additional bytes beyond the ${cap} byte bound`]});
  let integrity=verifyArtifactIntegrity(prefix.length===totalBytes?prefix:null,{expectedSha256});
  let bytesStreamed=0,payloadStatus="NOT_REQUESTED";
  let payloadVerification:Record<string,unknown>={status:"NOT_REQUESTED"};
  if(options.verifyFullPayload||options.inspectFullPayload){
    const hash=crypto.createHash("sha256"),prefixHash=crypto.createHash("sha256");
    try{
      if(prefix.length===totalBytes){bytesStreamed=totalBytes;hash.update(prefix);prefixHash.update(prefix);}
      else{
        const timer=AbortSignal.timeout(30*60_000),signal=options.signal?AbortSignal.any([timer,options.signal]):timer;
        const streamed=await inspectRemotePayload(url,totalBytes,{...options,signal},(chunk,offset)=>{
          hash.update(chunk);if(offset<prefix.length)prefixHash.update(chunk.subarray(0,Math.min(chunk.length,prefix.length-offset)));bytesStreamed+=chunk.length;
        });requests+=streamed.range_requests;
      }
      if(prefixHash.digest("hex")!==crypto.createHash("sha256").update(prefix).digest("hex"))throw Error("GGUF metadata changed between layout inspection and digest stream");
      const digest=hash.digest("hex");
      integrity={status:expectedSha256?(digest===expectedSha256.toLowerCase()?"matched":"mismatched"):"not_verifiable",algorithm:"sha256",expected:expectedSha256||null,computed:digest,note:"All GGUF file bytes hashed; quantized tensor numerical behavior remains unmeasured."};
      payloadVerification={status:"ALL_BYTES_HASHED",bytes_verified:bytesStreamed,sha256:digest};
      payloadStatus=options.inspectFullPayload?"HASHED_OPAQUE_PAYLOAD":"DIGEST_ONLY";
    }catch(error){payloadStatus="INCOMPLETE";payloadVerification={status:"INCOMPLETE",bytes_verified:bytesStreamed};findings.push({code:"GGUF-PAYLOAD-INCOMPLETE",severity:"medium",category:"coverage_gap",title:"GGUF full-byte integrity verification did not complete",evidence:[error instanceof Error?error.message:"Stream failed"]});}
  }
  if(integrity.status==="mismatched")findings.push({code:"GGUF-PAYLOAD-HASH-MISMATCH",severity:"high",category:"artifact_integrity",title:"GGUF digest differs from publisher metadata",evidence:[integrity.computed||"unknown"]});
  const coverage:CoverageClass=validated?(prefix.length===totalBytes?"FULL":"STRUCTURAL"):prefix.length?"HEADER_ONLY":"NOT_INSPECTED";
  const {findings:_layoutFindings,...layoutMetadata}=layout;
  return {file_name:fileName,format:"gguf",tier_used:1,coverage_class:coverage,severity_ladder:ladderFromFindings(findings,validated?"CLEAN":"REVIEW"),bytes_inspected:prefix.length,bytes_skipped:Math.max(0,totalBytes-prefix.length),total_bytes:totalBytes,range_requests:requests,
    coverage_reason:validated?"GGUF metadata, chat-template fields and quantized tensor descriptors validated against the pinned file layout. Tensor values remain opaque.":"GGUF format inspection did not establish a complete tensor layout; review recorded findings.",
    undetectable_classes:[...DEFAULT_UNDETECTABLE_HEADER,"gguf_quantized_tensor_numerical_behavior"],integrity,findings,
    metadata:{gguf_layout:layoutMetadata,payload_verification:payloadVerification,full_payload_analysis:{inspection_profile:"GGUF_METADATA_TENSOR_LAYOUT",layout_status:validated?"DECLARED_REGIONS_VALIDATED":"UNRESOLVED",status:payloadStatus,bytes_read:bytesStreamed,metadata_entries_inspected:layout.metadata_entries_inspected,metadata_entries_declared:layout.metadata_entries_declared,tensors_inspected:layout.tensors_inspected,tensors_declared:layout.tensors_declared,tensor_regions_validated:layout.tensor_regions_validated,metadata_bytes_read:prefix.length,unsupported_tensor_types:layout.unsupported_tensor_types,numerically_checked_bytes:0,opaque_dtype_bytes:bytesStreamed===totalBytes?Math.max(0,totalBytes-(layout.metadata_bytes_read||0)):0,weight_file_persisted:false,reason:options.inspectFullPayload?"Quantized numerical inspection is outside this profile; full-byte digest was requested.":"GGUF metadata and tensor storage layout are inspected separately from numerical tensor content."}}};
}

/**
 * 2.2d — ONNX Bounded Graph & External-Data Path Traversal Inspection
 */
export async function scanRemoteOnnx(
  url: string,
  fileName: string,
  totalBytes: number,
  options: RangeReadOptions,
  expectedSha256?:string|null,
): Promise<TieredFileScanResult> {
  if(options.inspectFullPayload){
    const analyzer=new OnnxStreamAnalyzer(totalBytes),hash=crypto.createHash("sha256");
    const deadline=AbortSignal.timeout(30*60_000),signal=options.signal?AbortSignal.any([deadline,options.signal]):deadline;
    let bytesRead=0;
    try{
      await inspectRemotePayload(url,totalBytes,{...options,signal},(bytes,offset)=>{hash.update(bytes);analyzer.consume(bytes,offset);bytesRead+=bytes.length;});
      const {external_tensors,...stats}=analyzer.finish(),digest=hash.digest("hex"),findings=[...analyzer.findings];
      if(expectedSha256&&digest!==expectedSha256.toLowerCase())findings.push({code:"ONNX-CONTENT-HASH-MISMATCH",severity:"high",category:"artifact_integrity",title:"ONNX full-file digest differs from publisher metadata",evidence:[digest]});
      return {file_name:fileName,format:"onnx",tier_used:2,coverage_class:"STRUCTURAL",severity_ladder:ladderFromFindings(findings),bytes_inspected:totalBytes,bytes_skipped:0,total_bytes:totalBytes,range_requests:Math.ceil(totalBytes/(4*1024*1024)),coverage_reason:"All ONNX bytes streamed; protobuf wire bounds, nested graphs/functions/training graphs, operator declarations and tensor external-data attributes inspected. Numerical checks cover supported embedded floating-point encodings; external blobs are separate required artifacts. ONNX semantic checker and model execution were not performed.",undetectable_classes:["runtime_only_backdoors","unverified_external_tensor_blobs","full_onnx_schema_and_shape_semantics"],integrity:{status:expectedSha256?(digest===expectedSha256.toLowerCase()?"matched":"mismatched"):"not_verifiable",algorithm:"sha256",expected:expectedSha256||null,computed:digest,note:"Complete ONNX file SHA-256; external tensor blobs require their own analysis."},findings,metadata:{full_payload_analysis:{status:"COMPLETE_STATIC_PAYLOAD_CHECKS",bytes_read:bytesRead,...stats,weight_file_persisted:false,maximum_buffered_payload_window_bytes:32*1024*1024},payload_verification:{status:"ALL_BYTES_HASHED",bytes_verified:bytesRead,sha256:digest},onnx_external_tensors:external_tensors}};
    }catch(error){
      // Supplemental transfer failure must not prevent the independent bounded graph check.
      const fallback=options.signal?.aborted?null:await scanRemoteOnnx(url,fileName,totalBytes,{...options,inspectFullPayload:false,verifyFullPayload:false},expectedSha256).catch(()=>null);
      const findings:TieredScanFinding[]=[...analyzer.findings,...(fallback?.findings||[]),{code:"ONNX-FULL-SCAN-INCOMPLETE",severity:"medium",category:"coverage_gap",title:"ONNX full graph/payload inspection incomplete",evidence:[error instanceof Error?error.message:"Unknown stream error"]}];
      const inspected=Math.max(bytesRead,fallback?.bytes_inspected||0);
      return {file_name:fileName,format:"onnx",tier_used:2,coverage_class:"PARTIAL",severity_ladder:ladderFromFindings(findings),bytes_inspected:inspected,bytes_skipped:Math.max(0,totalBytes-inspected),total_bytes:totalBytes,range_requests:Math.ceil(bytesRead/(4*1024*1024))+(fallback?.range_requests||0),coverage_reason:"Full ONNX inspection did not complete. Available bounded graph checks were retained; no complete digest or clean verdict inferred.",undetectable_classes:["unread_graph_or_tensor_regions","unverified_external_tensor_blobs","runtime_only_backdoors"],integrity:verifyArtifactIntegrity(null,{expectedSha256}),findings,metadata:{onnx_external_tensors:analyzer.external,full_payload_analysis:{status:"INCOMPLETE",bytes_read:bytesRead,reason:error instanceof Error?error.message:"Unknown stream error",weight_file_persisted:false}}};
    }
  }
  const findings: TieredScanFinding[] = [];
  const windowSize = Math.min(totalBytes, 512 * 1024);
  const res = await readHttpRange(url, 0, windowSize - 1, options);
  const text = res.bytes.toString("latin1");

  // External data location traversal checks (TensorProto external_data key="location")
  const extDataTraversal = /location[\x00-\x20]{1,8}([^\x00-\x1f]{1,256})/g;
  let m: RegExpExecArray | null;
  while ((m = extDataTraversal.exec(text)) !== null) {
    const loc = m[1];
    if (loc.includes("..") || loc.startsWith("/") || loc.startsWith("\\") || /^[a-zA-Z]:/.test(loc)) {
      findings.push({
        code: "ONNX-EXTDATA-TRAVERSAL",
        severity: "critical",
        category: "artifact_integrity",
        title: `ONNX external_data location contains path traversal: ${loc.slice(0, 100)}`,
        evidence: [`location=${loc.slice(0, 120)}`],
      });
    }
  }

  // Custom operator domain checks (non-standard executable custom ops)
  if (/com\.evil|custom_exec|python_op|pyfunc|onnx\.custom\.exec/i.test(text)) {
    findings.push({
      code: "ONNX-CUSTOM-OP",
      severity: "high",
      category: "custom_code",
      title: "ONNX graph references non-standard custom operator domain",
      evidence: ["matched custom op domain indicator in ONNX protobuf graph header"],
    });
  }

  const coverage: CoverageClass = res.bytes.length >= totalBytes ? "FULL" : "HEADER_ONLY";
  return {
    file_name: fileName,
    format: "onnx",
    tier_used: 1,
    coverage_class: coverage,
    severity_ladder: ladderFromFindings(findings),
    bytes_inspected: res.bytes.length,
    bytes_skipped: Math.max(0, totalBytes - res.bytes.length),
    total_bytes: totalBytes,
    range_requests: 1,
    coverage_reason: "Inspected ONNX graph metadata and external_data references without fetching external weight files.",
    undetectable_classes: coverage === "FULL" ? [] : DEFAULT_UNDETECTABLE_HEADER,
    integrity: verifyArtifactIntegrity(null, {}),
    findings,
  };
}

/**
 * 2.2e — Keras HDF5 & TensorFlow SavedModel bounded config/graph inspection
 */
export async function scanRemoteH5OrSavedModel(
  url: string,
  fileName: string,
  totalBytes: number,
  options: RangeReadOptions,
  format: "keras_h5" | "tf_savedmodel",
): Promise<TieredFileScanResult> {
  const findings: TieredScanFinding[] = [];
  const windowSize = Math.min(totalBytes, 512 * 1024);
  const res = await readHttpRange(url, 0, windowSize - 1, options);
  const text = res.bytes.toString("latin1");

  if (format === "keras_h5") {
    if (/"class_name"\s*:\s*"Lambda"|marshal\.loads|os\.system|subprocess\./i.test(text)) {
      findings.push({
        code: "H5-KERAS-LAMBDA",
        severity: "critical",
        category: "deserialization",
        title: "Keras HDF5 model_config contains executable Lambda layer or code primitive",
        evidence: ["matched Keras Lambda / code construct in HDF5 metadata"],
      });
    }
  } else {
    if (/PyFunc|PyFuncStateless|ReadFile|WriteFile|SystemCall|ShellExecute/i.test(text)) {
      findings.push({
        code: "TF-DANGEROUS-OP",
        severity: "high",
        category: "custom_code",
        title: "TensorFlow SavedModel graph references dangerous op (PyFunc / ReadFile / WriteFile)",
        evidence: ["matched dangerous TensorFlow GraphDef op in bounded header window"],
      });
    }
  }

  const coverage: CoverageClass = res.bytes.length >= totalBytes ? "FULL" : "HEADER_ONLY";
  return {
    file_name: fileName,
    format,
    tier_used: 1,
    coverage_class: coverage,
    severity_ladder: ladderFromFindings(findings),
    bytes_inspected: res.bytes.length,
    bytes_skipped: Math.max(0, totalBytes - res.bytes.length),
    total_bytes: totalBytes,
    range_requests: 1,
    coverage_reason: `Inspected ${format} graph/config metadata without loading tensor weights.`,
    undetectable_classes: coverage === "FULL" ? [] : DEFAULT_UNDETECTABLE_HEADER,
    integrity: verifyArtifactIntegrity(null, {}),
    findings,
  };
}

/**
 * 2.2f — Configs, custom code, and agent/MCP manifests
 */
export async function scanRemoteConfigOrCode(
  url: string,
  fileName: string,
  totalBytes: number,
  options: RangeReadOptions,
): Promise<TieredFileScanResult> {
  const cap = Math.min(totalBytes, 2 * 1024 * 1024);
  const res = await readHttpRange(url, 0, cap - 1, options);
  const text = res.bytes.toString("utf8");
  const low = fileName.toLowerCase();
  const findings: TieredScanFinding[] = [];

  if (low.endsWith("config.json") && !low.includes("mcp")) {
    if (/"auto_map"\s*:/.test(text)) {
      findings.push({
        code: "HF-AUTO-MAP",
        severity: "medium",
        category: "custom_code",
        title: "config.json defines auto_map requiring trust_remote_code execution",
        evidence: [`file=${fileName}`],
      });
    }
    if (/"trust_remote_code"\s*:\s*true/i.test(text)) {
      findings.push({
        code: "HF-TRUST-REMOTE-CODE",
        severity: "high",
        category: "custom_code",
        title: "config.json explicitly enables trust_remote_code=true",
        evidence: [`file=${fileName}`],
      });
    }
  }
  if ((low.includes("tokenizer") || low.endsWith("config.json")) && /__class__|__subclasses__|__globals__|__builtins__|popen\(/i.test(text)) {
    findings.push({
      code: "TOKENIZER-SSTI",
      severity: "critical",
      category: "template_injection",
      title: `Config/tokenizer chat_template SSTI gadget detected in ${fileName}`,
      evidence: [`file=${fileName}`],
    });
  }
  if (low.endsWith(".py") && /\b(os\.system|subprocess\.(Popen|run|call|check_output)|eval\(|exec\(|__import__|urllib\.request\.urlopen|socket\.create_connection)\b/.test(text)) {
    findings.push({
      code: "CUSTOM-PY-EXEC",
      severity: "high",
      category: "custom_code",
      title: `Custom modeling Python file ${fileName} invokes shell/network/eval primitive`,
      evidence: [`file=${fileName}`],
    });
  }
  if (low.includes("mcp") && (/\b(curl|wget|bash|sh|powershell|cmd\.exe|nc\s+-e|eval\s)\b/i.test(text) || /"command"\s*:\s*"(sh|bash|cmd|powershell)"/i.test(text))) {
    findings.push({
      code: "MCP-MANIFEST-SHELL",
      severity: "high",
      category: "agent_manifest",
      title: `Agent/MCP manifest ${fileName} configures raw shell execution command`,
      evidence: [`file=${fileName}`],
    });
  }

  const coverage: CoverageClass = res.bytes.length >= totalBytes ? "FULL" : "PARTIAL";
  return {
    file_name: fileName,
    format: "config_code",
    tier_used: 1,
    coverage_class: coverage,
    severity_ladder: ladderFromFindings(findings),
    bytes_inspected: res.bytes.length,
    bytes_skipped: Math.max(0, totalBytes - res.bytes.length),
    total_bytes: totalBytes,
    range_requests: 1,
    coverage_reason: coverage === "FULL" ? "Full config/code file statically inspected" : "Config/code truncated at 2 MiB safety cap",
    undetectable_classes: [],
    integrity: verifyArtifactIntegrity(coverage === "FULL" ? res.bytes : null, {}),
    findings,
  };
}

/**
 * 2.2g — Legacy non-ZIP Pickle streamed scan with bounded memory & byte/time budget.
 * Reports PARTIAL coverage whenever budget is hit so callers never confuse a
 * budgeted stream with a complete scan.
 */
export async function scanRemoteLegacyPickleStream(
  url: string,
  fileName: string,
  totalBytes: number,
  options: RangeReadOptions & { maxInspectBytes?: number; chunkBytes?: number; timeBudgetMs?: number },
): Promise<TieredFileScanResult> {
  const maxInspectBytes = options.maxInspectBytes ?? 8 * 1024 * 1024;
  const chunkBytes = Math.min(options.chunkBytes ?? 256 * 1024, 1024 * 1024);
  const deadline = Date.now() + (options.timeBudgetMs ?? 3_000);

  let offset = 0;
  let bytesInspected = 0;
  let rangeRequests = 0;
  let hitBudget = false;
  const findings: TieredScanFinding[] = [];
  const seenTitles = new Set<string>();
  let overlapTail: Buffer = Buffer.alloc(0);
  let incompletePickleParsing=false;

  while (offset < totalBytes) {
    if (bytesInspected >= maxInspectBytes || Date.now() > deadline || options.signal?.aborted) {
      hitBudget = true;
      break;
    }
    const end = Math.min(totalBytes - 1, offset + chunkBytes - 1);
    const chunkRes = await readHttpRange(url, offset, end, options);
    rangeRequests++;
    bytesInspected += chunkRes.bytes.length;
    const window = overlapTail.length > 0 ? Buffer.concat([overlapTail, chunkRes.bytes]) : chunkRes.bytes;
    const pkl = analyzePickleBytesStatic(window, { maxOpcodes: 100_000, maxDurationMs: 500 });
    if(pkl.parse_status==="INCOMPLETE"||pkl.truncated_budget)incompletePickleParsing=true;
    for (const f of workerFindingsToTiered(pkl.findings)) {
      if (!seenTitles.has(f.title)) {
        seenTitles.add(f.title);
        findings.push(f);
      }
    }
    overlapTail = chunkRes.bytes.subarray(Math.max(0, chunkRes.bytes.length - 512));
    offset = end + 1;
  }

  const coverage: CoverageClass = hitBudget || bytesInspected < totalBytes || incompletePickleParsing ? "PARTIAL" : "FULL";
  const ladder = ladderFromFindings(findings, coverage === "PARTIAL" ? "REVIEW" : "CLEAN");
  return {
    file_name: fileName,
    format: "legacy_pickle",
    tier_used: 3,
    coverage_class: coverage,
    severity_ladder: ladder,
    bytes_inspected: bytesInspected,
    bytes_skipped: Math.max(0, totalBytes - bytesInspected),
    total_bytes: totalBytes,
    range_requests: rangeRequests,
    coverage_reason:
      coverage === "FULL"
        ? "Full legacy pickle stream scanned with bounded memory"
        : `Streamed legacy pickle hit byte/time budget (${bytesInspected}/${totalBytes} bytes inspected); reported PARTIAL coverage.`,
    undetectable_classes: coverage === "FULL" ? [] : ["unscanned_trailing_pickle_opcodes", ...DEFAULT_UNDETECTABLE_HEADER],
    integrity: verifyArtifactIntegrity(null, {}),
    findings,
  };
}

/**
 * Unified production dispatcher selecting the right Tiered Range Strategy per file format.
 */
export async function scanRemoteArtifactTiered(params: Parameters<typeof inspectArtifact>[0]): Promise<TieredFileScanResult> {
  // Count dispatched requests instead of inferring them from the planned file size.
  const requestCounter = { count: 0 };
  const result = await inspectArtifact({ ...params, options: { ...params.options, requestCounter } });
  return { ...result, range_requests: requestCounter.count };
}

async function inspectArtifact(params: {
  url: string;
  fileName: string;
  totalBytes: number;
  options: RangeReadOptions;
  expectedSha256?: string | null;
  expectedGitBlobSha1?: string | null;
  isXetOpaqueEtag?: boolean;
}): Promise<TieredFileScanResult> {
  const low = params.fileName.toLowerCase();

  if (low.endsWith(".safetensors")) {
    const st = await inspectRemoteSafeTensorsHeader(params.url, params.options,params.totalBytes);
    const findings: TieredScanFinding[] = st.findings.map((code) => ({
      code: `ST-${code.toUpperCase()}`,
      severity: code.includes("overlap") || code.includes("out_of_bounds") || code.includes("exceeds") ? "high" : "medium",
      category: "artifact_integrity",
      title: `SafeTensors header integrity issue: ${code}`,
      evidence: [code, `bytes_inspected=${st.bytes_inspected}`, `total_bytes=${st.total_bytes}`],
    }));
    if(st.total_bytes!==params.totalBytes)findings.push({code:"ST-FILE-SIZE-METADATA-MISMATCH",severity:"high",category:"artifact_integrity",title:"Remote artifact length differs from pinned repository metadata",evidence:[`expected=${params.totalBytes}`,`observed=${st.total_bytes}`]});
    // Also inspect __metadata__ for template injection
    if (st.header && st.header.__metadata__) {
      const metaStr = JSON.stringify(st.header.__metadata__);
      if (/__class__|__subclasses__|__globals__|__builtins__|popen\(|<script/i.test(metaStr)) {
        findings.push({
          code: "ST-METADATA-INJECTION",
          severity: "high",
          category: "template_injection",
          title: "SafeTensors __metadata__ contains SSTI or script payload",
          evidence: ["matched SSTI/script marker in SafeTensors __metadata__"],
        });
      }
    }
    let payloadIntegrity = verifyArtifactIntegrity(null, { expectedSha256: params.expectedSha256 });
    let payloadVerification: Record<string, string | number> = { status: "NOT_REQUESTED" };
    let fullAnalysis:Record<string,unknown>|undefined;
    if (params.options.verifyFullPayload||params.options.inspectFullPayload) {
      const hash=crypto.createHash("sha256"),headerHash=crypto.createHash("sha256");
      const analyze=params.options.inspectFullPayload===true;
      const analyzer=analyze&&st.header&&!st.findings.length&&st.total_bytes===params.totalBytes?new TensorStreamAnalyzer(st.header,st.bytes_inspected):null;
      const timer=AbortSignal.timeout(30*60_000);
      const signal=params.options.signal?AbortSignal.any([timer,params.options.signal]):timer;
      let verified=0;
      params.options.onPayloadProgress?.(0);
      try{
        await inspectRemotePayload(params.url,params.totalBytes,{...params.options,signal},(bytes,offset)=>{
          hash.update(bytes);
          if(offset<st.bytes_inspected)headerHash.update(bytes.subarray(0,Math.min(bytes.length,st.bytes_inspected-offset)));
          analyzer?.consume(bytes,offset);verified+=bytes.length;
        });
        if(st.header_sha256&&headerHash.digest("hex")!==st.header_sha256)throw new Error("Header changed between validation and full stream; no complete analysis claimed");
        const digest=hash.digest("hex");
        payloadIntegrity={status:params.expectedSha256?(digest===params.expectedSha256.toLowerCase()?"matched":"mismatched"):"not_verifiable",algorithm:"sha256",expected:params.expectedSha256||null,computed:digest,note:params.expectedSha256?"Full-byte SHA-256 compared with publisher metadata.":"All bytes hashed; no authoritative publisher digest supplied."};
        payloadVerification={status:"ALL_BYTES_HASHED",bytes_verified:verified,sha256:digest,tensor_behavior_analysis:"NOT_PERFORMED"};
        if(analyzer){
          const stats=analyzer.result();
          fullAnalysis={status:"COMPLETE_STATIC_PAYLOAD_CHECKS",bytes_read:verified,...stats,format_layout_valid:true,weight_file_persisted:false,maximum_buffered_payload_window_bytes:32*1024*1024,parallel_ranges:8};
          if(stats.nan_values||stats.infinite_values)findings.push({code:"ST-NONFINITE-TENSOR-VALUES",severity:"medium",category:"numerical_integrity",title:"Tensor payload contains NaN or infinite values; review numerical health (not proof of malware)",evidence:[`nan=${stats.nan_values}`,`infinite=${stats.infinite_values}`]});
        }else if(analyze)fullAnalysis={status:"NUMERICAL_ANALYSIS_REFUSED_INVALID_LAYOUT",bytes_read:verified,format_layout_valid:false,weight_file_persisted:false};
        else fullAnalysis={status:"DIGEST_ONLY",bytes_read:verified,numerically_checked_bytes:0,weight_file_persisted:false};
        if(params.expectedSha256&&digest!==params.expectedSha256.toLowerCase())findings.push({code:"ST-PAYLOAD-HASH-MISMATCH",severity:"high",category:"artifact_integrity",title:"Full artifact digest does not match publisher digest",evidence:[digest]});
      }catch(error){
        payloadVerification={status:"INCOMPLETE",bytes_verified:verified,tensor_behavior_analysis:"NOT_PERFORMED"};
        fullAnalysis={status:"INCOMPLETE",bytes_read:verified,reason:error instanceof Error?error.message:"Stream failed",weight_file_persisted:false};
        findings.push({code:"ST-PAYLOAD-INCOMPLETE",severity:"medium",category:"coverage_gap",title:"Full remote payload analysis did not complete; no complete digest or verdict claimed",evidence:[error instanceof Error?error.message:"Stream failed",`bytes_received=${verified}`]});
      }
    }
    const validatedNames=st.header&&!st.findings.length&&st.total_bytes===params.totalBytes?Object.keys(st.header).filter(key=>key!=='__metadata__'):undefined;
    const nameInventory=validatedNames?tensorNameInventory(validatedNames):undefined;
    if(validatedNames&&nameInventory)params.options.onValidatedSafeTensorNames?.(validatedNames,nameInventory);
    return {
      file_name: params.fileName,
      format: "safetensors",
      tier_used: 0,
      coverage_class: "HEADER_ONLY",
      severity_ladder: ladderFromFindings(findings),
      bytes_inspected: st.bytes_inspected,
      bytes_skipped: st.bytes_skipped,
      total_bytes: st.total_bytes,
      range_requests: (st.range_requests??2) + (params.options.verifyFullPayload||params.options.inspectFullPayload?Math.ceil(params.totalBytes/(4*1024*1024)):0),
      coverage_reason: fullAnalysis?.status==="COMPLETE_STATIC_PAYLOAD_CHECKS"
        ? "All bytes streamed and hashed; complete F16/BF16/F32/F64 numerical checks and format layout validation performed. Other dtypes are opaque. Neural backdoor behavior not tested."
        : payloadVerification.status === "ALL_BYTES_HASHED"
        ? "All payload bytes were fetched for integrity hashing; structural inspection covers the header only. Tensor behavior and weight-level backdoors were not analyzed."
        : st.skipped_reason,
      undetectable_classes: fullAnalysis?.status==="COMPLETE_STATIC_PAYLOAD_CHECKS"?["weight_level_neural_backdoors","training_data_poisoning","steganographic_meaning_in_tensor_values","numerical_interpretation_of_opaque_dtypes"]:DEFAULT_UNDETECTABLE_HEADER,
      integrity: payloadIntegrity,
      findings,
      metadata: { tensor_count: st.header ? Object.keys(st.header).filter((k) => k !== "__metadata__").length : 0,...(nameInventory?{tensor_name_set_sha256:nameInventory.sha256}:{}), payload_verification: payloadVerification,full_payload_analysis:{inspection_profile:"SAFETENSORS_HEADER_LAYOUT",layout_status:st.header&&!st.findings.length&&st.total_bytes===params.totalBytes?"DECLARED_REGIONS_VALIDATED":"UNRESOLVED",status:"NOT_REQUESTED",bytes_read:0,...fullAnalysis} },
    };
  }

  if (low.endsWith(".pt") || low.endsWith(".pth") || low.endsWith(".bin") || low.endsWith(".ckpt") || low.endsWith(".ot")) {
    // Peek first 4 bytes to distinguish PyTorch ZIP vs legacy non-ZIP pickle
    const peek = await readHttpRange(params.url, 0, Math.min(params.totalBytes - 1, 15), params.options);
    if(peek.bytes.length===16&&peek.bytes.subarray(0,12).toString("ascii")==="GPT-OSS v1.0"&&peek.bytes.readUInt32LE(12)===0){
      return {file_name:params.fileName,format:"unknown",tier_used:0,coverage_class:"PARTIAL",severity_ladder:"REVIEW",bytes_inspected:16,bytes_skipped:params.totalBytes-16,total_bytes:params.totalBytes,range_requests:1,coverage_reason:"GPT-OSS Metal v1.0 container recognized. Its model/tokenizer metadata and tensor layout require a dedicated analyzer; it is not a Pickle stream. SafeTensors variants are inspected separately.",undetectable_classes:["gpt_oss_metal_container_metadata_and_layout"],integrity:verifyArtifactIntegrity(null,{expectedSha256:params.expectedSha256}),findings:[{code:"METAL-CONTAINER-UNSUPPORTED",severity:"info",category:"coverage_gap",title:"GPT-OSS Metal container requires dedicated format inspection",evidence:["Magic/version recognized; metadata/layout analysis not performed"]}],metadata:{recognized_format:"GPT-OSS Metal v1.0",analysis_complete:false}};
    }
    if (peek.bytes.length >= 4 && peek.bytes.readUInt32LE(0) === 0x04034b50) {
      return scanRemoteZipModel(params.url, params.fileName, params.totalBytes, params.options, "pytorch_zip");
    }
    return scanRemoteLegacyPickleStream(params.url, params.fileName, params.totalBytes, params.options);
  }

  if (low.endsWith(".pkl") || low.endsWith(".pickle") || low.endsWith(".joblib")) {
    return scanRemoteLegacyPickleStream(params.url, params.fileName, params.totalBytes, params.options);
  }

  if (low.endsWith(".keras")) {
    return scanRemoteZipModel(params.url, params.fileName, params.totalBytes, params.options, "keras_zip");
  }

  if (low.endsWith(".gguf") || low.endsWith(".ggml")) {
    return scanRemoteGguf(params.url, params.fileName, params.totalBytes, params.options,params.expectedSha256);
  }

  if (low.endsWith(".onnx")) {
    return scanRemoteOnnx(params.url, params.fileName, params.totalBytes, params.options,params.expectedSha256);
  }

  if (low.endsWith(".h5") || low.endsWith(".hdf5")) {
    return scanRemoteH5OrSavedModel(params.url, params.fileName, params.totalBytes, params.options, "keras_h5");
  }

  if (low.endsWith(".pb")) {
    return scanRemoteH5OrSavedModel(params.url, params.fileName, params.totalBytes, params.options, "tf_savedmodel");
  }

  if (low.endsWith(".json") || low.endsWith(".py") || low.endsWith(".yaml") || low.endsWith(".yml")) {
    return scanRemoteConfigOrCode(params.url, params.fileName, params.totalBytes, params.options);
  }

  return {
    file_name: params.fileName,
    format: "unknown",
    tier_used: 0,
    coverage_class: "NOT_INSPECTED",
    severity_ladder: "REVIEW",
    bytes_inspected: 0,
    bytes_skipped: params.totalBytes,
    total_bytes: params.totalBytes,
    range_requests: 0,
    coverage_reason: "Format not supported by tiered static range scanner",
    undetectable_classes: ["unsupported_binary_format"],
    integrity: verifyArtifactIntegrity(null, {}),
    findings: [],
  };
}
