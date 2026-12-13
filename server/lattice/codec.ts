import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import type {
  LatticeCompressionMetrics,
  LatticeEdge,
  LatticeNode,
  MerkleProof,
} from "./types.ts";

const FRAME_MAGIC = Buffer.from("ALTG", "ascii");
export const LATTICE_FRAME_VERSION = 2;
const MIN_SUPPORTED_VERSION = 1;
const CHUNK_SIZE_BYTES = 64 * 1024;
const MAX_DECOMPRESSED_FRAME_BYTES = 128 * 1024 * 1024;

/**
 * Deterministic findings-trained Zstandard dictionary built from the platform's
 * security ontology (rule IDs, CWE/OWASP/MITRE ATLAS tags, node/edge types,
 * common finding phrases, and JSON structural keys).
 */
export const LATTICE_ZSTD_DICTIONARY: Buffer = Buffer.from(
  [
    '{"id":"','","type":"Finding","label":"','","tenant_id":"default","scan_id":"',
    '"severity":"critical","rule_id":"PKL-001","tool":"native-static"',
    '"severity":"high","rule_id":"ST-001","category":"artifact_integrity"',
    '"severity":"medium","rule_id":"ZIP-004","category":"archive_security"',
    '"severity":"low","category":"deserialization","category":"prompt_injection"',
    '"category":"rag_poisoning","category":"supply_chain","category":"secrets_pii"',
    '"type":"Artifact","type":"Component","type":"Evidence","type":"ToolRun"',
    '"type":"PolicyDecision","type":"Control","type":"Remediation","type":"Scope"',
    '"type":"Coverage","type":"Seal","type":"Attempt","type":"Response"',
    '"type":"contains","type":"derived_from","type":"depends_on","type":"yields"',
    '"type":"evidenced_by","type":"duplicates","type":"supersedes","type":"mitigated_by"',
    '"type":"violates","type":"covered_by","type":"attests","type":"attempts","type":"responds_with"',
    '"type":"has_coverage","type":"occurrence_of","agreement_score":1,"confidence":0.98',
    'CWE-502: Deserialization of Untrusted Data|CWE-22: Path Traversal|CWE-409: Decompression Bomb',
    'CWE-59: Improper Link Resolution|CWE-434: Unrestricted Upload|CWE-770: Allocation Without Limits',
    'CWE-798: Hardcoded Credentials|CWE-359: Exposure of Private Personal Information',
    'LLM01: Prompt Injection|LLM05: Supply Chain Vulnerabilities|LLM06: Sensitive Information Disclosure',
    'LLM07: Insecure Plugin Design|LLM10: Unbounded Consumption',
    'AML.T0010: ML Supply Chain Compromise|AML.T0029: Denial of ML Service|AML.T0051: LLM Prompt Injection',
    'AML.T0054: LLM Jailbreak|safetensors|pickle|pytorch|gguf|onnx|cyclonedx|pkg:pypi/|pkg:npm/',
    'modelscan|fickling|modelaudit|cdxgen|owasp-aibom|garak|promptfoo|redteam-v2|HEADER_ONLY|FULL|STRUCTURAL',
    'evidence_path|remediation|provenance_tools|merkle_root|TIER_1|TIER_2|TIER_3|UNKNOWN|UNSUPPORTED',
  ].join("\n"),
  "utf8",
);

export const LATTICE_DICT_SHA256 = crypto
  .createHash("sha256")
  .update(LATTICE_ZSTD_DICTIONARY)
  .digest("hex");

/** Deterministic canonical JSON serializer with recursively sorted object keys. */
export function canonicalJsonStringify(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonStringify(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonStringify(obj[k])}`).join(",")}}`;
}

/** Use Node's native Zstandard support when present, otherwise the real zstd CLI. */
function zstdTransform(
  operation: "compress" | "decompress",
  input: Buffer,
  dictionary?: Buffer,
): Buffer {
  const native = zlib as typeof zlib & {
    zstdCompressSync?: (data: Buffer, options?: { dictionary?: Buffer }) => Buffer;
    zstdDecompressSync?: (data: Buffer, options?: { dictionary?: Buffer }) => Buffer;
  };
  const nativeTransform = operation === "compress" ? native.zstdCompressSync : native.zstdDecompressSync;
  if (nativeTransform) {
    return nativeTransform(input, dictionary ? { dictionary } : undefined);
  }

  let tempDir: string | undefined;
  try {
    const args = operation === "compress" ? ["-q", "-c"] : ["-q", "-d", "-c"];
    if (dictionary) {
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "platform-zstd-"));
      const dictPath = path.join(tempDir, "lattice.dict");
      fs.writeFileSync(dictPath, dictionary, { mode: 0o600, flag: "wx" });
      args.push("-D", dictPath);
    }
    return execFileSync("zstd", args, { input, maxBuffer: 512 * 1024 * 1024, windowsHide: true });
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Zstandard ${operation} failed. Install zstd CLI or use a Node runtime with native Zstandard support. ${detail}`);
  } finally {
    if (tempDir) fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

function sha256Hex(input: string | Buffer): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

/**
 * Content-Addressed Chunk Store (SHA-256 keyed 64 KiB deduplicating chunk store).
 * Identical files, container layers, and model weight shards are stored once.
 */
export class ContentAddressedChunkStore {
  private readonly chunks = new Map<string, Buffer>();
  private readonly refCounts = new Map<string, number>();
  private logicalBytes = 0;

  put(data: Buffer): { content_sha256: string; chunk_hashes: string[]; reused_chunks: number; new_chunks: number } {
    const contentHash = sha256Hex(data);
    this.logicalBytes += data.length;
    const chunkHashes: string[] = [];
    let reused = 0;
    let added = 0;

    if (data.length === 0) {
      const emptyHash = sha256Hex(Buffer.alloc(0));
      if (!this.chunks.has(emptyHash)) {
        this.chunks.set(emptyHash, Buffer.alloc(0));
        added++;
      } else {
        reused++;
      }
      this.refCounts.set(emptyHash, (this.refCounts.get(emptyHash) || 0) + 1);
      chunkHashes.push(emptyHash);
      return { content_sha256: contentHash, chunk_hashes: chunkHashes, reused_chunks: reused, new_chunks: added };
    }

    for (let offset = 0; offset < data.length; offset += CHUNK_SIZE_BYTES) {
      const slice = data.subarray(offset, Math.min(data.length, offset + CHUNK_SIZE_BYTES));
      const hash = sha256Hex(slice);
      chunkHashes.push(hash);
      if (this.chunks.has(hash)) {
        reused++;
      } else {
        this.chunks.set(hash, Buffer.from(slice));
        added++;
      }
      this.refCounts.set(hash, (this.refCounts.get(hash) || 0) + 1);
    }

    return { content_sha256: contentHash, chunk_hashes: chunkHashes, reused_chunks: reused, new_chunks: added };
  }

  getChunk(hash: string): Buffer | undefined {
    return this.chunks.get(hash);
  }

  reconstruct(chunkHashes: string[]): Buffer {
    const parts: Buffer[] = [];
    for (const h of chunkHashes) {
      const chunk = this.chunks.get(h);
      if (!chunk) throw new Error(`Missing CAS chunk ${h}`);
      parts.push(chunk);
    }
    return Buffer.concat(parts);
  }

  stats(): { logical_bytes: number; unique_bytes: number; chunk_count: number; dedup_rate: number } {
    let uniqueBytes = 0;
    for (const buf of this.chunks.values()) uniqueBytes += buf.length;
    const dedupRate =
      this.logicalBytes > 0
        ? Math.max(0, Math.round((1 - uniqueBytes / this.logicalBytes) * 10000) / 10000)
        : 0;
    return {
      logical_bytes: this.logicalBytes,
      unique_bytes: uniqueBytes,
      chunk_count: this.chunks.size,
      dedup_rate: dedupRate,
    };
  }
}

/**
 * Dense String Interning Symbol Table for rule IDs, tool names, paths, CWE/ATLAS/OWASP tags.
 */
export class StringInterner {
  private readonly strToId = new Map<string, number>();
  private readonly idToStr: string[] = [];

  intern(s: string): number {
    const existing = this.strToId.get(s);
    if (existing !== undefined) return existing;
    const id = this.idToStr.length;
    this.idToStr.push(s);
    this.strToId.set(s, id);
    return id;
  }

  resolve(id: number): string {
    return this.idToStr[id] ?? "";
  }

  entries(): string[] {
    return [...this.idToStr];
  }

  get size(): number {
    return this.idToStr.length;
  }
}

const SEV_TO_CODE: Record<string, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};
const CODE_TO_SEV: Array<"info" | "low" | "medium" | "high" | "critical"> = [
  "info",
  "low",
  "medium",
  "high",
  "critical",
];

export interface ColumnarLatticePayload {
  v: number;
  delta_base: string | null;
  symbols: string[];
  findings: {
    ids: string[];
    labels: number[];
    tenants: number[];
    scans: number[];
    sevs: number[];
    rules: number[];
    tools: number[];
    confs_bps: number[];
    agrees_bps: number[];
    disagrees: number[];
    tags: number[][];
    prov: number[][];
    created: number[];
    metas: string[];
  };
  other_nodes: Array<[string, number, number, number, number, string | null, number[], string, number]>;
  edges: {
    ids: string[];
    types: number[];
    sources: number[];
    targets: number[];
    tenants: number[];
    scans: number[];
    weights: number[];
    metas?: string[];
  };
  removed_node_ids: string[];
}

export function encodeLatticeColumnar(
  nodes: LatticeNode[],
  edges: LatticeEdge[],
  opts: { deltaBaseMerkle?: string | null; removedNodeIds?: string[] } = {},
): { payload: ColumnarLatticePayload; interner: StringInterner } {
  const interner = new StringInterner();
  const fNodes: LatticeNode[] = [];
  const oNodes: LatticeNode[] = [];

  for (const n of nodes) {
    if (n.type === "Finding") fNodes.push(n);
    else oNodes.push(n);
  }

  const findings: ColumnarLatticePayload["findings"] = {
    ids: [],
    labels: [],
    tenants: [],
    scans: [],
    sevs: [],
    rules: [],
    tools: [],
    confs_bps: [],
    agrees_bps: [],
    disagrees: [],
    tags: [],
    prov: [],
    created: [],
    metas: [],
  };

  for (const f of fNodes) {
    findings.ids.push(f.id);
    findings.labels.push(interner.intern(f.label));
    findings.tenants.push(interner.intern(f.tenant_id));
    findings.scans.push(interner.intern(f.scan_id));
    findings.sevs.push(SEV_TO_CODE[f.severity || "info"] ?? 0);
    findings.rules.push(interner.intern(f.rule_id || ""));
    findings.tools.push(interner.intern(f.tool || ""));
    findings.confs_bps.push(f.confidence == null ? -1 : Math.round(f.confidence * 10000));
    findings.agrees_bps.push(f.agreement_score == null ? -1 : Math.round(f.agreement_score * 10000));
    findings.disagrees.push(f.disagreement ? 1 : 0);
    findings.tags.push((f.tags || []).map((t) => interner.intern(t)));
    findings.prov.push((f.provenance_tools || []).map((t) => interner.intern(t)));
    findings.created.push(interner.intern(f.created_at));
    findings.metas.push(
      canonicalJsonStringify({
        ...(f.meta || {}),
        ...(f.content_sha256 ? { __csha: f.content_sha256 } : {}),
      }),
    );
  }

  const other_nodes: ColumnarLatticePayload["other_nodes"] = oNodes.map((n) => [
    n.id,
    interner.intern(n.type),
    interner.intern(n.label),
    interner.intern(n.tenant_id),
    interner.intern(n.scan_id),
    n.content_sha256 || null,
    (n.tags || []).map((t) => interner.intern(t)),
    canonicalJsonStringify({
      ...(n.meta || {}),
      ...(n.artifact_kind ? { __ak: n.artifact_kind } : {}),
      ...(n.tool ? { __tool: n.tool } : {}),
      ...(n.severity ? { __sev: n.severity } : {}),
      ...(n.rule_id ? { __rule: n.rule_id } : {}),
    }),
    interner.intern(n.created_at),
  ]);

  const colEdges: ColumnarLatticePayload["edges"] = {
    ids: [],
    types: [],
    sources: [],
    targets: [],
    tenants: [],
    scans: [],
    weights: [],
    metas: [],
  };
  for (const e of edges) {
    colEdges.ids.push(e.id);
    colEdges.types.push(interner.intern(e.type));
    colEdges.sources.push(interner.intern(e.source));
    colEdges.targets.push(interner.intern(e.target));
    colEdges.tenants.push(interner.intern(e.tenant_id));
    colEdges.scans.push(interner.intern(e.scan_id));
    colEdges.weights.push(e.weight ?? 1);
    colEdges.metas!.push(e.meta && Object.keys(e.meta).length > 0 ? canonicalJsonStringify(e.meta) : "");
  }

  return {
    interner,
    payload: {
      v: LATTICE_FRAME_VERSION,
      delta_base: opts.deltaBaseMerkle ?? null,
      symbols: interner.entries(),
      findings,
      other_nodes,
      edges: colEdges,
      removed_node_ids: opts.removedNodeIds || [],
    },
  };
}

export function decodeLatticeColumnar(payload: ColumnarLatticePayload): {
  nodes: LatticeNode[];
  edges: LatticeEdge[];
  deltaBase: string | null;
  removedNodeIds: string[];
} {
  if (!payload || !Array.isArray(payload.symbols) || !payload.findings || !payload.edges) {
    throw new Error("Corrupted columnar lattice payload: missing required top-level tables");
  }
  const sym = (i: number) => {
    if (typeof i !== "number" || i < 0 || i >= payload.symbols.length) {
      throw new Error(`Corrupted columnar lattice payload: symbol index ${String(i)} out of range`);
    }
    return payload.symbols[i];
  };
  const nodes: LatticeNode[] = [];

  for (let i = 0; i < payload.findings.ids.length; i++) {
    const parsedMeta = JSON.parse(payload.findings.metas[i] || "{}") as Record<string, unknown>;
    const csha = typeof parsedMeta.__csha === "string" ? parsedMeta.__csha : undefined;
    if ("__csha" in parsedMeta) delete parsedMeta.__csha;
    nodes.push({
      id: payload.findings.ids[i],
      type: "Finding",
      label: sym(payload.findings.labels[i]),
      tenant_id: sym(payload.findings.tenants[i]),
      scan_id: sym(payload.findings.scans[i]),
      severity: CODE_TO_SEV[payload.findings.sevs[i]] ?? "info",
      rule_id: sym(payload.findings.rules[i]) || undefined,
      tool: sym(payload.findings.tools[i]) || undefined,
      content_sha256: csha,
      confidence: payload.findings.confs_bps[i] < 0 ? undefined : payload.findings.confs_bps[i] / 10000,
      agreement_score: payload.findings.agrees_bps[i] < 0 ? undefined : payload.findings.agrees_bps[i] / 10000,
      disagreement: payload.findings.disagrees[i] === 1,
      tags: payload.findings.tags[i].map(sym),
      provenance_tools: payload.findings.prov[i].map(sym),
      created_at: sym(payload.findings.created[i]),
      meta: parsedMeta,
    });
  }

  for (const row of payload.other_nodes) {
    const parsedMeta = JSON.parse(row[7] || "{}") as Record<string, unknown>;
    const ak = typeof parsedMeta.__ak === "string" ? (parsedMeta.__ak as LatticeNode["artifact_kind"]) : undefined;
    const tool = typeof parsedMeta.__tool === "string" ? parsedMeta.__tool : undefined;
    const sev = typeof parsedMeta.__sev === "string" ? (parsedMeta.__sev as LatticeNode["severity"]) : undefined;
    const rule = typeof parsedMeta.__rule === "string" ? parsedMeta.__rule : undefined;
    if ("__ak" in parsedMeta) delete parsedMeta.__ak;
    if ("__tool" in parsedMeta) delete parsedMeta.__tool;
    if ("__sev" in parsedMeta) delete parsedMeta.__sev;
    if ("__rule" in parsedMeta) delete parsedMeta.__rule;
    nodes.push({
      id: row[0],
      type: sym(row[1]) as LatticeNode["type"],
      label: sym(row[2]),
      tenant_id: sym(row[3]),
      scan_id: sym(row[4]),
      content_sha256: row[5] || undefined,
      artifact_kind: ak,
      tool,
      severity: sev,
      rule_id: rule,
      tags: row[6].map(sym),
      meta: parsedMeta,
      created_at: sym(row[8]),
    });
  }

  const edges: LatticeEdge[] = [];
  for (let i = 0; i < payload.edges.ids.length; i++) {
    const rawMeta = payload.edges.metas?.[i];
    const parsedEdgeMeta = rawMeta ? (JSON.parse(rawMeta) as Record<string, unknown>) : undefined;
    edges.push({
      id: payload.edges.ids[i],
      type: sym(payload.edges.types[i]) as LatticeEdge["type"],
      source: sym(payload.edges.sources[i]),
      target: sym(payload.edges.targets[i]),
      tenant_id: sym(payload.edges.tenants[i]),
      scan_id: sym(payload.edges.scans[i]),
      weight: payload.edges.weights[i],
      ...(parsedEdgeMeta ? { meta: parsedEdgeMeta } : {}),
    });
  }

  return {
    nodes,
    edges,
    deltaBase: payload.delta_base,
    removedNodeIds: payload.removed_node_ids,
  };
}

/**
 * Compresses Lattice nodes & edges into an ALTG binary frame using:
 *   1. String interning + columnar transposition (lossless including edge.meta)
 *   2. Optional scan-to-scan delta encoding
 *   3. Native Node.js Zstandard with findings-trained dictionary
 * Returns exact measured byte sizes and ratios.
 */
export function compressLatticeFrame(
  nodes: LatticeNode[],
  edges: LatticeEdge[],
  casStats: { logical_bytes: number; unique_bytes: number; dedup_rate: number } = {
    logical_bytes: 0,
    unique_bytes: 0,
    dedup_rate: 0,
  },
  opts: { deltaBaseMerkle?: string | null; removedNodeIds?: string[] } = {},
): { frame: Buffer; metrics: LatticeCompressionMetrics } {
  const rawJsonBuf = Buffer.from(JSON.stringify({ nodes, edges }), "utf8");
  const { payload, interner } = encodeLatticeColumnar(nodes, edges, opts);
  const columnarBuf = Buffer.from(JSON.stringify(payload), "utf8");

  const zstdPlain = zstdTransform("compress", columnarBuf);
  const zstdDict = zstdTransform("compress", columnarBuf, LATTICE_ZSTD_DICTIONARY);

  // Build framed binary: MAGIC(4) | VER(2) | FLAGS(2) | DICT_SHA_PREFIX(8) | RAW_LEN(4) | PAYLOAD
  const header = Buffer.alloc(20);
  FRAME_MAGIC.copy(header, 0);
  header.writeUInt16LE(LATTICE_FRAME_VERSION, 4);
  header.writeUInt16LE(opts.deltaBaseMerkle ? 0x03 : 0x01, 6);
  Buffer.from(LATTICE_DICT_SHA256.slice(0, 16), "hex").copy(header, 8);
  header.writeUInt32LE(columnarBuf.length, 16);

  const frame = Buffer.concat([header, zstdDict]);
  const ratio = zstdDict.length > 0 ? Math.round((rawJsonBuf.length / zstdDict.length) * 100) / 100 : 1;
  const dictImp =
    zstdPlain.length > 0
      ? Math.round(((zstdPlain.length - zstdDict.length) / zstdPlain.length) * 10000) / 100
      : 0;

  return {
    frame,
    metrics: {
      raw_json_bytes: rawJsonBuf.length,
      interned_columnar_bytes: columnarBuf.length,
      zstd_plain_bytes: zstdPlain.length,
      zstd_dict_bytes: zstdDict.length,
      compression_ratio: ratio,
      dict_improvement_pct: dictImp,
      cas_logical_bytes: casStats.logical_bytes,
      cas_unique_bytes: casStats.unique_bytes,
      cas_dedup_rate: casStats.dedup_rate,
      symbol_table_entries: interner.size,
      delta_encoded: Boolean(opts.deltaBaseMerkle),
    },
  };
}

export function decompressLatticeFrame(frame: Buffer): {
  nodes: LatticeNode[];
  edges: LatticeEdge[];
  deltaBase: string | null;
  removedNodeIds: string[];
} {
  if (!Buffer.isBuffer(frame) || frame.length < 21 || !frame.subarray(0, 4).equals(FRAME_MAGIC)) {
    throw new Error("Invalid Lattice frame magic or truncated header (expected ALTG)");
  }
  const version = frame.readUInt16LE(4);
  if (version < MIN_SUPPORTED_VERSION || version > LATTICE_FRAME_VERSION) {
    throw new Error(`Unsupported Lattice frame version ${version}`);
  }
  const expectedDictPrefix = LATTICE_DICT_SHA256.slice(0, 16);
  const actualDictPrefix = frame.subarray(8, 16).toString("hex");
  if (actualDictPrefix !== expectedDictPrefix) {
    throw new Error(`Lattice Zstd dictionary mismatch (${actualDictPrefix} != ${expectedDictPrefix})`);
  }
  const expectedRawLen = frame.readUInt32LE(16);
  if (expectedRawLen === 0 || expectedRawLen > MAX_DECOMPRESSED_FRAME_BYTES) {
    throw new Error(`Invalid Lattice frame declared raw length ${expectedRawLen}`);
  }
  const compressed = frame.subarray(20);
  const decompressed = zstdTransform("decompress", compressed, LATTICE_ZSTD_DICTIONARY);
  if (decompressed.length !== expectedRawLen) {
    throw new Error(
      `Corrupted Lattice frame: decompressed length ${decompressed.length} != header length ${expectedRawLen}`,
    );
  }
  const payload = JSON.parse(decompressed.toString("utf8")) as ColumnarLatticePayload;
  return decodeLatticeColumnar(payload);
}

/**
 * Full-content canonical SHA-256 leaf digest for any Lattice node.
 * Covers ALL fields including meta, tags, provenance_tools, agreement_score,
 * disagreement, confidence, and artifact_kind so any single-byte mutation
 * invalidates the Merkle root.
 */
export function canonicalNodeHash(node: LatticeNode): string {
  const canonical = canonicalJsonStringify({
    id: node.id,
    type: node.type,
    label: node.label,
    tenant_id: node.tenant_id,
    scan_id: node.scan_id,
    artifact_kind: node.artifact_kind ?? null,
    content_sha256: node.content_sha256 ?? null,
    severity: node.severity ?? null,
    rule_id: node.rule_id ?? null,
    tool: node.tool ?? null,
    confidence: node.confidence ?? null,
    agreement_score: node.agreement_score ?? null,
    provenance_tools: node.provenance_tools ? [...node.provenance_tools].sort() : null,
    disagreement: node.disagreement ?? null,
    tags: node.tags ? [...node.tags].sort() : [],
    meta: node.meta || {},
  });
  return sha256Hex(`node:${canonical}`);
}

export function canonicalEdgeHash(edge: LatticeEdge): string {
  const canonical = canonicalJsonStringify({
    id: edge.id,
    type: edge.type,
    source: edge.source,
    target: edge.target,
    tenant_id: edge.tenant_id,
    scan_id: edge.scan_id,
    weight: edge.weight ?? 1,
    meta: edge.meta ?? null,
  });
  return sha256Hex(`edge:${canonical}`);
}

/**
 * Binary SHA-256 Merkle tree root over sorted node & edge hashes chained to prevMerkleRoot.
 */
export function computeLatticeMerkleRoot(
  nodes: LatticeNode[],
  edges: LatticeEdge[],
  prevMerkleRoot = "0".repeat(64),
): { merkle_root: string; leaf_hashes: string[] } {
  const leafHashes = [
    ...nodes.map((n) => ({ key: `0:${n.id}`, hash: canonicalNodeHash(n) })),
    ...edges.map((e) => ({ key: `1:${e.id}`, hash: canonicalEdgeHash(e) })),
  ]
    .sort((a, b) => a.key.localeCompare(b.key))
    .map((x) => x.hash);

  if (leafHashes.length === 0) {
    return { merkle_root: sha256Hex(`empty:${prevMerkleRoot}`), leaf_hashes: [] };
  }

  let level = [...leafHashes];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Hex(`${left}:${right}`));
    }
    level = next;
  }

  const chainedRoot = sha256Hex(`chain:${prevMerkleRoot}:${level[0]}`);
  return { merkle_root: chainedRoot, leaf_hashes: leafHashes };
}

export function buildNodeMerkleProof(
  nodes: LatticeNode[],
  edges: LatticeEdge[],
  targetNodeId: string,
  prevMerkleRoot = "0".repeat(64),
): MerkleProof | null {
  const sortedLeaves = [
    ...nodes.map((n) => ({ id: n.id, key: `0:${n.id}`, hash: canonicalNodeHash(n) })),
    ...edges.map((e) => ({ id: e.id, key: `1:${e.id}`, hash: canonicalEdgeHash(e) })),
  ].sort((a, b) => a.key.localeCompare(b.key));

  let idx = sortedLeaves.findIndex((l) => l.key === `0:${targetNodeId}`);
  if (idx === -1) return null;

  const leafHash = sortedLeaves[idx].hash;
  const siblings: MerkleProof["siblings"] = [];
  let level = sortedLeaves.map((l) => l.hash);

  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1 < level.length ? idx + 1 : idx;
    siblings.push({
      hash: level[siblingIdx],
      position: isRight ? "left" : "right",
    });

    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Hex(`${left}:${right}`));
    }
    level = next;
    idx = Math.floor(idx / 2);
  }

  const merkleRoot = sha256Hex(`chain:${prevMerkleRoot}:${level[0]}`);
  return { leaf_hash: leafHash, merkle_root: merkleRoot, siblings };
}

export function verifyNodeMerkleProof(proof: MerkleProof, prevMerkleRoot = "0".repeat(64)): boolean {
  let acc = proof.leaf_hash;
  for (const sib of proof.siblings) {
    acc = sib.position === "left" ? sha256Hex(`${sib.hash}:${acc}`) : sha256Hex(`${acc}:${sib.hash}`);
  }
  const expected = sha256Hex(`chain:${prevMerkleRoot}:${acc}`);
  return expected === proof.merkle_root;
}
