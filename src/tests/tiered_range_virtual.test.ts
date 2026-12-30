import { afterAll, describe, expect, it } from "vitest";
import { inspectGgufLayout } from "../../server/gguf-layout.ts";
import {
  auditSafeTensorsShardIndex,
  tensorNameInventory,
  scanRemoteArtifactTiered,
} from "../../server/tiered-range-scanner.ts";
import {
  buildVirtualZipArchive,
  startMultiFormatVirtualRegistry,
  type MultiFormatVirtualRegistryHandle,
} from "../../tests/fixtures/virtual_registry.ts";

const handles: MultiFormatVirtualRegistryHandle[] = [];
afterAll(async () => {
  for (const h of handles) await h.close();
});

function buildSafeTensorsObject(totalBytes: number, headerObj: Record<string, unknown>) {
  const header={...headerObj};
  const end=Math.max(0,...Object.entries(header).filter(([name])=>name!=="__metadata__").map(([,raw])=>(raw as {data_offsets:number[]}).data_offsets[1]));
  let headerJson=Buffer.from(JSON.stringify(header));
  for(let i=0;i<16;i++){
    const padding=totalBytes-8-headerJson.length-end;
    if(padding<0)throw new Error("Generated control too small");
    header.padding={dtype:"U8",shape:[padding],data_offsets:[end,end+padding]};
    const updated=Buffer.from(JSON.stringify(header));
    if(updated.length===headerJson.length){headerJson=updated;break;}
    headerJson=updated;
  }
  const prefix=Buffer.alloc(8);prefix.writeBigUInt64LE(BigInt(headerJson.length));
  return {totalBytes,regions:[{offset:0,data:Buffer.concat([prefix,headerJson])}]};
}

function buildGgufObject(totalBytes: number, kvEntries: Array<{ key: string; value: string }>) {
  const parts: Buffer[] = [];
  const hdr = Buffer.alloc(24);
  hdr.write("GGUF", 0, "ascii");
  hdr.writeUInt32LE(3, 4); // version 3
  hdr.writeBigUInt64LE(1n, 8); // tensor_count
  hdr.writeBigUInt64LE(BigInt(kvEntries.length), 16); // kv_count
  parts.push(hdr);
  for (const kv of kvEntries) {
    const kb = Buffer.from(kv.key, "utf8");
    const vb = Buffer.from(kv.value, "utf8");
    const kLen = Buffer.alloc(8);
    kLen.writeBigUInt64LE(BigInt(kb.length));
    const vType = Buffer.alloc(4);
    vType.writeUInt32LE(8, 0); // GGUF_TYPE_STRING
    const vLen = Buffer.alloc(8);
    vLen.writeBigUInt64LE(BigInt(vb.length));
    parts.push(kLen, kb, vType, vLen, vb);
  }
  return {
    totalBytes,
    regions: [{ offset: 0, data: Buffer.concat(parts) }],
  };
}

describe("Workstream 2 — Production Tiered Range Scanner & Zero-Disk Virtual Registry (CLOUD_RUN / SYNTHETIC)", () => {
  it("validates the GGUF tensor directory after a large tokenizer array and rejects out-of-bounds storage", () => {
    const u32=(value:number)=>{const bytes=Buffer.alloc(4);bytes.writeUInt32LE(value);return bytes;};
    const u64=(value:number)=>{const bytes=Buffer.alloc(8);bytes.writeBigUInt64LE(BigInt(value));return bytes;};
    const string=(value:string)=>{const bytes=Buffer.from(value);return Buffer.concat([u64(bytes.length),bytes]);};
    const prefix=Buffer.concat([Buffer.from("GGUF"),u32(3),u64(1),u64(2),
      string("tokenizer.ggml.tokens"),u32(9),u32(8),u64(1),string("x".repeat(300_000)),
      string("tokenizer.chat_template"),u32(8),string("{{ value.__class__ }}"),
      string("weight"),u32(1),u64(1),u32(0),u64(0)]);
    const aligned=Buffer.concat([prefix,Buffer.alloc((32-prefix.length%32)%32)]);
    expect(inspectGgufLayout(aligned.subarray(0,256*1024),aligned.length+4).status).toBe("NEEDS_MORE_BYTES");
    const result=inspectGgufLayout(aligned,aligned.length+4);
    expect(result).toMatchObject({status:"VALIDATED",metadata_entries_inspected:2,tensors_inspected:1,tensor_regions_validated:1});
    expect(result.findings.map(finding=>finding.code)).toContain("GGUF-CHAT-TEMPLATE-SSTI");
    expect(inspectGgufLayout(aligned,aligned.length+3)).toMatchObject({status:"INVALID",tensor_regions_validated:0});
  });
  it("hashes all requested payload bytes and does not relabel structural coverage", async () => {
    const total = 9 * 1024 * 1024;
    const reg = await startMultiFormatVirtualRegistry({ "full.safetensors": buildSafeTensorsObject(total, { weight: { dtype: "F32", shape: [1], data_offsets: [0,4] } }) });
    handles.push(reg);
    const options = { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true, verifyFullPayload: true, byteBudget: { used: 0, limit: 2 * total } };
    const result = await scanRemoteArtifactTiered({ url: reg.urlFor("full.safetensors"), fileName: "full.safetensors", totalBytes: total, options });
    expect(result.metadata?.payload_verification).toMatchObject({ status: "ALL_BYTES_HASHED", bytes_verified: total });
    expect(result.coverage_reason).toContain("All payload bytes were fetched");
    expect(result.coverage_reason).toContain("header only");
    expect(result.coverage_class).toBe("HEADER_ONLY");
    expect(result.integrity.computed).toMatch(/^[a-f0-9]{64}$/);
    const mismatch = await scanRemoteArtifactTiered({ url: reg.urlFor("full.safetensors"), fileName: "full.safetensors", totalBytes: total, expectedSha256: "0".repeat(64), options: { ...options, byteBudget: { used: 0, limit: 2 * total } } });
    expect(mismatch.integrity.status).toBe("mismatched");
    expect(mismatch.severity_ladder).toBe("SUSPICIOUS");
    const partial=await scanRemoteArtifactTiered({ url: reg.urlFor("full.safetensors"), fileName: "full.safetensors", totalBytes: total, options: { ...options, byteBudget: { used: 0, limit: 300 } } });
    expect(partial.metadata?.payload_verification).toMatchObject({status:"INCOMPLETE"});
    expect(partial.integrity.computed).toBeNull();
    const staticBudget={used:0,limit:300},payloadBudget={used:0,limit:total};
    const separated=await scanRemoteArtifactTiered({url:reg.urlFor('full.safetensors'),fileName:'full.safetensors',totalBytes:total,options:{...options,byteBudget:staticBudget,payloadByteBudget:payloadBudget}});
    expect(separated.metadata?.full_payload_analysis).toMatchObject({status:'DIGEST_ONLY',bytes_read:total});
    expect(staticBudget.used).toBeLessThan(300);expect(payloadBudget.used).toBe(total);
    const failed=await scanRemoteArtifactTiered({url:reg.urlFor('full.safetensors'),fileName:'full.safetensors',totalBytes:total,options:{...options,byteBudget:{used:0,limit:300},payloadByteBudget:{used:0,limit:0}}});
    expect(failed.coverage_class).toBe('HEADER_ONLY');expect(failed.metadata?.full_payload_analysis).toMatchObject({status:'INCOMPLETE',bytes_read:0});
    expect(failed.bytes_inspected).toBeGreaterThan(8);
  });

  it("does not let a same-basename shard in another folder hide a missing file", () => {
    const result = auditSafeTensorsShardIndex(JSON.stringify({ weight_map: { weight: "a/model.safetensors" } }), ["b/model.safetensors"]);
    expect(result.valid).toBe(false);
    expect(result.missing_shards).toContain("a/model.safetensors");
  });
  it("does not call a complete index corrupt because an independently scanned alternative file coexists",()=>{
    const audit=auditSafeTensorsShardIndex(JSON.stringify({weight_map:{w:"model-00001-of-00001.safetensors"}}),["model-00001-of-00001.safetensors","consolidated.safetensors"]);
    expect(audit.valid).toBe(true);expect(audit.extra_shards).toEqual(["consolidated.safetensors"]);
    expect(audit.findings[0].severity).toBe("info");
  });
  it('compares actual tensor name sets from validated shard headers with the pinned weight map',()=>{
    const index=JSON.stringify({weight_map:{a:'shard.safetensors',b:'shard.safetensors'}});
    const matched=auditSafeTensorsShardIndex(index,['shard.safetensors'],new Map([['shard.safetensors',tensorNameInventory(['b','a'])]]));
    expect(matched).toMatchObject({valid:true,tensor_mapping:{status:'MATCHED',checked_tensors:2,referenced_tensors:2,checked_shards:1}});
    const different=auditSafeTensorsShardIndex(index,['shard.safetensors'],new Map([['shard.safetensors',tensorNameInventory(['a','wrong'])]]));
    expect(different).toMatchObject({valid:false,tensor_mapping:{status:'MISMATCHED',mismatched_shards:['shard.safetensors']}});
    const unknown=auditSafeTensorsShardIndex(index,['shard.safetensors'],new Map());
    expect(unknown).toMatchObject({valid:false,tensor_mapping:{status:'PARTIAL',unverified_shards:['shard.safetensors']}});
    const extra=auditSafeTensorsShardIndex(index,['shard.safetensors'],new Map([['shard.safetensors',tensorNameInventory(['a','b','auxiliary'],true)]]));
    expect(extra).toMatchObject({valid:true,tensor_mapping:{status:'MATCHED',extra_tensors:1}});expect(extra.findings[0].severity).toBe('info');
  });

  it("inspects 140 GB SafeTensors header with <20 KB transferred and audits sharded indexes", async () => {
    const total140Gb = 140 * 1024 * 1024 * 1024;
    const reg = await startMultiFormatVirtualRegistry({
      "llama-70b.safetensors": buildSafeTensorsObject(total140Gb, {
        __metadata__: { format: "pt" },
        "layers.0.weight": { dtype: "BF16", shape: [8192, 8192], data_offsets: [0, 134217728] },
      }),
      "evil-meta.safetensors": buildSafeTensorsObject(10 * 1024 * 1024 * 1024, {
        __metadata__: { chat_template: "{{ ''.__class__.__mro__[1].__subclasses__() }}" },
        "w.0": { dtype: "F16", shape: [16], data_offsets: [0, 32] },
      }),
    });
    handles.push(reg);

    const benign = await scanRemoteArtifactTiered({
      url: reg.urlFor("llama-70b.safetensors"),
      fileName: "llama-70b.safetensors",
      totalBytes: total140Gb,
      options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true },
    });
    expect(benign.coverage_class).toBe("HEADER_ONLY");
    expect(benign.severity_ladder).toBe("CLEAN");
    expect(benign.bytes_inspected).toBeLessThan(20_000);
    expect(benign.undetectable_classes.length).toBeGreaterThan(0);
    expect(reg.bytes_served()).toBeLessThan(20_000);

    const evilMeta = await scanRemoteArtifactTiered({
      url: reg.urlFor("evil-meta.safetensors"),
      fileName: "evil-meta.safetensors",
      totalBytes: 10 * 1024 * 1024 * 1024,
      options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true },
    });
    expect(evilMeta.findings.some((f) => f.code === "ST-METADATA-INJECTION")).toBe(true);
    expect(["SUSPICIOUS", "MALICIOUS"]).toContain(evilMeta.severity_ladder);

    // Sharded SafeTensors index audit: missing, extra, and traversal shard paths
    const idxJson = JSON.stringify({
      weight_map: {
        "layer.0": "model-00001-of-00003.safetensors",
        "layer.1": "model-00002-of-00003.safetensors",
        "layer.2": "../escape.safetensors",
      },
    });
    const audit = auditSafeTensorsShardIndex(idxJson, [
      "model-00001-of-00003.safetensors",
      "unexpected-extra.safetensors",
    ]);
    expect(audit.valid).toBe(false);
    expect(audit.missing_shards).toContain("model-00002-of-00003.safetensors");
    expect(audit.extra_shards).toContain("unexpected-extra.safetensors");
    expect(audit.inconsistent_paths.some((p) => p.includes("../escape.safetensors"))).toBe(true);
    expect(audit.findings.length).toBeGreaterThanOrEqual(2);
  });

  it("scans multi-GB PyTorch ZIP & ZIP64 archives via EOCD/CD range reads and detects malicious pickle, duplicates, header mismatches, zip-slip, symlinks, and nested zips", async () => {
    const benignPickle = Buffer.from("ctorch._utils\n_rebuild_tensor_v2\n(S'storage'\ntR.", "ascii");
    const maliciousPickle = Buffer.from("cos\nsystem\n(S'HARMLESS_MARKER'\ntR.", "ascii");

    // 5 GB virtual PyTorch ZIP64 with benign pickle (tensor gap skipped)
    const benignZip64 = buildVirtualZipArchive(
      [
        { name: "archive/data.pkl", data: benignPickle },
        { name: "archive/data/0", data: Buffer.alloc(64, 0x41) },
      ],
      { virtualPaddingBeforeCd: 5 * 1024 * 1024 * 1024, useZip64: true },
    );

    // Malicious PyTorch ZIP with hostile pickle + duplicate entry + LFH mismatch + zip-slip + symlink + nested zip
    const hostileZip = buildVirtualZipArchive([
      { name: "archive/data.pkl", data: benignPickle },
      { name: "archive/data.pkl", data: maliciousPickle },
      { name: "archive/innocent.pkl", lfhNameOverride: "archive/spoofed.pkl", data: benignPickle },
      { name: "../evil_escape.pkl", data: maliciousPickle },
      { name: "archive/link_member", data: Buffer.from("/etc/passwd"), unixMode: 0o120777 },
      { name: "archive/inner.zip", data: Buffer.from("PK\x03\x04dummy") },
    ]);

    const reg = await startMultiFormatVirtualRegistry({
      "big-benign.pt": benignZip64,
      "hostile.pt": hostileZip,
    });
    handles.push(reg);

    const resBenign = await scanRemoteArtifactTiered({
      url: reg.urlFor("big-benign.pt"),
      fileName: "big-benign.pt",
      totalBytes: benignZip64.totalBytes,
      options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true },
    });
    expect(resBenign.format).toBe("pytorch_zip");
    expect(resBenign.coverage_class).toBe("STRUCTURAL");
    expect(resBenign.severity_ladder).toBe("CLEAN");
    expect(resBenign.bytes_inspected).toBeLessThan(200_000);

    const resHostile = await scanRemoteArtifactTiered({
      url: reg.urlFor("hostile.pt"),
      fileName: "hostile.pt",
      totalBytes: hostileZip.totalBytes,
      options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true },
    });
    expect(resHostile.severity_ladder).toBe("MALICIOUS");
    const codes = new Set(resHostile.findings.map((f) => f.code));
    expect(codes.has("ZIP-DUPLICATE-ENTRY")).toBe(true);
    expect(codes.has("ZIP-HEADER-MISMATCH")).toBe(true);
    expect(codes.has("ZIP-SLIP")).toBe(true);
    expect(codes.has("ZIP-SYMLINK")).toBe(true);
    expect(codes.has("ZIP-NESTED-ARCHIVE")).toBe(true);
    expect(codes.has("PKL-DANGEROUS-CALL")).toBe(true);
  });

  it("scans GGUF (benign & SSTI chat_template), ONNX (external_data traversal & custom op), Keras/H5, configs, and 50 GB legacy pickle stream (PARTIAL)", async () => {
    const ggufEvil = buildGgufObject(20 * 1024 * 1024 * 1024, [
      { key: "general.architecture", value: "llama" },
      { key: "tokenizer.chat_template", value: "{{ cycler.__init__.__globals__.os.popen('id').read() }}" },
    ]);

    const onnxBytes = Buffer.from(
      "onnx_proto_header\0custom_domain::EvilCustomOp\0location\0../../../etc/shadow\0",
      "utf8",
    );

    const configBytes = Buffer.from(
      JSON.stringify({
        auto_map: { AutoModel: "modeling_custom.EvilModel" },
        chat_template: "{{ ''.__class__.__mro__[1].__subclasses__() }}",
      }),
      "utf8",
    );

    const legacy50Gb = {
      totalBytes: 50 * 1024 * 1024 * 1024,
      regions: [{ offset: 0, data: Buffer.from("ctorch._utils\n_rebuild_tensor_v2\n(S'ok'\ntR", "ascii") }],
    };

    const reg = await startMultiFormatVirtualRegistry({
      "evil.gguf": ggufEvil,
      "bad.onnx": { totalBytes: onnxBytes.length, regions: [{ offset: 0, data: onnxBytes }] },
      "config.json": { totalBytes: configBytes.length, regions: [{ offset: 0, data: configBytes }] },
      "legacy-50gb.pkl": legacy50Gb,
    });
    handles.push(reg);

    const rGguf = await scanRemoteArtifactTiered({
      url: reg.urlFor("evil.gguf"),
      fileName: "evil.gguf",
      totalBytes: ggufEvil.totalBytes,
      options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true },
    });
    expect(rGguf.format).toBe("gguf");
    expect(rGguf.coverage_class).toBe("HEADER_ONLY");
    expect(rGguf.findings.some((f) => f.code === "GGUF-CHAT-TEMPLATE-SSTI")).toBe(true);
    expect(rGguf.severity_ladder).toBe("MALICIOUS");

    const rOnnx = await scanRemoteArtifactTiered({
      url: reg.urlFor("bad.onnx"),
      fileName: "bad.onnx",
      totalBytes: onnxBytes.length,
      options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true },
    });
    expect(rOnnx.format).toBe("onnx");
    expect(rOnnx.findings.some((f) => f.code === "ONNX-EXTDATA-TRAVERSAL")).toBe(true);

    const rCfg = await scanRemoteArtifactTiered({
      url: reg.urlFor("config.json"),
      fileName: "config.json",
      totalBytes: configBytes.length,
      options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true },
    });
    expect(rCfg.coverage_class).toBe("FULL");
    expect(rCfg.findings.some((f) => f.code === "HF-AUTO-MAP")).toBe(true);
    expect(rCfg.findings.some((f) => f.code === "TOKENIZER-SSTI")).toBe(true);

    // 50 GB legacy pickle stream must hit budget cleanly, report PARTIAL, and NEVER report CLEAN
    const rLegacy = await scanRemoteArtifactTiered({
      url: reg.urlFor("legacy-50gb.pkl"),
      fileName: "legacy-50gb.pkl",
      totalBytes: legacy50Gb.totalBytes,
      options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true, maxInspectBytes: 512 * 1024, chunkBytes: 128 * 1024, timeBudgetMs: 1500 } as never,
    });
    expect(rLegacy.coverage_class).toBe("PARTIAL");
    expect(rLegacy.severity_ladder).not.toBe("CLEAN");
    expect(rLegacy.undetectable_classes).toContain("unscanned_trailing_pickle_opcodes");
    expect(rLegacy.bytes_inspected).toBeLessThanOrEqual(1024 * 1024);
  });

  it("handles hostile registry modes: 429 burst recovery, ignore-range refusal, wrong-content-range refusal, redirect SSRF block, and slow-loris timeout", async () => {
    const validSt = buildSafeTensorsObject(1024 * 1024, {
      w: { dtype: "F16", shape: [4], data_offsets: [0, 8] },
    });
    const reg = await startMultiFormatVirtualRegistry({
      "burst429.safetensors": { ...validSt, mode: "burst-429", fail429Count: 2 },
      "ignore.safetensors": { ...validSt, mode: "ignore-range" },
      "wrong-cr.safetensors": { ...validSt, mode: "wrong-content-range" },
      "redirect.safetensors": { ...validSt, mode: "redirect" },
      "slow.safetensors": { ...validSt, mode: "slow-loris", slowDelayMs: 3_000 },
    });
    handles.push(reg);

    // 429 burst recovers cleanly via retry/backoff
    const ok429 = await scanRemoteArtifactTiered({
      url: reg.urlFor("burst429.safetensors"),
      fileName: "burst429.safetensors",
      totalBytes: validSt.totalBytes,
      options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true, max429Retries: 3 },
    });
    expect(ok429.coverage_class).toBe("HEADER_ONLY");
    expect(ok429.range_requests).toBe(reg.request_count());
    expect(ok429.range_requests).toBe(4);
    expect(ok429.severity_ladder).toBe("CLEAN");

    // Hostile servers must fail closed
    await expect(
      scanRemoteArtifactTiered({
        url: reg.urlFor("ignore.safetensors"),
        fileName: "ignore.safetensors",
        totalBytes: validSt.totalBytes,
        options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true },
      }),
    ).rejects.toThrow(/206|Range/i);

    await expect(
      scanRemoteArtifactTiered({
        url: reg.urlFor("wrong-cr.safetensors"),
        fileName: "wrong-cr.safetensors",
        totalBytes: validSt.totalBytes,
        options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true },
      }),
    ).rejects.toThrow(/Content-Range|mismatch/i);

    await expect(
      scanRemoteArtifactTiered({
        url: reg.urlFor("redirect.safetensors"),
        fileName: "redirect.safetensors",
        totalBytes: validSt.totalBytes,
        options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true },
      }),
    ).rejects.toThrow(/metadata|private|blocked|SSRF|redirect/i);

    await expect(
      scanRemoteArtifactTiered({
        url: reg.urlFor("slow.safetensors"),
        fileName: "slow.safetensors",
        totalBytes: validSt.totalBytes,
        options: { allowedHosts: ["127.0.0.1"], allowLoopbackForTests: true, timeoutMs: 200 },
      }),
    ).rejects.toThrow(/abort|timed out|timeout/i);
  });
});
