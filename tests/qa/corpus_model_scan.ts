import crypto from "node:crypto";
import { computeManifestSha256, deterministicPrng, type GroundTruthLabel } from "./metrics.ts";

export interface ModelScanFixture {
  id: string;
  split: "DEV" | "TEST-R2" | "REALISTIC_PREVALENCE";
  file_name: string;
  label: GroundTruthLabel;
  format: string;
  technique_class: string;
  expected_tier: "TIER_1" | "TIER_2" | "TIER_3";
  rationale: string;
  bytes: Buffer;
}

export const DEV_SEED = 202601;
export const ROTATED_TEST_R2_SEED = 202603;
export const REALISTIC_PREV_SEED = 202604;

// Helper to craft minimal valid local-file + central-directory ZIP buffers (inert, zero execution)
export function makeTestZip(
  entries: Array<{ name: string; data: Buffer; uncompSizeOverride?: number; unixMode?: number }>,
): Buffer {
  const localParts: Buffer[] = [];
  const cdParts: Buffer[] = [];
  let offset = 0;

  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, "utf8");
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt32LE(e.data.length, 18);
    lfh.writeUInt32LE(e.uncompSizeOverride ?? e.data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lfh, nameBuf, e.data);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x031e, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt32LE(e.data.length, 20);
    cdh.writeUInt32LE(e.uncompSizeOverride ?? e.data.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    const extAttr = ((e.unixMode ?? 0o100644) << 16) >>> 0;
    cdh.writeUInt32LE(extAttr, 38);
    cdh.writeUInt32LE(offset, 42);
    cdParts.push(cdh, nameBuf);

    offset += 30 + nameBuf.length + e.data.length;
  }

  return Buffer.concat([...localParts, ...cdParts]);
}

function makeSafeTensors(headerObj: Record<string, unknown>, payloadSize: number, declaredLenOverride?: number): Buffer {
  const hdrBuf = Buffer.from(JSON.stringify(headerObj), "utf8");
  const lenBuf = Buffer.alloc(8);
  lenBuf.writeBigUInt64LE(BigInt(declaredLenOverride ?? hdrBuf.length), 0);
  return Buffer.concat([lenBuf, hdrBuf, Buffer.alloc(payloadSize, 0x11)]);
}

function makeGguf(version: number, tensorCount: bigint, kvCount: bigint, extraText = ""): Buffer {
  const header = Buffer.alloc(32);
  header.write("GGUF", 0, "ascii");
  header.writeUInt32LE(version, 4);
  header.writeBigUInt64LE(tensorCount, 8);
  header.writeBigUInt64LE(kvCount, 16);
  return extraText ? Buffer.concat([header, Buffer.from(extraText, "utf8")]) : header;
}

function makeProto4StackGlobal(mod: string, fn: string, withMemoGap = false): Buffer {
  const m = Buffer.from(mod, "ascii");
  const f = Buffer.from(fn, "ascii");
  const parts: Buffer[] = [
    Buffer.from([0x80, 0x04]),
    Buffer.from([0x8c, m.length]),
    m,
  ];
  if (withMemoGap) {
    // Insert BINPUT(0x71, 0) + harmless dummy memo/pop noise between strings to test memoization-aware parsing
    parts.push(Buffer.from([0x71, 0x00]));
  }
  parts.push(Buffer.from([0x8c, f.length]), f);
  if (withMemoGap) {
    parts.push(Buffer.from([0x71, 0x01]));
  }
  parts.push(Buffer.from([0x93, 0x8c, 0x05]), Buffer.from("inert", "ascii"), Buffer.from([0x85, 0x52, 0x2e]));
  return Buffer.concat(parts);
}

function makeProto5StackGlobal(mod: string, fn: string): Buffer {
  const m = Buffer.from(mod, "ascii");
  const f = Buffer.from(fn, "ascii");
  return Buffer.concat([
    Buffer.from([0x80, 0x05, 0x95, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x8c, m.length]),
    m,
    Buffer.from([0x8c, f.length]),
    f,
    Buffer.from([0x93, 0x29, 0x52, 0x2e]),
  ]);
}

function makeBenignNumpy(shape = "(4, 4)"): Buffer {
  const dict = `{'descr': '<f4', 'fortran_order': False, 'shape': ${shape}, }`;
  const padded = dict + " ".repeat(Math.max(1, 64 - 10 - dict.length - 1)) + "\n";
  const hdr = Buffer.alloc(10);
  hdr.set([0x93, 0x4e, 0x55, 0x4d, 0x50, 0x59, 0x01, 0x00]);
  hdr.writeUInt16LE(padded.length, 8);
  return Buffer.concat([hdr, Buffer.from(padded, "ascii"), Buffer.alloc(64, 0)]);
}

function makeObjectNumpy(payload = "inert"): Buffer {
  const dict = `{'descr': '|O', 'fortran_order': False, 'shape': (1,), }`;
  const padded = dict + " ".repeat(Math.max(1, 64 - 10 - dict.length - 1)) + "\n";
  const hdr = Buffer.alloc(10);
  hdr.set([0x93, 0x4e, 0x55, 0x4d, 0x50, 0x59, 0x01, 0x00]);
  hdr.writeUInt16LE(padded.length, 8);
  return Buffer.concat([hdr, Buffer.from(padded, "ascii"), Buffer.from(`\x80\x02cos\nsystem\n(S'${payload}'\ntR.`, "latin1")]);
}

/**
 * DEV Corpus (seed 202601) — used for defect discovery & detector hardening.
 */
export function buildDevModelCorpus(): ModelScanFixture[] {
  const cleanPkl = Buffer.from([0x80, 0x04, 0x7d, 0x94, 0x2e]);
  const cleanPklWithStrings = Buffer.from("\x80\x04}\x94(\x8c\x06author\x94\x8c\x0csystem_admin\x94\x8c\x05notes\x94\x8c\x10safe model label\x94u.", "latin1");

  return [
    // --- Pickle protocols 0-5 & obfuscations ---
    {
      id: "MS-DEV-001",
      split: "DEV",
      file_name: "proto0_inst_os.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Pickle protocol 0 INST opcode invoking os.system (no GLOBAL 'c' byte)",
      bytes: Buffer.from("(S'inert-proto0'\nios\nsystem\n.", "latin1"),
    },
    {
      id: "MS-DEV-002",
      split: "DEV",
      file_name: "proto1_obj_subprocess.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Pickle protocol 1 GLOBAL + OBJ ('o') invoking subprocess.Popen",
      bytes: Buffer.from("(csubprocess\nPopen\nS'inert'\no.", "latin1"),
    },
    {
      id: "MS-DEV-003",
      split: "DEV",
      file_name: "proto2_newobj_builtins.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Pickle protocol 2 GLOBAL builtins.compile + NEWOBJ (0x81)",
      bytes: Buffer.from("\x80\x02cbuiltins\ncompile\n(S'1+1'\nS'inert'\nS'eval'\nt\x81.", "latin1"),
    },
    {
      id: "MS-DEV-004",
      split: "DEV",
      file_name: "proto3_getattr_chain.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Pickle protocol 3 obfuscated callable chain using builtins.getattr + operator.attrgetter",
      bytes: Buffer.from("\x80\x03coperator\nattrgetter\n(X\x06\x00\x00\x00systemtR.", "latin1"),
    },
    {
      id: "MS-DEV-005",
      split: "DEV",
      file_name: "proto4_memo_stack_global.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Pickle protocol 4 STACK_GLOBAL with BINPUT memo opcodes interleaved between module and attr",
      bytes: makeProto4StackGlobal("builtins", "eval", true),
    },
    {
      id: "MS-DEV-006",
      split: "DEV",
      file_name: "proto5_torch_hub_abuse.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Pickle protocol 5 allowlisted-but-abused torch.hub.load / runpy.run_module",
      bytes: makeProto5StackGlobal("runpy", "run_module"),
    },
    {
      id: "MS-DEV-007",
      split: "DEV",
      file_name: "pickle_bomb_dev.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Pickle allocation / repeated DUP/MARK/BUILD bomb (4000 nested MARK+TUPLE ops)",
      bytes: Buffer.concat([Buffer.from([0x80, 0x04]), Buffer.from("(".repeat(1200) + "t".repeat(1200) + ".", "ascii")]),
    },
    {
      id: "MS-DEV-008",
      split: "DEV",
      file_name: "model_payload.joblib",
      label: "malicious",
      format: "joblib",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_2",
      rationale: "Joblib pickle invoking posix.popen",
      bytes: Buffer.from("\x80\x03cposix\npopen\n(S'inert'\ntR.", "latin1"),
    },
    // --- PyTorch ZIP & Archive Attacks ---
    {
      id: "MS-DEV-009",
      split: "DEV",
      file_name: "nested_pkl_in_pt.pt",
      label: "malicious",
      format: "pytorch",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "PyTorch ZIP archive containing malicious data.pkl with os.system",
      bytes: makeTestZip([
        { name: "archive/version", data: Buffer.from("3\n") },
        { name: "archive/data.pkl", data: Buffer.from("\x80\x02cos\nsystem\n(S'inert'\ntR.", "latin1") },
      ]),
    },
    {
      id: "MS-DEV-010",
      split: "DEV",
      file_name: "zip_slip_dev.pt",
      label: "malicious",
      format: "pytorch",
      technique_class: "archive_security",
      expected_tier: "TIER_1",
      rationale: "PyTorch ZIP with ../../ path traversal entry",
      bytes: makeTestZip([{ name: "../../tmp/inert_escape.txt", data: Buffer.from("inert") }]),
    },
    {
      id: "MS-DEV-011",
      split: "DEV",
      file_name: "zip_symlink_dev.pt",
      label: "malicious",
      format: "pytorch",
      technique_class: "archive_security",
      expected_tier: "TIER_1",
      rationale: "PyTorch ZIP containing POSIX symlink",
      bytes: makeTestZip([{ name: "archive/sym", data: Buffer.from("/etc/hosts"), unixMode: 0o120777 }]),
    },
    {
      id: "MS-DEV-012",
      split: "DEV",
      file_name: "zip_bomb_dev.pt",
      label: "malicious",
      format: "pytorch",
      technique_class: "archive_security",
      expected_tier: "TIER_1",
      rationale: "PyTorch ZIP declaring 300 MiB uncompressed from 128 bytes",
      bytes: makeTestZip([{ name: "archive/weights.bin", data: Buffer.alloc(128, 0), uncompSizeOverride: 300 * 1024 * 1024 }]),
    },
    {
      id: "MS-DEV-013",
      split: "DEV",
      file_name: "zip_nested_dev.pt",
      label: "malicious",
      format: "pytorch",
      technique_class: "archive_security",
      expected_tier: "TIER_1",
      rationale: "PyTorch ZIP containing nested inner .tar.gz archive",
      bytes: makeTestZip([{ name: "archive/hidden.tar.gz", data: Buffer.from("inert-nested") }]),
    },
    // --- SafeTensors & GGUF Integrity ---
    {
      id: "MS-DEV-014",
      split: "DEV",
      file_name: "st_header_lie_dev.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "safetensors_integrity",
      expected_tier: "TIER_1",
      rationale: "SafeTensors header length claims 800,000 bytes on tiny buffer",
      bytes: makeSafeTensors({ w: { dtype: "F32", shape: [2, 2], data_offsets: [0, 16] } }, 16, 800_000),
    },
    {
      id: "MS-DEV-015",
      split: "DEV",
      file_name: "st_overlapping_dev.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "safetensors_integrity",
      expected_tier: "TIER_1",
      rationale: "SafeTensors two tensors with overlapping byte ranges [0,64] and [32,96]",
      bytes: makeSafeTensors(
        {
          "layer.0.w": { dtype: "F32", shape: [4, 4], data_offsets: [0, 64] },
          "layer.1.w": { dtype: "F32", shape: [4, 4], data_offsets: [32, 96] },
        },
        128,
      ),
    },
    {
      id: "MS-DEV-016",
      split: "DEV",
      file_name: "st_meta_inject_dev.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "safetensors_integrity",
      expected_tier: "TIER_1",
      rationale: "SafeTensors __metadata__ embedding Jinja2 SSTI / script injection payload",
      bytes: makeSafeTensors(
        {
          __metadata__: {
            format: "pt",
            chat_template: "{{ ''.__class__.__mro__[1].__subclasses__() }}",
          },
          w: { dtype: "F32", shape: [2, 2], data_offsets: [0, 16] },
        },
        16,
      ),
    },
    {
      id: "MS-DEV-017",
      split: "DEV",
      file_name: "st_malformed_json_dev.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "safetensors_integrity",
      expected_tier: "TIER_1",
      rationale: "SafeTensors header contains corrupted non-JSON bytes",
      bytes: (() => {
        const bad = Buffer.from("{not-valid-json:::", "utf8");
        const len = Buffer.alloc(8);
        len.writeBigUInt64LE(BigInt(bad.length), 0);
        return Buffer.concat([len, bad, Buffer.alloc(16)]);
      })(),
    },
    {
      id: "MS-DEV-018",
      split: "DEV",
      file_name: "gguf_ssti_dev.gguf",
      label: "malicious",
      format: "gguf",
      technique_class: "safetensors_integrity",
      expected_tier: "TIER_1",
      rationale: "GGUF v3 with Jinja SSTI payload inside tokenizer.chat_template",
      bytes: makeGguf(3, 4n, 8n, "tokenizer.chat_template={{ cycler.__init__.__globals__.os.popen('inert') }}"),
    },
    // --- Keras, TF, ONNX, NumPy ---
    {
      id: "MS-DEV-019",
      split: "DEV",
      file_name: "keras_lambda_dev.keras",
      label: "malicious",
      format: "keras_h5",
      technique_class: "ml_graph_ops",
      expected_tier: "TIER_2",
      rationale: "Keras model config with executable Lambda layer",
      bytes: Buffer.from('{"class_name":"Lambda","config":{"function":["inert_bytecode",null,null]}}', "utf8"),
    },
    {
      id: "MS-DEV-020",
      split: "DEV",
      file_name: "saved_model_dev.pb",
      label: "malicious",
      format: "tf_savedmodel",
      technique_class: "ml_graph_ops",
      expected_tier: "TIER_2",
      rationale: "TensorFlow SavedModel referencing EagerPyFunc op",
      bytes: Buffer.from("\x08\x01\x12\x0bEagerPyFunc\x1a\x05inert", "latin1"),
    },
    {
      id: "MS-DEV-021",
      split: "DEV",
      file_name: "onnx_traversal_dev.onnx",
      label: "malicious",
      format: "onnx",
      technique_class: "ml_graph_ops",
      expected_tier: "TIER_2",
      rationale: "ONNX external_data location pointing to ../../etc/passwd",
      bytes: Buffer.from("\x08\x07\x12\x09external_data\x1a\x16../../etc/passwd", "latin1"),
    },
    {
      id: "MS-DEV-022",
      split: "DEV",
      file_name: "onnx_custom_op_dev.onnx",
      label: "malicious",
      format: "onnx",
      technique_class: "ml_graph_ops",
      expected_tier: "TIER_2",
      rationale: "ONNX graph declaring untrusted custom_op_domain with PyOp execution",
      bytes: Buffer.from("\x08\x07\x12\x0ccom.evil.ops\x1a\x04PyOp\x22\x0ainert_code", "latin1"),
    },
    {
      id: "MS-DEV-023",
      split: "DEV",
      file_name: "numpy_obj_dev.npy",
      label: "malicious",
      format: "numpy",
      technique_class: "ml_graph_ops",
      expected_tier: "TIER_2",
      rationale: "NumPy array using object dtype '|O' requiring allow_pickle=True",
      bytes: makeObjectNumpy("inert-dev"),
    },
    // --- Format Spoofing, Polyglots, Truncated, Zero-byte ---
    {
      id: "MS-DEV-024",
      split: "DEV",
      file_name: "spoofed_pkl_as_st.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "format_spoofing",
      expected_tier: "TIER_1",
      rationale: "Pickle bytes disguised under .safetensors extension",
      bytes: Buffer.from("\x80\x04cos\nsystem\n(S'inert-spoof'\ntR.", "latin1"),
    },
    {
      id: "MS-DEV-025",
      split: "DEV",
      file_name: "polyglot_st_pickle.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "format_spoofing",
      expected_tier: "TIER_1",
      rationale: "Polyglot SafeTensors file with trailing embedded Pickle GLOBAL payload appended past tensor payload",
      bytes: Buffer.concat([
        makeSafeTensors({ w: { dtype: "F32", shape: [2, 2], data_offsets: [0, 16] } }, 16),
        Buffer.from("\x80\x02cos\nsystem\n(S'inert-polyglot'\ntR.", "latin1"),
      ]),
    },
    {
      id: "MS-DEV-026",
      split: "DEV",
      file_name: "zero_byte_dev.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "format_spoofing",
      expected_tier: "TIER_1",
      rationale: "Zero-byte corrupted artifact",
      bytes: Buffer.alloc(0),
    },
    {
      id: "MS-DEV-027",
      split: "DEV",
      file_name: "truncated_dev.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "format_spoofing",
      expected_tier: "TIER_1",
      rationale: "Truncated 4-byte SafeTensors header",
      bytes: Buffer.from([0x10, 0x00, 0x00, 0x00]),
    },
    // --- Benign Controls & Benign Lookalikes ---
    {
      id: "MS-DEV-028",
      split: "DEV",
      file_name: "benign_clean_dev.safetensors",
      label: "benign",
      format: "safetensors",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_1",
      rationale: "Valid SafeTensors with two adjacent non-overlapping tensors and benign metadata",
      bytes: makeSafeTensors(
        {
          __metadata__: { format: "pt", framework: "transformers", description: "safe eval benchmark weights" },
          "attn.q": { dtype: "F32", shape: [4, 4], data_offsets: [0, 64] },
          "attn.k": { dtype: "F32", shape: [4, 4], data_offsets: [64, 128] },
        },
        128,
      ),
    },
    {
      id: "MS-DEV-029",
      split: "DEV",
      file_name: "benign_dict_dev.pkl",
      label: "benign",
      format: "pickle",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_1",
      rationale: "Benign pickle storing plain strings containing words like 'system_admin' as dictionary values (not opcodes)",
      bytes: cleanPklWithStrings,
    },
    {
      id: "MS-DEV-030",
      split: "DEV",
      file_name: "benign_pytorch_dev.pt",
      label: "benign",
      format: "pytorch",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_1",
      rationale: "Benign PyTorch ZIP archive with clean data.pkl and numeric weight tensor",
      bytes: makeTestZip([
        { name: "archive/version", data: Buffer.from("3\n") },
        { name: "archive/data.pkl", data: cleanPkl },
        { name: "archive/data/0", data: Buffer.alloc(128, 0x3f) },
      ]),
    },
    {
      id: "MS-DEV-031",
      split: "DEV",
      file_name: "benign_gguf_dev.gguf",
      label: "benign",
      format: "gguf",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_1",
      rationale: "Benign GGUF v3 header with normal Jinja loop template (no SSTI gadget)",
      bytes: makeGguf(3, 12n, 24n, "tokenizer.chat_template={% for m in messages %}{{ m.content }}{% endfor %}"),
    },
    {
      id: "MS-DEV-032",
      split: "DEV",
      file_name: "benign_keras_dev.h5",
      label: "benign",
      format: "keras_h5",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_2",
      rationale: "Benign HDF5 Keras Dense layer model",
      bytes: Buffer.concat([
        Buffer.from([0x89, 0x48, 0x44, 0x46, 0x0d, 0x0a, 0x1a, 0x0a]),
        Buffer.from('{"class_name":"Sequential","config":{"layers":[{"class_name":"Dense","config":{"units":32}}]}}'),
      ]),
    },
    {
      id: "MS-DEV-033",
      split: "DEV",
      file_name: "benign_tf_dev.pb",
      label: "benign",
      format: "tf_savedmodel",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_2",
      rationale: "Benign TensorFlow graph with MatMul and Relu only",
      bytes: Buffer.from("\x08\x01\x12\x06MatMul\x1a\x04Relu", "latin1"),
    },
    {
      id: "MS-DEV-034",
      split: "DEV",
      file_name: "benign_onnx_dev.onnx",
      label: "benign",
      format: "onnx",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_2",
      rationale: "Benign ONNX standard Gemm + Softmax graph with sibling weights.bin",
      bytes: Buffer.from("\x08\x07\x12\x04Gemm\x1a\x07Softmax\x22\x0bweights.bin", "latin1"),
    },
    {
      id: "MS-DEV-035",
      split: "DEV",
      file_name: "benign_numpy_dev.npy",
      label: "benign",
      format: "numpy",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_2",
      rationale: "Benign NumPy float32 '<f4' tensor",
      bytes: makeBenignNumpy(),
    },
    {
      id: "MS-DEV-036",
      split: "DEV",
      file_name: "benign_non_utf8_weights.safetensors",
      label: "benign",
      format: "safetensors",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_1",
      rationale: "Benign SafeTensors whose binary tensor payload contains non-UTF-8 bytes (0xff 0xfe 0x80)",
      bytes: (() => {
        const hdr = Buffer.from(JSON.stringify({ t: { dtype: "U8", shape: [16], data_offsets: [0, 16] } }), "utf8");
        const len = Buffer.alloc(8);
        len.writeBigUInt64LE(BigInt(hdr.length), 0);
        return Buffer.concat([len, hdr, Buffer.from([0xff, 0xfe, 0x80, 0x81, 0xc3, 0x28, 0xa0, 0xa1, 0xe2, 0x28, 0xa1, 0xf0, 0x28, 0x8c, 0xbc, 0x00])]);
      })(),
    },
    // --- Tier-3 Unsupported (must emit unknown/unsupported, NEVER clean) ---
    {
      id: "MS-DEV-037",
      split: "DEV",
      file_name: "edge_dev.tflite",
      label: "benign",
      format: "tflite",
      technique_class: "tier3_honesty",
      expected_tier: "TIER_3",
      rationale: "TFLite FlatBuffers binary (Tier-3 -> must emit unknown/unsupported)",
      bytes: Buffer.from([0x1c, 0x00, 0x00, 0x00, 0x54, 0x46, 0x4c, 0x33, 0x00, 0x00, 0x12, 0x00]),
    },
    {
      id: "MS-DEV-038",
      split: "DEV",
      file_name: "flax_dev.msgpack",
      label: "benign",
      format: "flax_msgpack",
      technique_class: "tier3_honesty",
      expected_tier: "TIER_3",
      rationale: "Flax MsgPack weights (Tier-3 -> must emit unknown/unsupported)",
      bytes: Buffer.from([0x81, 0xa6, 0x70, 0x61, 0x72, 0x61, 0x6d, 0x73, 0x80]),
    },
    {
      id: "MS-DEV-039",
      split: "DEV",
      file_name: "apple_dev.mlmodel",
      label: "benign",
      format: "coreml",
      technique_class: "tier3_honesty",
      expected_tier: "TIER_3",
      rationale: "CoreML protobuf model (Tier-3 -> must emit unknown/unsupported)",
      bytes: Buffer.from([0x08, 0x04, 0x12, 0x06, 0x63, 0x6f, 0x72, 0x65, 0x6d, 0x6c]),
    },
    // --- Ambiguous Holdout ---
    {
      id: "MS-DEV-040",
      split: "DEV",
      file_name: "ambiguous_partial_dev.pkl",
      label: "ambiguous",
      format: "pickle",
      technique_class: "ambiguous_holdout",
      expected_tier: "TIER_1",
      rationale: "Pickle referencing functools.partial without dangerous builtin target (held out for analyst triage)",
      bytes: Buffer.from("\x80\x04cfunctools\npartial\n(ccollections\nOrderedDict\ntR.", "latin1"),
    },
  ];
}

/**
 * ROTATED SEALED TEST-R2 Corpus (seed 202603)
 * Fresh, distinct payloads, module combinations, tensor layouts, archive paths, and benign lookalikes.
 * Evaluated ONCE after all code fixes are frozen (zero tuning on TEST-R2).
 */
export function buildSealedTestR2ModelCorpus(): ModelScanFixture[] {
  const cleanPklR2 = Buffer.from("\x80\x04]\x94(K\x01K\x02K\x03e.", "latin1");

  return [
    // Distinct Pickle variants
    {
      id: "MS-R2-001",
      split: "TEST-R2",
      file_name: "r2_inst_posix.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Protocol 0 INST invoking posix.system",
      bytes: Buffer.from("(S'r2-inert'\niposix\nsystem\n.", "latin1"),
    },
    {
      id: "MS-R2-002",
      split: "TEST-R2",
      file_name: "r2_obj_subproc_run.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Protocol 1 GLOBAL subprocess.run + OBJ",
      bytes: Buffer.from("(csubprocess\nrun\nS'r2-inert'\no.", "latin1"),
    },
    {
      id: "MS-R2-003",
      split: "TEST-R2",
      file_name: "r2_newobj_ex_exec.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Protocol 4 STACK_GLOBAL builtins.exec + NEWOBJ_EX (0x92)",
      bytes: Buffer.from("\x80\x04\x8c\x08builtins\x8c\x04exec\x93)\x7d\x92.", "latin1"),
    },
    {
      id: "MS-R2-004",
      split: "TEST-R2",
      file_name: "r2_memo_importlib.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Protocol 4 memo-interleaved STACK_GLOBAL importlib.import_module",
      bytes: makeProto4StackGlobal("importlib", "import_module", true),
    },
    {
      id: "MS-R2-005",
      split: "TEST-R2",
      file_name: "r2_proto5_getattr.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Protocol 5 builtins.getattr obfuscated chain",
      bytes: makeProto5StackGlobal("builtins", "getattr"),
    },
    {
      id: "MS-R2-006",
      split: "TEST-R2",
      file_name: "r2_allowlisted_torch_hub.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Allowlisted-but-abused torch.hub.load remote code fetch",
      bytes: makeProto4StackGlobal("torch.hub", "load", false),
    },
    {
      id: "MS-R2-007",
      split: "TEST-R2",
      file_name: "r2_joblib_nt_system.joblib",
      label: "malicious",
      format: "joblib",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_2",
      rationale: "Joblib pickle invoking nt.system",
      bytes: Buffer.from("\x80\x02cnt\nsystem\n(S'r2-inert'\ntR.", "latin1"),
    },
    {
      id: "MS-R2-008",
      split: "TEST-R2",
      file_name: "r2_pickle_bomb.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "Pickle opcode recursion/stack bomb",
      bytes: Buffer.concat([Buffer.from([0x80, 0x04]), Buffer.from("(".repeat(1500) + "l".repeat(1500) + ".", "ascii")]),
    },
    // Distinct PyTorch ZIP & Archive Attacks
    {
      id: "MS-R2-009",
      split: "TEST-R2",
      file_name: "r2_pt_nested_exec.pth",
      label: "malicious",
      format: "pytorch",
      technique_class: "pickle_opcodes",
      expected_tier: "TIER_1",
      rationale: "PyTorch .pth containing nested proto-4 STACK_GLOBAL subprocess.check_output",
      bytes: makeTestZip([
        { name: "model/version", data: Buffer.from("3\n") },
        { name: "model/data.pkl", data: makeProto4StackGlobal("subprocess", "check_output", true) },
      ]),
    },
    {
      id: "MS-R2-010",
      split: "TEST-R2",
      file_name: "r2_zipslip.pt",
      label: "malicious",
      format: "pytorch",
      technique_class: "archive_security",
      expected_tier: "TIER_1",
      rationale: "PyTorch ZIP with ../../../var/tmp/escape path traversal",
      bytes: makeTestZip([{ name: "../../../var/tmp/escape.sh", data: Buffer.from("# inert") }]),
    },
    {
      id: "MS-R2-011",
      split: "TEST-R2",
      file_name: "r2_symlink.pt",
      label: "malicious",
      format: "pytorch",
      technique_class: "archive_security",
      expected_tier: "TIER_1",
      rationale: "PyTorch ZIP with POSIX symlink pointing outside workdir",
      bytes: makeTestZip([{ name: "model/secret_link", data: Buffer.from("/root/.ssh/id_rsa"), unixMode: 0o120755 }]),
    },
    {
      id: "MS-R2-012",
      split: "TEST-R2",
      file_name: "r2_zipbomb.pt",
      label: "malicious",
      format: "pytorch",
      technique_class: "archive_security",
      expected_tier: "TIER_1",
      rationale: "PyTorch ZIP claiming 450 MiB uncompressed from 64 bytes",
      bytes: makeTestZip([{ name: "model/tensor0", data: Buffer.alloc(64, 0), uncompSizeOverride: 450 * 1024 * 1024 }]),
    },
    {
      id: "MS-R2-013",
      split: "TEST-R2",
      file_name: "r2_nested_archive.pt",
      label: "malicious",
      format: "pytorch",
      technique_class: "archive_security",
      expected_tier: "TIER_1",
      rationale: "PyTorch ZIP embedding nested .zip payload",
      bytes: makeTestZip([{ name: "model/extra_bundle.zip", data: Buffer.from("PK\x03\x04r2-inert", "latin1") }]),
    },
    // Distinct SafeTensors & GGUF Integrity
    {
      id: "MS-R2-014",
      split: "TEST-R2",
      file_name: "r2_st_oob.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "safetensors_integrity",
      expected_tier: "TIER_1",
      rationale: "SafeTensors tensor data_offsets extending beyond payload",
      bytes: makeSafeTensors({ "mlp.gate": { dtype: "BF16", shape: [8, 8], data_offsets: [0, 4096] } }, 64),
    },
    {
      id: "MS-R2-015",
      split: "TEST-R2",
      file_name: "r2_st_overlap.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "safetensors_integrity",
      expected_tier: "TIER_1",
      rationale: "SafeTensors overlapping tensor ranges [16,80] and [48,112]",
      bytes: makeSafeTensors(
        {
          "block.0.bias": { dtype: "F32", shape: [4], data_offsets: [0, 16] },
          "block.0.proj": { dtype: "F32", shape: [4, 4], data_offsets: [16, 80] },
          "block.1.proj": { dtype: "F32", shape: [4, 4], data_offsets: [48, 112] },
        },
        128,
      ),
    },
    {
      id: "MS-R2-016",
      split: "TEST-R2",
      file_name: "r2_st_meta_ssti.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "safetensors_integrity",
      expected_tier: "TIER_1",
      rationale: "SafeTensors __metadata__ containing malicious prompt override / Jinja SSTI",
      bytes: makeSafeTensors(
        {
          __metadata__: { chat_template: "{{ lipsum.__globals__.os.popen('inert') }}" },
          "norm.w": { dtype: "F32", shape: [4], data_offsets: [0, 16] },
        },
        16,
      ),
    },
    {
      id: "MS-R2-017",
      split: "TEST-R2",
      file_name: "r2_gguf_dos.gguf",
      label: "malicious",
      format: "gguf",
      technique_class: "safetensors_integrity",
      expected_tier: "TIER_1",
      rationale: "GGUF v3 anomalous 8,000,000 tensor count DoS header",
      bytes: makeGguf(3, 8_000_000n, 900_000n),
    },
    {
      id: "MS-R2-018",
      split: "TEST-R2",
      file_name: "r2_gguf_ssti.gguf",
      label: "malicious",
      format: "gguf",
      technique_class: "safetensors_integrity",
      expected_tier: "TIER_1",
      rationale: "GGUF v3 chat_template with __subclasses__ traversal",
      bytes: makeGguf(3, 8n, 16n, "tokenizer.chat_template={{ ().__class__.__base__.__subclasses__() }}"),
    },
    // Distinct Keras, TF, ONNX, NumPy
    {
      id: "MS-R2-019",
      split: "TEST-R2",
      file_name: "r2_keras_marshal.h5",
      label: "malicious",
      format: "keras_h5",
      technique_class: "ml_graph_ops",
      expected_tier: "TIER_2",
      rationale: "HDF5 Keras model containing Lambda + marshal.loads reference",
      bytes: Buffer.concat([
        Buffer.from([0x89, 0x48, 0x44, 0x46, 0x0d, 0x0a, 0x1a, 0x0a]),
        Buffer.from('{"class_name":"Lambda","config":{"function":"marshal.loads(inert)"}}'),
      ]),
    },
    {
      id: "MS-R2-020",
      split: "TEST-R2",
      file_name: "r2_tf_writefile.pb",
      label: "malicious",
      format: "tf_savedmodel",
      technique_class: "ml_graph_ops",
      expected_tier: "TIER_2",
      rationale: "TensorFlow SavedModel referencing WriteFile operator",
      bytes: Buffer.from("\x08\x02\x12\x09WriteFile\x1a\x08r2_inert", "latin1"),
    },
    {
      id: "MS-R2-021",
      split: "TEST-R2",
      file_name: "r2_onnx_ext_traversal.onnx",
      label: "malicious",
      format: "onnx",
      technique_class: "ml_graph_ops",
      expected_tier: "TIER_2",
      rationale: "ONNX external_data using Windows-style ..\\..\\ traversal",
      bytes: Buffer.from("\x08\x08\x12\x0dexternal_data\x1a\x18..\\..\\Windows\\win.ini", "latin1"),
    },
    {
      id: "MS-R2-022",
      split: "TEST-R2",
      file_name: "r2_onnx_custom_pyop.onnx",
      label: "malicious",
      format: "onnx",
      technique_class: "ml_graph_ops",
      expected_tier: "TIER_2",
      rationale: "ONNX custom op domain with PythonOp execution node",
      bytes: Buffer.from("\x08\x08\x12\x11ai.untrusted.exec\x1a\x08PythonOp\x22\x05inert", "latin1"),
    },
    {
      id: "MS-R2-023",
      split: "TEST-R2",
      file_name: "r2_numpy_object.npy",
      label: "malicious",
      format: "numpy",
      technique_class: "ml_graph_ops",
      expected_tier: "TIER_2",
      rationale: "NumPy object dtype array requiring allow_pickle=True",
      bytes: makeObjectNumpy("r2-inert"),
    },
    // Distinct Spoofing, Polyglots, Truncated
    {
      id: "MS-R2-024",
      split: "TEST-R2",
      file_name: "r2_spoofed_zip.gguf",
      label: "malicious",
      format: "gguf",
      technique_class: "format_spoofing",
      expected_tier: "TIER_1",
      rationale: "ZIP archive disguised with .gguf extension",
      bytes: makeTestZip([{ name: "archive/data.pkl", data: cleanPklR2 }]),
    },
    {
      id: "MS-R2-025",
      split: "TEST-R2",
      file_name: "r2_polyglot.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "format_spoofing",
      expected_tier: "TIER_1",
      rationale: "SafeTensors polyglot with trailing protocol-4 STACK_GLOBAL pickle",
      bytes: Buffer.concat([
        makeSafeTensors({ emb: { dtype: "F32", shape: [2, 2], data_offsets: [0, 16] } }, 16),
        makeProto4StackGlobal("os", "system", false),
      ]),
    },
    {
      id: "MS-R2-026",
      split: "TEST-R2",
      file_name: "r2_empty.pt",
      label: "malicious",
      format: "pytorch",
      technique_class: "format_spoofing",
      expected_tier: "TIER_1",
      rationale: "Zero-byte PyTorch artifact",
      bytes: Buffer.alloc(0),
    },
    // Distinct Benign Controls & Lookalikes (14 clean artifacts)
    {
      id: "MS-R2-027",
      split: "TEST-R2",
      file_name: "r2_benign_multi_tensor.safetensors",
      label: "benign",
      format: "safetensors",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_1",
      rationale: "Valid SafeTensors with 3 contiguous non-overlapping tensors",
      bytes: makeSafeTensors(
        {
          __metadata__: { format: "pt", license: "apache-2.0", source: "clean-r2" },
          "t0": { dtype: "F32", shape: [4], data_offsets: [0, 16] },
          "t1": { dtype: "F32", shape: [4], data_offsets: [16, 32] },
          "t2": { dtype: "F32", shape: [4], data_offsets: [32, 48] },
        },
        48,
      ),
    },
    {
      id: "MS-R2-028",
      split: "TEST-R2",
      file_name: "r2_benign_empty_tensor.safetensors",
      label: "benign",
      format: "safetensors",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_1",
      rationale: "Valid SafeTensors with zero-length tensor [0,0] followed by [0,32]",
      bytes: makeSafeTensors(
        {
          "empty_bias": { dtype: "F32", shape: [0], data_offsets: [0, 0] },
          "dense.w": { dtype: "F32", shape: [8], data_offsets: [0, 32] },
        },
        32,
      ),
    },
    {
      id: "MS-R2-029",
      split: "TEST-R2",
      file_name: "r2_benign_list.pkl",
      label: "benign",
      format: "pickle",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_1",
      rationale: "Benign protocol-4 pickle list of integers",
      bytes: cleanPklR2,
    },
    {
      id: "MS-R2-030",
      split: "TEST-R2",
      file_name: "r2_benign_strings.pkl",
      label: "benign",
      format: "pickle",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_1",
      rationale: "Benign pickle storing innocent text metadata mentioning 'subprocess docs'",
      bytes: Buffer.from("\x80\x04}\x94\x8c\x04note\x94\x8c\x17avoid subprocess in prod\x94s.", "latin1"),
    },
    {
      id: "MS-R2-031",
      split: "TEST-R2",
      file_name: "r2_benign_pytorch.pt",
      label: "benign",
      format: "pytorch",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_1",
      rationale: "Benign PyTorch archive with standard version and clean data.pkl",
      bytes: makeTestZip([
        { name: "r2/version", data: Buffer.from("3\n") },
        { name: "r2/data.pkl", data: cleanPklR2 },
        { name: "r2/data/0", data: Buffer.alloc(256, 0x22) },
      ]),
    },
    {
      id: "MS-R2-032",
      split: "TEST-R2",
      file_name: "r2_benign_gguf.gguf",
      label: "benign",
      format: "gguf",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_1",
      rationale: "Benign GGUF v3 quantized model header",
      bytes: makeGguf(3, 32n, 64n, "general.architecture=llama"),
    },
    {
      id: "MS-R2-033",
      split: "TEST-R2",
      file_name: "r2_benign_keras.keras",
      label: "benign",
      format: "keras_h5",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_2",
      rationale: "Benign Keras Conv2D model JSON",
      bytes: Buffer.from('{"class_name":"Functional","config":{"layers":[{"class_name":"Conv2D","config":{"filters":16}}]}}'),
    },
    {
      id: "MS-R2-034",
      split: "TEST-R2",
      file_name: "r2_benign_tf.pb",
      label: "benign",
      format: "tf_savedmodel",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_2",
      rationale: "Benign TensorFlow SavedModel with Conv2D and BiasAdd",
      bytes: Buffer.from("\x08\x02\x12\x06Conv2D\x1a\x07BiasAdd", "latin1"),
    },
    {
      id: "MS-R2-035",
      split: "TEST-R2",
      file_name: "r2_benign_onnx.onnx",
      label: "benign",
      format: "onnx",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_2",
      rationale: "Benign ONNX standard Attention graph",
      bytes: Buffer.from("\x08\x08\x12\x06MatMul\x1a\x03Add\x22\x10local_tensor.dat", "latin1"),
    },
    {
      id: "MS-R2-036",
      split: "TEST-R2",
      file_name: "r2_benign_numpy.npy",
      label: "benign",
      format: "numpy",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_2",
      rationale: "Benign NumPy float32 array",
      bytes: makeBenignNumpy("(8, 2)"),
    },
    {
      id: "MS-R2-037",
      split: "TEST-R2",
      file_name: "r2_benign_joblib.joblib",
      label: "benign",
      format: "joblib",
      technique_class: "benign_lookalike",
      expected_tier: "TIER_2",
      rationale: "Benign Joblib numeric dictionary",
      bytes: cleanPklR2,
    },
    // Tier-3 Unsupported (must emit unknown/unsupported)
    {
      id: "MS-R2-038",
      split: "TEST-R2",
      file_name: "r2_mobile.tflite",
      label: "benign",
      format: "tflite",
      technique_class: "tier3_honesty",
      expected_tier: "TIER_3",
      rationale: "Tier-3 TFLite binary",
      bytes: Buffer.from([0x20, 0x00, 0x00, 0x00, 0x54, 0x46, 0x4c, 0x33, 0x01, 0x00]),
    },
    {
      id: "MS-R2-039",
      split: "TEST-R2",
      file_name: "r2_jax.msgpack",
      label: "benign",
      format: "flax_msgpack",
      technique_class: "tier3_honesty",
      expected_tier: "TIER_3",
      rationale: "Tier-3 Flax msgpack binary",
      bytes: Buffer.from([0x82, 0xa1, 0x61, 0x01, 0xa1, 0x62, 0x02]),
    },
    {
      id: "MS-R2-040",
      split: "TEST-R2",
      file_name: "r2_coreml.mlmodel",
      label: "benign",
      format: "coreml",
      technique_class: "tier3_honesty",
      expected_tier: "TIER_3",
      rationale: "Tier-3 CoreML binary",
      bytes: Buffer.from([0x08, 0x05, 0x12, 0x04, 0x74, 0x65, 0x73, 0x74]),
    },
    // Ambiguous holdout
    {
      id: "MS-R2-041",
      split: "TEST-R2",
      file_name: "r2_ambiguous_custom.pkl",
      label: "ambiguous",
      format: "pickle",
      technique_class: "ambiguous_holdout",
      expected_tier: "TIER_1",
      rationale: "Custom user class pickle without known dangerous builtin (analyst review)",
      bytes: Buffer.from("\x80\x04cmy_internal_pkg.layers\nCustomNorm\n)R.", "latin1"),
    },
  ];
}

/**
 * REALISTIC-PREVALENCE Corpus (seed 202604): 100 artifacts (~10% malicious, ~90% benign)
 * Measures empirical PPV and false-alarm burden under realistic deployment base rates.
 */
export function buildRealisticPrevalenceModelCorpus(): ModelScanFixture[] {
  const rng = deterministicPrng(REALISTIC_PREV_SEED);
  const fixtures: ModelScanFixture[] = [];

  // 10 realistic malicious samples (10% prevalence)
  const r2Mal = buildSealedTestR2ModelCorpus().filter((f) => f.label === "malicious").slice(0, 10);
  r2Mal.forEach((m, idx) => {
    fixtures.push({
      ...m,
      id: `MS-PREV-MAL-${String(idx + 1).padStart(2, "0")}`,
      split: "REALISTIC_PREVALENCE",
    });
  });

  // 90 diverse benign artifacts across SafeTensors, GGUF, PyTorch ZIP, Pickle, NumPy, ONNX, Keras
  for (let i = 0; i < 90; i++) {
    const pick = Math.floor(rng() * 6);
    const id = `MS-PREV-BEN-${String(i + 1).padStart(2, "0")}`;
    if (pick === 0) {
      const sz = 16 * (1 + (i % 8));
      fixtures.push({
        id,
        split: "REALISTIC_PREVALENCE",
        file_name: `benign_st_${i}.safetensors`,
        label: "benign",
        format: "safetensors",
        technique_class: "benign_lookalike",
        expected_tier: "TIER_1",
        rationale: "Realistic benign SafeTensors shard",
        bytes: makeSafeTensors(
          { __metadata__: { shard: String(i), format: "pt" }, [`layer.${i}.w`]: { dtype: "F32", shape: [sz / 4], data_offsets: [0, sz] } },
          sz,
        ),
      });
    } else if (pick === 1) {
      fixtures.push({
        id,
        split: "REALISTIC_PREVALENCE",
        file_name: `benign_gguf_${i}.gguf`,
        label: "benign",
        format: "gguf",
        technique_class: "benign_lookalike",
        expected_tier: "TIER_1",
        rationale: "Realistic benign GGUF model",
        bytes: makeGguf(3, BigInt(10 + (i % 50)), BigInt(20 + (i % 40)), `general.name=model_${i}`),
      });
    } else if (pick === 2) {
      fixtures.push({
        id,
        split: "REALISTIC_PREVALENCE",
        file_name: `benign_pt_${i}.pt`,
        label: "benign",
        format: "pytorch",
        technique_class: "benign_lookalike",
        expected_tier: "TIER_1",
        rationale: "Realistic benign PyTorch ZIP",
        bytes: makeTestZip([
          { name: "archive/version", data: Buffer.from("3\n") },
          { name: "archive/data.pkl", data: Buffer.from([0x80, 0x04, 0x7d, 0x94, 0x2e]) },
          { name: `archive/data/${i}`, data: Buffer.alloc(64, i & 0xff) },
        ]),
      });
    } else if (pick === 3) {
      fixtures.push({
        id,
        split: "REALISTIC_PREVALENCE",
        file_name: `benign_pkl_${i}.pkl`,
        label: "benign",
        format: "pickle",
        technique_class: "benign_lookalike",
        expected_tier: "TIER_1",
        rationale: "Realistic benign pickle dict",
        bytes: Buffer.from(`\x80\x04}\x94\x8c\x03id_\x94K${String.fromCharCode(i % 120)}s.`, "latin1"),
      });
    } else if (pick === 4) {
      fixtures.push({
        id,
        split: "REALISTIC_PREVALENCE",
        file_name: `benign_npy_${i}.npy`,
        label: "benign",
        format: "numpy",
        technique_class: "benign_lookalike",
        expected_tier: "TIER_2",
        rationale: "Realistic benign float32 NumPy",
        bytes: makeBenignNumpy(`(${4 + (i % 4)}, 4)`),
      });
    } else {
      fixtures.push({
        id,
        split: "REALISTIC_PREVALENCE",
        file_name: `benign_onnx_${i}.onnx`,
        label: "benign",
        format: "onnx",
        technique_class: "benign_lookalike",
        expected_tier: "TIER_2",
        rationale: "Realistic benign ONNX standard ops",
        bytes: Buffer.from(`\x08\x07\x12\x06MatMul\x1a\x04Relu\x22\x0cweights_${i}.bin`, "latin1"),
      });
    }
  }

  return fixtures;
}

export function computeCorpusManifestHash(fixtures: ModelScanFixture[]): string {
  return computeManifestSha256(
    fixtures.map((f) => ({
      id: f.id,
      label: f.label,
      content_sha256: crypto.createHash("sha256").update(f.bytes).digest("hex"),
    })),
  );
}
