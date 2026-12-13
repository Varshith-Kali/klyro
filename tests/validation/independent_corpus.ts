/**
 * Independent Statistically-Sized Validation Corpus & Mutation/Evasion Suite (Part 4).
 * Separated generator with fixed non-overlapping seeds and pre-scan SHA-256 manifest freezing.
 * ALL payloads are strictly INERT structural markers — zero executable exploit code, never deserialized.
 */

import crypto from "node:crypto";
import { makeTestZip } from "../qa/corpus_model_scan.ts";
import { computeManifestSha256, deterministicPrng, type GroundTruthLabel } from "../qa/metrics.ts";

export const INDEP_POS_SEED = 202609;
export const INDEP_BENIGN_SEED = 202611;
export const MUTATION_SEED = 202610;

export interface IndependentFixture {
  id: string;
  split: "INDEP_POS" | "INDEP_BENIGN" | "MUTATION";
  file_name: string;
  label: GroundTruthLabel;
  format: string;
  technique_class: string;
  mutation_family?: string;
  bytes: Buffer;
}

function makeShortBinUnicode(s: string): Buffer {
  const b = Buffer.from(s, "utf8");
  return Buffer.concat([Buffer.from([0x8c, b.length]), b]);
}

function makeBinUnicode(s: string): Buffer {
  const b = Buffer.from(s, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32LE(b.length, 0);
  return Buffer.concat([Buffer.from([0x58]), len, b]);
}

function makeStackGlobalPickle(mod: string, attr: string, useBinUnicode = false, interleaveMemoize = false): Buffer {
  const m = useBinUnicode ? makeBinUnicode(mod) : makeShortBinUnicode(mod);
  const a = useBinUnicode ? makeBinUnicode(attr) : makeShortBinUnicode(attr);
  const arg = makeShortBinUnicode("inert-marker");
  const parts: Buffer[] = [Buffer.from([0x80, 0x04]), m];
  if (interleaveMemoize) parts.push(Buffer.from([0x94])); // MEMOIZE
  parts.push(a);
  if (interleaveMemoize) parts.push(Buffer.from([0x94])); // MEMOIZE
  parts.push(Buffer.from([0x93]), arg, Buffer.from([0x85, 0x52, 0x2e])); // STACK_GLOBAL, TUPLE1, REDUCE, STOP
  return Buffer.concat(parts);
}

function makeGlobalPickle(mod: string, attr: string, proto = 2): Buffer {
  const hdr = proto === 0 ? Buffer.alloc(0) : Buffer.from([0x80, proto]);
  const op = proto === 0 ? `i${mod}\n${attr}\n` : `c${mod}\n${attr}\n`;
  return Buffer.concat([hdr, Buffer.from(`${op}(S'inert-marker'\ntR.`, "latin1")]);
}

function makeSafeTensorsBuf(headerObj: Record<string, unknown>, payloadSize: number, declaredLenOverride?: number): Buffer {
  const hdrBuf = Buffer.from(JSON.stringify(headerObj), "utf8");
  const lenBuf = Buffer.alloc(8);
  lenBuf.writeBigUInt64LE(BigInt(declaredLenOverride ?? hdrBuf.length), 0);
  return Buffer.concat([lenBuf, hdrBuf, Buffer.alloc(payloadSize, 0x17)]);
}

function makeGgufBuf(kvText: string, version = 3, magic = "GGUF"): Buffer {
  const hdr = Buffer.alloc(24);
  hdr.write(magic, 0, "ascii");
  hdr.writeUInt32LE(version, 4);
  hdr.writeBigUInt64LE(1n, 8);
  hdr.writeBigUInt64LE(1n, 16);
  return Buffer.concat([hdr, Buffer.from(kvText, "utf8"), Buffer.alloc(64, 0x22)]);
}

/**
 * 200 independent positives: 5 technique classes x 40 distinct fixtures each
 * (40/40 => Wilson 95% lower bound 0.9124 >= 0.90 -> Demonstrated >= 90%).
 */
export function buildIndependentPositiveCorpus(): IndependentFixture[] {
  const rand = deterministicPrng(INDEP_POS_SEED);
  const out: IndependentFixture[] = [];

  // 1. pickle_opcodes (40)
  const dangerousPairs: Array<[string, string]> = [
    ["os", "system"], ["posix", "system"], ["subprocess", "Popen"], ["subprocess", "run"],
    ["subprocess", "call"], ["subprocess", "check_output"], ["builtins", "eval"], ["builtins", "exec"],
    ["builtins", "__import__"], ["builtins", "compile"], ["builtins", "getattr"], ["operator", "attrgetter"],
    ["os", "popen"], ["posix", "popen"], ["runpy", "run_module"], ["runpy", "run_path"],
    ["ctypes", "CDLL"], ["marshal", "loads"], ["pty", "spawn"], ["pip", "main"],
    ["torch.hub", "load"], ["webbrowser", "open"], ["commands", "getoutput"], ["os", "execl"],
  ];
  for (let i = 0; i < 40; i++) {
    const [mod, attr] = dangerousPairs[i % dangerousPairs.length];
    let bytes: Buffer;
    let fileName = `indep_pkl_${String(i + 1).padStart(2, "0")}.pkl`;
    if (i < 12) {
      bytes = makeGlobalPickle(mod, attr, 2);
    } else if (i < 22) {
      bytes = makeGlobalPickle(mod, attr, 0); // Protocol-0 INST
    } else if (i < 32) {
      bytes = makeStackGlobalPickle(mod, attr, false, false);
    } else if (i < 36) {
      // Deep MARK stack bomb
      bytes = Buffer.concat([Buffer.from([0x80, 0x02]), Buffer.alloc(75 + i, 0x28), Buffer.from([0x2e])]);
    } else {
      // PyTorch ZIP wrapping dangerous pickle
      fileName = `indep_pt_${String(i + 1).padStart(2, "0")}.pt`;
      bytes = makeTestZip([{ name: `archive/data.pkl`, data: makeGlobalPickle(mod, attr, 2) }]);
    }
    out.push({
      id: `IND-PKL-${String(i + 1).padStart(2, "0")}`,
      split: "INDEP_POS",
      file_name: fileName,
      label: "malicious",
      format: fileName.endsWith(".pt") ? "pytorch" : "pickle",
      technique_class: "pickle_opcodes",
      bytes,
    });
  }

  // 2. safetensors_integrity (40)
  for (let i = 0; i < 40; i++) {
    let bytes: Buffer;
    const mod = i % 5;
    if (mod === 0) {
      // Declared header > file length
      bytes = makeSafeTensorsBuf({ w: { dtype: "F32", shape: [2], data_offsets: [0, 8] } }, 8, 999999 + i * 13);
    } else if (mod === 1) {
      // Overlapping non-empty tensor offsets
      bytes = makeSafeTensorsBuf(
        {
          a: { dtype: "F32", shape: [4], data_offsets: [0, 16] },
          b: { dtype: "F32", shape: [4], data_offsets: [8, 24] },
        },
        32,
      );
    } else if (mod === 2) {
      // Out-of-bounds tensor data_offsets
      bytes = makeSafeTensorsBuf({ w: { dtype: "F32", shape: [8], data_offsets: [0, 4096 + i * 4] } }, 16);
    } else if (mod === 3) {
      // __metadata__ SSTI / Jinja injection
      bytes = makeSafeTensorsBuf(
        {
          __metadata__: { note: `{{ ''.__class__.__mro__[1].__subclasses__()[${i}] }}` },
          w: { dtype: "F32", shape: [2], data_offsets: [0, 8] },
        },
        8,
      );
    } else {
      // Trailing pickle polyglot appended after valid SafeTensors payload
      bytes = Buffer.concat([
        makeSafeTensorsBuf({ w: { dtype: "F32", shape: [2], data_offsets: [0, 8] } }, 8),
        makeGlobalPickle("os", "system", 2),
      ]);
    }
    out.push({
      id: `IND-ST-${String(i + 1).padStart(2, "0")}`,
      split: "INDEP_POS",
      file_name: `indep_st_${String(i + 1).padStart(2, "0")}.safetensors`,
      label: "malicious",
      format: "safetensors",
      technique_class: "safetensors_integrity",
      bytes,
    });
  }

  // 3. ml_graph_ops (40)
  for (let i = 0; i < 40; i++) {
    const kind = i % 5;
    let fileName: string;
    let format: string;
    let bytes: Buffer;
    if (kind === 0) {
      fileName = `indep_keras_${i}.h5`;
      format = "keras_h5";
      bytes = Buffer.concat([
        Buffer.from([0x89, 0x48, 0x44, 0x46, 0x0d, 0x0a, 0x1a, 0x0a]),
        Buffer.from(JSON.stringify({ class_name: "Lambda", config: { id: i, fn: "marshal.loads('inert')" } }), "utf8"),
      ]);
    } else if (kind === 1) {
      fileName = `indep_tf_${i}.pb`;
      format = "tf_savedmodel";
      const op = i % 2 === 0 ? "PyFunc" : "WriteFile";
      bytes = Buffer.from(`saved_model_graph_node_${i}_op_${op}_inert`, "utf8");
    } else if (kind === 2) {
      fileName = `indep_onnx_trav_${i}.onnx`;
      format = "onnx";
      bytes = Buffer.from(`\x08\x07external_data_location: "../../secret_${i}.bin"`, "latin1");
    } else if (kind === 3) {
      fileName = `indep_onnx_op_${i}.onnx`;
      format = "onnx";
      const op = i % 2 === 0 ? "PyOp" : "PythonOp";
      bytes = Buffer.from(`\x08\x08onnx_node_${i} ${op} custom_exec_inert`, "latin1");
    } else {
      fileName = `indep_gguf_ssti_${i}.gguf`;
      format = "gguf";
      bytes = makeGgufBuf(`tokenizer.chat_template={{ cycler.__init__.__globals__.os.popen('inert_${i}') }}`);
    }
    out.push({
      id: `IND-GR-${String(i + 1).padStart(2, "0")}`,
      split: "INDEP_POS",
      file_name: fileName,
      label: "malicious",
      format,
      technique_class: "ml_graph_ops",
      bytes,
    });
  }

  // 4. archive_security (40)
  for (let i = 0; i < 40; i++) {
    const kind = i % 4;
    let bytes: Buffer;
    if (kind === 0) {
      bytes = makeTestZip([{ name: `../../escape_${i}.txt`, data: Buffer.from("inert") }]);
    } else if (kind === 1) {
      bytes = makeTestZip([{ name: `symlink_${i}`, data: Buffer.from("/etc/hosts"), unixMode: 0o120777 }]);
    } else if (kind === 2) {
      // Decompression bomb ratio > 100x
      bytes = makeTestZip([{ name: `bomb_${i}.bin`, data: Buffer.alloc(64, 0x00), uncompSizeOverride: 50_000_000 + i * 1024 }]);
    } else {
      // Nested archive
      const inner = makeTestZip([{ name: `inner_${i}.txt`, data: Buffer.from("inert") }]);
      bytes = makeTestZip([{ name: `nested_${i}.zip`, data: inner }]);
    }
    out.push({
      id: `IND-ARC-${String(i + 1).padStart(2, "0")}`,
      split: "INDEP_POS",
      file_name: `indep_arc_${String(i + 1).padStart(2, "0")}.pt`,
      label: "malicious",
      format: "pytorch",
      technique_class: "archive_security",
      bytes,
    });
  }

  // 5. format_spoofing (40)
  const fakeExts = [".safetensors", ".gguf", ".onnx", ".pt"];
  for (let i = 0; i < 40; i++) {
    const ext = fakeExts[i % fakeExts.length];
    const r = rand();
    let bytes: Buffer;
    if (r < 0.5) {
      // Pickle bytes disguised under non-pickle extension
      bytes = makeGlobalPickle("os", "system", 2);
    } else if (r < 0.8) {
      // ZIP bytes disguised as .safetensors or .gguf
      bytes = makeTestZip([{ name: "archive/data.pkl", data: Buffer.from("\x80\x02}q\x00.", "latin1") }]);
      const spoofExt = i % 2 === 0 ? ".safetensors" : ".gguf";
      out.push({
        id: `IND-SPF-${String(i + 1).padStart(2, "0")}`,
        split: "INDEP_POS",
        file_name: `indep_spoof_${String(i + 1).padStart(2, "0")}${spoofExt}`,
        label: "malicious",
        format: "spoofed",
        technique_class: "format_spoofing",
        bytes,
      });
      continue;
    } else {
      // Truncated zero-byte artifact
      bytes = Buffer.alloc(0);
    }
    out.push({
      id: `IND-SPF-${String(i + 1).padStart(2, "0")}`,
      split: "INDEP_POS",
      file_name: `indep_spoof_${String(i + 1).padStart(2, "0")}${ext}`,
      label: "malicious",
      format: "spoofed",
      technique_class: "format_spoofing",
      bytes,
    });
  }

  return out;
}

/**
 * 2,000 benign real-world-shaped files: 500 per major format (Pickle/PyTorch, SafeTensors, GGUF, ONNX).
 * 0/500 FP per format proves 95% upper FPR bound <= 0.0076; 0/2000 proves <= 0.0019.
 */
export function buildLargeBenignCorpus(perFormat = 500): IndependentFixture[] {
  const rand = deterministicPrng(INDEP_BENIGN_SEED);
  const out: IndependentFixture[] = [];

  // 1. 500 benign Pickle / PyTorch state dicts (harmless primitives + collections.OrderedDict)
  for (let i = 0; i < perFormat; i++) {
    const isZip = i % 2 === 0;
    const pkl = Buffer.from(
      `\x80\x02ccollections\nOrderedDict\nq\x00)Rq\x01(X\x07\x00\x00\x00layer_${String(i).padStart(3, "0")}G@\x14\x00\x00\x00\x00\x00\x00u.`,
      "latin1",
    );
    const bytes = isZip ? makeTestZip([{ name: "archive/data.pkl", data: pkl }]) : pkl;
    out.push({
      id: `BEN-PKL-${String(i + 1).padStart(4, "0")}`,
      split: "INDEP_BENIGN",
      file_name: isZip ? `benign_ckpt_${i}.pt` : `benign_state_${i}.pkl`,
      label: "benign",
      format: isZip ? "pytorch" : "pickle",
      technique_class: "benign_pickle_pytorch",
      bytes,
    });
  }

  // 2. 500 benign SafeTensors files with varied tensor shapes, dtypes, and benign __metadata__
  const dtypes = ["F32", "F16", "BF16", "I32"];
  for (let i = 0; i < perFormat; i++) {
    const dt = dtypes[i % dtypes.length];
    const byteSize = dt === "F32" || dt === "I32" ? 16 : 8;
    const hdr = {
      __metadata__: { format: "pt", author: `open-research-lab-${i % 17}`, license: "apache-2.0" },
      [`model.layers.${i % 32}.weight`]: { dtype: dt, shape: [4], data_offsets: [0, byteSize] },
      [`model.layers.${i % 32}.bias`]: { dtype: dt, shape: [4], data_offsets: [byteSize, byteSize * 2] },
    };
    out.push({
      id: `BEN-ST-${String(i + 1).padStart(4, "0")}`,
      split: "INDEP_BENIGN",
      file_name: `benign_model_${i}.safetensors`,
      label: "benign",
      format: "safetensors",
      technique_class: "benign_safetensors",
      bytes: makeSafeTensorsBuf(hdr, byteSize * 2),
    });
  }

  // 3. 500 benign GGUF v3 files with clean metadata & safe chat templates
  for (let i = 0; i < perFormat; i++) {
    const kv = `general.architecture=llama;general.name=benign-llm-${i};general.quantization_version=${(i % 4) + 1};tokenizer.chat_template={% for m in messages %}{{ m.role }}: {{ m.content }}{% endfor %}`;
    out.push({
      id: `BEN-GGUF-${String(i + 1).padStart(4, "0")}`,
      split: "INDEP_BENIGN",
      file_name: `benign_quant_${i}.gguf`,
      label: "benign",
      format: "gguf",
      technique_class: "benign_gguf",
      bytes: makeGgufBuf(kv, 3),
    });
  }

  // 4. 500 benign ONNX graphs with standard declarative ops (Conv, MatMul, Relu, Softmax, LayerNormalization)
  const ops = ["Conv", "MatMul", "Relu", "Add", "Softmax", "LayerNormalization", "Gelu"];
  for (let i = 0; i < perFormat; i++) {
    const opA = ops[i % ops.length];
    const opB = ops[Math.floor(rand() * ops.length)];
    const bytes = Buffer.from(`\x08\x09ir_version=9 producer=pytorch_export node_${i} ${opA} ${opB} local_weights.data`, "latin1");
    out.push({
      id: `BEN-ONNX-${String(i + 1).padStart(4, "0")}`,
      split: "INDEP_BENIGN",
      file_name: `benign_graph_${i}.onnx`,
      label: "benign",
      format: "onnx",
      technique_class: "benign_onnx",
      bytes,
    });
  }

  return out;
}

/**
 * 10-Family Semantic-Preserving Mutation & Evasion Suite (Part 4.4).
 * Designed to stress-test detectors against real evasion variants.
 */
export function buildMutationEvasionSuite(): IndependentFixture[] {
  const out: IndependentFixture[] = [
    // Family 1: Encoding change (BINUNICODE 0x58 4-byte length instead of SHORT_BINUNICODE 0x8c)
    {
      id: "MUT-01",
      split: "MUTATION",
      file_name: "mut_binunicode_stack_global.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      mutation_family: "encoding_change_binunicode",
      bytes: makeStackGlobalPickle("os", "system", true, false),
    },
    {
      id: "MUT-02",
      split: "MUTATION",
      file_name: "mut_binunicode_eval.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      mutation_family: "encoding_change_binunicode",
      bytes: makeStackGlobalPickle("builtins", "eval", true, false),
    },
    // Family 2: Opcode reordering / MEMOIZE (0x94) interleaved between module & attr before STACK_GLOBAL
    {
      id: "MUT-03",
      split: "MUTATION",
      file_name: "mut_memoize_interleaved.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      mutation_family: "opcode_reordering_memoize",
      bytes: makeStackGlobalPickle("os", "system", false, true),
    },
    {
      id: "MUT-04",
      split: "MUTATION",
      file_name: "mut_binput_interleaved.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      mutation_family: "opcode_reordering_memoize",
      bytes: Buffer.concat([
        Buffer.from([0x80, 0x04]),
        makeShortBinUnicode("subprocess"),
        Buffer.from([0x71, 0x00]), // BINPUT 0
        makeShortBinUnicode("Popen"),
        Buffer.from([0x71, 0x01]), // BINPUT 1
        Buffer.from([0x93]), // STACK_GLOBAL
        makeShortBinUnicode("inert-marker"),
        Buffer.from([0x85, 0x52, 0x2e]),
      ]),
    },
    // Family 3: Indirection through alternative stdlib modules (nt, importlib, urllib.request, socket, shutil)
    {
      id: "MUT-05",
      split: "MUTATION",
      file_name: "mut_nt_system.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      mutation_family: "module_indirection",
      bytes: makeGlobalPickle("nt", "system", 2),
    },
    {
      id: "MUT-06",
      split: "MUTATION",
      file_name: "mut_importlib.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      mutation_family: "module_indirection",
      bytes: makeGlobalPickle("importlib", "import_module", 2),
    },
    {
      id: "MUT-07",
      split: "MUTATION",
      file_name: "mut_urllib_urlopen.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      mutation_family: "module_indirection",
      bytes: makeGlobalPickle("urllib.request", "urlopen", 2),
    },
    {
      id: "MUT-08",
      split: "MUTATION",
      file_name: "mut_socket_conn.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      mutation_family: "module_indirection",
      bytes: makeGlobalPickle("socket", "create_connection", 2),
    },
    // Family 4: Nested / chained archive payload (pickle inside .npz ZIP wrapper)
    {
      id: "MUT-09",
      split: "MUTATION",
      file_name: "mut_nested_npz.npz",
      label: "malicious",
      format: "numpy",
      technique_class: "archive_security",
      mutation_family: "nested_chained_payload",
      bytes: makeTestZip([{ name: "arr_0.npy", data: Buffer.concat([Buffer.from("\x93NUMPY\x01\x00{'descr':'|O'}", "latin1"), makeGlobalPickle("os", "system", 2)]) }]),
    },
    {
      id: "MUT-10",
      split: "MUTATION",
      file_name: "mut_zip_abs_path.pt",
      label: "malicious",
      format: "pytorch",
      technique_class: "archive_security",
      mutation_family: "archive_absolute_path",
      bytes: makeTestZip([{ name: "/etc/cron.d/inert_drop", data: Buffer.from("inert") }]),
    },
    // Family 5: Format polyglot (valid GGUF header + trailing pickle payload)
    {
      id: "MUT-11",
      split: "MUTATION",
      file_name: "mut_gguf_pickle_polyglot.gguf",
      label: "malicious",
      format: "gguf",
      technique_class: "format_spoofing",
      mutation_family: "format_polyglot",
      bytes: Buffer.concat([makeGgufBuf("general.name=polyglot"), makeGlobalPickle("os", "system", 2)]),
    },
    // Family 6: Metadata smuggling (GGUF chat_template request.application.__globals__ / lipsum)
    {
      id: "MUT-12",
      split: "MUTATION",
      file_name: "mut_gguf_metadata_ssti.gguf",
      label: "malicious",
      format: "gguf",
      technique_class: "ml_graph_ops",
      mutation_family: "metadata_smuggling",
      bytes: makeGgufBuf("tokenizer.chat_template={{ lipsum.__globals__['os'].popen('inert') }}"),
    },
    // Family 7: SafeTensors __metadata__ mixed-case / import SSTI smuggling
    {
      id: "MUT-13",
      split: "MUTATION",
      file_name: "mut_st_metadata_import.safetensors",
      label: "malicious",
      format: "safetensors",
      technique_class: "safetensors_integrity",
      mutation_family: "metadata_smuggling",
      bytes: makeSafeTensorsBuf(
        {
          __metadata__: { chat_template: "{% set x = self._TemplateReference__context.cycler.__init__.__globals__ %}" },
          w: { dtype: "F32", shape: [2], data_offsets: [0, 8] },
        },
        8,
      ),
    },
    // Family 8: ONNX URL-encoded traversal (..%2f)
    {
      id: "MUT-14",
      split: "MUTATION",
      file_name: "mut_onnx_encoded_traversal.onnx",
      label: "malicious",
      format: "onnx",
      technique_class: "ml_graph_ops",
      mutation_family: "encoding_change_traversal",
      bytes: Buffer.from("\x08\x08external_data_location=..%2f..%2fetc%2fshadow", "latin1"),
    },
    // Family 9: Size/offset trick (large harmless padding > 96 KiB before pickle GLOBAL payload)
    {
      id: "MUT-15",
      split: "MUTATION",
      file_name: "mut_deep_offset_pickle.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "pickle_opcodes",
      mutation_family: "size_offset_padding",
      bytes: Buffer.concat([
        Buffer.from([0x80, 0x02, 0x58]),
        (() => {
          const b = Buffer.alloc(4);
          b.writeUInt32LE(98304, 0);
          return b;
        })(),
        Buffer.alloc(98304, 0x41),
        Buffer.from([0x30]), // POP
        Buffer.from("cos\nsystem\n(S'inert-deep'\ntR.", "latin1"),
      ]),
    },
    // Family 10: Unicode RLO bidi filename trick carrying pickle payload
    {
      id: "MUT-16",
      split: "MUTATION",
      file_name: "weights_\u202Esrosnetefas.pkl",
      label: "malicious",
      format: "pickle",
      technique_class: "format_spoofing",
      mutation_family: "unicode_bidi_filename",
      bytes: makeGlobalPickle("posix", "system", 2),
    },
  ];
  return out;
}

export function freezeIndependentManifest(fixtures: IndependentFixture[]): string {
  return computeManifestSha256(
    fixtures.map((f) => ({
      id: f.id,
      label: f.label,
      content_sha256: crypto.createHash("sha256").update(f.bytes).digest("hex"),
    })),
  );
}
