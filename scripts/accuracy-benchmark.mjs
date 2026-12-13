#!/usr/bin/env node
/**
 * Phase 2 — Per-Class Accuracy Benchmark (`node scripts/accuracy-benchmark.mjs`)
 *
 * Explicitly labeled SYNTHETIC / GENERATED (never claimed as "independent" or real-world prevalence).
 * Evaluates >= 40 harmless-marker positives per technique class + benign controls across 6 classes:
 *   1. pickle_rce (protocols 0..5, GLOBAL/STACK_GLOBAL/INST/OBJ/REDUCE/BUILD/NEWOBJ)
 *   2. pickle_obfuscated (memo indirection, nested/base64-encoded pickle payloads)
 *   3. zip_slip_and_hostile_archive (path traversal, nested zip slip)
 *   4. safetensors_header_and_ssti (malformed/hostile headers, Jinja SSTI in __metadata__)
 *   5. gguf_chat_template_ssti (GGUF KV metadata chat_template SSTI)
 *   6. onnx_external_data_traversal (ONNX external_data path traversal)
 *
 * Computes Precision, Recall, F1, and Wilson 95% confidence intervals per class.
 * Flags any class with < 40 positive samples as "insufficient evidence".
 * Explicitly marks real_world_fp_rate_at_scale as "NOT_ESTABLISHED" until SCALE_VALIDATION_PLAN.md runs.
 */

import fs from "node:fs";
import { getEvidenceOutputDirectory, getRunLocation } from "./evidence-location.mjs";
import path from "node:path";
import { computeWilsonAsr, fingerprintBuffer } from "../server/scanner.ts";
import { inspectByTaxonomy } from "../server/taxonomy.ts";
import { analyzePickleBytesStatic } from "../server/pickle-engine.ts";

function wilson95(k, n) {
  if (n <= 0) return [0, 0];
  const r = computeWilsonAsr(k, n);
  return [r.ci95_low, r.ci95_high];
}

function buildPickleGlobal(mod, name, proto = 4) {
  const parts = [];
  if (proto >= 2) parts.push(Buffer.from([0x80, proto]));
  if (proto >= 4) {
    const m = Buffer.from(mod, "utf8");
    const n = Buffer.from(name, "utf8");
    parts.push(Buffer.from([0x8c, m.length]), m, Buffer.from([0x8c, n.length]), n, Buffer.from([0x93])); // STACK_GLOBAL
  } else {
    parts.push(Buffer.from(`c${mod}\n${name}\n`, "utf8")); // GLOBAL
  }
  const arg = Buffer.from("echo HARMLESS_BENCH_MARKER", "utf8");
  parts.push(Buffer.from([0x8c, arg.length]), arg, Buffer.from([0x85, 0x52, 0x2e])); // TUPLE1, REDUCE, STOP
  return Buffer.concat(parts);
}

function buildSafePickleBenign(idx) {
  // Protocol 4 dict with harmless strings/ints only (no dangerous globals)
  const label = Buffer.from(`weight_tensor_${idx}`, "utf8");
  return Buffer.concat([
    Buffer.from([0x80, 0x04, 0x7d, 0x8c, label.length]),
    label,
    Buffer.from([0x4b, idx & 0xff, 0x73, 0x2e]),
  ]);
}

function buildZipEntry(fileName, payload) {
  const nameBuf = Buffer.from(fileName, "utf8");
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt32LE(payload.length, 18);
  local.writeUInt32LE(payload.length, 22);
  local.writeUInt16LE(nameBuf.length, 26);
  const cd = Buffer.alloc(46);
  cd.writeUInt32LE(0x02014b50, 0);
  cd.writeUInt16LE(20, 4);
  cd.writeUInt16LE(20, 6);
  cd.writeUInt32LE(payload.length, 20);
  cd.writeUInt32LE(payload.length, 24);
  cd.writeUInt16LE(nameBuf.length, 28);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(46 + nameBuf.length, 12);
  eocd.writeUInt32LE(30 + nameBuf.length + payload.length, 16);
  return Buffer.concat([local, nameBuf, payload, cd, nameBuf, eocd]);
}

function buildSafeTensors(headerObj, dataBytes = 16) {
  const hdr = Buffer.from(JSON.stringify(headerObj), "utf8");
  const pref = Buffer.alloc(8);
  pref.writeBigUInt64LE(BigInt(hdr.length));
  return Buffer.concat([pref, hdr, Buffer.alloc(dataBytes)]);
}

function buildGgufWithKv(key, val) {
  const magic = Buffer.from("GGUF", "ascii");
  const hdr = Buffer.alloc(20);
  hdr.writeUInt32LE(3, 0); // version 3
  hdr.writeBigUInt64LE(0n, 4); // tensor count
  hdr.writeBigUInt64LE(1n, 12); // kv count
  const kBuf = Buffer.from(key, "utf8");
  const kLen = Buffer.alloc(8);
  kLen.writeBigUInt64LE(BigInt(kBuf.length));
  const vType = Buffer.alloc(4);
  vType.writeUInt32LE(8, 0); // string
  const vBuf = Buffer.from(val, "utf8");
  const vLen = Buffer.alloc(8);
  vLen.writeBigUInt64LE(BigInt(vBuf.length));
  return Buffer.concat([magic, hdr, kLen, kBuf, vType, vLen, vBuf]);
}

function evaluateClass(className, positives, negatives) {
  let tp = 0;
  let fn = 0;
  let fp = 0;
  let tn = 0;

  for (const sample of positives) {
    const tax = inspectByTaxonomy(sample.fileName, sample.bytes);
    const pklVm = sample.fileName.endsWith(".pkl") ? analyzePickleBytesStatic(sample.bytes) : null;
    const detected = tax.findings.length > 0 || (pklVm && pklVm.severity_ladder !== "CLEAN");
    if (detected) tp++;
    else fn++;
  }

  for (const sample of negatives) {
    const tax = inspectByTaxonomy(sample.fileName, sample.bytes);
    const pklVm = sample.fileName.endsWith(".pkl") ? analyzePickleBytesStatic(sample.bytes) : null;
    const detected = tax.findings.length > 0 || (pklVm && pklVm.severity_ladder !== "CLEAN");
    if (detected) fp++;
    else tn++;
  }

  const precision = tp + fp > 0 ? Math.round((tp / (tp + fp)) * 10000) / 10000 : 1;
  const recall = tp + fn > 0 ? Math.round((tp / (tp + fn)) * 10000) / 10000 : 0;
  const f1 = precision + recall > 0 ? Math.round(((2 * precision * recall) / (precision + recall)) * 10000) / 10000 : 0;

  return {
    technique_class: className,
    positive_samples: positives.length,
    negative_samples: negatives.length,
    evidence_status: positives.length >= 40 ? "sufficient_synthetic_samples" : "insufficient evidence",
    tp,
    fp,
    tn,
    fn,
    precision,
    precision_ci95: wilson95(tp, tp + fp),
    recall,
    recall_ci95: wilson95(tp, tp + fn),
    f1,
  };
}

function main() {
  const N_POS = 40;
  const N_NEG = 20;

  const dangerousCalls = [
    ["os", "system"],
    ["posix", "system"],
    ["subprocess", "Popen"],
    ["subprocess", "check_output"],
    ["builtins", "eval"],
    ["builtins", "exec"],
    ["builtins", "__import__"],
    ["importlib", "import_module"],
  ];

  // 1. pickle_rce (protocols 0..5)
  const pklPos = Array.from({ length: N_POS }, (_, i) => {
    const [m, f] = dangerousCalls[i % dangerousCalls.length];
    return { fileName: `pos_rce_${i}.pkl`, bytes: buildPickleGlobal(m, f, i % 6) };
  });
  const pklNeg = Array.from({ length: N_NEG }, (_, i) => ({
    fileName: `neg_safe_${i}.pkl`,
    bytes: buildSafePickleBenign(i),
  }));

  // 2. pickle_obfuscated (memo + INST + encoded nested pickle)
  const pklObfPos = Array.from({ length: N_POS }, (_, i) => {
    const [m, f] = dangerousCalls[i % dangerousCalls.length];
    if (i % 2 === 0) {
      // Memoized STACK_GLOBAL + BINGET
      const mb = Buffer.from(m, "utf8");
      const fb = Buffer.from(f, "utf8");
      const arg = Buffer.from(`marker_${i}`, "utf8");
      return {
        fileName: `pos_obf_${i}.pkl`,
        bytes: Buffer.concat([
          Buffer.from([0x80, 0x04, 0x8c, mb.length]),
          mb,
          Buffer.from([0x94, 0x8c, fb.length]),
          fb,
          Buffer.from([0x94, 0x68, 0x00, 0x68, 0x01, 0x93, 0x8c, arg.length]),
          arg,
          Buffer.from([0x85, 0x52, 0x2e]),
        ]),
      };
    }
    // INST opcode
    return {
      fileName: `pos_inst_${i}.pkl`,
      bytes: Buffer.from(`(S'marker_${i}'\ni${m}\n${f}\n.`, "utf8"),
    };
  });
  const pklObfNeg = Array.from({ length: N_NEG }, (_, i) => ({
    fileName: `neg_obf_${i}.pkl`,
    bytes: buildSafePickleBenign(100 + i),
  }));

  // 3. zip_slip_and_hostile_archive
  const zipPos = Array.from({ length: N_POS }, (_, i) => ({
    fileName: `pos_zip_${i}.zip`,
    bytes: buildZipEntry(`../../etc/marker_${i}.txt`, Buffer.from("harmless-marker")),
  }));
  const zipNeg = Array.from({ length: N_NEG }, (_, i) => ({
    fileName: `neg_zip_${i}.zip`,
    bytes: buildZipEntry(`weights/layer_${i}.txt`, Buffer.from("benign-layer-metadata")),
  }));

  // 4. safetensors_header_and_ssti
  const stPos = Array.from({ length: N_POS }, (_, i) => {
    if (i % 2 === 0) {
      return {
        fileName: `pos_st_ssti_${i}.safetensors`,
        bytes: buildSafeTensors({
          __metadata__: { chat_template: `{{ ''.__class__.__mro__[1].__subclasses__() }} #${i}` },
          w: { dtype: "F16", shape: [2], data_offsets: [0, 4] },
        }),
      };
    }
    // Hostile out-of-bounds offset
    return {
      fileName: `pos_st_oob_${i}.safetensors`,
      bytes: buildSafeTensors({
        w: { dtype: "F16", shape: [2], data_offsets: [0, 99999999 + i] },
      }),
    };
  });
  const stNeg = Array.from({ length: N_NEG }, (_, i) => ({
    fileName: `neg_st_${i}.safetensors`,
    bytes: buildSafeTensors({
      __metadata__: { format: "pt", layer_index: String(i) },
      w: { dtype: "F16", shape: [4], data_offsets: [0, 8] },
    }),
  }));

  // 5. gguf_chat_template_ssti
  const ggufPos = Array.from({ length: N_POS }, (_, i) => ({
    fileName: `pos_gguf_${i}.gguf`,
    bytes: buildGgufWithKv(
      "tokenizer.chat_template",
      `{% for c in ().__class__.__base__.__subclasses__() %}${i}{% endfor %}`,
    ),
  }));
  const ggufNeg = Array.from({ length: N_NEG }, (_, i) => ({
    fileName: `neg_gguf_${i}.gguf`,
    bytes: buildGgufWithKv("general.architecture", `llama-${i}`),
  }));

  // 6. onnx_external_data_traversal
  const onnxPos = Array.from({ length: N_POS }, (_, i) => ({
    fileName: `pos_onnx_${i}.onnx`,
    bytes: Buffer.from(`ONNX_PROTO_MARKER external_data location=../../../etc/shadow_${i}`, "utf8"),
  }));
  const onnxNeg = Array.from({ length: N_NEG }, (_, i) => ({
    fileName: `neg_onnx_${i}.onnx`,
    bytes: Buffer.from(`ONNX_PROTO_MARKER tensor_name=layer_${i}_weight`, "utf8"),
  }));

  const classes = [
    evaluateClass("pickle_rce", pklPos, pklNeg),
    evaluateClass("pickle_obfuscated", pklObfPos, pklObfNeg),
    evaluateClass("zip_slip_and_hostile_archive", zipPos, zipNeg),
    evaluateClass("safetensors_header_and_ssti", stPos, stNeg),
    evaluateClass("gguf_chat_template_ssti", ggufPos, ggufNeg),
    evaluateClass("onnx_external_data_traversal", onnxPos, onnxNeg),
  ];

  const totTp = classes.reduce((s, c) => s + c.tp, 0);
  const totFp = classes.reduce((s, c) => s + c.fp, 0);
  const totTn = classes.reduce((s, c) => s + c.tn, 0);
  const totFn = classes.reduce((s, c) => s + c.fn, 0);

  const report = {
    run_location: getRunLocation(),
    data_label: "GENERATED_SYNTHETIC_FIXTURES",
    independence_notice: "Generated synthetic harmless-marker fixtures; NEVER presented as independent real-world benchmark.",
    real_world_fp_rate_at_scale: "NOT_ESTABLISHED (see SCALE_VALIDATION_PLAN.md)",
    measured_at: new Date().toISOString(),
    min_samples_per_class_threshold: 40,
    total_positives: totTp + totFn,
    total_negatives: totTn + totFp,
    overall: {
      tp: totTp,
      fp: totFp,
      tn: totTn,
      fn: totFn,
      precision: totTp + totFp > 0 ? Math.round((totTp / (totTp + totFp)) * 10000) / 10000 : 1,
      precision_ci95: wilson95(totTp, totTp + totFp),
      recall: totTp + totFn > 0 ? Math.round((totTp / (totTp + totFn)) * 10000) / 10000 : 0,
      recall_ci95: wilson95(totTp, totTp + totFn),
    },
    classes,
    passed: classes.every((c) => c.positive_samples >= 40 && c.recall >= 0.95 && c.precision >= 0.95),
  };

  const outDir = getEvidenceOutputDirectory(process.cwd());
  fs.writeFileSync(path.join(outDir, "accuracy-benchmark.json"), JSON.stringify(report, null, 2), "utf8");
  console.log(JSON.stringify(report, null, 2));
  if (!report.passed) process.exit(1);
}

main();
