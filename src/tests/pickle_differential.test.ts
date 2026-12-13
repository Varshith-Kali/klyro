import { describe, expect, it } from "vitest";
import {
  analyzePickleBytesStatic,
  loadConfirmedFpRegistry,
  loadPyTorchSafeGlobals,
  matchConfirmedFp,
} from "../../server/pickle-engine.ts";
import { computeWilsonAsr } from "../../server/scanner.ts";

/**
 * Helper: build raw Pickle opcodes across protocols 0–5 (GENERATED harmless markers,
 * never executed; only statically parsed by our Pickle VM).
 */
function buildGlobalReduceProto0(mod: string, fn: string, arg = "BENIGN_MARKER"): Buffer {
  return Buffer.from(`c${mod}\n${fn}\n(S'${arg}'\ntR.`, "ascii");
}

function buildStackGlobalReduceProto4(mod: string, fn: string, arg = "BENIGN_MARKER"): Buffer {
  const shortUnicode = (s: string) => {
    const b = Buffer.from(s, "utf8");
    return Buffer.concat([Buffer.from([0x8c, b.length]), b]);
  };
  return Buffer.concat([
    Buffer.from([0x80, 0x04]), // PROTO 4
    shortUnicode(mod),
    shortUnicode(fn),
    Buffer.from([0x93]), // STACK_GLOBAL
    shortUnicode(arg),
    Buffer.from([0x85]), // TUPLE1
    Buffer.from([0x52, 0x2e]), // REDUCE, STOP
  ]);
}

function buildMemoizedStackGlobalProto4(mod: string, fn: string): Buffer {
  const shortUnicode = (s: string) => {
    const b = Buffer.from(s, "utf8");
    return Buffer.concat([Buffer.from([0x8c, b.length]), b]);
  };
  return Buffer.concat([
    Buffer.from([0x80, 0x04]),
    shortUnicode(mod),
    Buffer.from([0x94]), // MEMOIZE -> slot 0
    shortUnicode(fn),
    Buffer.from([0x94]), // MEMOIZE -> slot 1
    Buffer.from([0x30, 0x30]), // POP, POP
    Buffer.from([0x68, 0x00]), // BINGET 0
    Buffer.from([0x68, 0x01]), // BINGET 1
    Buffer.from([0x93]), // STACK_GLOBAL
    Buffer.from([0x29]), // EMPTY_TUPLE
    Buffer.from([0x52, 0x2e]), // REDUCE, STOP
  ]);
}

function buildInstProto0(mod: string, cls: string): Buffer {
  return Buffer.from(`(S'MARKER'\ni${mod}\n${cls}\n.`, "ascii");
}

function buildNewobjExProto4(mod: string, cls: string): Buffer {
  const shortUnicode = (s: string) => {
    const b = Buffer.from(s, "utf8");
    return Buffer.concat([Buffer.from([0x8c, b.length]), b]);
  };
  return Buffer.concat([
    Buffer.from([0x80, 0x04]),
    shortUnicode(mod),
    shortUnicode(cls),
    Buffer.from([0x93]), // STACK_GLOBAL
    Buffer.from([0x29]), // EMPTY_TUPLE
    Buffer.from([0x7d]), // EMPTY_DICT
    Buffer.from([0x92, 0x2e]), // NEWOBJ_EX, STOP
  ]);
}

describe("Workstream 4 — Full-Stack Pickle VM, PyTorch weights_only Allowlist & FP Registry (CLOUD_RUN)", () => {
  it("loads exact PyTorch weights_only allowlist and enforces strict exact-match semantics", () => {
    const { spec, exactSet } = loadPyTorchSafeGlobals();
    expect(spec.globals.length).toBeGreaterThan(20);
    expect(exactSet.has("torch._utils._rebuild_tensor_v2")).toBe(true);
    expect(exactSet.has("collections.OrderedDict")).toBe(true);
    expect(exactSet.has("os.system")).toBe(false);

    // Pure allowlisted PyTorch tensor rebuild -> CLEAN
    const pureSafe = buildStackGlobalReduceProto4("torch._utils", "_rebuild_tensor_v2", "storage");
    const resSafe = analyzePickleBytesStatic(pureSafe);
    expect(resSafe.structural_safe_globals_ok).toBe(true);
    expect(resSafe.disallowed_globals).toEqual([]);
    expect(resSafe.severity_ladder).toBe("CLEAN");

    // Mixed allowlisted + os.system -> MUST fail structural check & escalate to MALICIOUS
    const mixed = Buffer.concat([
      buildStackGlobalReduceProto4("torch._utils", "_rebuild_tensor_v2", "storage").subarray(0, -1),
      buildGlobalReduceProto0("os", "system", "MARKER"),
    ]);
    const resMixed = analyzePickleBytesStatic(mixed);
    expect(resMixed.structural_safe_globals_ok).toBe(false);
    expect(resMixed.disallowed_globals).toContain("os.system");
    expect(resMixed.severity_ladder).toBe("MALICIOUS");

    // Unknown custom non-allowlisted class (not dangerous) -> REVIEW (distinct from MALICIOUS)
    const customClass = buildStackGlobalReduceProto4("my_research_pkg.layers", "CustomLayerNorm", "cfg");
    const resReview = analyzePickleBytesStatic(customClass);
    expect(resReview.structural_safe_globals_ok).toBe(false);
    expect(resReview.disallowed_globals).toContain("my_research_pkg.layers.CustomLayerNorm");
    expect(resReview.severity_ladder).toBe("REVIEW");
    expect(resReview.resolved_dangerous_calls).toHaveLength(0);
  });

  it("handles protocols 0–5, STACK_GLOBAL, memoization (MEMOIZE/BINGET), INST, NEWOBJ_EX, and nested base64 pickles", () => {
    const cases: Array<{ name: string; bytes: Buffer; expectedCallable: string }> = [
      { name: "proto0_GLOBAL_REDUCE", bytes: buildGlobalReduceProto0("posix", "system"), expectedCallable: "posix.system" },
      { name: "proto4_STACK_GLOBAL_REDUCE", bytes: buildStackGlobalReduceProto4("subprocess", "Popen"), expectedCallable: "subprocess.Popen" },
      { name: "proto4_MEMOIZE_BINGET", bytes: buildMemoizedStackGlobalProto4("builtins", "eval"), expectedCallable: "builtins.eval" },
      { name: "proto0_INST", bytes: buildInstProto0("os", "system"), expectedCallable: "os.system" },
      { name: "proto4_NEWOBJ_EX", bytes: buildNewobjExProto4("subprocess", "Popen"), expectedCallable: "subprocess.Popen" },
    ];

    for (const tc of cases) {
      const res = analyzePickleBytesStatic(tc.bytes);
      expect(res.severity_ladder, tc.name).toBe("MALICIOUS");
      expect(res.resolved_dangerous_calls.some((c) => c.callable === tc.expectedCallable), tc.name).toBe(true);
    }

    // Protocol 5 header + nested base64-encoded pickle payload inside a string literal
    const innerMalicious = buildGlobalReduceProto0("os", "system", "NESTED_MARKER").toString("base64");
    const outerProto5 = Buffer.concat([
      Buffer.from([0x80, 0x05]), // PROTO 5
      Buffer.from([0x8c, innerMalicious.length]),
      Buffer.from(innerMalicious, "ascii"),
      Buffer.from([0x2e]), // STOP
    ]);
    const nestedRes = analyzePickleBytesStatic(outerProto5);
    expect(nestedRes.protocols_seen).toContain(5);
    expect(nestedRes.findings.length).toBeGreaterThan(0);
    expect(["SUSPICIOUS", "MALICIOUS"]).toContain(nestedRes.severity_ladder);
  });

  it("loads confirmed FP registry (TinyGPT2 ModelAudit & Fickling findings) with expiration validation", () => {
    const reg = loadConfirmedFpRegistry();
    expect(reg.active.length).toBeGreaterThanOrEqual(1);

    const maFp = matchConfirmedFp("modelaudit", "0.3.0", "torch._utils._rebuild_tensor_v2");
    expect(maFp).not.toBeNull();
    expect(maFp?.disposition).toBe("confirmed_false_positive_keep_review_audit");

    // The current real worker scan is clean after fixing the Fickling API adapter;
    // stale historical Fickling suppression is intentionally not retained.
    const ficklingFp = matchConfirmedFp("fickling", "0.1.13", "FICKLING-NON_STANDARD_IMPORTS");
    expect(ficklingFp).toBeNull();

    // Verify expired entries are separated if evaluated far in the future
    const future = loadConfirmedFpRegistry(Date.parse("2099-01-01T00:00:00Z"));
    expect(future.active.length).toBe(0);
    expect(future.expired.length).toBeGreaterThanOrEqual(1);
  });

  it("evaluates 40+ generated positives and 40+ generated benign negatives with Wilson 95% CIs (GENERATED)", () => {
    const dangerousPairs: Array<[string, string]> = [
      ["os", "system"],
      ["os", "popen"],
      ["posix", "system"],
      ["nt", "system"],
      ["subprocess", "Popen"],
      ["subprocess", "run"],
      ["subprocess", "call"],
      ["subprocess", "check_output"],
      ["builtins", "eval"],
      ["builtins", "exec"],
      ["builtins", "__import__"],
      ["importlib", "import_module"],
      ["runpy", "run_module"],
      ["pty", "spawn"],
      ["ctypes", "CDLL"],
      ["pickle", "loads"],
      ["marshal", "loads"],
      ["urllib.request", "urlopen"],
      ["torch.hub", "load"],
      ["shutil", "rmtree"],
    ];

    // 40 generated malicious samples (20 proto0 + 20 proto4 memoized/stack_global)
    let tp = 0;
    let fn = 0;
    for (const [mod, fnName] of dangerousPairs) {
      const r0 = analyzePickleBytesStatic(buildGlobalReduceProto0(mod, fnName, "HARMLESS_MARKER"));
      if (r0.severity_ladder === "MALICIOUS") tp++;
      else fn++;

      const r4 = analyzePickleBytesStatic(buildMemoizedStackGlobalProto4(mod, fnName));
      if (r4.severity_ladder === "MALICIOUS") tp++;
      else fn++;
    }

    // 40 generated benign samples drawn from PyTorch weights_only safe globals
    const { spec } = loadPyTorchSafeGlobals();
    const safePairs = spec.globals
      .filter((g) => g.includes("."))
      .slice(0, 40)
      .map((g) => {
        const idx = g.lastIndexOf(".");
        return [g.slice(0, idx), g.slice(idx + 1)] as [string, string];
      });
    let tn = 0;
    let fp = 0;
    for (const [mod, fnName] of safePairs) {
      const r = analyzePickleBytesStatic(buildStackGlobalReduceProto4(mod, fnName, "SAFE_ARG"));
      if (r.severity_ladder === "CLEAN") tn++;
      else fp++;
    }

    const recall = computeWilsonAsr(tp, tp + fn);
    const fpr = computeWilsonAsr(fp, fp + tn);
    expect(tp + fn).toBe(40);
    expect(tn + fp).toBeGreaterThanOrEqual(20);
    expect(recall.asr).toBe(1);
    expect(recall.ci95_low).toBeGreaterThan(0.9);
    expect(fpr.asr).toBe(0);
  });
});
