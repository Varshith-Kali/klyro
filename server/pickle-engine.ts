import fs from "node:fs";
import {inspectPickleWire} from "./pickle-wire.ts";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { PersistentToolWorkerPool } from "./workers/tool-worker-pool.ts";
import type { WorkerFinding } from "./workers/tool-worker-protocol.ts";

/**
 * Primary Pickle Analyzer & Differential Verification Engine (Workstream 4.1–4.3)
 *
 * Architecture:
 * - Primary engine: Rust `modelaudit-picklescan` via persistent Python worker
 *   (`scan_bytes` / `scan_stream` / `scan_file`) when installed.
 * - Complementary TypeScript fallback & differential partner: full-stack static
 *   pickle VM supporting protocols 0–5, GLOBAL, STACK_GLOBAL, REDUCE, BUILD,
 *   NEWOBJ, NEWOBJ_EX, INST, OBJ, memoization (PUT/BINPUT/LONG_BINPUT/MEMOIZE/
 *   GET/BINGET/LONG_BINGET), nested/encoded payloads, and split pickles.
 * - Safe-global allowlist: exact-match set loaded from
 *   `tools/pytorch-safe-globals.json` sourced from
 *   `torch._weights_only_unpickler._get_allowed_globals()` (PyTorch 2.15.0+cpu).
 *   ANY non-allowlisted callable fails the structural check even when
 *   allowlisted callables coexist.
 * - Severity ladder: CLEAN | INFO | REVIEW | SUSPICIOUS | MALICIOUS.
 *   MALICIOUS requires a resolved dangerous call chain.
 *
 * SAFETY: Never loads or executes pickle bytes. Static bytecode parsing only.
 */

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export type SeverityLadderLevel = "CLEAN" | "INFO" | "REVIEW" | "SUSPICIOUS" | "MALICIOUS";

export interface PyTorchSafeGlobalSpec {
  pytorch_version: string;
  source: string;
  globals: string[];
}

let cachedAllowlist: { spec: PyTorchSafeGlobalSpec; exactSet: ReadonlySet<string> } | null = null;

export function loadPyTorchSafeGlobals(): { spec: PyTorchSafeGlobalSpec; exactSet: ReadonlySet<string> } {
  if (cachedAllowlist) return cachedAllowlist;
  const allowlistPath = path.resolve(__dirname, "../tools/pytorch-safe-globals.json");
  const spec = JSON.parse(fs.readFileSync(allowlistPath, "utf8")) as PyTorchSafeGlobalSpec;
  cachedAllowlist = {
    spec,
    exactSet: new Set(spec.globals),
  };
  return cachedAllowlist;
}

export interface FpRegistryEntry {
  id: string;
  tool: string;
  tool_version: string;
  rule_code: string;
  global_or_pattern: string;
  artifact_sha256?: string;
  artifact_label?: string;
  root_cause: string;
  justification: string;
  disposition: string;
  evidence_source?: string;
  created_at: string;
  expires_at: string;
}

export function loadConfirmedFpRegistry(nowMs = Date.now()): {
  active: FpRegistryEntry[];
  expired: FpRegistryEntry[];
} {
  const regPath = path.resolve(__dirname, "../config/fp-registry.json");
  if (!fs.existsSync(regPath)) return { active: [], expired: [] };
  const parsed = JSON.parse(fs.readFileSync(regPath, "utf8")) as { entries?: FpRegistryEntry[] };
  const active: FpRegistryEntry[] = [];
  const expired: FpRegistryEntry[] = [];
  for (const e of parsed.entries || []) {
    const exp = Date.parse(e.expires_at);
    if (Number.isFinite(exp) && exp > nowMs) active.push(e);
    else expired.push(e);
  }
  return { active, expired };
}

export function matchConfirmedFp(
  tool: string,
  toolVersion: string,
  textOrCode: string,
  artifactSha256?: string,
): FpRegistryEntry | null {
  const { active } = loadConfirmedFpRegistry();
  for (const entry of active) {
    if (entry.tool !== tool) continue;
    if (entry.tool_version !== "*" && entry.tool_version !== toolVersion) continue;
    if (entry.artifact_sha256 && artifactSha256 && entry.artifact_sha256 !== artifactSha256) continue;
    const patterns = entry.global_or_pattern.split("|").filter(Boolean);
    if (textOrCode.includes(entry.rule_code) || patterns.some((p) => textOrCode.includes(p))) {
      return entry;
    }
  }
  return null;
}

const riskySpec=JSON.parse(fs.readFileSync(path.resolve(__dirname,"../config/pickle-risky-callables.json"),"utf8")) as {version:string;exact_callables:string[];module_prefixes:string[];sensitive_methods:string[]};
const DANGEROUS_EXACT_CALLABLES=new Set(riskySpec.exact_callables);

export function isDangerousCallable(fullName: string): boolean {
  if (DANGEROUS_EXACT_CALLABLES.has(fullName)) return true;
  if(riskySpec.module_prefixes.some(prefix=>fullName.startsWith(prefix+".")))return true;
  if(fullName.startsWith("pathlib.")&&riskySpec.sensitive_methods.includes(fullName.split(".").at(-1)!))return true;
  return false;
}

export interface PickleCallSite {
  opcode: "REDUCE" | "NEWOBJ" | "NEWOBJ_EX" | "BUILD" | "INST" | "OBJ";
  callable: string;
  offset: number;
  dangerous: boolean;
  allowlisted: boolean;
  args_preview: string;
}

export interface PickleAnalysisResult {
  parse_status?:"COMPLETE_WIRE_SCAN"|"INCOMPLETE";
  parse_error?:string|null;
  risk_list_version?:string;
  engine: "modelaudit_picklescan" | "ts_pickle_vm";
  protocols_seen: number[];
  opcodes_processed: number;
  globals_found: string[];
  allowlisted_globals: string[];
  disallowed_globals: string[];
  call_sites: PickleCallSite[];
  resolved_dangerous_calls: PickleCallSite[];
  structural_safe_globals_ok: boolean;
  allowlist_source: string;
  allowlist_pytorch_version: string;
  truncated_budget: boolean;
  severity_ladder: SeverityLadderLevel;
  findings: WorkerFinding[];
}

interface StackVal {
  kind: "str" | "bytes" | "global" | "tuple" | "other" | "mark" | "instance" | "module";
  value: string;
  items?: StackVal[];
}

function readLineAscii(buf: Buffer, offset: number, maxLen = 4096): { text: string; next: number } | null {
  const limit = Math.min(buf.length, offset + maxLen);
  const nl = buf.indexOf(0x0a, offset);
  if (nl === -1 || nl >= limit) return null;
  let end = nl;
  if (end > offset && buf[end - 1] === 0x0d) end--;
  return { text: buf.subarray(offset, end).toString("latin1"), next: nl + 1 };
}

function unquotePickleString(raw: string): string {
  const t = raw.trim();
  if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) {
    return t.slice(1, -1);
  }
  return t;
}

/**
 * Full-stack static Python Pickle VM simulator (protocols 0–5).
 * Safely handles memoization, STACK_GLOBAL, REDUCE, NEWOBJ, NEWOBJ_EX, BUILD,
 * INST, OBJ, nested base64/pickle literals, and bounded streaming budgets.
 */
export function analyzePickleBytesStatic(
  bytes: Buffer,
  opts: { maxOpcodes?: number; maxDurationMs?: number; maxNestedDepth?: number } = {},
): PickleAnalysisResult {
  const { spec, exactSet } = loadPyTorchSafeGlobals();
  const maxOpcodes = opts.maxOpcodes ?? 250_000;
  const maxDurationMs = opts.maxDurationMs ?? 2_000;
  const maxNestedDepth = opts.maxNestedDepth ?? 2;
  const deadline = Date.now() + maxDurationMs;

  const protocolsSeen = new Set<number>();
  const globalsFound: string[] = [];
  const callSites: PickleCallSite[] = [];
  const findings: WorkerFinding[] = [];
  const stack: StackVal[] = [];
  const memo = new Map<number, StackVal>();
  let offset = 0;
  let opcodes = 0;
  let truncatedBudget = false;

  const pushGlobal = (mod: string, name: string, opOffset: number, invokedVia?: PickleCallSite["opcode"]) => {
    const full = `${mod}.${name}`;
    globalsFound.push(full);
    const allowlisted = exactSet.has(full);
    const dangerous = isDangerousCallable(full);
    if (invokedVia) {
      callSites.push({
        opcode: invokedVia,
        callable: full,
        offset: opOffset,
        dangerous,
        allowlisted,
        args_preview: "",
      });
    } else {
      stack.push({ kind: "global", value: full });
    }
  };

  const popToMark = (): StackVal[] => {
    const out: StackVal[] = [];
    while (stack.length > 0) {
      const top = stack.pop()!;
      if (top.kind === "mark") break;
      out.push(top);
    }
    return out.reverse();
  };

  const recordInvocation = (opcode: PickleCallSite["opcode"], callableVal: StackVal | undefined, argsVal: StackVal | undefined, opOffset: number) => {
    const name = callableVal?.value || "<unresolved>";
    const allowlisted = exactSet.has(name)&&(callableVal?.kind==="global"||(opcode==="BUILD"&&callableVal?.kind==="instance"));
    const dangerous = isDangerousCallable(name);
    const preview = argsVal
      ? (argsVal.items ? argsVal.items.map((x) => x.value).join(", ") : argsVal.value).slice(0, 120)
      : "";
    callSites.push({
      opcode,
      callable: name,
      offset: opOffset,
      dangerous,
      allowlisted,
      args_preview: preview,
    });
    // Check for nested encoded pickle payloads inside string/bytes args (e.g. base64 -> pickle.loads)
    if (maxNestedDepth > 0 && argsVal && (name.includes("b64decode") || name.includes("loads") || name.includes("decode"))) {
      const candidates = argsVal.items ? argsVal.items : [argsVal];
      for (const c of candidates) {
        if (c.value && c.value.length >= 12 && /^[A-Za-z0-9+/=]{12,}$/.test(c.value)) {
          try {
            const decoded = Buffer.from(c.value, "base64");
            if (decoded.length >= 4 && ((decoded[0] === 0x80 && decoded[1] <= 5) || decoded[0] === 0x63)) {
              const nested = analyzePickleBytesStatic(decoded, {
                maxOpcodes: 10_000,
                maxDurationMs: 250,
                maxNestedDepth: maxNestedDepth - 1,
              });
              for (const g of nested.globals_found) globalsFound.push(`nested:${g}`);
              for (const cs of nested.call_sites) callSites.push({ ...cs, callable: cs.callable });
              for (const nf of nested.findings) findings.push(nf);
            }
          } catch {
            // ignore non-base64
          }
        }
      }
    }
    let result:StackVal={kind:"instance",value:name};
    const args=argsVal?.items||[];
    if(["builtins.__import__","__builtin__.__import__","importlib.import_module"].includes(name)&&args[0]?.kind==="str")result={kind:"module",value:args[0].value};
    if(["builtins.getattr","__builtin__.getattr"].includes(name)&&args.length>=2&&["global","module","instance"].includes(args[0].kind)&&args[1].kind==="str"&&/^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$/.test(args[1].value)){
      result={kind:"global",value:`${args[0].value}.${args[1].value}`};globalsFound.push(result.value);
    }
    stack.push(result);
  };

  while (offset < bytes.length) {
    if (opcodes >= maxOpcodes || (opcodes % 1024 === 0 && Date.now() > deadline)) {
      truncatedBudget = true;
      break;
    }
    const opOffset = offset;
    const op = bytes[offset++];
    opcodes++;

    switch (op) {
      case 0x80: {
        // PROTO
        if (offset < bytes.length) {
          protocolsSeen.add(bytes[offset++]);
        }
        break;
      }
      case 0x95: {
        // FRAME (8-byte length)
        offset += 8;
        break;
      }
      case 0x2e: {
        // STOP — continue scanning if concatenated/split pickle streams exist after STOP
        stack.length = 0;
        memo.clear();
        break;
      }
      case 0x28: // MARK '('
        stack.push({ kind: "mark", value: "(" });
        break;
      case 0x30: // POP '0'
        stack.pop();
        break;
      case 0x31: // POP_MARK '1'
        popToMark();
        break;
      case 0x32: {
        // DUP '2'
        if (stack.length > 0) stack.push(stack[stack.length - 1]);
        break;
      }
      case 0x63: {
        // GLOBAL 'c' (module\nname\n)
        const l1 = readLineAscii(bytes, offset);
        if (!l1) break;
        const l2 = readLineAscii(bytes, l1.next);
        if (!l2) break;
        offset = l2.next;
        pushGlobal(l1.text.trim(), l2.text.trim(), opOffset);
        break;
      }
      case 0x69: {
        // INST 'i' (module\nname\n) — builds and invokes callable with args since MARK
        const l1 = readLineAscii(bytes, offset);
        if (!l1) break;
        const l2 = readLineAscii(bytes, l1.next);
        if (!l2) break;
        offset = l2.next;
        const args = popToMark();
        const full = `${l1.text.trim()}.${l2.text.trim()}`;
        globalsFound.push(full);
        recordInvocation("INST", { kind: "global", value: full }, { kind: "tuple", value: "", items: args }, opOffset);
        break;
      }
      case 0x6f: {
        // OBJ 'o' — pops MARK..cls, args... and instantiates cls(*args)
        const items = popToMark();
        const cls = items[0];
        recordInvocation("OBJ", cls, { kind: "tuple", value: "", items: items.slice(1) }, opOffset);
        break;
      }
      case 0x93: {
        // STACK_GLOBAL
        const nameVal = stack.pop();
        const modVal = stack.pop();
        if (modVal?.kind==="str" && nameVal?.kind==="str") {
          pushGlobal(modVal.value, nameVal.value, opOffset);
        }else{globalsFound.push("<unresolved_STACK_GLOBAL>");stack.push({kind:"global",value:"<unresolved_STACK_GLOBAL>"});}
        break;
      }
      case 0x52: {
        // REDUCE 'R'
        const args = stack.pop();
        const callable = stack.pop();
        recordInvocation("REDUCE", callable, args, opOffset);
        break;
      }
      case 0x81: {
        // NEWOBJ
        const args = stack.pop();
        const cls = stack.pop();
        recordInvocation("NEWOBJ", cls, args, opOffset);
        break;
      }
      case 0x92: {
        // NEWOBJ_EX
        const kwargs = stack.pop();
        const args = stack.pop();
        const cls = stack.pop();
        recordInvocation("NEWOBJ_EX", cls, args ?? kwargs, opOffset);
        break;
      }
      case 0x62: {
        // BUILD 'b'
        const state = stack.pop();
        const inst = stack.pop();
        recordInvocation("BUILD",inst,state,opOffset);
        break;
      }
      case 0x82: // EXT1
        if (offset + 1 <= bytes.length) {
          const code = bytes[offset++];
          pushGlobal("copyreg.extension", `ext_${code}`, opOffset);
        }
        break;
      case 0x83: // EXT2
        if (offset + 2 <= bytes.length) {
          const code = bytes.readUInt16LE(offset);
          offset += 2;
          pushGlobal("copyreg.extension", `ext_${code}`, opOffset);
        }
        break;
      case 0x84: // EXT4
        if (offset + 4 <= bytes.length) {
          const code = bytes.readUInt32LE(offset);
          offset += 4;
          pushGlobal("copyreg.extension", `ext_${code}`, opOffset);
        }
        break;
      case 0x53: // STRING 'S'
      case 0x56: {
        // UNICODE 'V'
        const line = readLineAscii(bytes, offset);
        if (!line) break;
        offset = line.next;
        stack.push({ kind: "str", value: unquotePickleString(line.text) });
        break;
      }
      case 0x54: // BINSTRING 'T'
      case 0x58: // BINUNICODE 'X'
      case 0x42: {
        // BINBYTES 'B'
        if (offset + 4 > bytes.length) {
          offset = bytes.length;
          break;
        }
        const len = bytes.readUInt32LE(offset);
        offset += 4;
        const sliceLen = Math.min(len, Math.max(0, bytes.length - offset));
        const val = bytes.subarray(offset, offset + Math.min(sliceLen, 4096)).toString(op === 0x42 ? "latin1" : "utf8");
        offset += sliceLen;
        stack.push({ kind: op === 0x42 ? "bytes" : "str", value: val });
        if (maxNestedDepth > 0 && val.length >= 24 && val.length <= 4096 && /^[A-Za-z0-9+/=]+$/.test(val.trim())) {
          try {
            const decoded = Buffer.from(val.trim(), "base64");
            const looksLikePickle =
              (decoded.length >= 4 && decoded[0] === 0x80 && decoded[1] >= 2 && decoded[1] <= 5) ||
              (decoded.length >= 6 && decoded[0] === 0x63 && decoded.includes(0x0a) && decoded.includes(0x52));
            if (looksLikePickle) {
              const nested = analyzePickleBytesStatic(decoded, {
                maxOpcodes: Math.min(10_000, maxOpcodes),
                maxDurationMs: 250,
                maxNestedDepth: maxNestedDepth - 1,
              });
              for (const nf of nested.findings) {
                findings.push({ ...nf, code: "PKL-NESTED-BASE64", title: `Nested base64 pickle: ${nf.title}` });
              }
              for (const nc of nested.resolved_dangerous_calls) {
                callSites.push({ ...nc, offset: opOffset });
              }
              for (const ng of nested.globals_found) globalsFound.push(ng);
            }
          } catch {
            // ignore non-pickle base64
          }
        }
        break;
      }
      case 0x55: // SHORT_BINSTRING 'U'
      case 0x8c: // SHORT_BINUNICODE
      case 0x43: {
        // SHORT_BINBYTES 'C'
        if (offset >= bytes.length) break;
        const len = bytes[offset++];
        const sliceLen = Math.min(len, Math.max(0, bytes.length - offset));
        const val = bytes.subarray(offset, offset + sliceLen).toString(op === 0x43 ? "latin1" : "utf8");
        offset += sliceLen;
        stack.push({ kind: op === 0x43 ? "bytes" : "str", value: val });
        if (maxNestedDepth > 0 && val.length >= 24 && /^[A-Za-z0-9+/=]+$/.test(val.trim())) {
          try {
            const decoded = Buffer.from(val.trim(), "base64");
            const looksLikePickle =
              (decoded.length >= 4 && decoded[0] === 0x80 && decoded[1] >= 2 && decoded[1] <= 5) ||
              (decoded.length >= 6 && decoded[0] === 0x63 && decoded.includes(0x0a) && decoded.includes(0x52));
            if (looksLikePickle) {
              const nested = analyzePickleBytesStatic(decoded, {
                maxOpcodes: Math.min(10_000, maxOpcodes),
                maxDurationMs: 250,
                maxNestedDepth: maxNestedDepth - 1,
              });
              for (const nf of nested.findings) {
                findings.push({ ...nf, code: "PKL-NESTED-BASE64", title: `Nested base64 pickle: ${nf.title}` });
              }
              for (const nc of nested.resolved_dangerous_calls) {
                callSites.push({ ...nc, offset: opOffset });
              }
              for (const ng of nested.globals_found) globalsFound.push(ng);
            }
          } catch {
            // ignore non-pickle base64
          }
        }
        break;
      }
      case 0x8d: // BINUNICODE8
      case 0x8e: // BINBYTES8
      case 0x96: {
        // BYTEARRAY8
        if (offset + 8 > bytes.length) {
          offset = bytes.length;
          break;
        }
        const lenBig = bytes.readBigUInt64LE(offset);
        offset += 8;
        const len = lenBig > BigInt(bytes.length - offset) ? bytes.length - offset : Number(lenBig);
        const val = bytes.subarray(offset, offset + Math.min(len, 4096)).toString("utf8");
        offset += len;
        stack.push({ kind: "bytes", value: val });
        break;
      }
      case 0x70: {
        // PUT 'p'
        const line = readLineAscii(bytes, offset);
        if (!line) break;
        offset = line.next;
        const idx = Number.parseInt(line.text, 10);
        if (Number.isFinite(idx) && stack.length > 0) memo.set(idx, stack[stack.length - 1]);
        break;
      }
      case 0x71: {
        // BINPUT 'q'
        if (offset < bytes.length) {
          const idx = bytes[offset++];
          if (stack.length > 0) memo.set(idx, stack[stack.length - 1]);
        }
        break;
      }
      case 0x72: {
        // LONG_BINPUT 'r'
        if (offset + 4 <= bytes.length) {
          const idx = bytes.readUInt32LE(offset);
          offset += 4;
          if (stack.length > 0) memo.set(idx, stack[stack.length - 1]);
        }
        break;
      }
      case 0x94: {
        // MEMOIZE
        if (stack.length > 0) memo.set(memo.size, stack[stack.length - 1]);
        break;
      }
      case 0x67: {
        // GET 'g'
        const line = readLineAscii(bytes, offset);
        if (!line) break;
        offset = line.next;
        const idx = Number.parseInt(line.text, 10);
        stack.push(memo.get(idx) ?? { kind: "other", value: `memo[${idx}]` });
        break;
      }
      case 0x68: {
        // BINGET 'h'
        if (offset < bytes.length) {
          const idx = bytes[offset++];
          stack.push(memo.get(idx) ?? { kind: "other", value: `memo[${idx}]` });
        }
        break;
      }
      case 0x6a: {
        // LONG_BINGET 'j'
        if (offset + 4 <= bytes.length) {
          const idx = bytes.readUInt32LE(offset);
          offset += 4;
          stack.push(memo.get(idx) ?? { kind: "other", value: `memo[${idx}]` });
        }
        break;
      }
      case 0x74: {
        // TUPLE 't'
        const items = popToMark();
        stack.push({ kind: "tuple", value: items.map((i) => i.value).join(","), items });
        break;
      }
      case 0x85: {
        // TUPLE1
        const a = stack.pop();
        stack.push({ kind: "tuple", value: a?.value ?? "", items: a ? [a] : [] });
        break;
      }
      case 0x86: {
        // TUPLE2
        const b = stack.pop();
        const a = stack.pop();
        const items = [a, b].filter(Boolean) as StackVal[];
        stack.push({ kind: "tuple", value: items.map((i) => i.value).join(","), items });
        break;
      }
      case 0x87: {
        // TUPLE3
        const c = stack.pop();
        const b = stack.pop();
        const a = stack.pop();
        const items = [a, b, c].filter(Boolean) as StackVal[];
        stack.push({ kind: "tuple", value: items.map((i) => i.value).join(","), items });
        break;
      }
      case 0x29: // EMPTY_TUPLE ')'
        stack.push({ kind: "tuple", value: "", items: [] });
        break;
      case 0x5d: // EMPTY_LIST ']'
      case 0x7d: // EMPTY_DICT '}'
      case 0x8f: // EMPTY_SET
      case 0x4e: // NONE 'N'
      case 0x88: // NEWTRUE
      case 0x89: // NEWFALSE
        stack.push({ kind: "other", value: "" });
        break;
      case 0x4b: // BININT1 'K'
        if (offset < bytes.length) stack.push({ kind: "other", value: String(bytes[offset++]) });
        break;
      case 0x4d: // BININT2 'M'
        if (offset + 2 <= bytes.length) {
          stack.push({ kind: "other", value: String(bytes.readUInt16LE(offset)) });
          offset += 2;
        }
        break;
      case 0x4a: // BININT 'J'
        if (offset + 4 <= bytes.length) {
          stack.push({ kind: "other", value: String(bytes.readInt32LE(offset)) });
          offset += 4;
        }
        break;
      case 0x47: // BINFLOAT 'G'
        offset += 8;
        stack.push({ kind: "other", value: "float" });
        break;
      case 0x8a: {
        // LONG1
        if (offset < bytes.length) {
          const n = bytes[offset++];
          offset += n;
        }
        stack.push({ kind: "other", value: "long" });
        break;
      }
      case 0x8b: {
        // LONG4
        if (offset + 4 <= bytes.length) {
          const n = bytes.readUInt32LE(offset);
          offset += 4 + Math.min(n, bytes.length - offset - 4);
        }
        stack.push({ kind: "other", value: "long" });
        break;
      }
      case 0x49: // INT 'I'
      case 0x4c: // LONG 'L'
      case 0x46: // FLOAT 'F'
      case 0x50: {
        // PERSID 'P'
        const line = readLineAscii(bytes, offset);
        if (!line) break;
        offset = line.next;
        stack.push({ kind: "other", value: line.text });
        break;
      }
      case 0x51: {
        // BINPERSID 'Q'
        stack.pop();
        stack.push({ kind: "other", value: "persid" });
        break;
      }
      case 0x6c: // LIST 'l'
      case 0x64: // DICT 'd'
        popToMark();
        stack.push({ kind: "other", value: "" });
        break;
      case 0x61: // APPEND 'a'
      case 0x65: // APPENDS 'e'
      case 0x73: // SETITEM 's'
      case 0x75: // SETITEMS 'u'
      case 0x90: // ADDITEMS
        if (op === 0x65 || op === 0x75 || op === 0x90) popToMark();
        else if (op === 0x73) {
          stack.pop();
          stack.pop();
        } else {
          stack.pop();
        }
        break;
      default:
        // Unknown/unhandled byte inside stream — continue bounded walk
        break;
    }
  }

  const uniqueGlobals = Array.from(new Set(globalsFound));
  const allowlistedGlobals = uniqueGlobals.filter((g) => exactSet.has(g));
  const disallowedGlobals = uniqueGlobals.filter((g) => !exactSet.has(g));
  const resolvedDangerous = callSites.filter((c) => c.dangerous);
  const wire=inspectPickleWire(bytes,maxOpcodes);
  const structure=wire.valid?inspectPickleWire(bytes,maxOpcodes,true):wire;
  if(wire.max_consecutive_marks>=64)findings.push({code:"PKL-STACK-BOUND",severity:"high",category:"deserialization",title:"Pickle opcode stream contains excessive consecutive MARK operations",evidence:[`consecutive_mark_opcodes=${wire.max_consecutive_marks}`]});
  const unresolvedCalls=callSites.filter(call=>!call.allowlisted&&!call.dangerous);
  if(!wire.valid)findings.push({code:"PKL-PARSE-INCOMPLETE",severity:"medium",category:"coverage_gap",title:"Pickle opcode/framing validation rejected; no clean verdict",evidence:[wire.error||"Unknown parse error","Structural rejection is not by itself a malware label"]});
  if(wire.valid&&!structure.valid)findings.push({code:"PKL-STACK-INVALID",severity:"medium",category:"coverage_gap",title:"Pickle static stack/memo structure rejected; no clean verdict",evidence:[structure.error||"Invalid static structure","This is a static conformance rejection, not proof of malicious behavior or complete loader equivalence"]});
  if(wire.requiresExternalContext)findings.push({code:"PKL-EXTERNAL-CONTEXT",severity:"medium",category:"coverage_gap",title:"Pickle requires unverified persistent-ID callbacks or out-of-band buffers",evidence:["Static bytes cannot verify the loader's persistent_load or buffer bindings"]});
  for(const call of unresolvedCalls)findings.push({code:"PKL-UNVERIFIED-CALL",severity:"medium",category:"deserialization",title:`Unverified-risky pickle callable via ${call.opcode}`,globals:[call.callable],evidence:[`offset=${call.offset}`,`callable=${call.callable}`,`risk_list_version=${riskySpec.version}`]});
  const structuralSafeGlobalsOk = structure.valid && !wire.requiresExternalContext && disallowedGlobals.length === 0 && unresolvedCalls.length === 0 && !truncatedBudget;

  for (const cs of resolvedDangerous) {
    findings.push({
      code: "PKL-DANGEROUS-CALL",
      severity: "critical",
      category: "deserialization",
      title: `Resolved dangerous pickle call chain: ${cs.callable} via ${cs.opcode}`,
      globals: [cs.callable],
      evidence: [
        `opcode=${cs.opcode}`,
        `callable=${cs.callable}`,
        `offset=${cs.offset}`,
        cs.args_preview ? `args=${cs.args_preview}` : "args=<none>",
      ],
    });
  }

  for (const g of disallowedGlobals) {
    if (resolvedDangerous.some((c) => c.callable === g)) continue;
    const isDangerRef = isDangerousCallable(g);
    findings.push({
      code: isDangerRef ? "PKL-DANGEROUS-GLOBAL" : "PKL-NON-ALLOWLISTED-GLOBAL",
      severity: isDangerRef ? "high" : "medium",
      category: "deserialization",
      title: isDangerRef
        ? `Dangerous pickle global referenced: ${g}`
        : `Non-allowlisted pickle global outside PyTorch weights_only safe set: ${g}`,
      globals: [g],
      evidence: [
        `global=${g}`,
        `allowlist_source=${spec.source}`,
        `pytorch_version=${spec.pytorch_version}`,
      ],
    });
  }

  let severityLadder: SeverityLadderLevel = "CLEAN";
  if (resolvedDangerous.length > 0) {
    severityLadder = "MALICIOUS";
  } else if (disallowedGlobals.some(isDangerousCallable)) {
    severityLadder = "SUSPICIOUS";
  } else if (disallowedGlobals.length > 0 || unresolvedCalls.length>0 || !structure.valid || wire.requiresExternalContext || truncatedBudget) {
    severityLadder = "REVIEW";
  } else if (allowlistedGlobals.length > 0) {
    severityLadder = "CLEAN";
  }

  return {
    parse_status:structure.valid?"COMPLETE_WIRE_SCAN":"INCOMPLETE",
    parse_error:structure.error,
    risk_list_version:riskySpec.version,
    engine: "ts_pickle_vm",
    protocols_seen: Array.from(protocolsSeen).sort((a, b) => a - b),
    opcodes_processed: opcodes,
    globals_found: uniqueGlobals,
    allowlisted_globals: allowlistedGlobals,
    disallowed_globals: disallowedGlobals,
    call_sites: callSites,
    resolved_dangerous_calls: resolvedDangerous,
    structural_safe_globals_ok: structuralSafeGlobalsOk,
    allowlist_source: spec.source,
    allowlist_pytorch_version: spec.pytorch_version,
    truncated_budget: truncatedBudget,
    severity_ladder: severityLadder,
    findings,
  };
}

/**
 * Primary pickle entry point: tries Rust `modelaudit-picklescan` via the
 * persistent worker pool first; falls back to the full-stack TypeScript VM
 * when the worker package is not installed.
 */
export async function analyzePicklePrimary(
  fileName: string,
  bytes: Buffer,
  workerPool?: PersistentToolWorkerPool,
  signal?: AbortSignal,
): Promise<{
  primary: PickleAnalysisResult;
  rust_worker_status: "used" | "tool_unavailable" | "error" | "not_configured";
  rust_worker_diagnostic: string | null;
  differential_disagreements: string[];
}> {
  const tsResult = analyzePickleBytesStatic(bytes);
  if (!workerPool) {
    return {
      primary: tsResult,
      rust_worker_status: "not_configured",
      rust_worker_diagnostic: "Worker pool not provided; used TypeScript pickle VM fallback.",
      differential_disagreements: [],
    };
  }

  const workerRes = await workerPool.scanBytes("modelaudit_picklescan", fileName, bytes, { signal });
  if (workerRes.status === "tool_unavailable") {
    return {
      primary: tsResult,
      rust_worker_status: "tool_unavailable",
      rust_worker_diagnostic: workerRes.error_message || "modelaudit-picklescan not installed",
      differential_disagreements: [],
    };
  }
  if (!workerRes.ok || workerRes.status === "error") {
    return {
      primary: tsResult,
      rust_worker_status: "error",
      rust_worker_diagnostic: workerRes.error_message || "modelaudit-picklescan worker error",
      differential_disagreements: [],
    };
  }

  const rustFindings = workerRes.findings || [];
  const rustGlobals = Array.from(new Set(rustFindings.flatMap((f) => f.globals || [])));
  const rustLadder: SeverityLadderLevel =
    workerRes.status === "malicious"
      ? "MALICIOUS"
      : workerRes.status === "suspicious"
        ? "SUSPICIOUS"
        : "CLEAN";

  const disagreements: string[] = [];
  if ((rustLadder === "CLEAN") !== (tsResult.severity_ladder === "CLEAN")) {
    disagreements.push(
      `Differential verdict mismatch: modelaudit_picklescan=${rustLadder} vs ts_pickle_vm=${tsResult.severity_ladder}`,
    );
  }

  const mergedLadder: SeverityLadderLevel =
    disagreements.length > 0
      ? "REVIEW"
      : rustLadder === "MALICIOUS" && tsResult.resolved_dangerous_calls.length > 0
        ? "MALICIOUS"
        : rustLadder === "MALICIOUS"
          ? "REVIEW"
          : rustLadder;

  return {
    primary: {
      ...tsResult,
      engine: "modelaudit_picklescan",
      globals_found: Array.from(new Set([...tsResult.globals_found, ...rustGlobals])),
      severity_ladder: mergedLadder,
      // A complementary engine must never erase native parse failures or call sites.
      findings: Array.from(new Map([...tsResult.findings,...rustFindings].map(finding=>[`${finding.code}:${finding.title}`,finding])).values()),
    },
    rust_worker_status: "used",
    rust_worker_diagnostic: `modelaudit-picklescan ${workerRes.tool_version || "installed"}`,
    differential_disagreements: disagreements,
  };
}
