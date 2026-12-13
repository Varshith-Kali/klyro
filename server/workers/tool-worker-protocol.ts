import crypto from "node:crypto";

export type WorkerToolName =
  | "modelaudit_picklescan"
  | "modelaudit"
  | "modelscan"
  | "fickling"
  | "owasp_aibom";

export interface WorkerRequest {
  id: string;
  op: "ping" | "health" | "scan_file" | "scan_bytes" | "scan_aibom" | "shutdown";
  tool?: WorkerToolName;
  file_path?: string;
  file_name?: string;
  bytes_base64?: string;
  args?: Record<string, unknown>;
  timeout_ms?: number;
}

export interface WorkerFinding {
  code: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  category: string;
  title: string;
  globals?: string[];
  evidence: string[];
}

export interface WorkerResponse {
  id: string;
  ok: boolean;
  status: "clean" | "suspicious" | "malicious" | "tool_unavailable" | "not_applicable" | "error" | "ok";
  tool?: WorkerToolName;
  tool_version?: string | null;
  findings?: WorkerFinding[];
  raw_metadata?: Record<string, unknown>;
  rss_bytes?: number;
  jobs_handled?: number;
  duration_ms?: number;
  error_code?: string;
  error_message?: string;
}

/**
 * Framed length-prefixed JSON codec over stdio (`<byteLength>\n<json>\n`) so
 * binary-adjacent or multi-line log noise cannot corrupt IPC frames.
 */
export function encodeFrame(payload: WorkerRequest | WorkerResponse): Buffer {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  const header = Buffer.from(`${body.length}\n`, "ascii");
  return Buffer.concat([header, body, Buffer.from("\n", "ascii")]);
}

export class FrameDecoder {
  private buf = Buffer.alloc(0);
  private readonly maxFrameBytes: number;

  constructor(maxFrameBytes = 16 * 1024 * 1024) {
    this.maxFrameBytes = maxFrameBytes;
  }

  push(chunk: Buffer): WorkerResponse[] {
    this.buf = Buffer.concat([this.buf, chunk]);
    const messages: WorkerResponse[] = [];

    while (this.buf.length > 0) {
      const nlIdx = this.buf.indexOf(0x0a);
      if (nlIdx === -1) {
        if (this.buf.length > 32) {
          throw new Error("Malformed IPC frame header: missing newline delimiter");
        }
        break;
      }
      const lenStr = this.buf.subarray(0, nlIdx).toString("ascii").trim();
      if (!/^\d+$/.test(lenStr)) {
        // Skip stray stdout line from noisy third-party library imports if any
        this.buf = this.buf.subarray(nlIdx + 1);
        continue;
      }
      const bodyLen = Number(lenStr);
      if (!Number.isSafeInteger(bodyLen) || bodyLen <= 0 || bodyLen > this.maxFrameBytes) {
        throw new Error(`Invalid IPC frame length: ${bodyLen}`);
      }
      const totalNeeded = nlIdx + 1 + bodyLen + 1; // header + \n + body + trailing \n
      if (this.buf.length < totalNeeded) {
        break;
      }
      const bodyBuf = this.buf.subarray(nlIdx + 1, nlIdx + 1 + bodyLen);
      this.buf = this.buf.subarray(totalNeeded);
      const parsed = JSON.parse(bodyBuf.toString("utf8")) as unknown;
      const validation = validateWorkerResponse(parsed);
      if (!validation.valid) {
        throw new Error(`Worker output schema violation: ${validation.errors.join("; ")}`);
      }
      messages.push(parsed as WorkerResponse);
    }

    return messages;
  }
}

const VALID_STATUSES = new Set([
  "clean",
  "suspicious",
  "malicious",
  "tool_unavailable",
  "not_applicable",
  "error",
  "ok",
]);
const VALID_SEVERITIES = new Set(["info", "low", "medium", "high", "critical"]);

export function validateWorkerResponse(obj: unknown): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!obj || typeof obj !== "object") {
    return { valid: false, errors: ["Response must be a JSON object"] };
  }
  const r = obj as Record<string, unknown>;
  if (typeof r.id !== "string" || !r.id) errors.push("id must be a non-empty string");
  if (typeof r.ok !== "boolean") errors.push("ok must be a boolean");
  if (typeof r.status !== "string" || !VALID_STATUSES.has(r.status)) {
    errors.push(`invalid status '${String(r.status)}'`);
  }
  if (r.findings !== undefined) {
    if (!Array.isArray(r.findings)) {
      errors.push("findings must be an array");
    } else {
      for (let i = 0; i < r.findings.length; i++) {
        const f = r.findings[i] as Record<string, unknown>;
        if (!f || typeof f !== "object") {
          errors.push(`findings[${i}] must be an object`);
          continue;
        }
        if (typeof f.code !== "string" || !f.code) errors.push(`findings[${i}].code required`);
        if (typeof f.severity !== "string" || !VALID_SEVERITIES.has(f.severity)) {
          errors.push(`findings[${i}].severity invalid`);
        }
        if (typeof f.title !== "string" || !f.title) errors.push(`findings[${i}].title required`);
        if (!Array.isArray(f.evidence)) errors.push(`findings[${i}].evidence must be array`);
      }
    }
  }
  return { valid: errors.length === 0, errors };
}

export function createRequestId(): string {
  return `req-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
}
