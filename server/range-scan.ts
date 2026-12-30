import dns from "node:dns/promises";
import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import { isLoopbackAddress, isPrivateOrInternalAddress } from "./ssrf.ts";

export type RangeReadErrorCode = "INVALID_URL" | "HOST_NOT_ALLOWED" | "PRIVATE_ADDRESS" | "REDIRECT_BLOCKED" | "RANGE_UNSUPPORTED" | "CONTENT_RANGE_MISMATCH" | "RANGE_TOO_LARGE" | "RATE_LIMITED" | "HEADER_TIMEOUT" | "NETWORK_ERROR";

export class RangeReadError extends Error {
  constructor(readonly code: RangeReadErrorCode, message: string) {
    super(message);
    this.name = "RangeReadError";
  }
}

export interface RangeReadOptions {
  /** Per-scan transport attempts, including redirects and retries. */
  requestCounter?: { count: number };
  allowedHosts: string[];
  verifyFullPayload?: boolean;
  inspectFullPayload?:boolean;
  onPayloadProgress?:(bytes:number)=>void;
  maxBytes?: number;
  byteBudget?: { limit: number; used: number };
  payloadByteBudget?: {limit:number;used:number};
  payloadSignal?:AbortSignal;
  safeTensorProbeBytes?:number;
  onValidatedSafeTensorNames?:(names:string[],inventory:{count:number;sha256:string})=>void;
  timeoutMs?: number;
  allowLoopbackForTests?: boolean;
  signal?: AbortSignal;
  headers?: Record<string, string>;
  max429Retries?: number;
  retryBaseMs?: number;
}

export interface RangeReadResult {
  bytes: Buffer;
  total_bytes: number;
  range_start: number;
  range_end: number;
  response_url: string;
}

function normalizeHost(host: string): string {
  return host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
}

function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new RangeReadError("NETWORK_ERROR", "Range request cancelled during backoff"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new RangeReadError("NETWORK_ERROR", "Range request cancelled during backoff"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/** Fetch exactly one byte range; redirects and unpinned private DNS answers fail closed. */
export async function readHttpRange(
  urlValue: string,
  start: number,
  end: number,
  options: RangeReadOptions,
  redirectCount = 0,
  attempt = 0,
): Promise<RangeReadResult> {
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end < start) {
    throw new RangeReadError("INVALID_URL", "Byte range bounds are invalid.");
  }
  let url: URL;
  try { url = new URL(urlValue); } catch { throw new RangeReadError("INVALID_URL", "Range URL is malformed."); }
  if (url.username || url.password || (url.protocol !== "https:" && url.protocol !== "http:")) {
    throw new RangeReadError("INVALID_URL", "Range URL must be credential-free HTTP or HTTPS.");
  }
  const host = normalizeHost(url.hostname);
  if (!options.allowedHosts.map(normalizeHost).includes(host)) throw new RangeReadError("HOST_NOT_ALLOWED", "Range URL host is outside the configured registry allowlist.");
  const loopbackTest = options.allowLoopbackForTests === true && isLoopbackAddress(host);
  if (url.protocol !== "https:" && !loopbackTest) throw new RangeReadError("PRIVATE_ADDRESS", "Only HTTPS is allowed outside loopback virtual-registry tests.");

  let pinnedAddress: { address: string; family: number } | undefined;
  if (!loopbackTest && !/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && !host.includes(":")) {
    let addresses: Array<{ address: string; family: number }>;
    try { addresses = await dns.lookup(host, { all: true, verbatim: true }); }
    catch { throw new RangeReadError("NETWORK_ERROR", "Registry host DNS lookup failed."); }
    if (addresses.length === 0 || addresses.some((item) => isPrivateOrInternalAddress(item.address))) {
      throw new RangeReadError("PRIVATE_ADDRESS", "Registry host resolves to a private or internal address.");
    }
    pinnedAddress = addresses[0];
  } else if (!loopbackTest && isPrivateOrInternalAddress(host)) {
    throw new RangeReadError("PRIVATE_ADDRESS", "Registry URL uses a private or internal address.");
  }

  const maxBytes = options.maxBytes ?? 16 * 1024 * 1024;
  const requestedBytes = end - start + 1;
  if (requestedBytes > maxBytes) throw new RangeReadError("RANGE_TOO_LARGE", `Requested range exceeds ${maxBytes} bytes.`);
  if (options.byteBudget && options.byteBudget.used + requestedBytes > options.byteBudget.limit) {
    throw new RangeReadError("RANGE_TOO_LARGE", `Cumulative range-read budget of ${options.byteBudget.limit} bytes would be exceeded.`);
  }
  const transport = url.protocol === "https:" ? https : http;
  return await new Promise((resolve, reject) => {
    let settled = false;
    let headersReceived = false;
    const headerTimeout = () => new RangeReadError("HEADER_TIMEOUT", "Registry response headers timed out");
    const finishError = (error: Error) => { if (!settled) { settled = true; reject(error); } };
    const req = transport.request(url, {
      method: "GET",
      headers: {
        ...(options.headers || {}),
        Range: `bytes=${start}-${end}`,
        Accept: "application/octet-stream",
        "Accept-Encoding": "identity",
      },
      timeout: options.timeoutMs ?? 10_000,
      ...(pinnedAddress ? {
        servername: host,
        lookup: (
          _hostname: string,
          lookupOptions: { all?: boolean },
          callback: ((error: NodeJS.ErrnoException | null, addresses: Array<{ address: string; family: number }>) => void)
            & ((error: NodeJS.ErrnoException | null, address: string, family: number) => void),
        ) => {
          // Node's net/tls stack may request all DNS answers. A custom lookup
          // must preserve that callback shape or it passes an undefined IP to
          // the socket layer ("Invalid IP address: undefined").
          if (lookupOptions?.all) callback(null, [pinnedAddress!]);
          else callback(null, pinnedAddress!.address, pinnedAddress!.family);
        },
      } : {}),
    }, (res) => {
      headersReceived = true;
      if (res.statusCode === 429) {
        const retryAfter = res.headers["retry-after"]?.trim() || "";
        const retryAfterMs = /^\d+$/.test(retryAfter)
          ? Number(retryAfter) * 1000
          : Date.parse(retryAfter) - Date.now();
        res.destroy();
        if (retryAfterMs > 5000) {
          finishError(new RangeReadError("RATE_LIMITED", "Registry cooldown exceeds the retry window. Retry later."));
          return;
        }
        const maxRetries = options.max429Retries ?? 0;
        if (attempt < maxRetries) {
          const base = options.retryBaseMs ?? 100;
          const jitter = Math.floor(Math.random() * Math.max(10, base));
          const delayMs = retryAfterMs > 0
            ? retryAfterMs
            : Math.min(5_000, base * Math.pow(2, attempt) + jitter);
          settled = true;
          sleepWithSignal(delayMs, options.signal)
            .then(() => readHttpRange(urlValue, start, end, options, redirectCount, attempt + 1))
            .then(resolve, reject);
          return;
        }
        finishError(new RangeReadError("RATE_LIMITED", "Registry rate limit returned HTTP 429."));
        return;
      }
      if ((res.statusCode || 0) >= 300 && (res.statusCode || 0) < 400) {
        const location = res.headers.location;
        res.destroy();
        if (!location || redirectCount >= 5) { finishError(new RangeReadError("REDIRECT_BLOCKED", "Registry range redirect is missing a location or exceeds five hops.")); return; }
        let redirected: URL;
        try { redirected = new URL(location, url); } catch { finishError(new RangeReadError("REDIRECT_BLOCKED", "Registry range redirect URL is malformed.")); return; }
        const redirectHost = normalizeHost(redirected.hostname);
        if (redirected.username || redirected.password || !options.allowedHosts.map(normalizeHost).includes(redirectHost) || (isPrivateOrInternalAddress(redirectHost) && !(options.allowLoopbackForTests && isLoopbackAddress(redirectHost)))) {
          finishError(new RangeReadError("REDIRECT_BLOCKED", "Registry range redirect target is outside the safe host allowlist.")); return;
        }
        settled = true;
        // Never forward registry credentials or custom headers to another origin.
        const nextOptions = redirected.origin !== url.origin && options.headers
          ? { ...options, headers: undefined }
          : options;
        readHttpRange(redirected.toString(), start, end, nextOptions, redirectCount + 1, attempt).then(resolve, reject);
        return;
      }
      if (res.statusCode !== 206) { res.destroy(); finishError(new RangeReadError("RANGE_UNSUPPORTED", `Registry did not honor byte range (HTTP ${res.statusCode ?? "unknown"}).`)); return; }
      const contentRange = res.headers["content-range"];
      const match = typeof contentRange === "string" ? contentRange.match(/^bytes (\d+)-(\d+)\/(\d+)$/) : null;
      if (!match || Number(match[1]) !== start || Number(match[2]) !== end) {
        res.destroy(); finishError(new RangeReadError("CONTENT_RANGE_MISMATCH", "Registry Content-Range does not match the requested interval.")); return;
      }
      const total = Number(match[3]);
      if (!Number.isSafeInteger(total) || total <= end) { res.destroy(); finishError(new RangeReadError("CONTENT_RANGE_MISMATCH", "Registry reported an invalid total file length.")); return; }
      const chunks: Buffer[] = [];
      let bytes = 0;
      res.on("data", (chunk: Buffer) => {
        bytes += chunk.length;
        if (bytes > requestedBytes || bytes > maxBytes) { res.destroy(); finishError(new RangeReadError("RANGE_TOO_LARGE", "Registry sent more bytes than the requested range.")); return; }
        if(options.byteBudget)options.byteBudget.used+=chunk.length;
        chunks.push(Buffer.from(chunk));
      });
      res.on("end", () => {
        if (settled) return;
        if (bytes !== requestedBytes) { finishError(new RangeReadError("CONTENT_RANGE_MISMATCH", `Registry returned ${bytes} bytes for a ${requestedBytes}-byte range.`)); return; }
        settled = true;
        resolve({ bytes: Buffer.concat(chunks), total_bytes: total, range_start: start, range_end: end, response_url: url.toString() });
      });
      res.on("error", (error) => finishError(new RangeReadError("NETWORK_ERROR", error.message)));
      res.on("aborted",()=>finishError(new RangeReadError("NETWORK_ERROR","Registry response ended before the requested byte range completed.")));
    });
    req.on("timeout", () => { req.destroy(headersReceived ? new Error("Range request timed out") : headerTimeout()); });
    req.on("error", (error) => finishError(error instanceof RangeReadError ? error : new RangeReadError("NETWORK_ERROR", error.message)));
    const headersTimer=setTimeout(()=>req.destroy(headerTimeout()),options.timeoutMs??10000);
    req.once("response",()=>clearTimeout(headersTimer));
    req.once("close",()=>clearTimeout(headersTimer));
    const abort = () => req.destroy(new Error("Range request cancelled"));
    options.signal?.addEventListener("abort", abort, { once: true });
    req.on("close", () => options.signal?.removeEventListener("abort", abort));
    if (options.signal?.aborted) { abort(); return; }
    if (options.requestCounter) options.requestCounter.count++;
    req.end();
  });
}

const DTYPE_BYTES: Record<string, number> = {
  BOOL: 1, U8: 1, I8: 1, F4:0.5,F6_E2M3:0.75,F6_E3M2:0.75,F8_E8M0:1,C64:8, F8_E4M3: 1, F8_E5M2: 1, F8_E4M3FN:1,F8_E4M3FNUZ:1,F8_E5M2FNUZ:1,
  I16: 2, U16: 2, F16: 2, BF16: 2,
  I32: 4, U32: 4, F32: 4,
  I64: 8, U64: 8, F64: 8,
};

export interface SafeTensorsHeaderInspection {
  verdict: "clean" | "suspicious";
  coverage_class: "HEADER_ONLY";
  bytes_inspected: number;
  bytes_skipped: number;
  total_bytes: number;
  findings: string[];
  header: Record<string, unknown> | null;
  header_sha256?:string;
  range_requests?:number;
  skipped_reason: string;
}

export function inspectSafeTensorsHeader(prefix: Buffer, headerBytes: Buffer, totalBytes: number, maxHeaderBytes = 16 * 1024 * 1024): SafeTensorsHeaderInspection {
  const findings: string[] = [];
  if (prefix.length !== 8 || headerBytes.length === 0 || !Number.isSafeInteger(totalBytes) || totalBytes < 8) {
    findings.push("invalid_prefix_or_file_size");
    return { verdict: "suspicious", coverage_class: "HEADER_ONLY", bytes_inspected: prefix.length + headerBytes.length, bytes_skipped: Math.max(0, totalBytes - prefix.length - headerBytes.length), total_bytes: totalBytes, findings, header: null, skipped_reason: "tensor payload bytes were not fetched" };
  }
  const headerLenBig = prefix.readBigUInt64LE(0);
  if (headerLenBig <= 1n || headerLenBig > BigInt(maxHeaderBytes) || headerLenBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    findings.push("header_length_out_of_bounds");
  }
  const headerLen = Number(headerLenBig);
  if (Number.isSafeInteger(headerLen) && headerLen !== headerBytes.length) findings.push("header_range_length_mismatch");
  if (8 + headerLen > totalBytes) findings.push("header_exceeds_file_length");
  if(headerBytes[0]!==0x7b)findings.push("header_must_start_with_object");
  let header: Record<string, unknown> | null = null;
  if (findings.length === 0) {
    try {
      const parsed: unknown = JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(headerBytes));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) findings.push("header_not_object");
      else {
        header = parsed as Record<string, unknown>;
        const jsonText=headerBytes.toString("utf8");
        const stack:Array<Set<string>|null>=[];
        for(const match of jsonText.matchAll(/"(?:\\.|[^"\\])*"|[{}\[\]]/g)){
          const token=match[0];
          if(token==="{")stack.push(new Set());else if(token==="[")stack.push(null);else if(token==="}"||token==="]")stack.pop();
          else if(/^\s*:/.test(jsonText.slice((match.index||0)+token.length))){
            const key=JSON.parse(token) as string,keys=stack.at(-1);
            if(keys?.has(key)&&findings.length<100)findings.push("duplicate_header_key:"+key);keys?.add(key);
          }
        }
      }
    } catch { findings.push("invalid_header_json"); }
  }
  if (header) {
    const tensors: Array<{ name: string; start: number; end: number }> = [];
    for (const [name, raw] of Object.entries(header)) {
      if (name === "__metadata__") {
        if (!raw || typeof raw !== "object" || Array.isArray(raw) || Object.values(raw as object).some((v) => typeof v !== "string" || Buffer.byteLength(v, "utf8") > 1024 * 1024)) findings.push("metadata_invalid_or_oversized");
        continue;
      }
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) { findings.push(`tensor_entry_invalid:${name}`); continue; }
      const tensor = raw as { dtype?: unknown; shape?: unknown; data_offsets?: unknown };
      const width = typeof tensor.dtype === "string" ? DTYPE_BYTES[tensor.dtype] : undefined;
      if (!width || !Array.isArray(tensor.shape) || !tensor.shape.every((n) => Number.isSafeInteger(n) && n >= 0) || !Array.isArray(tensor.data_offsets) || tensor.data_offsets.length !== 2 || !tensor.data_offsets.every((n) => Number.isSafeInteger(n) && n >= 0)) {
        findings.push(`tensor_metadata_invalid:${name}`); continue;
      }
      const [start, end] = tensor.data_offsets as [number, number];
      const nonzeroElements=(tensor.shape as number[]).filter(dimension=>dimension!==0).reduce((product,dimension)=>product*dimension,1);
      if(!Number.isSafeInteger(nonzeroElements*width*8)){findings.push(`tensor_shape_overflow:${name}`);continue;}
      const elements = (tensor.shape as number[]).includes(0)?0:nonzeroElements;
      const expected = elements * width;
      if (!Number.isSafeInteger(elements) || !Number.isSafeInteger(expected) || start > end || end - start !== expected || end > totalBytes - 8 - headerLen) {
        findings.push(`tensor_offsets_invalid:${name}`); continue;
      }
      tensors.push({ name, start, end });
    }
    tensors.sort((a, b) => a.start - b.start || a.end - b.end);
    let cursor=0;
    for(const tensor of tensors){
      if(tensor.start<cursor)findings.push(`tensor_offsets_overlap:${tensor.name}`);
      if(tensor.start>cursor)findings.push(`tensor_payload_hole:${tensor.name}`);
      cursor=Math.max(cursor,tensor.end);
    }
    if(cursor!==totalBytes-8-headerLen)findings.push("tensor_payload_trailing_or_unassigned_bytes");
  }
  const inspected = Math.min(totalBytes, 8 + headerBytes.length);
  return {
    verdict: findings.length ? "suspicious" : "clean",
    coverage_class: "HEADER_ONLY",
    bytes_inspected: inspected,
    bytes_skipped: Math.max(0, totalBytes - inspected),
    total_bytes: totalBytes,
    findings,
    header,
    header_sha256: crypto.createHash("sha256").update(prefix).update(headerBytes).digest("hex"),
    skipped_reason: "tensor payload bytes were not fetched; weight-level backdoors are outside header inspection coverage",
  };
}

export async function inspectRemoteSafeTensorsHeader(url: string, options: RangeReadOptions,declaredBytes?:number): Promise<SafeTensorsHeaderInspection> {
  const probeBytes=declaredBytes&&Number.isSafeInteger(declaredBytes)&&declaredBytes>=8?Math.max(8,Math.min(declaredBytes,options.safeTensorProbeBytes??8,options.maxBytes??16*1024**2)):8;
  let requests=1;
  let probe:RangeReadResult;
  try{probe=await readHttpRange(url,0,probeBytes-1,options);}
  catch(error){
    if(probeBytes===8||!(error instanceof RangeReadError)||!['RANGE_UNSUPPORTED','CONTENT_RANGE_MISMATCH'].includes(error.code))throw error;
    probe=await readHttpRange(url,0,7,options);requests++;
  }
  const prefix=probe.bytes.subarray(0,8),length=Number(prefix.readBigUInt64LE(0));
  if(!Number.isSafeInteger(length)||length<=1||length>(options.maxBytes??16*1024**2)||8+length>probe.total_bytes){
    return {...inspectSafeTensorsHeader(prefix,Buffer.alloc(0),probe.total_bytes,options.maxBytes),range_requests:requests};
  }
  const available=probe.bytes.subarray(8,Math.min(probe.bytes.length,8+length));
  let header=available;
  if(available.length<length){
    const remainder=await readHttpRange(url,8+available.length,8+length-1,options);requests++;
    if(remainder.total_bytes!==probe.total_bytes){
      const inspected=8+available.length+remainder.bytes.length;
      return {verdict:'suspicious',coverage_class:'HEADER_ONLY',bytes_inspected:inspected,bytes_skipped:Math.max(0,remainder.total_bytes-inspected),total_bytes:remainder.total_bytes,findings:['file_size_changed_between_range_requests'],header:null,skipped_reason:'Tensor payload was not analyzed.',range_requests:requests};
    }
    header=Buffer.concat([available,remainder.bytes],length);
  }
  const result=inspectSafeTensorsHeader(prefix,header,probe.total_bytes,options.maxBytes);
  return {...result,range_requests:requests,skipped_reason:probe.bytes.length>8+length?'Only the header was analyzed. The bounded prefix also received incidental payload bytes; numerical weights and model behavior were not inspected.':result.skipped_reason};
}
