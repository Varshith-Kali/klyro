import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import {
  createRequestId,
  encodeFrame,
  FrameDecoder,
  type WorkerRequest,
  type WorkerResponse,
  type WorkerToolName,
} from "./tool-worker-protocol.ts";

export interface ToolWorkerPoolConfig {
  rootDir: string;
  pythonExecutable?: string;
  workerScriptPath?: string;
  maxJobsPerWorker?: number;
  maxRssBytes?: number;
  defaultTimeoutMs?: number;
  maxConcurrencyPerTool?: number;
}

export interface ToolWorkerHealthSnapshot {
  tool: WorkerToolName;
  state: "ready" | "starting" | "stopped" | "tool_unavailable";
  pid: number | null;
  jobs_handled: number;
  restarts: number;
  recycles: number;
  last_rss_bytes: number;
  tool_version: string | null;
  last_error: string | null;
  in_flight: number;
  max_concurrency: number;
}

interface PendingCall {
  resolve: (res: WorkerResponse) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

function killProcessTree(child: ChildProcess) {
  if (!child.pid) return;
  try {
    if (process.platform === "win32") {
      spawn("taskkill", ["/PID", String(child.pid), "/T", "/F"], { shell: false, stdio: "ignore" });
    } else {
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch {
        child.kill("SIGKILL");
      }
    }
  } catch {
    // already dead
  }
}

export function resolveVenvPython(rootDir: string, tool: WorkerToolName): string {
  const venvName = tool === "owasp_aibom" ? "venv-aibom" : "venv-scan";
  const candidates =
    process.platform === "win32"
      ? [path.join(rootDir, ".venvs", venvName, "Scripts", "python.exe"), "python.exe", "python3"]
      : [path.join(rootDir, ".venvs", venvName, "bin", "python"), "python3", "python"];
  for (const c of candidates) {
    if (c.includes(path.sep) ? fs.existsSync(c) : true) {
      return c;
    }
  }
  return "python3";
}

class SingleToolWorker {
  readonly tool: WorkerToolName;
  private readonly cfg: Required<ToolWorkerPoolConfig>;
  private child: ChildProcess | null = null;
  private decoder = new FrameDecoder();
  private pending = new Map<string, PendingCall>();
  private jobsHandled = 0;
  private restarts = 0;
  private recycles = 0;
  private lastRssBytes = 0;
  private toolVersion: string | null = null;
  private lastError: string | null = null;
  private state: ToolWorkerHealthSnapshot["state"] = "stopped";
  private queue: Array<() => void> = [];
  private inFlight = 0;

  constructor(tool: WorkerToolName, cfg: Required<ToolWorkerPoolConfig>) {
    this.tool = tool;
    this.cfg = cfg;
  }

  private ensureStarted(): void {
    if (this.child && !this.child.killed && this.child.exitCode === null) return;
    this.state = "starting";
    this.decoder = new FrameDecoder();
    const py = this.cfg.pythonExecutable || resolveVenvPython(this.cfg.rootDir, this.tool);
    const isPosix = process.platform !== "win32";
    const child = spawn(py, ["-u", this.cfg.workerScriptPath], {
      cwd: this.cfg.rootDir,
      shell: false,
      detached: isPosix,
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        ...process.env,
        PLATFORM_WORKER_TOOL: this.tool,
        PYTHONUNBUFFERED: "1",
      },
    });
    this.child = child;
    this.jobsHandled = 0;

    child.stdout?.on("data", (chunk: Buffer) => {
      try {
        const frames = this.decoder.push(chunk);
        for (const frame of frames) {
          if (typeof frame.rss_bytes === "number") this.lastRssBytes = frame.rss_bytes;
          if (frame.tool_version) this.toolVersion = frame.tool_version;
          if (frame.status === "tool_unavailable") {
            this.state = "tool_unavailable";
            this.lastError = frame.error_message || "Tool unavailable in worker environment";
          } else if (frame.ok) {
            this.state = "ready";
          }
          const waiter = this.pending.get(frame.id);
          if (waiter) {
            clearTimeout(waiter.timer);
            this.pending.delete(frame.id);
            waiter.resolve(frame);
          }
        }
      } catch (err) {
        this.lastError = err instanceof Error ? err.message : String(err);
        this.failAllPending(new Error(`Worker protocol error: ${this.lastError}`));
        this.recycle("protocol_error");
      }
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      const snippet = chunk.toString("utf8").trim().slice(0, 400);
      if (snippet) this.lastError = snippet;
    });

    child.on("error", (err) => {
      if (this.child !== child) return;
      this.lastError = err.message;
      this.state = "tool_unavailable";
      this.failAllPending(err);
      this.child = null;
    });

    child.on("exit", (code, signal) => {
      if (this.child !== child) return;
      const reason = `Worker exited (code=${code}, signal=${signal})`;
      if (this.pending.size > 0) {
        this.restarts++;
        this.lastError = reason;
        this.failAllPending(new Error(reason));
      }
      this.child = null;
      if (this.state !== "tool_unavailable") {
        this.state = "stopped";
      }
    });
  }

  private failAllPending(err: Error) {
    for (const [id, p] of this.pending.entries()) {
      clearTimeout(p.timer);
      this.pending.delete(id);
      p.reject(err);
    }
  }

  private async acquireSlot(signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) throw new Error("Worker call aborted before acquiring concurrency slot");
    if (this.inFlight < this.cfg.maxConcurrencyPerTool) {
      this.inFlight++;
      return;
    }
    await new Promise<void>((resolve, reject) => {
      const onAbort = () => {
        const idx = this.queue.indexOf(grant);
        if (idx >= 0) this.queue.splice(idx, 1);
        reject(new Error("Worker call aborted while queued"));
      };
      const grant = () => {
        signal?.removeEventListener("abort", onAbort);
        this.inFlight++;
        resolve();
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      this.queue.push(grant);
    });
  }

  private releaseSlot(): void {
    this.inFlight = Math.max(0, this.inFlight - 1);
    const next = this.queue.shift();
    if (next) next();
  }

  async send(req: Omit<WorkerRequest, "id">, signal?: AbortSignal): Promise<WorkerResponse> {
    await this.acquireSlot(signal);
    try {
      const t0 = performance.now();
      this.ensureStarted();
      const child = this.child;
      if (!child || !child.stdin || !child.stdin.writable) {
        return {
          id: createRequestId(),
          ok: false,
          status: "tool_unavailable",
          tool: this.tool,
          error_code: "WORKER_UNAVAILABLE",
          error_message: this.lastError || "Python worker failed to start",
          duration_ms: Math.round((performance.now() - t0) * 1000) / 1000,
        };
      }

      const id = createRequestId();
      const fullReq: WorkerRequest = { ...req, id, tool: req.tool ?? this.tool };
      const timeoutMs = req.timeout_ms ?? this.cfg.defaultTimeoutMs;

      const res = await new Promise<WorkerResponse>((resolve, reject) => {
        const timer = setTimeout(() => {
          this.pending.delete(id);
          this.restarts++;
          this.lastError = `Timed out after ${timeoutMs} ms`;
          killProcessTree(child);
          this.child = null;
          resolve({
            id,
            ok: false,
            status: "error",
            tool: this.tool,
            error_code: "WORKER_TIMEOUT",
            error_message: `Persistent worker '${this.tool}' timed out after ${timeoutMs} ms and was terminated`,
            duration_ms: timeoutMs,
          });
        }, timeoutMs);

        const onAbort = () => {
          clearTimeout(timer);
          this.pending.delete(id);
          killProcessTree(child);
          this.child = null;
          resolve({
            id,
            ok: false,
            status: "error",
            tool: this.tool,
            error_code: "ABORTED",
            error_message: "Worker request cancelled via AbortSignal",
            duration_ms: Math.round((performance.now() - t0) * 1000) / 1000,
          });
        };
        signal?.addEventListener("abort", onAbort, { once: true });

        this.pending.set(id, {
          resolve: (r) => {
            signal?.removeEventListener("abort", onAbort);
            resolve(r);
          },
          reject: (e) => {
            signal?.removeEventListener("abort", onAbort);
            reject(e);
          },
          timer,
        });

        try {
          child.stdin!.write(encodeFrame(fullReq));
        } catch (err) {
          clearTimeout(timer);
          signal?.removeEventListener("abort", onAbort);
          this.pending.delete(id);
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });

      if (req.op !== "ping" && req.op !== "health") {
        this.jobsHandled++;
      }

      // Recycle worker cleanly after N jobs or RSS memory ceiling exceeded
      if (
        this.jobsHandled >= this.cfg.maxJobsPerWorker ||
        (this.lastRssBytes > 0 && this.lastRssBytes > this.cfg.maxRssBytes)
      ) {
        this.recycle("ceiling_reached");
      }

      return res;
    } finally {
      this.releaseSlot();
    }
  }

  recycle(_reason: string): void {
    if (!this.child) return;
    this.recycles++;
    const old = this.child;
    this.child = null;
    try {
      old.stdin?.end();
    } catch {
      // ignore
    }
    setTimeout(() => killProcessTree(old), 150).unref();
  }

  async shutdown(): Promise<void> {
    if (!this.child) return;
    const old = this.child;
    this.child = null;
    try {
      old.stdin?.write(encodeFrame({ id: createRequestId(), op: "shutdown" }));
      old.stdin?.end();
    } catch {
      // ignore
    }
    await new Promise<void>((resolve) => {
      const t = setTimeout(() => {
        killProcessTree(old);
        resolve();
      }, 400);
      old.once("exit", () => {
        clearTimeout(t);
        resolve();
      });
    });
    this.state = "stopped";
  }

  getHealth(): ToolWorkerHealthSnapshot {
    return {
      tool: this.tool,
      state: this.state,
      pid: this.child?.pid ?? null,
      jobs_handled: this.jobsHandled,
      restarts: this.restarts,
      recycles: this.recycles,
      last_rss_bytes: this.lastRssBytes,
      tool_version: this.toolVersion,
      last_error: this.lastError,
      in_flight: this.inFlight,
      max_concurrency: this.cfg.maxConcurrencyPerTool,
    };
  }
}

export class PersistentToolWorkerPool {
  private readonly cfg: Required<ToolWorkerPoolConfig>;
  private readonly workers = new Map<WorkerToolName, SingleToolWorker>();

  constructor(opts: ToolWorkerPoolConfig) {
    this.cfg = {
      rootDir: opts.rootDir,
      pythonExecutable: opts.pythonExecutable ?? "",
      workerScriptPath: opts.workerScriptPath ?? path.join(opts.rootDir, "tools", "python_tool_worker.py"),
      maxJobsPerWorker: opts.maxJobsPerWorker ?? 250,
      maxRssBytes: opts.maxRssBytes ?? 768 * 1024 * 1024,
      defaultTimeoutMs: opts.defaultTimeoutMs ?? 30_000,
      maxConcurrencyPerTool: opts.maxConcurrencyPerTool ?? 2,
    };
  }

  private getOrCreate(tool: WorkerToolName): SingleToolWorker {
    let w = this.workers.get(tool);
    if (!w) {
      w = new SingleToolWorker(tool, this.cfg);
      this.workers.set(tool, w);
    }
    return w;
  }

  async ping(tool: WorkerToolName, timeoutMs = 5_000): Promise<WorkerResponse> {
    return this.getOrCreate(tool).send({ op: "health", tool, timeout_ms: timeoutMs });
  }

  async scanBytes(
    tool: WorkerToolName,
    fileName: string,
    bytes: Buffer,
    opts: { timeoutMs?: number; signal?: AbortSignal } = {},
  ): Promise<WorkerResponse> {
    return this.getOrCreate(tool).send(
      {
        op: "scan_bytes",
        tool,
        file_name: fileName,
        bytes_base64: bytes.toString("base64"),
        timeout_ms: opts.timeoutMs,
      },
      opts.signal,
    );
  }

  async scanFile(
    tool: WorkerToolName,
    filePath: string,
    opts: { timeoutMs?: number; signal?: AbortSignal } = {},
  ): Promise<WorkerResponse> {
    return this.getOrCreate(tool).send(
      {
        op: "scan_file",
        tool,
        file_path: filePath,
        file_name: path.basename(filePath),
        timeout_ms: opts.timeoutMs,
      },
      opts.signal,
    );
  }

  getAllHealth(): ToolWorkerHealthSnapshot[] {
    const tools: WorkerToolName[] = [
      "modelaudit_picklescan",
      "modelaudit",
      "modelscan",
      "fickling",
      "owasp_aibom",
    ];
    return tools.map((t) => {
      const w = this.workers.get(t);
      return (
        w?.getHealth() ?? {
          tool: t,
          state: "stopped",
          pid: null,
          jobs_handled: 0,
          restarts: 0,
          recycles: 0,
          last_rss_bytes: 0,
          tool_version: null,
          last_error: null,
          in_flight: 0,
          max_concurrency: this.cfg.maxConcurrencyPerTool,
        }
      );
    });
  }

  async shutdownAll(): Promise<void> {
    await Promise.all(Array.from(this.workers.values()).map((w) => w.shutdown()));
  }
}
