import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import { escapeLogControlChars, scrubSecrets } from "./scanner.ts";

export interface OtelSpan {
  trace_id: string;
  span_id: string;
  name: string;
  started_at: string;
  duration_ms: number;
  status: "ok" | "error";
  attributes: Record<string, string | number | boolean>;
}

interface LatencyBucket {
  count: number;
  sum_ms: number;
  max_ms: number;
  samples: number[];
}

export class ObservabilityHub {
  private readonly spans: OtelSpan[] = [];
  private readonly maxSpans = 200;
  private readonly stageLatency = new Map<string, LatencyBucket>();
  private readonly toolOutcomes = new Map<string, { total: number; failed: number; unavailable: number }>();
  private cacheHits = 0;
  private cacheMisses = 0;
  private httpRequestsTotal = 0;
  private httpErrorsTotal = 0;
  private readonly startedAtMs = Date.now();

  log(level: "info" | "warn" | "error", event: string, fields: Record<string, unknown> = {}) {
    const safeFields: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(fields)) {
      safeFields[k] = typeof v === "string" ? scrubSecrets(escapeLogControlChars(v)) : v;
    }
    const line = JSON.stringify({
      ts: new Date().toISOString(),
      level,
      service: "warden-control-plane",
      event,
      ...safeFields,
    });
    if (process.env.WARDEN_JSON_LOGS === "1") {
      if (level === "error") console.error(line);
      else console.log(line);
    }
    return line;
  }

  startSpan(name: string, attributes: Record<string, string | number | boolean> = {}) {
    const trace_id = crypto.randomBytes(16).toString("hex");
    const span_id = crypto.randomBytes(8).toString("hex");
    const started_at = new Date().toISOString();
    const t0 = performance.now();

    return {
      end: (status: "ok" | "error" = "ok", extraAttrs: Record<string, string | number | boolean> = {}) => {
        const duration_ms = Math.round((performance.now() - t0) * 1000) / 1000;
        const span: OtelSpan = {
          trace_id,
          span_id,
          name,
          started_at,
          duration_ms,
          status,
          attributes: { ...attributes, ...extraAttrs },
        };
        this.spans.unshift(span);
        if (this.spans.length > this.maxSpans) this.spans.pop();
        this.recordStageLatency(name, duration_ms);
        return span;
      },
    };
  }

  recordStageLatency(stage: string, durationMs: number) {
    let bucket = this.stageLatency.get(stage);
    if (!bucket) {
      bucket = { count: 0, sum_ms: 0, max_ms: 0, samples: [] };
      this.stageLatency.set(stage, bucket);
    }
    bucket.count++;
    bucket.sum_ms += durationMs;
    if (durationMs > bucket.max_ms) bucket.max_ms = durationMs;
    bucket.samples.push(durationMs);
    if (bucket.samples.length > 200) bucket.samples.shift();
  }

  recordToolOutcome(tool: string, outcome: string) {
    let entry = this.toolOutcomes.get(tool);
    if (!entry) {
      entry = { total: 0, failed: 0, unavailable: 0 };
      this.toolOutcomes.set(tool, entry);
    }
    entry.total++;
    if (outcome === "error") entry.failed++;
    if (outcome === "tool_unavailable") entry.unavailable++;
  }

  recordCacheAccess(hit: boolean) {
    if (hit) this.cacheHits++;
    else this.cacheMisses++;
  }

  recordHttpRequest(statusCode: number) {
    this.httpRequestsTotal++;
    if (statusCode >= 500) this.httpErrorsTotal++;
  }

  getSnapshot(queueDepth?: Record<string, number>) {
    const cacheTotal = this.cacheHits + this.cacheMisses;
    const cacheHitRatio = cacheTotal > 0 ? Math.round((this.cacheHits / cacheTotal) * 10000) / 10000 : 0;

    const stages: Array<{ stage: string; count: number; avg_ms: number; p95_ms: number; max_ms: number }> = [];
    for (const [stage, b] of this.stageLatency.entries()) {
      const sorted = [...b.samples].sort((a, c) => a - c);
      const p95Idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * 0.95) - 1));
      stages.push({
        stage,
        count: b.count,
        avg_ms: Math.round((b.sum_ms / Math.max(b.count, 1)) * 1000) / 1000,
        p95_ms: sorted[p95Idx] ?? 0,
        max_ms: Math.round(b.max_ms * 1000) / 1000,
      });
    }

    const toolStats = Array.from(this.toolOutcomes.entries()).map(([tool, s]) => ({
      tool,
      total: s.total,
      failed: s.failed,
      unavailable: s.unavailable,
      failure_rate: s.total > 0 ? Math.round(((s.failed + s.unavailable) / s.total) * 10000) / 10000 : 0,
    }));

    const mem = process.memoryUsage();
    return {
      uptime_seconds: Math.round((Date.now() - this.startedAtMs) / 1000),
      http_requests_total: this.httpRequestsTotal,
      http_errors_total: this.httpErrorsTotal,
      cache: {
        hits: this.cacheHits,
        misses: this.cacheMisses,
        hit_ratio: cacheHitRatio,
      },
      memory_bytes: {
        rss: mem.rss,
        heap_used: mem.heapUsed,
        heap_total: mem.heapTotal,
      },
      queue_depth: queueDepth || {},
      stages,
      tool_stats: toolStats,
      recent_spans: this.spans.slice(0, 40),
    };
  }

  renderPrometheusMetrics(queueDepth: Record<string, number> = {}): string {
    const snap = this.getSnapshot(queueDepth);
    const lines: string[] = [
      "# HELP warden_uptime_seconds Process uptime in seconds",
      "# TYPE warden_uptime_seconds gauge",
      `warden_uptime_seconds ${snap.uptime_seconds}`,
      "# HELP warden_http_requests_total Total HTTP requests processed",
      "# TYPE warden_http_requests_total counter",
      `warden_http_requests_total ${snap.http_requests_total}`,
      "# HELP warden_http_errors_total Total HTTP 5xx errors",
      "# TYPE warden_http_errors_total counter",
      `warden_http_errors_total ${snap.http_errors_total}`,
      "# HELP warden_cache_hit_ratio Scan artifact cache hit ratio",
      "# TYPE warden_cache_hit_ratio gauge",
      `warden_cache_hit_ratio ${snap.cache.hit_ratio}`,
      "# HELP warden_memory_rss_bytes Resident set size in bytes",
      "# TYPE warden_memory_rss_bytes gauge",
      `warden_memory_rss_bytes ${snap.memory_bytes.rss}`,
      "# HELP warden_queue_jobs Number of jobs by state",
      "# TYPE warden_queue_jobs gauge",
    ];
    for (const [state, cnt] of Object.entries(queueDepth)) {
      lines.push(`warden_queue_jobs{state="${state}"} ${cnt}`);
    }
    lines.push("# HELP warden_stage_latency_p95_ms 95th percentile stage latency in milliseconds");
    lines.push("# TYPE warden_stage_latency_p95_ms gauge");
    for (const st of snap.stages) {
      lines.push(`warden_stage_latency_p95_ms{stage="${st.stage.replace(/"/g, "")}"} ${st.p95_ms}`);
    }
    lines.push("# HELP warden_tool_failure_rate External/native scanner error + unavailable ratio");
    lines.push("# TYPE warden_tool_failure_rate gauge");
    for (const t of snap.tool_stats) {
      lines.push(`warden_tool_failure_rate{tool="${t.tool.replace(/"/g, "")}"} ${t.failure_rate}`);
    }
    return `${lines.join("\n")}\n`;
  }
}
