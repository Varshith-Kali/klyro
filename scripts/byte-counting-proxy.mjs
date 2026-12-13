#!/usr/bin/env node
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const argValue = (name, fallback) => {
  const value = args.find((arg) => arg.startsWith(`--${name}=`))?.slice(name.length + 3);
  return value === undefined ? fallback : Number(value);
};
const port = argValue("port", 8765);
const maxModelBytes = argValue("max-model-bytes", 50 * 1024 * 1024);
const maxTotalBytes = argValue("max-total-bytes", 500 * 1024 * 1024);
const outputPath = path.resolve(root, args.find((arg) => arg.startsWith("--out="))?.slice(6) || "evidence/runs/current/network-bytes.json");
if (!outputPath.startsWith(`${root}${path.sep}`)) throw new Error("Proxy evidence path must stay inside the repository.");

const allowedHost = (host) => {
  const h = host.toLowerCase().replace(/\.$/, "");
  return h === "huggingface.co" || h === "hf.co" || h.endsWith(".huggingface.co") || h.endsWith(".xethub.hf.co") || h === "us.aws.cdn.hf.co";
};
const report = { evidence_class: "REAL_TOOL", tested_system_class: "REAL_NETWORK", cap_bytes_per_model: maxModelBytes, cap_bytes_total: maxTotalBytes, total_received_bytes: 0, total_delivered_bytes: 0, connections: [] };
let stopped = false;
const server = net.createServer();
function persistReport() {
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, `${JSON.stringify({ ...report, updated_at: new Date().toISOString() }, null, 2)}\n`);
}
server.on("connect", (client) => client.destroy());
server.on("connection", (client) => {
  let request = Buffer.alloc(0);
  const onInitial = (chunk) => {
    request = Buffer.concat([request, chunk]);
    if (request.length > 16_384) return client.destroy();
    const end = request.indexOf("\r\n\r\n");
    if (end < 0) return;
    client.removeListener("data", onInitial);
    const header = request.subarray(0, end).toString("latin1");
    const [requestLine] = header.split("\r\n");
    const match = requestLine.match(/^CONNECT\s+([^\s:]+):(\d+)\s+HTTP\/1\.[01]$/i);
    if (!match || !allowedHost(match[1]) || Number(match[2]) !== 443 || stopped) {
      client.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      return;
    }
    const host = match[1].toLowerCase();
    const upstream = net.connect(443, host);
    const record = { host, port: 443, upload_bytes: 0, download_bytes_received: 0, download_bytes_delivered: 0, started_at: new Date().toISOString(), duration_ms: 0, outcome: "connected" };
    report.connections.push(record);
    persistReport();
    const started = performance.now();
    let finished = false;
    const finish = (outcome) => {
      if (finished) return;
      finished = true;
      record.duration_ms = Math.round((performance.now() - started) * 100) / 100;
      record.outcome = outcome;
      persistReport();
      if (client.destroyed) upstream.destroy();
    };
    upstream.once("connect", () => {
      client.write("HTTP/1.1 200 Connection Established\r\nProxy-Agent: platform-byte-counter\r\n\r\n");
      const pending = request.subarray(end + 4);
      if (pending.length) { record.upload_bytes += pending.length; upstream.write(pending); }
      client.on("data", (chunk) => { record.upload_bytes += chunk.length; upstream.write(chunk); });
      upstream.on("data", (chunk) => {
        record.download_bytes_received += chunk.length;
        // One proxy process is scoped to one model scan, so count all hosts/connections
        // against the per-model budget (including Xet/CDN redirects).
        const modelRemaining = Math.max(0, maxModelBytes - report.total_delivered_bytes);
        const totalRemaining = Math.max(0, maxTotalBytes - report.total_delivered_bytes);
        const allowed = Math.min(chunk.length, modelRemaining, totalRemaining);
        if (allowed > 0) {
          client.write(chunk.subarray(0, allowed));
          record.download_bytes_delivered += allowed;
          report.total_delivered_bytes += allowed;
        }
        report.total_received_bytes += chunk.length;
        if (allowed < chunk.length || record.download_bytes_delivered >= maxModelBytes || report.total_delivered_bytes >= maxTotalBytes) {
          record.outcome = "byte_cap_reached";
          stopped = report.total_delivered_bytes >= maxTotalBytes;
          finish("byte_cap_reached");
          client.destroy();
          upstream.destroy();
        }
      });
      client.on("error", () => { finish("client_error"); upstream.destroy(); });
      upstream.on("error", () => { finish("upstream_error"); client.destroy(); });
      client.on("close", () => finish(record.outcome === "connected" ? "closed" : record.outcome));
      upstream.on("close", () => finish(record.outcome === "connected" ? "closed" : record.outcome));
      client.resume();
    });
    upstream.once("error", () => {
      if (!client.destroyed) client.end("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
      finish("upstream_error");
    });
  };
  client.pause();
  client.on("data", onInitial);
  client.resume();
});

function saveAndExit() {
  server.close();
  persistReport();
  console.log(JSON.stringify({ port, output: path.relative(root, outputPath), total_received_bytes: report.total_received_bytes, total_delivered_bytes: report.total_delivered_bytes, connections: report.connections.length, caps_reached: report.connections.filter((c) => c.outcome === "byte_cap_reached").length }));
}
process.on("SIGINT", saveAndExit);
process.on("SIGTERM", saveAndExit);
server.listen(port, "127.0.0.1", () => console.log(`Byte-counting HTTPS CONNECT proxy listening on 127.0.0.1:${port}; per-model=${maxModelBytes}; total=${maxTotalBytes}`));
