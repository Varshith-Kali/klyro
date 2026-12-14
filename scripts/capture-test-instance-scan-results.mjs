import fs from "node:fs";
import path from "node:path";

const envPath = path.resolve(".env.test");
const evidenceDir = path.resolve(process.env.EVIDENCE_RUN_DIR || "evidence/runs/current");
if (!fs.existsSync(envPath) || !evidenceDir.startsWith(`${path.resolve("evidence/runs")}${path.sep}`)) throw new Error("A live test instance and private evidence directory are required.");
const values = Object.fromEntries(fs.readFileSync(envPath, "utf8").split(/\r?\n/).filter(Boolean).map((line) => {
  const separator = line.indexOf("=");
  return [line.slice(0, separator), JSON.parse(line.slice(separator + 1))];
}));
const baseUrl = values.TEST_INSTANCE_URL;
const token = values.TEST_INSTANCE_TOKEN;
const output = path.join(evidenceDir, "persisted-scan-details.jsonl");
const known = new Set();
fs.writeFileSync(output, "", { flag: "wx" });
const started = Date.now();
const maxMs = 2 * 60 * 60 * 1000;
let serviceUnavailable = 0;

async function getJson(url) {
  const response = await fetch(url, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(10_000) });
  if (!response.ok) throw new Error(`Test API returned HTTP ${response.status}.`);
  return response.json();
}

while (Date.now() - started < maxMs && serviceUnavailable < 4) {
  try {
    const page = await getJson(`${baseUrl}/api/scans`);
    serviceUnavailable = 0;
    for (const summary of page.scans || []) {
      if (known.has(summary.id)) continue;
      known.add(summary.id);
      const detail = await getJson(`${baseUrl}/api/scans/${encodeURIComponent(summary.id)}`);
      fs.appendFileSync(output, `${JSON.stringify({ observed_at_utc: new Date().toISOString(), scan_id: summary.id, file_name: summary.file_name, result: detail })}\n`);
    }
  } catch (error) {
    serviceUnavailable += 1;
    if (serviceUnavailable >= 4) break;
    await new Promise((resolve) => setTimeout(resolve, 1_000));
  }
  await new Promise((resolve) => setTimeout(resolve, 1_500));
}
fs.writeFileSync(path.join(evidenceDir, "persisted-scan-details-summary.json"), `${JSON.stringify({ completed_at_utc: new Date().toISOString(), persisted_scan_details_captured: known.size, source: "authenticated fresh test-instance /api/scans and /api/scans/:id", result_file: path.basename(output), service_unavailable_polls: serviceUnavailable }, null, 2)}\n`, { flag: "wx" });
console.log(JSON.stringify({ persisted_scan_details_captured: known.size, result_file: path.relative(process.cwd(), output) }));
