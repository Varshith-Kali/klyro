import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

// Windows CPython 3.11 recovery path for networks that stall on long CDN responses.
// Only official PyPI wheels whose SHA-256 is in the reviewed lock are accepted.
const root = process.cwd();
const output = path.resolve(process.argv[2] || "evidence/runs/wheel-recovery");
if (!output.startsWith(path.join(root, "evidence", "runs") + path.sep)) throw new Error("Wheel output must stay under evidence/runs/.");
fs.mkdirSync(output, { recursive: true });
const lock = fs.readFileSync("tools/locks/venv-scan.lock.txt", "utf8");
const packages = [...lock.matchAll(/^([\w.-]+)==([^\s\\]+)\s*\\?$/gm)].map((match) => ({ name: match[1], version: match[2] }));
const hash = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
const results = [];
let next = 0;
async function fetchRetry(url, options = {}) {
  let last;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const response = await fetch(url, { ...options, signal: AbortSignal.timeout(30_000) });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const bytes = Buffer.from(await response.arrayBuffer());
      return { response, bytes };
    } catch (error) { last = error; }
  }
  throw last;
}
async function worker() {
  while (next < packages.length) {
    const item = packages[next++];
    try {
      const { bytes } = await fetchRetry(`https://pypi.org/pypi/${item.name}/${item.version}/json`);
      const metadata = JSON.parse(bytes.toString("utf8"));
      const wheel = metadata.urls.map((file) => {
        const abi = file.filename.match(/-cp(\d+)-abi3-win_amd64\.whl$/);
        const score = /-cp311-cp311-win_amd64\.whl$/.test(file.filename) ? 4
          : abi && Number(abi[1]) <= 311 ? 3
            : /-py3-none-win_amd64\.whl$/.test(file.filename) ? 2
              : /-(py3|py2\.py3)-none-any\.whl$/.test(file.filename) ? 1 : 0;
        return { file, score };
      }).filter(({ file, score }) => score && !file.yanked).sort((a, b) => b.score - a.score)[0]?.file;
      if (!wheel || !lock.includes(`sha256:${wheel.digests.sha256}`)) throw new Error("No hash-locked CPython 3.11 Windows wheel.");
      const url = new URL(wheel.url);
      if (url.protocol !== "https:" || url.hostname !== "files.pythonhosted.org" || path.basename(wheel.filename) !== wheel.filename) throw new Error("Unexpected upstream wheel URL or name.");
      const target = path.join(output, wheel.filename);
      let downloaded = false;
      if (!fs.existsSync(target) || hash(fs.readFileSync(target)) !== wheel.digests.sha256) {
        if (!Number.isSafeInteger(wheel.size) || wheel.size < 1 || wheel.size > 100 * 1024 * 1024) throw new Error("Wheel exceeds recovery download size bounds.");
        const chunks = [];
        for (let offset = 0; offset < wheel.size; offset += 512 * 1024) {
          const end = Math.min(wheel.size - 1, offset + 512 * 1024 - 1);
          const part = await fetchRetry(url, { headers: { Range: `bytes=${offset}-${end}` } });
          if (part.response.status !== 206 || part.response.headers.get("content-range") !== `bytes ${offset}-${end}/${wheel.size}` || part.bytes.length !== end - offset + 1) throw new Error("Upstream range response did not match requested wheel bytes.");
          chunks.push(part.bytes);
        }
        const complete = Buffer.concat(chunks);
        if (hash(complete) !== wheel.digests.sha256) throw new Error("Wheel SHA-256 mismatch.");
        fs.writeFileSync(target, complete);
        downloaded = true;
      }
      results.push({ ...item, file: wheel.filename, sha256: wheel.digests.sha256, size: wheel.size, status: "VERIFIED", downloaded });
      if (downloaded) console.log(`Verified ${wheel.filename}`);
    } catch (error) {
      results.push({ ...item, status: "FAILED", error: error.message });
    }
  }
}
await Promise.all([worker(), worker(), worker()]);
const report = { at: new Date().toISOString(), platform: "Windows CPython 3.11", results };
fs.writeFileSync(path.join(output, "recovery-summary.json"), JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({ packages: packages.length, verified: results.filter((item) => item.status === "VERIFIED").length, failures: results.filter((item) => item.status === "FAILED") }));
if (results.some((item) => item.status === "FAILED")) process.exitCode = 1;
