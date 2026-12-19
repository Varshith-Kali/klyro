import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

// Windows CPython 3.11 recovery path for networks that stall on long CDN responses.
// Only official PyPI / explicitly pinned PyTorch CPU wheels whose SHA-256 is
// in the reviewed lock are accepted. Metadata-only results are not downloads.
const root = process.cwd();
const output = path.resolve(process.argv[2] || "evidence/runs/wheel-recovery");
if (!output.startsWith(path.join(root, "evidence", "runs") + path.sep)) throw new Error("Wheel output must stay under evidence/runs/.");
fs.mkdirSync(output, { recursive: true });
const lock = fs.readFileSync("tools/locks/venv-scan.lock.txt", "utf8");
const packageFilter=process.argv.find(arg=>arg.startsWith("--package="))?.slice(10);
const metadataOnly=process.argv.includes("--metadata-only");
const packages = [...lock.matchAll(/^([\w.-]+)==([^\s\\]+)\s*\\?$/gm)].map((match) => ({ name: match[1], version: match[2] })).filter(row=>!packageFilter||row.name===packageFilter);
if(!packages.length)throw Error("No matching reviewed packages selected");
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
      let metadata;
      if(item.name==="torch"&&item.version==="2.16.0+cpu"){
        const index="https://download.pytorch.org/whl/cpu/torch/";
        const {bytes}=await fetchRetry(index);
        const expected=`torch-${item.version}-cp311-cp311-win_amd64.whl`;
        const url=[...bytes.toString("utf8").matchAll(/href=["']([^"']+)["']/g)].map(match=>new URL(match[1],index)).find(url=>decodeURIComponent(url.pathname.split("/").at(-1))===expected);
        if(!url||url.protocol!=="https:"||!["download.pytorch.org","download-r2.pytorch.org"].includes(url.hostname)||!url.pathname.startsWith("/whl/cpu/"))throw Error("Official reviewed CPU Torch wheel missing");
        const digest=/^#sha256=([a-f\d]{64})$/.exec(url.hash)?.[1];
        if(!digest||!lock.includes(`sha256:${digest}`))throw Error("Official CPU Torch digest differs from reviewed lock");
        url.hash="";
        const probe=await fetchRetry(url,{headers:{Range:"bytes=0-0"}});
        const range=/^bytes 0-0\/(\d+)$/.exec(probe.response.headers.get("content-range")||"");
        if(probe.response.status!==206||probe.bytes.length!==1||!range)throw Error("CPU Torch range metadata invalid");
        metadata={urls:[{filename:expected,url:url.href,size:Number(range[1]),digests:{sha256:digest},yanked:false}]};
      }else{
        const { bytes } = await fetchRetry(`https://pypi.org/pypi/${item.name}/${item.version}/json`);
        metadata = JSON.parse(bytes.toString("utf8"));
      }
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
      const cpuSource=item.name==="torch"&&item.version==="2.16.0+cpu"&&["download.pytorch.org","download-r2.pytorch.org"].includes(url.hostname)&&url.pathname.startsWith("/whl/cpu/");
      if (url.protocol !== "https:" || !(url.hostname === "files.pythonhosted.org"||cpuSource) || path.basename(wheel.filename) !== wheel.filename) throw new Error("Unexpected upstream wheel URL or name.");
      if(metadataOnly){results.push({...item,file:wheel.filename,sha256:wheel.digests.sha256,size:wheel.size,status:"METADATA_MATCHES_LOCK_NOT_DOWNLOADED",downloaded:false});continue;}
      const target = path.join(output, wheel.filename);
      let downloaded = false;
      if (!fs.existsSync(target) || hash(fs.readFileSync(target)) !== wheel.digests.sha256) {
        if (!Number.isSafeInteger(wheel.size) || wheel.size < 1 || wheel.size > (cpuSource?256:100) * 1024 * 1024) throw new Error("Wheel exceeds recovery download size bounds.");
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
const report = { at: new Date().toISOString(), platform: "Windows CPython 3.11",mode:metadataOnly?"METADATA_ONLY":"VERIFIED_WHEEL_DOWNLOAD",package_filter:packageFilter||null,complete_lock_selection:!packageFilter, results };
fs.writeFileSync(path.join(output, "recovery-summary.json"), JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify({ mode:report.mode,packages: packages.length, verified: results.filter((item) => item.status === "VERIFIED").length,metadata_matches:results.filter(item=>item.status==="METADATA_MATCHES_LOCK_NOT_DOWNLOADED").length, failures: results.filter((item) => item.status === "FAILED") }));
if (results.some((item) => item.status === "FAILED")) process.exitCode = 1;
