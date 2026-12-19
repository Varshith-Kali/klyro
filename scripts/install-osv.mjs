import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

// Official Google release assets, digests reviewed from GitHub release v2.8.0.
const assets={
  "win32-x64":["osv-scanner_windows_amd64.exe","ab2fb619a98d3288f99d275e4076054abf70d0acdc79b27a88c083533d2aed47"],
  "linux-x64":["osv-scanner_linux_amd64","8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494"],
};
const asset=assets[`${process.platform}-${process.arch}`];
if(!asset)throw Error("No reviewed OSV-Scanner asset for this platform");
const directory=path.resolve(".tools/osv-scanner-2.8.0");
const executable=path.join(directory,process.platform==="win32"?"osv-scanner.exe":"osv-scanner");
const digest=bytes=>crypto.createHash("sha256").update(bytes).digest("hex");
fs.mkdirSync(directory,{recursive:true});
if(!fs.existsSync(executable)||digest(fs.readFileSync(executable))!==asset[1]){
  const response=await fetch(`https://github.com/google/osv-scanner/releases/download/v2.8.0/${asset[0]}`,{signal:AbortSignal.timeout(180000)});
  if(!response.ok)throw Error(`Official OSV download failed: HTTP ${response.status}`);
  const bytes=Buffer.from(await response.arrayBuffer());
  if(bytes.length>100_000_000||digest(bytes)!==asset[1])throw Error("Official OSV release digest/size verification failed");
  fs.writeFileSync(executable,bytes,{mode:0o755});
}
if(process.platform!=="win32")fs.chmodSync(executable,0o755);
console.log(JSON.stringify({version:"2.8.0",executable,sha256:asset[1],source:"https://github.com/google/osv-scanner/releases/tag/v2.8.0"}));
