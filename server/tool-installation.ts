import fs from "node:fs";
import path from "node:path";

export function toolRoot(rootDir:string) {
  return path.resolve(process.env.WARDEN_VENV_ROOT || path.join(rootDir, ".venvs"));
}

// Use the same package identity at health check and invocation time.
// Metadata agreement does not attest installed file contents.
export function npmToolIdentity(rootDir:string, name:"cdxgen"|"promptfoo") {
  const packageName = name === "cdxgen" ? "@cdxgen/cdxgen" : "promptfoo";
  const directory = path.join(toolRoot(rootDir),"npm-tools","node_modules",packageName);
  let pin:string|undefined, installed:string|undefined;
  try {
    const tools = JSON.parse(fs.readFileSync(path.join(rootDir,"tools","pinned-tools.json"),"utf8")).tools as Array<{name:string;locked_version:string}>;
    const matches = tools.filter(tool=>tool.name===name);
    if(matches.length===1)pin=matches[0].locked_version;
    const pkg=JSON.parse(fs.readFileSync(path.join(directory,"package.json"),"utf8"));
    if(pkg.name===packageName && typeof pkg.version==="string" && /^\d+\.\d+\.\d+$/.test(pkg.version))installed=pkg.version;
  } catch {
    // Missing, malformed or unreadable metadata leaves identity unverified.
  }
  return {packageName,directory,pin,installed};
}
