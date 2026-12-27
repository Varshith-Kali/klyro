import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {execFileSync} from "node:child_process";

/** Snapshot at process/app creation; never claims uncommitted code is identical to HEAD. */
export function runtimeIdentity(root:string){
  let revision:string|null=null,dirty:boolean|null=null;
  if (fs.existsSync(path.join(root, ".git"))) {
    const options = {cwd:root,encoding:"utf8" as const,timeout:3000,windowsHide:true,stdio:["ignore","pipe","ignore"] as ["ignore","pipe","ignore"]};
    try {
      revision=execFileSync("git",["rev-parse","HEAD"],options).trim();
      dirty=Boolean(execFileSync("git",["status","--porcelain","--untracked-files=normal"],options).trim());
    } catch { /* Source digest remains available when Git metadata cannot be read. */ }
  }
  const files:string[]=[];
  const visit=(directory:string)=>{
    for(const entry of fs.readdirSync(directory,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))){
      const file=path.join(directory,entry.name);
      if(entry.isDirectory())visit(file);
      else if(entry.isFile()&&entry.name.endsWith(".ts"))files.push(file);
    }
  };
  if(fs.existsSync(path.join(root,"server")))visit(path.join(root,"server"));
  if(fs.existsSync(path.join(root,"shared")))visit(path.join(root,"shared"));
  if(fs.existsSync(path.join(root,"server.ts")))files.push(path.join(root,"server.ts"));
  const hash=crypto.createHash("sha256");
  for(const file of files.sort())hash.update(path.relative(root,file).replaceAll("\\","/")).update("\0").update(fs.readFileSync(file)).update("\0");
  return {revision,working_tree_dirty:dirty,backend_source_sha256:hash.digest("hex"),backend_source_files:files.length,started_at:new Date().toISOString(),scope:"BACKEND_AND_SHARED_TYPESCRIPT_SOURCE_AT_APP_CREATION_NOT_DEPENDENCY_ATTESTATION"};
}
