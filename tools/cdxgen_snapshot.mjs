// Invoke the pinned cdxgen manifest parsers without package installation,
// repository execution, registry enrichment or model weight access.
import fs from "node:fs";
import path from "node:path";
import net from "node:net";
import {pathToFileURL} from "node:url";

const [packageDirectory,inputPath,outputPath]=process.argv.slice(2);
const pkg=JSON.parse(fs.readFileSync(path.join(packageDirectory,"package.json"),"utf8"));
if(pkg.version!=="13.12.0")throw Error("Unexpected cdxgen version");
const input=JSON.parse(fs.readFileSync(inputPath,"utf8"));
const deny=()=>{throw Error("Snapshot adapter prohibits network connections");};
net.Socket.prototype.connect=deny;
globalThis.fetch=deny;

const {parseReqFile,parsePyLockData}=await import(pathToFileURL(path.join(packageDirectory,"lib/ecosystems/parsers-python.js")).href);
const results=[];
for(const [index,manifest] of input.entries()){
  const folder=path.join(path.dirname(inputPath),`manifest-${index}`);
  fs.mkdirSync(folder);
  try{
    let components,declaredVersions,unresolvedSources=0;
    if(manifest.kind==="requirements"){
      const file=path.join(folder,"requirements.txt");
      fs.writeFileSync(file,manifest.content,{flag:"wx"});
      components=await parseReqFile(file,false);
    }else if(manifest.kind==="python_lock"){
      const {parseToml}=await import(pathToFileURL(path.join(packageDirectory,"lib/core/toml.js")).href);
      const lock=parseToml(manifest.content);
      if(!Array.isArray(lock?.package))throw Error("Unsupported Python lockfile layout");
      declaredVersions=[];
      for(const entry of lock.package){
        const registry=entry?.source?.registry;
        const isPublicRegistry=entry?.source===undefined||typeof registry==="string"&&/^https:\/\/pypi\.org\/simple\/?$/i.test(registry);
        if(!isPublicRegistry||typeof entry.name!=="string"||typeof entry.version!=="string"||!/^[\da-z][\w.-]*$/i.test(entry.name)||!/^\d[\w.+-]*$/.test(entry.version)){unresolvedSources++;continue;}
        declaredVersions.push({name:entry.name.toLowerCase().replace(/[-_.]+/g,"-"),version:entry.version});
      }
      const file=path.join(folder,path.posix.basename(manifest.source));
      fs.writeFileSync(file,manifest.content,{flag:"wx"});
      components=(await parsePyLockData(manifest.content,file,undefined,{})).pkgList;
    }else if(manifest.kind==="npm_lock"){
      const {parsePkgLock}=await import(pathToFileURL(path.join(packageDirectory,"lib/ecosystems/parsers-js.js")).href);
      const lock=JSON.parse(manifest.content);
      if(![2,3].includes(lock.lockfileVersion)||!lock.packages||typeof lock.packages!=="object"||Array.isArray(lock.packages))throw Error("Unsupported npm lockfile layout");
      for(const [location,entry] of Object.entries(lock.packages)){
        if(location&&(!/^(?:node_modules\/(?:@[\w.-]+\/)?[\w.-]+)(?:\/node_modules\/(?:@[\w.-]+\/)?[\w.-]+)*$/.test(location)||location.split("/").some(segment=>segment==="."||segment==="..")))throw Error("Unsupported npm workspace or unsafe lockfile path");
        if(!entry||typeof entry!=="object"||entry.link||typeof entry.resolved==="string"&&!/^https:\/\//i.test(entry.resolved))throw Error("Unsupported local or non-HTTPS lockfile reference");
      }
      const file=path.join(folder,"package-lock.json");
      fs.writeFileSync(file,manifest.content,{flag:"wx"});
      // The virtual lock parser needs only the root package identity.
      const root=lock.packages[""]||{};
      fs.writeFileSync(path.join(folder,"package.json"),JSON.stringify({name:root.name||lock.name||"snapshot",version:root.version||lock.version||"0.0.0",dependencies:root.dependencies||{},devDependencies:root.devDependencies||{},optionalDependencies:root.optionalDependencies||{}}),{flag:"wx"});
      components=(await parsePkgLock(file,{projectRoot:folder,deep:false,fetchMetadata:false})).pkgList.filter(item=>item.type!=="application");
    }else throw Error("Unsupported manifest adapter");
    if(!Array.isArray(components))throw Error("Unexpected parser output");
    const versions=components.filter(item=>typeof item.name==="string"&&typeof item.version==="string"&&item.version.length<=128).map(item=>{
      let name=item.name;
      if(manifest.kind==="npm_lock"&&typeof item.purl==="string"&&item.purl.startsWith("pkg:npm/")){
        const identity=item.purl.slice(8).split(/[?#]/,1)[0],at=identity.lastIndexOf("@");
        if(at>0)name=decodeURIComponent(identity.slice(0,at));
      }
      if(manifest.kind!=="npm_lock")name=name.toLowerCase().replace(/[-_.]+/g,"-");
      return {name,version:item.version};
    });
    results.push({source:manifest.source,kind:manifest.kind,status:"completed",versions,declaredVersions,unresolvedSources});
  }catch(error){results.push({source:manifest.source,kind:manifest.kind,status:"error",diagnostic:String(error?.message||error).slice(0,300)});}
}
fs.writeFileSync(outputPath,JSON.stringify({version:pkg.version,results}),{flag:"wx"});
