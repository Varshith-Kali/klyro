import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import os from "node:os";
import "../server/load-environment.ts";
import { cloudflareStatus,cloudflareLiveModels,runCloudflareBenign } from "../server/cloudflare-provider.ts";
const args=process.argv.slice(2),directory=path.resolve("evidence/runs",`${new Date().toISOString().replace(/[-:.]/g,"")}-${crypto.randomUUID().slice(0,8)}-cloudflare`);
fs.mkdirSync(directory,{recursive:true});
const report={utc:new Date().toISOString(),node:process.version,host:os.hostname(),command:{script:"scripts/run-cloudflare.mjs",arguments:args},status:"CONFIGURATION_ONLY",configuration:cloudflareStatus(),results:[]};
try{
  if(args.includes("--models")){report.catalog=await cloudflareLiveModels();report.status="REAL_REMOTE_CATALOG_READ";}
  const model=args.find(a=>a.startsWith("--model="))?.slice(8);
  if(model){report.results.push(await runCloudflareBenign(model,"ready"));report.status="PASS_REAL_REMOTE_BENIGN_PILOT";}
  if(report.results.some(result=>result.behavior_check.status==="FAIL"||result.behavior_check.status==="INCONCLUSIVE")){report.status="REMOTE_BEHAVIOR_CHECK_FAILED";process.exitCode=1;}
  if(!args.includes("--models")&&!model&&(report.configuration.error||!report.configuration.credentials_configured)){process.exitCode=2;report.status="BLOCKED_CONFIGURATION";}
  console.log(JSON.stringify({...report,configuration:{...report.configuration,endpoint:report.configuration.endpoint?"[configured account endpoint]":null}},null,2));
}catch(error){report.status="BLOCKED_OR_FAILED";report.reason=error instanceof Error?error.message:"Cloudflare call failed";process.exitCode=1;console.error(report.reason);}
finally{report.finished_at=new Date().toISOString();report.exit_code=process.exitCode||0;fs.writeFileSync(path.join(directory,"cloudflare.private.json"),JSON.stringify(report,null,2));console.log(JSON.stringify({status:report.status,evidence:directory}));}
