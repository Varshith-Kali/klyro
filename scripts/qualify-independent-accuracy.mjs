import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {qualify,sourceIdentity,preflightCohort} from './independent-accuracy.mjs';

if(process.argv[2]==='--preflight'){
  const [lane,file]=process.argv.slice(3);
  try {
    const policy=JSON.parse(fs.readFileSync('config/accuracy-qualification.json','utf8'));
    if(!file||!policy.trust?.[lane])throw Error('Requires a signed manifest and reviewed lane trust configuration');
    const stat=fs.lstatSync(file);
    if(!stat.isFile()||stat.size>32*1024*1024)throw Error('Invalid manifest file or size');
    const result=preflightCohort(lane,JSON.parse(fs.readFileSync(file,'utf8')),policy);
    console.log(JSON.stringify(result,null,2));
    if(!result.minimum_met)process.exitCode=1;
  }catch(error){
    console.error(error.message);
    process.exitCode=1;
  }
}else{
  if(process.argv[2]==='--source-id'){
    console.log(sourceIdentity(process.cwd()));
    process.exit(0);
  }
  const report=qualify(process.cwd());
  const out=path.resolve('evidence/runs',new Date().toISOString().replace(/[:.]/g,'-')+'-'+crypto.randomUUID().slice(0,8)+'-accuracy-qualification');
  fs.mkdirSync(out,{recursive:true});
  fs.writeFileSync(path.join(out,'report.json'),JSON.stringify(report,null,2)+'\n',{flag:'wx'});
  console.log(JSON.stringify(report,null,2));
  if(report.status!=='PASS')process.exitCode=1;
}
