import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {qualify,sourceIdentity} from './independent-accuracy.mjs';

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
