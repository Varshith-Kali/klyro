import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

// Read metadata only. No package import, install, repair or model loading.
const root = process.cwd();
const output = path.join(root, 'evidence/runs', new Date().toISOString().replace(/[:.]/g,'-') + '-installed-drift');
fs.mkdirSync(output, {recursive:true});
const manifest = JSON.parse(fs.readFileSync('package.json','utf8'));
const differences = [];
const expected = {...manifest.dependencies,...manifest.devDependencies};
for(const [name, version] of Object.entries(expected)) {
  const file = path.join(root,'node_modules',name,'package.json');
  const actual = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file,'utf8')).version : null;
  if(actual !== version) differences.push({name,expected:version,installed:actual});
}
const externalLockPath='tools/locks/npm-tools.package-lock.json';
const external=JSON.parse(fs.readFileSync(externalLockPath,'utf8'));
const externalDifferences=[];
const optionalNotInstalled=[];
for(const [name,item] of Object.entries(external.packages)) {
  if(!name || !item.version) continue;
  const file=path.join(root,'.venvs/npm-tools',name,'package.json');
  if(!fs.existsSync(file) && item.optional) { optionalNotInstalled.push(name); continue; }
  if(!fs.existsSync(file) && (item.os && !item.os.includes(process.platform) || item.cpu && !item.cpu.includes(process.arch))) continue;
  const actual=fs.existsSync(file)?JSON.parse(fs.readFileSync(file,'utf8')).version:null;
  if(actual!==item.version)externalDifferences.push({path:name,expected:item.version,installed:actual});
}
const python=path.join(root,'.venvs/audit',process.platform==='win32'?'Scripts/python.exe':'bin/python');
const result=spawnSync(python,['tools/check_python_drift.py',...process.argv.slice(2)],{encoding:'utf8',timeout:60000,maxBuffer:2*1024*1024,windowsHide:true});
let pythonReport;
try {pythonReport=JSON.parse(result.stdout);} catch {pythonReport={status:'UNAVAILABLE',reason:result.error?.code||'Metadata inventory failed'};}
const report={at:new Date().toISOString(),scope:'ROOT_DIRECT_NODE_AND_EXTERNAL_NPM_LOCK_AND_SELECTED_PYTHON_ENVS',
  status:!differences.length&&!externalDifferences.length&&result.status===0?'PASS':'DRIFT_OR_UNAVAILABLE',
  root_node:{expected_count:Object.keys(expected).length,differences},external_node:{differences:externalDifferences,optional_not_installed:optionalNotInstalled},python:pythonReport,
  unmeasured:['Root Node transitive and unexpected packages','External Node unexpected packages','OWASP AIBOM uv environment','Container packages','Installed content integrity'],
  baselines:['package.json',externalLockPath,...['venv-scan','venv-redteam','picklescan','audit'].map(name=>`tools/locks/${name}.lock.txt`)].map(file=>({path:file,sha256:crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')}))};
fs.writeFileSync(path.join(output,'report.json'),JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify({...report,evidence:output},null,2));
if(report.status!=='PASS')process.exitCode=1;
