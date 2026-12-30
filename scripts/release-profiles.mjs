import fs from 'node:fs';
import path from 'node:path';

const base = ['bun.lock'];
const scanning = [...base, 'npm-tools.package-lock.json', 'aibom-generator.uv.lock',
  'venv-scan.lock.txt', 'picklescan.lock.txt', 'uv.lock.txt'];
const evaluation = [...base, 'npm-tools.package-lock.json', 'venv-redteam.lock.txt', 'uv.lock.txt'];
export const profiles = {
  core: {locks:base, engines:['native']},
  'model-security': {locks:scanning, engines:['native','modelscan','fickling','modelaudit','picklescan','cdxgen','owasp-aibom']},
  evaluation: {locks:evaluation, engines:['garak','promptfoo']},
  shadow: {locks:base, engines:['native']},
  enforcement: {locks:base, engines:['native']},
  full: {locks:[...new Set([...scanning,...evaluation,'audit.lock.txt'])],
    engines:['native',...JSON.parse(fs.readFileSync(new URL('../tools/pinned-tools.json',import.meta.url))).tools
      .filter(tool=>tool.name!=='uv').map(tool=>tool.name)]},
};

export function profileArgument(args) {
  const flags=args.filter(arg=>arg.startsWith('--profile'));
  if(!flags.length)return 'full';
  const name=flags[0].slice('--profile='.length);
  if(flags.length!==1 || flags[0]!==('--profile='+name) || !Object.hasOwn(profiles,name))throw Error('Unknown or duplicate release profile');
  return name;
}

export function profileInputs(inputs, name) {
  const required=profiles[name].locks;
  const selected=inputs.filter(([file])=>file==='package.json'||required.includes(path.basename(file)));
  if(required.some(lock=>selected.filter(([file])=>path.basename(file)===lock).length!==1))throw Error('Missing or duplicate profile lock');
  if(name==='full' && selected.length!==inputs.length)throw Error('Unexpected full release input');
  return selected;
}

export function engineReadiness(checks, name) {
  const required=profiles[name].engines.map(id=>'engine-'+id);
  const engines=checks.filter(check=>check.category==='engine');
  const missing=required.filter(id=>engines.filter(row=>row.id===id).length!==1);
  const failed=engines.filter(row=>required.includes(row.id)&&row.status!=='PASS').map(row=>row.id);
  const unexpected=name==='full'?engines.filter(row=>!required.includes(row.id)).map(row=>row.id):[];
  return {required,missing,failed,unexpected,passed:![...missing,...failed,...unexpected].length};
}

// A clean dependency subset is not release clearance. Never derive readiness
// from the absence of a row in a partial or interrupted scanner report.
export function profileAudits(inventories) {
  return Object.fromEntries(Object.entries(profiles).map(([name,profile])=>{
    const locks=profile.locks.map(lock=>inventories[lock]);
    const missing=profile.locks.filter((_,i)=>!Number.isSafeInteger(locks[i]?.packages)||locks[i].packages<1||!Array.isArray(locks[i].findings));
    const findings=locks.flatMap(lock=>lock?.findings??[]);
    return [name,{locks:profile.locks,missing,findings,
      dependency_status:missing.length?'INCOMPLETE':findings.length?'FINDINGS':'PASS',
      scope:'OSV_LOCKS_ONLY',production_clearance:false}];
  }));
}
