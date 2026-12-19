import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

// No command-line override, environment flag, model consensus or generated controls
// may qualify missing independent measurements. A reviewed evaluator is required.
const policyFile='config/accuracy-qualification.json';
const raw=fs.readFileSync(policyFile),policy=JSON.parse(raw);
const report={at:new Date().toISOString(),status:'NO_GO',scope:policy.scope,
  policy_sha256:crypto.createHash('sha256').update(raw).digest('hex'),thresholds:{artifact:policy.artifact,judge:policy.judge},
  artifact:{independent_scored_n:0,precision:null,recall:null,fpr:null,wilson95:null,status:'NOT_ESTABLISHED'},
  judge:{independent_scored_n:0,precision:null,recall:null,fpr:null,wilson95:null,status:'NOT_ESTABLISHED'},
  blockers:['Independent corpus v2 permissions, frozen membership and validated outcome evidence absent',
    'Linux behavioral verification skipped by operator; loader equivalence unmeasured',
    'Owned-target outcome-oracle holdout and independent judge calibration absent',
    'Run-bound capability qualification is separate and must also pass'],
  legacy_regression:'Preserved unchanged; not used as independent release accuracy',
  qualification_import:'NOT_IMPLEMENTED_PENDING_REVIEWED_ORACLE_AND_HOLDOUT'};
const out=path.resolve('evidence/runs',`${new Date().toISOString().replace(/[:.]/g,'-')}-${crypto.randomUUID().slice(0,8)}-accuracy-qualification`);
fs.mkdirSync(out,{recursive:true});fs.writeFileSync(path.join(out,'report.json'),JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify(report,null,2));process.exitCode=1;
