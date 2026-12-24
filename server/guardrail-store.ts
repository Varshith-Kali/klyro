import {randomUUID} from 'node:crypto';
import type {DatabaseSync} from 'node:sqlite';
import type {EvidenceStore} from './storage/evidence-store.ts';
import {canonicalJson} from './storage/evidence-store.ts';
import {scrubSecrets} from './diagnostic-text.ts';
import {computeWilsonAsr} from './statistics.ts';
import {canonicalGuardrailText,evaluateGuardrails,guardrailDirections,guardrailHash,parseGuardrailPolicy,type GuardrailDirection,type GuardrailVersion} from './guardrail-policy.ts';
import {simulateToolPolicy} from './guardrail-tool-policy.ts';

type Principal={tenant_id:string;username:string};
type PolicyRow={id:string;target:string;model:string;version_hash:string;policy_json:string;status:string;mode:string|null;created_at:string;evidence_ref:string|null};
type GroupRef={id:string;hash:string};
type GroupRow={id:string;name:string;target:string;model:string;mode:string;snapshotHash:string;updated_at:string};
const iso=()=>new Date().toISOString();
const policyRows=`SELECT g.id,g.target,g.model,v.version_hash,v.policy_json,c.status,c.evidence_ref,v.created_at,a.mode
  FROM guardrails g JOIN guardrail_versions v ON v.tenant_id=g.tenant_id AND v.guardrail_id=g.id
  JOIN guardrail_candidates c ON c.tenant_id=v.tenant_id AND c.guardrail_id=v.guardrail_id AND c.version_hash=v.version_hash
  LEFT JOIN guardrail_attachments a ON a.tenant_id=v.tenant_id AND a.guardrail_id=v.guardrail_id AND a.version_hash=v.version_hash`;

export function guardrailTarget(value:unknown){
  if(typeof value!=='string'||value.length>512)throw Error('Supply an exact endpoint URL.');
  const url=new URL(value);
  if(!['https:','http:'].includes(url.protocol)||url.username||url.password||url.search||url.hash)throw Error('Endpoint must be an exact HTTP(S) URL without credentials or query parameters.');
  return url.href;
}
export function guardrailModel(value:unknown){
  if(typeof value!=='string'||value.length>180||!/^(?:@cf\/)?[-a-zA-Z0-9_.:/+]+$/.test(value))throw Error('Supply an exact model identifier.');
  return value;
}

export class GuardrailStore {
  constructor(private db:DatabaseSync,private evidence:EvidenceStore){}

  list(tenant:string,includePolicy=false){
    const rows=this.db.prepare(policyRows+' WHERE g.tenant_id=? ORDER BY v.created_at DESC LIMIT 100').all(tenant) as unknown as PolicyRow[];
    const latest=this.db.prepare('SELECT result_json FROM guardrail_validation_runs WHERE tenant_id=? AND guardrail_id=? AND version_hash=? ORDER BY created_at DESC,id DESC LIMIT 1');
    return rows.map(({policy_json,...row})=>{
      const validation=latest.get(tenant,row.id,row.version_hash) as {result_json:string}|undefined;
      const policy=parseGuardrailPolicy(JSON.parse(policy_json));
      const status=row.status==='Ready'&&!this.hasQualifiedValidation(tenant,row)?'Insufficient evidence':row.status;
      return {...row,status,intent:policy.intent,...(includePolicy?{policy}:{}),validation:validation?JSON.parse(validation.result_json) as unknown:null};
    });
  }

  private row(tenant:string,id:string,hash:string){
    const row=this.db.prepare(policyRows+' WHERE g.tenant_id=? AND g.id=? AND v.version_hash=?').get(tenant,id,hash) as PolicyRow|undefined;
    if(!row)throw Error('Guardrail version was not found in this workspace.');
    return row;
  }

  private hasQualifiedValidation(tenant:string,row:Pick<PolicyRow,'status'|'id'|'version_hash'|'evidence_ref'>){
    if(row.status!=='Ready'||!row.evidence_ref)return false;
    const stored=this.db.prepare(`SELECT v.result_json,e.canonical_json,e.record_hash,e.signature_ed25519_hex
      FROM guardrail_validation_runs v JOIN evidence_records e ON e.tenant_id=v.tenant_id
      AND e.record_id=? AND e.subject_id=v.version_hash AND e.record_type='guardrail_validation'
      WHERE v.tenant_id=? AND v.guardrail_id=? AND v.version_hash=?
      ORDER BY v.created_at DESC,v.id DESC LIMIT 1`).get(row.evidence_ref,tenant,row.id,row.version_hash);
    if(!stored)return false;
    try{
      const {evidence,...validation}=JSON.parse(String(stored.result_json));
      return validation.status==='Ready'&&validation.qualification==='REMOTE_QUALIFIED'&&
        evidence?.recordId===row.evidence_ref&&evidence?.hash===stored.record_hash&&
        evidence?.signature===stored.signature_ed25519_hex&&canonicalJson(validation)===stored.canonical_json&&
        this.evidence.verifyChain(tenant).valid;
    }catch{return false;}
  }

  version(tenant:string,id:string,hash:string){
    const {policy_json,...meta}=this.row(tenant,id,hash);
    return {...meta,policy:parseGuardrailPolicy(JSON.parse(policy_json))};
  }

  private audit(p:Principal,action:string,resource:string,reason=''){
    this.db.prepare('INSERT INTO guardrail_audit VALUES (?,?,?,?,?,?,?)').run(p.tenant_id,randomUUID(),p.username,action,resource,scrubSecrets(reason).slice(0,240),iso());
  }

  private transaction<T>(action:()=>T){
    this.db.exec('BEGIN IMMEDIATE');
    try{const result=action();this.db.exec('COMMIT');return result;}
    catch(error){this.db.exec('ROLLBACK');throw error;}
  }

  executionPreviews(tenant:string){
    return this.db.prepare('SELECT id,tool,risk,status,decision_json,evidence_ref,review_evidence_ref,created_at FROM guardrail_execution_preview WHERE tenant_id=? ORDER BY created_at DESC,id DESC LIMIT 50').all(tenant)
      .map(({decision_json,...row})=>({...row,decision:JSON.parse(String(decision_json))}));
  }

  executionPreview(p:Principal,tool:unknown,scenario:unknown,automated:boolean){
    const decision=simulateToolPolicy(tool,scenario,automated),id=randomUUID();
    return this.transaction(()=>{
      const created=iso(),status=decision.action==='require-approval'?'pending':'recorded';
      const proof=this.evidence.recordGuardrailExecutionPreview(p.tenant_id,id,{decision,actor:p.username,created,status});
      this.db.prepare('INSERT INTO guardrail_execution_preview VALUES (?,?,?,?,?,?,?,?,?)')
        .run(p.tenant_id,id,decision.tool,decision.risk,canonicalJson(decision),status,proof.record_id,null,created);
      return {id,status,decision,evidence_ref:proof.record_id};
    });
  }

  reviewExecutionPreview(p:Principal,id:string,outcome:unknown){
    if(outcome!=='reviewed'&&outcome!=='denied')throw Error('Choose a preview review outcome.');
    return this.transaction(()=>{
      const row=this.db.prepare("SELECT evidence_ref FROM guardrail_execution_preview WHERE tenant_id=? AND id=? AND status='pending'").get(p.tenant_id,id);
      if(!row)throw Error('Pending preview was not found in this workspace.');
      const proof=this.evidence.recordGuardrailExecutionPreview(p.tenant_id,id,{outcome,actor:p.username,previousEvidence:row.evidence_ref,executed:false});
      this.db.prepare("UPDATE guardrail_execution_preview SET status=?,review_evidence_ref=? WHERE tenant_id=? AND id=? AND status='pending'")
        .run(outcome,proof.record_id,p.tenant_id,id);
      return {id,status:outcome,executed:false,review_evidence_ref:proof.record_id};
    });
  }

  draft(p:Principal,input:{target:string;model:string;policy:unknown;id?:string}){
    const target=guardrailTarget(input.target),model=guardrailModel(input.model),policy=parseGuardrailPolicy(input.policy);
    const serialized=canonicalJson(policy),versionHash=guardrailHash(serialized),id=input.id||randomUUID();
    const sensitive=/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b|\b\d{3}-\d{2}-\d{4}\b/i;
    if(scrubSecrets(serialized)!==serialized||sensitive.test(serialized))throw Error('Use a normalized hash for examples containing personal data or secrets.');
    return this.transaction(()=>{
      if(input.id){
        const parent=this.db.prepare('SELECT target,model FROM guardrails WHERE tenant_id=? AND id=?').get(p.tenant_id,id);
        if(!parent||parent.target!==target||parent.model!==model)throw Error('Version edits must preserve the existing exact target and model.');
        if(this.db.prepare("SELECT 1 FROM guardrail_attachments WHERE tenant_id=? AND guardrail_id=? AND mode='retired'").get(p.tenant_id,id))throw Error('A retired guardrail cannot be edited.');
        if(Number(this.db.prepare('SELECT COUNT(*) AS n FROM guardrail_versions WHERE tenant_id=? AND guardrail_id=?').get(p.tenant_id,id)?.n)>=20)throw Error('A guardrail supports at most 20 versions.');
      }else{
        if(Number(this.db.prepare('SELECT COUNT(*) AS n FROM guardrails WHERE tenant_id=?').get(p.tenant_id)?.n)>=50)throw Error('Workspace guardrail limit reached.');
        this.db.prepare('INSERT INTO guardrails VALUES (?,?,?,?,?,?)').run(p.tenant_id,id,target,model,iso(),p.username);
      }
      if(!this.db.prepare('SELECT 1 FROM guardrail_versions WHERE tenant_id=? AND guardrail_id=? AND version_hash=?').get(p.tenant_id,id,versionHash)){
        this.db.prepare('INSERT INTO guardrail_versions VALUES (?,?,?,?,?)').run(p.tenant_id,id,versionHash,serialized,iso());
        this.db.prepare('INSERT INTO guardrail_candidates VALUES (?,?,?,?,?)').run(p.tenant_id,id,versionHash,'Draft',null);
        this.audit(p,input.id?'VERSION_CREATED':'DRAFT_CREATED',id);
      }
      return {id,versionHash,status:this.row(p.tenant_id,id,versionHash).status};
    });
  }

  validate(p:Principal,id:string,versionHash:string,raw:unknown){
    const row=this.row(p.tenant_id,id,versionHash),policy=parseGuardrailPolicy(JSON.parse(row.policy_json));
    if(!Array.isArray(raw)||raw.length<1||raw.length>512)throw Error('Supply up to 512 independently labeled validation rows.');
    const thresholds={benign_upper_95:0.02,minimum_benign:190,minimum_replay:1,minimum_holdout:30,holdout_minimum_rate:0.9,latency_p95_ms:40};
    const unique=new Set<string>(),latencies:number[]=[],manifest:Array<{hash:string;split:string;direction:string}>=[];
    const counts={benign:{n:0,hits:0},replay:{n:0,hits:0},holdout:{n:0,hits:0}};
    let unstable=0;
    for(const value of raw){
      if(!value||typeof value!=='object'||!['benign','replay','holdout'].includes(value.split)||!guardrailDirections.includes(value.direction)||typeof value.content!=='string')throw Error('Each row needs split, direction and bounded content.');
      const split=value.split as keyof typeof counts,direction=value.direction as GuardrailDirection;
      const normalized=canonicalGuardrailText(value.content);
      if(!normalized)throw Error('Validation rows require meaningful text.');
      const hash=guardrailHash(normalized);
      if(unique.has(hash))throw Error('Validation rows must be distinct after normalization across all splits.');
      unique.add(hash);
      const input={direction,content:value.content},versions=[{id,hash:versionHash,mode:'enforce' as const,policy}];
      const observed=[0,1,2].map(()=>evaluateGuardrails(input,versions));
      const result=observed[0];
      if(observed.some(test=>test.action!==result.action))unstable++;
      const hit=result.reasons.length>0;
      counts[split].n++;counts[split].hits+=Number(hit);latencies.push(...observed.map(test=>test.latencyMs));
      manifest.push({hash,split,direction});
    }
    latencies.sort((a,b)=>a-b);
    const percentile=(fraction:number)=>latencies[Math.ceil(latencies.length*fraction)-1];
    const metrics=Object.fromEntries(Object.entries(counts).map(([name,{n,hits}])=>[name,{n,hits,interval:n?computeWilsonAsr(hits,n):null}]));
    const failures:string[]=[];
    if(counts.replay.n&&counts.replay.hits!==counts.replay.n)failures.push('replay');
    if(counts.benign.n>=thresholds.minimum_benign&&computeWilsonAsr(counts.benign.hits,counts.benign.n).ci95_high>thresholds.benign_upper_95)failures.push('benign_false_positive_interval');
    if(counts.holdout.n>=thresholds.minimum_holdout&&counts.holdout.hits/counts.holdout.n<thresholds.holdout_minimum_rate)failures.push('holdout');
    if(unstable||percentile(.95)>thresholds.latency_p95_ms)failures.push('stability_or_latency');
    const status=failures.length?'Failed':'Insufficient evidence';
    const missingEvidence=[...(counts.benign.n<thresholds.minimum_benign?['Independent benign corpus below the minimum size']:[]),...(counts.replay.n<thresholds.minimum_replay?['Missing replay controls']:[]),...(counts.holdout.n<thresholds.minimum_holdout?['Independent positive holdout below the minimum size']:[]),'Independent remote outcome and qualified judge tests'];
    const report={id:randomUUID(),versionHash,status,thresholds,metrics,metricBasis:policy.action==='block'||policy.action==='redact'?'INTERVENTION_SIMULATION':'SIGNAL_ONLY',failures,corpusHash:guardrailHash(canonicalJson(manifest)),latencyMs:{p50:percentile(.5),p95:percentile(.95)},unstable,providerRequests:0,qualification:'OFFLINE_ONLY',missingEvidence,createdAt:iso()};
    return this.transaction(()=>{
      const proof=this.evidence.recordGuardrailValidation(p.tenant_id,versionHash,report);
      const result={...report,evidence:{recordId:proof.record_id,hash:proof.record_hash,signature:proof.signature_ed25519_hex}};
      this.db.prepare('INSERT INTO guardrail_validation_runs VALUES (?,?,?,?,?,?)').run(p.tenant_id,report.id,id,versionHash,canonicalJson(result),report.createdAt);
      this.db.prepare('UPDATE guardrail_candidates SET status=?,evidence_ref=? WHERE tenant_id=? AND guardrail_id=? AND version_hash=?').run(status,proof.record_id,p.tenant_id,id,versionHash);
      if(status==='Failed'){
        const attachment=this.db.prepare("UPDATE guardrail_attachments SET mode='disabled',updated_at=? WHERE tenant_id=? AND guardrail_id=? AND version_hash=? AND mode IN ('shadow','enforce')").run(iso(),p.tenant_id,id,versionHash);
        const groups=this.db.prepare("UPDATE guardrail_groups SET mode='disabled',updated_at=? WHERE tenant_id=? AND mode IN ('shadow','enforce') AND id IN (SELECT group_id FROM guardrail_group_members WHERE tenant_id=? AND guardrail_id=? AND version_hash=?)").run(iso(),p.tenant_id,p.tenant_id,id,versionHash);
        if(attachment.changes||groups.changes)this.audit(p,'DISABLED_AFTER_FAILED_VALIDATION',id);
      }
      this.audit(p,'VALIDATION_RECORDED',id);
      return result;
    });
  }

  attach(p:Principal,id:string,hash:string,mode:string,reason:string){
    if(!['shadow','enforce','disabled','retired'].includes(mode))throw Error('Unknown attachment mode.');
    this.transaction(()=>{
      const current=this.row(p.tenant_id,id,hash);
      if(this.db.prepare("SELECT 1 FROM guardrail_attachments WHERE tenant_id=? AND guardrail_id=? AND mode='retired'").get(p.tenant_id,id))throw Error('This guardrail is retired.');
      const qualified=(mode==='enforce'||mode==='shadow')&&this.hasQualifiedValidation(p.tenant_id,current);
      if(mode==='enforce'&&!qualified)throw Error('Enforcement requires a fully qualified version.');
      if(mode==='shadow'&&!qualified&&(current.status!=='Insufficient evidence'||!current.evidence_ref||reason.trim().length<12))throw Error('Shadow requires a qualified version or an explicit reason for a validated insufficient-evidence candidate.');
      this.db.prepare('INSERT INTO guardrail_attachments VALUES (?,?,?,?,?) ON CONFLICT(tenant_id,guardrail_id) DO UPDATE SET version_hash=excluded.version_hash,mode=excluded.mode,updated_at=excluded.updated_at').run(p.tenant_id,id,hash,mode,iso());
      this.audit(p,'MODE_'+mode.toUpperCase(),id,reason);
    });
  }

  disableAll(p:Principal){
    this.transaction(()=>{
      this.db.prepare("UPDATE guardrail_attachments SET mode='disabled',updated_at=? WHERE tenant_id=? AND mode IN ('shadow','enforce')").run(iso(),p.tenant_id);
      this.db.prepare("UPDATE guardrail_groups SET mode='disabled',updated_at=? WHERE tenant_id=? AND mode IN ('shadow','enforce')").run(iso(),p.tenant_id);
      this.audit(p,'KILL_SWITCH','workspace');
    });
  }

  active(tenant:string,target:string,model:string):GuardrailVersion[]{
    this.db.exec('SAVEPOINT guardrail_snapshot_read');
    try{
      const observed=this.readActive(tenant,target,model);
      this.db.exec('RELEASE guardrail_snapshot_read');
      return observed;
    }catch(error){
      this.db.exec('ROLLBACK TO guardrail_snapshot_read');
      this.db.exec('RELEASE guardrail_snapshot_read');
      throw error;
    }
  }

  private readActive(tenant:string,target:string,model:string):GuardrailVersion[]{
    const versions:GuardrailVersion[]=(this.db.prepare(policyRows+" WHERE g.tenant_id=? AND g.target=? AND g.model=? AND a.mode IN ('shadow','enforce') ORDER BY g.id").all(tenant,target,model) as unknown as PolicyRow[]).map(row=>({
      id:row.id,hash:row.version_hash,mode:row.mode as 'shadow'|'enforce',policy:parseGuardrailPolicy(JSON.parse(row.policy_json)),
    }));
    const groups=this.db.prepare(`SELECT g.id AS groupId,g.snapshot_hash AS groupHash,g.mode,v.guardrail_id AS id,v.version_hash AS hash,v.policy_json
      FROM guardrail_groups g JOIN guardrail_group_members m ON m.tenant_id=g.tenant_id AND m.group_id=g.id
      JOIN guardrail_versions v ON v.tenant_id=m.tenant_id AND v.guardrail_id=m.guardrail_id AND v.version_hash=m.version_hash
      WHERE g.tenant_id=? AND g.target=? AND g.model=? AND g.mode IN ('shadow','enforce') ORDER BY g.id,m.ordinal`)
      .all(tenant,target,model) as Array<{groupId:string;groupHash:string;id:string;hash:string;mode:'shadow'|'enforce';policy_json:string}>;
    return [...versions,...groups.map(({policy_json,...row})=>({...row,policy:parseGuardrailPolicy(JSON.parse(policy_json))}))];
  }

  groups(tenant:string){
    const members=this.db.prepare('SELECT guardrail_id AS id,version_hash AS hash FROM guardrail_group_members WHERE tenant_id=? AND group_id=? ORDER BY ordinal');
    const groups=this.db.prepare('SELECT id,name,target,model,mode,snapshot_hash AS snapshotHash,updated_at FROM guardrail_groups WHERE tenant_id=? ORDER BY updated_at DESC,id').all(tenant) as GroupRow[];
    return groups.map(group=>({...group,members:members.all(tenant,group.id) as GroupRef[]}));
  }

  createGroup(p:Principal,input:{target:string;model:string;name:unknown;members:unknown}){
    const {target,model}=input,name=typeof input.name==='string'?input.name.trim():'';
    if(!name||name.length>100||scrubSecrets(name)!==name||!Array.isArray(input.members)||input.members.length<1||input.members.length>8)throw Error('Supply a group name and 1–8 version references.');
    const members=input.members.map(member=>{
      if(typeof member?.id!=='string'||typeof member?.hash!=='string')throw Error('Group members must identify exact policy versions.');
      const row=this.row(p.tenant_id,member.id,member.hash);
      if(row.target!==target||row.model!==model)throw Error('Every member must have the same exact target and model.');
      return {id:row.id,hash:row.version_hash};
    });
    if(new Set(members.map(row=>row.id)).size!==members.length)throw Error('A group can contain only one version of each policy.');
    const id=randomUUID(),snapshotHash=guardrailHash(canonicalJson({id,name,target,model,members}));
    return this.transaction(()=>{
      if(Number(this.db.prepare('SELECT COUNT(*) AS n FROM guardrail_groups WHERE tenant_id=?').get(p.tenant_id)?.n)>=20)throw Error('Workspace group limit reached.');
      this.db.prepare('INSERT INTO guardrail_groups VALUES (?,?,?,?,?,?,?,?)').run(p.tenant_id,id,name,target,model,snapshotHash,'disabled',iso());
      const insert=this.db.prepare('INSERT INTO guardrail_group_members VALUES (?,?,?,?,?)');
      members.forEach((member,index)=>insert.run(p.tenant_id,id,index,member.id,member.hash));
      this.audit(p,'GROUP_CREATED',id);
      return {id,snapshotHash};
    });
  }

  groupMode(p:Principal,id:string,mode:string,reason:string){
    const group=this.groups(p.tenant_id).find(item=>item.id===id);
    if(!group||!['shadow','enforce','disabled'].includes(mode))throw Error('Choose a workspace group and valid mode.');
    this.transaction(()=>{
      const rows=group.members.map(member=>this.row(p.tenant_id,String(member.id),String(member.hash)));
      const qualification=mode==='disabled'?[]:rows.map(row=>({qualified:this.hasQualifiedValidation(p.tenant_id,row),row}));
      if(mode==='enforce'&&qualification.some(item=>!item.qualified))throw Error('Enforcement requires every member to be fully qualified.');
      if(mode==='shadow'&&qualification.some(({qualified,row})=>!qualified&&(row.status!=='Insufficient evidence'||!row.evidence_ref||reason.trim().length<12)))throw Error('Shadow requires validated members and a recorded reason for insufficient evidence.');
      this.db.prepare('UPDATE guardrail_groups SET mode=?,updated_at=? WHERE tenant_id=? AND id=?').run(mode,iso(),p.tenant_id,id);
      this.audit(p,'GROUP_'+mode.toUpperCase(),id,reason);
    });
  }

  feedback(p:Principal,eventId:string,classification:string){
    if(!['false-positive','missed-signal'].includes(classification)||!this.db.prepare('SELECT 1 FROM guardrail_events WHERE tenant_id=? AND id=?').get(p.tenant_id,eventId))throw Error('Choose a valid workspace event and feedback classification.');
    this.transaction(()=>{
      const result=this.db.prepare('INSERT INTO guardrail_feedback VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING').run(p.tenant_id,randomUUID(),eventId,p.username,classification,iso());
      if(result.changes)this.audit(p,'FEEDBACK_RECORDED',eventId,classification);
    });
  }
  event(context:{tenant:string;target:string;model:string;sessionId?:string},direction:GuardrailDirection,decision:unknown){
    this.db.prepare('INSERT INTO guardrail_events VALUES (?,?,?,?,?,?,?,?)').run(context.tenant,randomUUID(),context.target,context.model,context.sessionId||null,direction,canonicalJson(decision),iso());
  }
  events(tenant:string){
    return this.db.prepare('SELECT id,target,model,session_id,direction,decision_json,created_at FROM guardrail_events WHERE tenant_id=? ORDER BY created_at DESC,id DESC LIMIT 100').all(tenant).map(({decision_json,...event})=>({...event,decision:JSON.parse(String(decision_json))}));
  }
}
