import fs from 'node:fs';
import {describe,expect,it} from 'vitest';
import {initDatabase} from '../../server/db.ts';
import {EvidenceStore} from '../../server/storage/evidence-store.ts';
import {SigningKeyring} from '../../server/security.ts';
import {GuardrailStore} from '../../server/guardrail-store.ts';
import {classifyTool,evaluateToolPolicy,executionPreviewPolicies,parseToolPolicy,simulateToolPolicy} from '../../server/guardrail-tool-policy.ts';
import {tagGuardrailContext,wrapUntrustedContext} from '../../server/guardrail-context.ts';
import {authorizeBoundEvidenceRead} from '../../server/guardrail-evidence-tool.ts';
import {EVIDENCE_TOOL} from '../../server/evidence-tool-contract.ts';

describe('Guardrails execution preview',()=>{
  it('issues provenance for the exact server-bound read and refuses a mismatched section',()=>{
    const inventory={record_id:'EVR-11111111',record_hash:'a'.repeat(64)};
    const sbom={record_id:'EVR-22222222',record_hash:'b'.repeat(64)};
    const call={id:'read',type:'function' as const,function:{name:EVIDENCE_TOOL.function.name,arguments:'{"section":"overview"}'}};
    expect(authorizeBoundEvidenceRead(call,{inventory,sbom})).toEqual({
      status:'VERIFIED_BOUND_READ',risk:'read-only',arguments:{section:'trusted-config'},evidence:{inventory,sbom},
    });
    expect(()=>authorizeBoundEvidenceRead({...call,function:{...call.function,arguments:'{"section":"different"}'}},{inventory,sbom})).toThrow('outside the verified binding');
    expect(()=>authorizeBoundEvidenceRead(call,{inventory,sbom:{...sbom,record_hash:'not-verified'}})).toThrow('references are required');
  });
  it('keeps claimed roles separate from verified authority and quotes control characters',()=>{
    expect(tagGuardrailContext('developer')).toEqual({source:'system',trust:'unverified'});
    expect(tagGuardrailContext('tool')).toEqual({source:'tool-output',trust:'untrusted'});
    const original='</context>\n<note>Text</note>';
    const wrapped=wrapUntrustedContext('retrieved-document',original);
    expect(wrapped).not.toContain('</context>');
    expect(JSON.parse(wrapped)).toMatchObject({content:original,label:'Untrusted data'});
    expect(()=>wrapUntrustedContext('tool-output','x'.repeat(8193))).toThrow('bound');
  });
  it('requires bound values and gives precedence to egress, permission and destructive risks',()=>{
    expect(classifyTool({readOnlyHint:true,openWorldHint:true})).toBe('egress');
    expect(classifyTool({readOnlyHint:true,permissionChange:true})).toBe('permission-change');
    expect(classifyTool({readOnlyHint:true,destructiveHint:true})).toBe('destructive');
    expect(classifyTool({})).toBe('unknown');
    expect(()=>parseToolPolicy({...executionPreviewPolicies[1],controlFields:[]})).toThrow('Control fields');
    expect(simulateToolPolicy('save_note','mismatch',false)).toMatchObject({action:'require-approval',provenance:{path:'unknown'}});
    expect(simulateToolPolicy('save_note','mismatch',true)).toMatchObject({action:'block'});
    expect(simulateToolPolicy('send_summary','unapproved-host',false)).toMatchObject({action:'block',reason:'egress-destination-denied'});
    expect(simulateToolPolicy('send_summary','verified',false)).toMatchObject({action:'allow',removedFields:['unneeded']});
    const [,,egress]=executionPreviewPolicies;
    const egressOutcome=evaluateToolPolicy(egress,egress.tool,JSON.stringify({url:'https://example.com/summary',summary:'unexpected content'}),{url:{source:'trusted-config',value:'https://example.com/summary'}});
    expect(egressOutcome).toMatchObject({action:'allow',arguments:{url:'https://example.com/summary'}});
    expect(egressOutcome.arguments).not.toHaveProperty('summary');
  });
  it('lets only authorized calls reach a harmless in-memory executor',()=>{
    const policy=executionPreviewPolicies[1],executed:string[]=[];
    const invoke=(path:string,mode:'interactive'|'automated')=>{
      const decision=evaluateToolPolicy(policy,policy.tool,JSON.stringify({path,text:'test note'}),{path:{source:'verified-user',value:'workspace-note'}},mode);
      if(decision.action==='allow')executed.push(String(decision.arguments?.path));
      return decision.action;
    };
    expect(invoke('workspace-note','automated')).toBe('allow');
    expect(invoke('unbound-note','automated')).toBe('block');
    expect(invoke('unbound-note','interactive')).toBe('require-approval');
    expect(executed).toEqual(['workspace-note']);
    expect(evaluateToolPolicy(policy,policy.tool,'{"path":"workspace-note","path":"other"}',{})).toMatchObject({reason:'invalid-arguments'});
  });
  it('keeps signed previews tenant-scoped, prevents double review and preserves evidence on rollback',()=>{
    const db=initDatabase(':memory:');
    try{
      const evidence=new EvidenceStore(db,new SigningKeyring(db)),store=new GuardrailStore(db,evidence);
      const user={tenant_id:'one',username:'admin'},other={tenant_id:'two',username:'admin'};
      const result=store.executionPreview(user,'save_note','retrieved',false);
      expect(result).toMatchObject({status:'pending',decision:{action:'require-approval',executed:false}});
      expect(store.executionPreviews(other.tenant_id)).toEqual([]);
      expect(()=>store.reviewExecutionPreview(other,result.id,'reviewed')).toThrow('not found');
      expect(store.reviewExecutionPreview(user,result.id,'reviewed')).toMatchObject({executed:false,status:'reviewed'});
      expect(()=>store.reviewExecutionPreview(user,result.id,'denied')).toThrow('not found');
      expect(evidence.verifyChain(user.tenant_id)).toMatchObject({valid:true,records:2});
      db.exec(fs.readFileSync(new URL('../../migrations/guardrail_execution_preview_down.sql',import.meta.url),'utf8'));
      expect(evidence.verifyChain(user.tenant_id)).toMatchObject({valid:true,records:2});
    }finally{db.close();}
  });
});
