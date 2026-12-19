import {expect,it} from 'vitest';
import {createAssessmentToolProfile,STATIC_ASSESSMENT_ENGINES} from '../../server/assessment-tool-profile.ts';
import type {ToolHealthStatus} from '../../server/scanner.ts';

const inertProfile=():ToolHealthStatus[]=>STATIC_ASSESSMENT_ENGINES.map(tool=>({tool,status:'tool_unavailable',version:null,floor:null,executable:null,probe_latency_ms:0,source_repo:'inert-unit-control',fix_command:'use pinned installer',reason:'Unit control; no engine is claimed available',checked_at:'2026-12-19T00:00:00Z'}));
it('resolves one profile across sequential/concurrent files without promoting failures',async()=>{
 let calls=0;const profile=createAssessmentToolProfile(async()=>{calls++;return inertProfile();});
 const values=await Promise.all([profile(),profile(),profile()]);await profile();
 expect(calls).toBe(1);expect(values.every(list=>list.every(tool=>tool.status==='tool_unavailable'))).toBe(true);
 values[0][0].reason='modified consumer copy';expect((await profile())[0].reason).not.toBe('modified consumer copy');
});
it('does not replace failed context during the same assessment, and new assessments can retry',async()=>{
 let calls=0;const resolve=async()=>{if(++calls===1)throw Error('inert readiness failure');return inertProfile();};
 const first=createAssessmentToolProfile(resolve);
 await expect(first()).rejects.toThrow('inert readiness failure');await expect(first()).rejects.toThrow('inert readiness failure');expect(calls).toBe(1);
 await expect(createAssessmentToolProfile(resolve)()).resolves.toHaveLength(5);expect(calls).toBe(2);
});
it('fails closed if required static engines are omitted or duplicated',async()=>{
 await expect(createAssessmentToolProfile(async()=>inertProfile().slice(1))()).rejects.toThrow('Missing or duplicate');
 await expect(createAssessmentToolProfile(async()=>[...inertProfile(),inertProfile()[0]])()).rejects.toThrow('Missing or duplicate');
});
