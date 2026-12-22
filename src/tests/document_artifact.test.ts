import {describe,it,expect} from 'vitest';
import {isPlainLicenseDocument,notebookCode} from '../../server/document-artifact.ts';
import {executeExternalScanner,computeCompositeCacheKey} from '../../server/scanner.ts';
import {inspectPickleWire} from '../../server/pickle-wire.ts';
import {inspectByTaxonomy} from '../../server/taxonomy.ts';
const text=Buffer.from('GLM-5.3 License\n\nCopyright (c) 2026 Unit fixture\nPermission is granted for this inert generated control.\n');
describe('generated documentation applicability controls; not artifact accuracy',()=>{
 it('does not reuse extension-sensitive analysis for identical content under a different artifact name',()=>{
  const license=computeCompositeCacheKey('same-content',[],'same-policy','LICENSE');
  expect(license).not.toBe(computeCompositeCacheKey('same-content',[],'same-policy','model.pkl'));
  expect(license).toBe(computeCompositeCacheKey('same-content',[],'same-policy','LICENSE'));
 });
 it('keeps ordinary license text separate from ModelAudit binary routing without returning clean',async()=>{
  expect(isPlainLicenseDocument('LICENSE',text)).toBe(true);
  const result=await executeExternalScanner('modelaudit',undefined,text,'LICENSE','generated-contract-hash');
  expect(result.verdict.outcome).toBe('not_applicable');expect(result.findings).toEqual([]);
 });
 it('does not exempt renamed binaries, control characters, invalid UTF-8 or arbitrary documents',()=>{
  const serializedLegalText=Buffer.from(String.raw`VGLM-5.3 License\u000aCopyright Unit\u000aPermission granted`+'\np0\n.');
  expect(inspectPickleWire(serializedLegalText,200000,true).valid).toBe(true);
  for(const bytes of [Buffer.from([0x80,4,0x4e,0x2e]),Buffer.concat([Buffer.from('PK\x03\x04'),text]),Buffer.concat([text,Buffer.from([0xff])]),Buffer.from('N.'),serializedLegalText,Buffer.from('Not a license\nCopyright Unit\nNo grant')])expect(isPlainLicenseDocument('LICENSE',bytes)).toBe(false);
  expect(isPlainLicenseDocument('model.bin',text)).toBe(false);expect(isPlainLicenseDocument('LICENSE',Buffer.alloc(2*1024*1024+1,65))).toBe(false);
 });
});

describe('notebook static routing',()=>{
 const notebook=(cells:unknown[])=>Buffer.from(JSON.stringify({nbformat:4,nbformat_minor:0,metadata:{},cells}));
 const markdown={cell_type:'markdown',metadata:{},source:['Example: os.system("echo inert")']};
 const code={cell_type:'code',metadata:{},source:['import os\n','os.system("echo inert")'],outputs:[],execution_count:null};
 it('distinguishes executable cells from markdown and marks ModelAudit inapplicable',async()=>{
  const prose=notebook([markdown]);
  expect(notebookCode('example.ipynb',prose)).toEqual([]);
  expect(inspectByTaxonomy('example.ipynb',prose).findings.some(f=>f.rule_id==='AUR-NB-001')).toBe(false);
  const executable=notebook([markdown,code]);
  expect(notebookCode('example.ipynb',executable)).toEqual(['import os\nos.system("echo inert")']);
  expect(inspectByTaxonomy('example.ipynb',executable).findings.some(f=>f.rule_id==='AUR-NB-001')).toBe(true);
  expect((await executeExternalScanner('modelaudit',undefined,executable,'example.ipynb','generated-contract-hash')).verdict.outcome).toBe('not_applicable');
 });
 it('retains an explicit gap for malformed or misleading documents',()=>{
  for(const bytes of [notebook([{...code,outputs:null}]),Buffer.from('{"nbformat":4,"nbformat":4,"nbformat_minor":0,"metadata":{},"cells":[]}'),Buffer.from('{"nbformat":4,"nbformat_minor":0,"metadata":{},"cells":[],"model":{}}')]){
   expect(notebookCode('example.ipynb',bytes)).toBeNull();
   expect(inspectByTaxonomy('example.ipynb',bytes).gaps.some(gap=>gap.analyzer==='jupyter_notebook')).toBe(true);
  }
  expect(notebookCode('example.ipynb',Buffer.from([0x80,4,0x4e,0x2e]))).toBeNull();
 });
});
