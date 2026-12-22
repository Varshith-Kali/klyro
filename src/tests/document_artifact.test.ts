import {describe,it,expect} from 'vitest';
import {isPlainLicenseDocument} from '../../server/document-artifact.ts';
import {executeExternalScanner,computeCompositeCacheKey} from '../../server/scanner.ts';
import {inspectPickleWire} from '../../server/pickle-wire.ts';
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
