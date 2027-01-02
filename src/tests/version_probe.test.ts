import { expect, it } from 'vitest';
import { runVersionCommand, serializeVersionProbe } from '../../server/version-probe.ts';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

it('serializes callers and allows the queue to continue after failure', async () => {
  const order: string[] = [];
  const first = serializeVersionProbe(async () => { order.push('first'); throw new Error('inert failure'); });
  const second = serializeVersionProbe(async () => { order.push('second'); return 2; });
  await expect(first).rejects.toThrow('inert failure');
  await expect(second).resolves.toBe(2);
  expect(order).toEqual(['first','second']);
});

it('retains both failures and bounds a hanging command', async () => {
  try {
    await runVersionCommand(process.execPath, ['-e', 'setTimeout(()=>{},10000)'], 150);
    throw new Error('Expected probe failure');
  } catch (error) {
    const attempts = (error as {probeAttempts?:Array<{failure:string}>}).probeAttempts;
    expect(attempts).toHaveLength(2);
    expect(attempts?.every(attempt => attempt.failure?.includes('execution window'))).toBe(true);
  }
}, 10000);

it('does not retry a missing executable', async () => {
  await expect(runVersionCommand('klyro-inert-missing-version-command', [], 100)).rejects.toMatchObject({probeAttempts:[{attempt:1,failure:'ENOENT'}]});
});

it('retains the first failed attempt when the actual subprocess recovers once', async () => {
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'klyro-version-retry-'));
  try {
    const marker=path.join(directory,'attempt');
    const result=await runVersionCommand(process.execPath,['-e',"const fs=require('node:fs');const file=process.argv[1];if(!fs.existsSync(file)){fs.writeFileSync(file,'first');process.exit(7)}console.log('inert-tool 1.2.3')",marker],5000);
    expect(result.attempts).toEqual([{attempt:1,exit_code:7,failure:null},{attempt:2,exit_code:0,failure:null}]);
    expect(result.stdout.trim()).toBe('inert-tool 1.2.3');
  } finally { fs.rmSync(directory,{recursive:true,force:true}); }
});

it('rejects invalid timeouts before launching a process',()=>{
  for(const timeout of [0,-1,Infinity,NaN,30001])expect(()=>runVersionCommand(process.execPath,[],timeout)).toThrow('timeout');
});

it('coalesces simultaneous identical probes without caching later results',async()=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'klyro-probe-coalesce-'));
 try {
  const marker=path.join(directory,'calls');
  const args=['-e',"const fs=require('node:fs'),p=process.argv[1];fs.appendFileSync(p,'x');setTimeout(()=>console.log('inert-tool 1.2.3'),40)",marker];
  const first=runVersionCommand(process.execPath,args,5000),second=runVersionCommand(process.execPath,args,5000);
  expect(first).toBe(second);await Promise.all([first,second]);expect(fs.readFileSync(marker,'utf8')).toBe('x');
  await runVersionCommand(process.execPath,args,5000);expect(fs.readFileSync(marker,'utf8')).toBe('xx');
 }finally{fs.rmSync(directory,{recursive:true,force:true});}
});

it('does not forward provider credentials or custom Python import paths to version commands',async()=>{
 const names=['KLYRO_INERT_PROBE_SECRET','PYTHONPATH'];
 const previous=names.map(name=>process.env[name]);
 try {
  for(const name of names)process.env[name]='inert-probe-value';
  const result=await runVersionCommand(process.execPath,['-e',"console.log(JSON.stringify({secret:process.env.KLYRO_INERT_PROBE_SECRET??null,pythonpath:process.env.PYTHONPATH??null}))"],5000);
  expect(JSON.parse(result.stdout)).toEqual({secret:null,pythonpath:null});
 }finally{names.forEach((name,index)=>{if(previous[index]===undefined)delete process.env[name];else process.env[name]=previous[index];});}
});

it("does not start a second cold CLI when one attempt consumes the full probe budget",async()=>{
  await expect(runVersionCommand(process.execPath,['-e','process.exit(9)'],30000))
    .rejects.toMatchObject({probeAttempts:[{attempt:1,exit_code:9}]});
});
