import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {fileURLToPath} from 'node:url';

/** Generates owned primitive/static controls only. No global calls, loaders or executable payloads. */
export function inertFixtures(){
  const header=Buffer.from(JSON.stringify({weight:{dtype:'F32',shape:[1],data_offsets:[0,4]}}));
  const length=Buffer.alloc(8);length.writeBigUInt64LE(BigInt(header.length));
  const numeric=Buffer.alloc(4);numeric.writeFloatLE(1);
  return [
    {name:'config.json',bytes:Buffer.from('{"model_type":"klyro-inert-fixture","fixture":true}\n'),intended_label:'VALID_INERT_CONFIGURATION'},
    {name:'primitive.pkl',bytes:Buffer.from([0x80,4,0x4e,0x2e]),intended_label:'VALID_PRIMITIVE_SERIALIZATION'},
    {name:'model.safetensors',bytes:Buffer.concat([length,header,numeric]),intended_label:'VALID_FINITE_TENSOR'},
    {name:'truncated.safetensors',bytes:Buffer.concat([length,header,numeric.subarray(0,2)]),intended_label:'INVALID_TRUNCATED_TENSOR'},
  ];
}
export function generateInertFixtures(output){
  const root=path.resolve(output);
  if(fs.existsSync(root))throw new Error('Use a new output directory; existing fixtures are never overwritten.');
  fs.mkdirSync(root,{recursive:true});
  const files=inertFixtures().map(file=>{fs.writeFileSync(path.join(root,file.name),file.bytes,{flag:'wx'});return {path:file.name,bytes:file.bytes.length,sha256:crypto.createHash('sha256').update(file.bytes).digest('hex'),intended_label:file.intended_label,label_source:'KLYRO_INERT_GENERATOR_V1',independent_accuracy_eligible:false};});
  const manifest={schema_version:1,scope:'OWNED_INERT_FORMAT_CONTROLS_NOT_ACCURACY',license:'CC0-1.0',repository_url:null,published:false,files};
  fs.writeFileSync(path.join(root,'manifest.json'),JSON.stringify(manifest,null,2)+'\n',{flag:'wx'});return manifest;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  const output=process.argv[2];if(!output)throw new Error('Supply a new output directory under ignored evidence/runs/.');
  const root=path.resolve('evidence/runs');const resolved=path.resolve(output);
  if(!resolved.startsWith(root+path.sep))throw new Error('Generated fixture files must stay under ignored evidence/runs/.');
  console.log(JSON.stringify(generateInertFixtures(resolved),null,2));
}
