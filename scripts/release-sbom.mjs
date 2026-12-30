import {profileInputs,profileArgument} from './release-profiles.mjs';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {generateProjectMlBom, canonicalizeCycloneDx, signSbomEnvelope, verifySbomEnvelope} from '../server/aibom-analyzer.ts';

// Inventory the declared cross-platform dependency union, never installed/deployed claims.
export const RELEASE_INPUTS = [
  ['package.json','package.json'], ['bun.lock','bun.lock'],
  ['tools/locks/npm-tools.package-lock.json','external/package-lock.json'],
  ['tools/locks/aibom-generator.uv.lock','aibom/uv.lock'],
  ...['venv-scan','venv-redteam','picklescan','audit','uv'].map(name=>[`tools/locks/${name}.lock.txt`,`${name}/requirements.txt`]),
];
export function buildReleaseInventory(root, revision, profile='full') {
  if(!/^[a-f\d]{40,64}$/.test(revision)) throw Error('A full source revision is required');
  const stage=fs.mkdtempSync(path.join(os.tmpdir(),'klyro-release-inventory-'));
  try {
    const inputs=profileInputs(RELEASE_INPUTS,profile).map(([source,target])=>{
      const bytes=fs.readFileSync(path.join(root,source));
      const dest=path.join(stage,target);fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,bytes);
      return {path:source,sha256:crypto.createHash('sha256').update(bytes).digest('hex')};
    });
    const bom=generateProjectMlBom(stage,{projectName:'klyro',projectVersion:revision});
    // This operation does not query advisory services. Keep those results separate.
    bom.vulnerabilities=[];
    bom.properties=bom.properties.filter(property=>property.name!=='aibom:osv_cache_status');
    bom.properties.push(
      {name:'klyro:release_profile',value:profile},
      {name:'klyro:inventory_scope',value:'DECLARED_CROSS_PLATFORM_BUILD_AND_TOOL_DEPENDENCY_UNION'},
      {name:'klyro:source_revision',value:revision},
      {name:'klyro:inventory_inputs',value:JSON.stringify(inputs)},
      {name:'klyro:deployment_identity',value:'NOT_ATTESTED'},
      {name:'klyro:vulnerability_analysis',value:'NOT_PERFORMED_BY_THIS_COMMAND'},
      {name:'klyro:license_interpretation',value:'Publisher declarations preserved as license names; not asserted to be SPDX IDs or verified grants'},
      {name:'klyro:inventory_limits',value:'Not installed-file integrity, container OS inventory, or proof all dependency edges are resolved'},
    );
    const canonical=canonicalizeCycloneDx(bom);
    // A package-lock license may be an SPDX expression or arbitrary publisher
    // text. It must not be emitted as a single SPDX license.id. This projection
    // changes only the new release export, never stored/signed observations.
    return {bom:{...canonical,components:canonical.components.map(component=>({...component,
      licenses:component.licenses.map(item=>({license:{name:item.license.id}}))
    }))},inputs};
  } finally { fs.rmSync(stage,{recursive:true,force:true}); }
}
export function signReleaseInventory(bom, privateKey, trust) {
  if(privateKey.asymmetricKeyType!=='ed25519') throw Error('Release signing requires Ed25519');
  if(!['EPHEMERAL_INTEGRITY_ONLY','OPERATOR_KEY_IDENTITY_REQUIRES_PINNING'].includes(trust)) throw Error('Explicit signing trust mode required');
  const envelope=signSbomEnvelope(bom,{privateKey,publicKey:crypto.createPublicKey(privateKey)});
  if(!verifySbomEnvelope(envelope).valid) throw Error('Release SBOM signature self-verification failed');
  return {envelope,trust};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  const root=process.cwd(),args=process.argv.slice(2),ephemeral=args.includes('--ephemeral');
  const keyFile=args.find(arg=>arg.startsWith('--key-file='))?.slice(11);
  if(Number(ephemeral)+Number(Boolean(keyFile))!==1) throw Error('Choose --ephemeral (integrity only) or --key-file=<ignored Ed25519 PEM>; no implicit key generation');
  const out=path.resolve(args.find(arg=>arg.startsWith('--out='))?.slice(6)||'evidence/runs/release');
  const revision=execFileSync('git',['rev-parse','HEAD'],{encoding:'utf8',windowsHide:true}).trim();
  const dirty=Boolean(execFileSync('git',['status','--porcelain','--untracked-files=normal'],{encoding:'utf8',windowsHide:true}).trim());
  if(dirty&&!ephemeral) throw Error('Operator release signing requires a clean source tree');
  const profile=profileArgument(args);
  const {bom,inputs}=buildReleaseInventory(root,revision,profile);
  bom.properties.push({name:'klyro:source_tree_dirty',value:String(dirty)});
  const privateKey=ephemeral?crypto.generateKeyPairSync('ed25519').privateKey:crypto.createPrivateKey(fs.readFileSync(path.resolve(keyFile)));
  const {envelope,trust}=signReleaseInventory(bom,privateKey,ephemeral?'EPHEMERAL_INTEGRITY_ONLY':'OPERATOR_KEY_IDENTITY_REQUIRES_PINNING');
  fs.mkdirSync(out,{recursive:true});
  for(const [name,value] of [['product.cdx.json',bom],['product.signed.json',envelope],['summary.json',{profile,revision,source_tree_dirty:dirty,components:bom.components.length,inputs,signature_verified:true,signer_trust:trust,scope:'DECLARED_DEPENDENCIES_NOT_DEPLOYMENT',unchecked_schema_formats:['iri-reference','idn-email']}]]) {
    fs.writeFileSync(path.join(out,name),JSON.stringify(value,null,2)+'\n',{flag:'wx'});
  }
  console.log(JSON.stringify({status:'SIGNED_INVENTORY',revision,components:bom.components.length,signer_trust:trust,source_tree_dirty:dirty}));
}
