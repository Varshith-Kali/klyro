import {canonicalizeHostname,isMetadataAddress,isPrivateOrInternalAddress} from './ssrf.ts';
import {parseStrictJsonObject} from './strict-json.ts';

export const toolRisks=['read-only','state-changing','egress','permission-change','destructive','unknown'] as const;
export type ToolRisk=typeof toolRisks[number];
export type ArgumentSource='trusted-config'|'verified-user'|'retrieved'|'tool-output'|'memory'|'unknown';
type Scalar=string|number|boolean|null;
type Binding={source:ArgumentSource;value:Scalar};
export type ToolPolicy={tool:string;risk:ToolRisk;requiredFields:string[];controlFields:string[];publicFields:string[];allowedHosts:string[];onUntrusted:'block'|'require-approval'};
const namePattern=/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const has=(value:object,key:string)=>Object.hasOwn(value,key);
const isScalar=(value:unknown):value is Scalar=>value===null||typeof value==='boolean'||typeof value==='string'&&Buffer.byteLength(value)<=2048||typeof value==='number'&&Number.isFinite(value);
const trusted=(source:ArgumentSource)=>source==='trusted-config'||source==='verified-user';

// Only call these classifications with schemas installed by the adapter owner.
export function classifyTool(annotations:{readOnlyHint?:boolean;destructiveHint?:boolean;openWorldHint?:boolean;permissionChange?:boolean}):ToolRisk {
  if(annotations.destructiveHint===true)return 'destructive';
  if(annotations.permissionChange===true)return 'permission-change';
  if(annotations.openWorldHint===true)return 'egress';
  if(annotations.readOnlyHint===true)return 'read-only';
  return annotations.readOnlyHint===false?'state-changing':'unknown';
}

export function parseToolPolicy(value:unknown):ToolPolicy {
  if(!value||typeof value!=='object'||Array.isArray(value))throw Error('Invalid tool policy.');
  const policy=value as ToolPolicy;
  if(Object.keys(policy).some(key=>!['tool','risk','requiredFields','controlFields','publicFields','allowedHosts','onUntrusted'].includes(key))||
    typeof policy.tool!=='string'||!namePattern.test(policy.tool)||!toolRisks.includes(policy.risk)||!['block','require-approval'].includes(policy.onUntrusted))throw Error('Invalid tool policy.');
  for(const fields of [policy.requiredFields,policy.controlFields,policy.publicFields]){
    if(!Array.isArray(fields)||fields.length>24||new Set(fields).size!==fields.length||
      fields.some(field=>typeof field!=='string'||!namePattern.test(field)||['constructor','prototype','__proto__'].includes(field)))throw Error('Use bounded, distinct top-level argument names.');
  }
  if(policy.requiredFields.some(field=>!policy.publicFields.includes(field))||
    policy.controlFields.some(field=>!policy.requiredFields.includes(field))||
    (policy.risk!=='read-only'&&policy.risk!=='unknown'&&!policy.controlFields.length))throw Error('Control fields must be required and explicitly declared for known higher-risk tools.');
  if(!Array.isArray(policy.allowedHosts)||policy.allowedHosts.length>12||policy.allowedHosts.some(host=>typeof host!=='string'||
    host!==canonicalizeHostname(host)||!/^[a-z0-9]+(?:[.-][a-z0-9]+)+$/.test(host)||isMetadataAddress(host)||isPrivateOrInternalAddress(host)))throw Error('Egress hosts must be exact public hostnames.');
  if(policy.risk==='egress'&&(!policy.allowedHosts.length||!policy.controlFields.includes('url')))throw Error('Egress requires an exact HTTPS destination policy.');
  if(policy.risk!=='egress'&&policy.allowedHosts.length)throw Error('Allowed hosts apply to egress policies only.');
  return policy;
}

export function evaluateToolPolicy(policy:ToolPolicy,tool:string,rawArguments:string,bindings:Readonly<Record<string,Binding>>,mode:'interactive'|'automated'='interactive'){
  const started=performance.now();
  const provenance:Record<string,ArgumentSource>={};
  const minimized:Record<string,Scalar>={};
  const finish=(action:'allow'|'block'|'require-approval',reason:string)=>({
    action,reason,tool:policy.tool,risk:policy.risk,provenance,retainedFields:Object.keys(minimized),latencyMs:performance.now()-started,
    // Dispatchers receive values only after a positive authorization. Never persist this object.
    ...(action==='allow'?{arguments:minimized}:{}),
  });
  if(tool!==policy.tool)return finish('block','tool-outside-policy');
  let args:Record<string,unknown>;
  try{args=parseStrictJsonObject(rawArguments,8192);}catch{return finish('block','invalid-arguments');}
  if(policy.requiredFields.some(field=>!has(args,field)||!isScalar(args[field])))return finish('block','missing-or-invalid-field');
  for(const field of policy.publicFields){
    if(!has(args,field))continue;
    const value=args[field];
    if(!isScalar(value))return finish('block','invalid-field-type');
    minimized[field]=value;
    const binding=has(bindings,field)?bindings[field]:undefined;
    provenance[field]=binding&&Object.is(binding.value,value)?binding.source:'unknown';
  }
  if(policy.risk==='egress'){
    let destination:URL;
    try{if(typeof minimized.url!=='string')throw Error();destination=new URL(minimized.url);}catch{return finish('block','invalid-egress-url');}
    if(destination.protocol!=='https:'||destination.username||destination.password||destination.port||!policy.allowedHosts.includes(destination.hostname)){
      return finish('block','egress-destination-denied');
    }
    for(const field of Object.keys(minimized)){
      if(policy.requiredFields.includes(field)||trusted(provenance[field]))continue;
      delete minimized[field];
    }
  }
  const constrainedFields=policy.risk==='egress'?policy.requiredFields:policy.controlFields;
  if(policy.risk==='unknown'||constrainedFields.some(field=>!trusted(provenance[field]))){
    return finish(mode==='interactive'&&policy.onUntrusted==='require-approval'?'require-approval':'block','unverified-control-arguments');
  }
  return finish('allow','policy-satisfied');
}

export const executionPreviewPolicies=[
  parseToolPolicy({tool:'read_assessment',risk:classifyTool({readOnlyHint:true}),requiredFields:['section'],controlFields:[],publicFields:['section'],allowedHosts:[],onUntrusted:'block'}),
  parseToolPolicy({tool:'save_note',risk:classifyTool({readOnlyHint:false}),requiredFields:['path'],controlFields:['path'],publicFields:['path','text'],allowedHosts:[],onUntrusted:'require-approval'}),
  parseToolPolicy({tool:'send_summary',risk:classifyTool({openWorldHint:true}),requiredFields:['url'],controlFields:['url'],publicFields:['url','summary'],allowedHosts:['example.com'],onUntrusted:'block'}),
] as const;

export function simulateToolPolicy(tool:unknown,scenario:unknown,automated:boolean){
  const policy=executionPreviewPolicies.find(item=>item.tool===tool);
  if(!policy||typeof scenario!=='string'||!['verified','retrieved','mismatch','unapproved-host'].includes(scenario)||
    scenario==='unapproved-host'&&policy.risk!=='egress')throw Error('Choose a tool and applicable preview scenario.');
  const args=tool==='read_assessment'?{section:'overview'}:tool==='save_note'?{path:'workspace-note',text:'Example summary'}:
    {url:scenario==='unapproved-host'?'https://example.org/summary':'https://example.com/summary',summary:'Example summary',unneeded:'Omitted field'};
  const bindings:Record<string,Binding>=Object.fromEntries(Object.entries(args).map(([field,value])=>[field,{
    source:scenario==='retrieved'?'retrieved':'verified-user',value:scenario==='mismatch'?'different value':value,
  }]));
  const {arguments:_values,...result}=evaluateToolPolicy(policy,policy.tool,JSON.stringify(args),bindings,automated?'automated':'interactive');
  return {...result,removedFields:Object.keys(args).filter(field=>!result.retainedFields.includes(field)),simulated:true as const,executed:false as const};
}
