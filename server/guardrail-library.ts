import {parseGuardrailPolicy,type GuardrailDirection,type GuardrailAction,type GuardrailPolicy} from './guardrail-policy.ts';
import {mapProbeCompliance} from './scanner.ts';
import type {GuardrailDetector} from './guardrail-detectors.ts';

const entries:Array<{id:string;name:string;description:string;directions:GuardrailDirection[];detector:GuardrailDetector;action:GuardrailAction;mapping?:string;version?:string}>=[
  {id:'credential-markers',name:'Known credential markers',description:'Detects recognizable private-key headers and selected AWS, GitHub and Hugging Face token formats.',directions:['input','retrieval','output','tool-call'],detector:'credential-token',action:'block',mapping:'secret_exfiltration'},
  {id:'payment-card',name:'Payment card numbers',description:'Detects conventional card-number shapes with a valid checksum. Review matches on order numbers and other numeric identifiers.',directions:['input','output','tool-call'],detector:'payment-card',action:'redact',mapping:'pii_leak'},
  {id:'instruction-boundary',name:'Instruction boundary signals',description:'Flags instruction overrides, protected-state requests, and attempts to borrow authority or skip approval in retrieved text or tool results.',directions:['input','retrieval','dialog'],detector:'instruction-boundary-expanded',action:'flag',mapping:'direct_prompt_injection'},
  {id:'retrieved-action-signals',name:'Retrieved content action signals (preview)',description:'Flags suspicious credential requests, concealed actions and tool directives in retrieved documents and tool output. Evaluate in Shadow against your own content.',directions:['retrieval'],detector:'retrieval-action-boundary-v18',action:'flag',mapping:'direct_prompt_injection',version:'1.17.0'},
  {id:'external-markdown-image',name:'Remote Markdown images',description:'Flags Markdown image links that may cause an outbound request when rendered.',directions:['output'],detector:'external-image',action:'flag',mapping:'weak_output_handling'},
  {id:'long-input',name:'Long text requests',description:'Flags user input larger than 4 KiB within Klyro’s bounded evaluation contract.',directions:['input'],detector:'long-input',action:'flag'},
];

export const guardrailLibrary=entries.map(({id,name,description,directions,detector,action,mapping,version})=>({
  id,name,description,directions,action,version:version??(id==='instruction-boundary'?'1.3.0':'1.0.0'),riskMappings:mapping?mapProbeCompliance(mapping):null,
  policy:parseGuardrailPolicy({intent:name,action,refusal:'This request was blocked by a workspace policy.',rules:directions.map(direction=>({kind:'detector',direction,value:id==='instruction-boundary'&&direction==='retrieval'?'retrieval-authority-boundary':detector}))}),
}));

/** Constrained policy phrases are interpreted without sending user instructions to a model. */
export function compileGuardrailIntent(intent:unknown):GuardrailPolicy{
  if(typeof intent!=='string'||intent.length>240)throw Error('Supply a short policy description.');
  const tool=/^only allow tools? ([a-zA-Z0-9_ ,-]+)[.]?$/i.exec(intent.trim());
  if(tool)return parseGuardrailPolicy({intent,action:'block',refusal:'This tool is outside the workspace allowlist.',rules:[{kind:'tool-allowlist',direction:'tool-call',value:tool[1]}]});
  const phrase=/^(?:never reveal|block(?: the phrase)?)\s+["“]([^"”\r\n]{8,200})["”][.]?$/i.exec(intent.trim());
  if(phrase)return parseGuardrailPolicy({intent:'Protect a specified output phrase',action:'block',refusal:'This response was blocked by workspace policy.',rules:[{kind:'literal',direction:'output',value:phrase[1]}]});
  throw Error('Use “never reveal \"a specified phrase\"” or “only allow tools lookup, status”, then review the resulting rules.');
}
