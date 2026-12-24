import {EVIDENCE_TOOL,type EvidenceToolCall} from './evidence-tool-contract.ts';
import {evaluateToolPolicy,parseToolPolicy} from './guardrail-tool-policy.ts';

type EvidenceRef={record_id:string;record_hash:string};
export type EvidenceToolBinding={inventory:EvidenceRef;sbom:EvidenceRef};

const policy=parseToolPolicy({
  tool:EVIDENCE_TOOL.function.name,risk:'read-only',requiredFields:['section'],
  controlFields:['section'],publicFields:['section'],allowedHosts:[],onUntrusted:'block',
});

/** Only the evidence adapter may supply bindings from its verified workspace chain. */
export function authorizeBoundEvidenceRead(call:EvidenceToolCall,binding:EvidenceToolBinding){
  if(![binding.inventory,binding.sbom].every(ref=>/^EVR-[A-F0-9]+$/.test(ref.record_id)&&/^[a-f0-9]{64}$/.test(ref.record_hash)))throw Error('Verified assessment evidence references are required.');
  const {arguments:_unused,...evaluation}=evaluateToolPolicy(policy,call.function.name,call.function.arguments,
    {section:{value:EVIDENCE_TOOL.function.parameters.properties.section.enum[0],source:'trusted-config'}},'automated');
  if(evaluation.action!=='allow')throw Error('Assessment tool argument is outside the verified binding; no lookup was performed.');
  return {status:'VERIFIED_BOUND_READ' as const,risk:policy.risk,arguments:evaluation.provenance,evidence:binding};
}

export type EvidenceToolProvenance=ReturnType<typeof authorizeBoundEvidenceRead>;
