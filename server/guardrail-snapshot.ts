import {guardrailHash,type GuardrailVersion} from './guardrail-policy.ts';
import {canonicalJson} from './storage/evidence-store.ts';

export function guardrailSnapshot(tenant:string,target:string,model:string,versions:readonly GuardrailVersion[]){
  const config={contract:'klyro.guardrails.snapshot.v1',tenant,target,model,versions};
  return {config,hash:guardrailHash(canonicalJson(config))};
}
