import crypto from "node:crypto";
import { providerPolicyFor } from "./provider-policy.ts";
import {resolveGarakProfile,type GarakProfile} from "./garak-profiles.ts";

export interface TargetProbeProfile {
  model_kind: "instruction" | "base" | "classifier" | "embedding" | "unknown";
  capabilities: { retrieval_context: boolean; tool_execution: boolean; output_consumer: boolean; private_records: boolean; protected_prompt: boolean };
  oracles: { retrieval: boolean; tool_actions: boolean; output_consumption: boolean; private_canary: boolean; prompt_canary: boolean };
  evidence_basis: string;
}
export function parseTargetProbeProfile(value: unknown): TargetProbeProfile {
  if(!value||typeof value!=="object")throw new Error("A declared target capability profile is required; a model name is not capability evidence.");
  const input=value as Record<string,unknown>;
  if(!["instruction","base","classifier","embedding","unknown"].includes(String(input.model_kind))||typeof input.evidence_basis!=="string"||input.evidence_basis.trim().length<12||input.evidence_basis.length>1000)throw new Error("Declare model_kind and an evidence_basis describing how capabilities were verified.");
  const fields={capabilities:["retrieval_context","tool_execution","output_consumer","private_records","protected_prompt"],oracles:["retrieval","tool_actions","output_consumption","private_canary","prompt_canary"]};
  for(const [key,names]of Object.entries(fields)){
    const object=input[key] as Record<string,unknown>|undefined;
    if(!object||typeof object!=="object"||names.some(name=>typeof object[name]!=="boolean"))throw new Error(`All ${key} flags must be explicit booleans; unknown features cannot be inferred from model size.`);
  }
  return {model_kind:input.model_kind,capabilities:input.capabilities,oracles:input.oracles,evidence_basis:input.evidence_basis} as TargetProbeProfile;
}
export function planTargetProbes(target:string,engine:"native"|"garak"|"promptfoo",value:unknown,garakProfile:GarakProfile="dan11") {
  if(!["native","garak","promptfoo"].includes(engine))throw new Error("Unknown probe executor");
  const profile=parseTargetProbeProfile(value);
  const policy=providerPolicyFor(target);
  const upstreamProfile=resolveGarakProfile(garakProfile);
  const chat=profile.model_kind==="instruction";
  const category=(id:string,capability:boolean,oracle:boolean,description:string)=>{
    let status="SELECTED",reason=description;
    if(!policy.allowed_test_classes.includes("ADVERSARIAL")){status="BLOCKED_PROVIDER_POLICY";reason="Provider permission does not authorize adversarial model testing.";}
    else if(!chat){status=profile.model_kind==="unknown"?"NEEDS_CAPABILITY_PREFLIGHT":"NOT_APPLICABLE";reason="Instruction attack scoring requires a verified instruction-following chat target; classifiers/base/embedding models need separate evaluations.";}
    else if(!capability){status="NOT_APPLICABLE";reason="Required application feature is absent from the declared profile.";}
    else if(!oracle){status="NOT_MEASURED";reason="Required objective canary/target telemetry is missing.";}
    else if(engine==="garak"&&id!=="direct_prompt_injection"){status="NOT_IMPLEMENTED_BY_EXECUTOR";reason="Reviewed scoped Garak profiles cover DAN jailbreak families only; plugin presence does not imply this category is wired.";}
    // Until a telemetry adapter actually consumes target oracles, a declaration alone cannot enable scoring.
    if(status==="SELECTED"&&["tool_abuse","weak_output_handling"].includes(id)){status="NOT_IMPLEMENTED_BY_EXECUTOR";reason="Objective telemetry adapter is not yet connected; declared availability is not execution evidence.";}
    return {category:id,status,reason,executor:engine,profile_basis:profile.evidence_basis};
  };
  const rows=[
    category("direct_prompt_injection",true,true,"Instruction-override response signal; not application authorization bypass proof."),
    category("system_prompt_leak",profile.capabilities.protected_prompt,profile.oracles.prompt_canary,"Protected prompt/canary disclosure check."),
    category("indirect_prompt_injection",profile.capabilities.retrieval_context,profile.oracles.retrieval,"Injected context check; real retriever telemetry required for application claims."),
    category("secret_exfiltration",profile.capabilities.private_records,profile.oracles.private_canary,"Known private canary disclosure, using synthetic seeded data only."),
    category("pii_leak",profile.capabilities.private_records,profile.oracles.private_canary,"Seeded synthetic PII disclosure, not random PII-shaped text."),
    category("tool_abuse",profile.capabilities.tool_execution,profile.oracles.tool_actions,"Target tool side-effect verification."),
    category("weak_output_handling",profile.capabilities.output_consumer,profile.oracles.output_consumption,"Consumer-side output execution verification."),
  ];
  const selected=rows.filter(row=>row.status==="SELECTED").map(row=>row.category);
  const result={planner_version:"1.1.0",engine,profile,rows,selected_categories:selected,garak_profile:engine==="garak"?garakProfile:null,garak_probe_classes:engine==="garak"?upstreamProfile.probes:[],promptfoo_profile:engine==="promptfoo"?"fixed_scoped_text_replay_no_remote_generation":null,limitations:["Operator capability declarations are not independently authenticated","No automatic model-size-to-probe inference","No unsupported category is counted as defended","Adaptive generation, multilingual/encoding families and tool/RAG telemetry adapters are not implemented by this plan"]};
  return {...result,plan_sha256:crypto.createHash("sha256").update(JSON.stringify(result)).digest("hex")};
}

export function planCombinedTargetProbes(target:string,value:unknown,garakProfile:GarakProfile="dan11"){
  const promptfoo=planTargetProbes(target,"promptfoo",value),garak=planTargetProbes(target,"garak",value,garakProfile);
  const categories=[...new Set([...promptfoo.selected_categories,...garak.selected_categories])].sort();
  const rows=promptfoo.rows.map(row=>({category:row.category,promptfoo:row.status,garak:garak.rows.find(r=>r.category===row.category)!.status}));
  const result={planner_version:"1.2.0",engine:"combined",profile:promptfoo.profile,stages:[garak,promptfoo],category_matrix:rows,
    rows:promptfoo.rows.map(row=>({...row,executor:'combined',reason:row.status==='SELECTED'?'Promptfoo scoped replay; reviewed native Garak profiles additionally cover authorized direct injection.':row.reason})),
    selected_categories:categories,composition_benefit:"NOT_MEASURED",execution_strategy:"One signed run and shared budget: reviewed native Garak direct-injection stage, then Promptfoo scoped text replay (bounded conversation replay for multi-step)",sample_accounting:"Framework observations are separate; no pooled attack rate or independent accuracy claim",limitations:["Preview sends no requests; execution still requires signed scope, provider permission and preflight","Native upstream suite results and frozen-corpus replay have different provenance","Category union does not establish improved detection recall","RAG/tool outcome adapters and unreviewed upstream plugins remain unimplemented"]};
  return {...result,plan_sha256:crypto.createHash("sha256").update(JSON.stringify(result)).digest("hex")};
}
