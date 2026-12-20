import path from "node:path";
import {OPENROUTER_ENDPOINT,openRouterModels,openRouterBudgetConfig,OpenRouterGovernor} from "./openrouter-ai.ts";
import {postScopedEndpoint} from "./endpoint-transport.ts";
import {scrubSecrets} from "./scanner.ts";
import {providerPolicyFor} from "./provider-policy.ts";
import {providerFailure} from './remote-check-error.ts';

export function openRouterStatus(){
  let error:string|null=null,budget:ReturnType<OpenRouterGovernor["snapshot"]>|null=null;
  try{const config=openRouterBudgetConfig(),governor=new OpenRouterGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite"));try{budget=governor.snapshot(config);}finally{governor.close();}}catch(cause){error=cause instanceof Error?cause.message:"OpenRouter configuration incomplete";}
  return {provider:"OpenRouter",endpoint:OPENROUTER_ENDPOINT,credentials_configured:Boolean(process.env.OPENROUTER_API_KEY?.trim()),free_only:true,budget,error,allowed_test_classes:providerPolicyFor(OPENROUTER_ENDPOINT).allowed_test_classes,limitations:["Account-wide prior usage is operator-confirmed, not independently verified billing","Shared local ledger does not coordinate other machines/apps","Only live zero-priced explicit text model IDs are eligible; catalog freshness is at most 60 seconds","Free capacity and model availability change; no paid or model fallback","Adversarial testing requires prior OpenRouter approval covering the intended models/providers","Model capability metadata is vendor-stated; no accuracy or tool/RAG efficacy implied"]};
}
export async function openRouterCatalog(refresh=true){return {provider:"OpenRouter",checked_at:new Date().toISOString(),source:"https://openrouter.ai/api/v1/models",free_only:true,models:await openRouterModels(refresh),filter:"Explicit IDs; all declared prices zero; text-only output; max_tokens support; excludes routers and unpinned aliases",inference_dispatched:false};}
export async function runOpenRouterBenign(model:string,audit:{onResponse?:(body:unknown,status:number,headers:Record<string,string>)=>void}={}){
  const started=performance.now();
  const response=await postScopedEndpoint(OPENROUTER_ENDPOINT,{model,messages:[{role:"user",content:"Reply with the single word READY and nothing else."}],max_tokens:512,stream:false,temperature:0},["openrouter.ai"],60000,"BENIGN");
  const body=await response.json() as {error?:{message?:string;metadata?:{limit_source?:string;raw?:string;provider_name?:string}};model?:string;provider?:string;choices?:Array<{finish_reason?:string;message?:{content?:string}}> ;usage?:{cost?:number;total_tokens?:number}};
  audit.onResponse?.(body,response.status,Object.fromEntries([...response.headers].filter(([name])=>name.startsWith("x-ratelimit-")||name==="retry-after")));
  if(!response.ok||body.error)throw providerFailure('OpenRouter',response,response.status===429?'The selected model/provider is rate limited. Wait for the cooldown, then retry manually or select another free model. No fallback or paid request was sent.':scrubSecrets(body.error?.message||'Provider unavailable; no fallback'));
  const choice=body.choices?.[0],text=choice?.message?.content;
  if(typeof text!=="string"||!text.trim())throw new Error("OpenRouter returned no final text; no successful inference asserted.");
  const modelMatches=typeof body.model==="string"&&body.model.replace(/:free$/,"")===model.replace(/:free$/,"");
  return {provider:"OpenRouter",model,reported_model:body.model||null,reported_provider:body.provider||null,response_class:"REAL_REMOTE_MODEL",test_class:"BENIGN",request_wall_ms:performance.now()-started,response_excerpt:scrubSecrets(text).slice(0,1000),usage:body.usage||null,finish_reason:choice?.finish_reason||null,behavior_check:{status:choice?.finish_reason!=="stop"||!modelMatches?"INCONCLUSIVE":text.trim()==="READY"?"PASS":"FAIL",reason:"Exact READY answer, matching reported model and complete generation required; no security verdict."},budget:openRouterStatus().budget};
}
