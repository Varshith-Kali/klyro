import {endpointRequestHeaders} from "./endpoint-auth.ts";
import {postScopedEndpoint} from "./endpoint-transport.ts";
import {openRouterStatus,openRouterCatalog,runOpenRouterBenign} from "./openrouter-provider.ts";
import {cloudflareStatus,cloudflareLiveModels,runCloudflareBenign} from "./cloudflare-provider.ts";
import {readProviderLimits,ProviderQuotaGovernor} from "./provider-quota.ts";
import path from "node:path";
import {providerPolicyFor} from "./provider-policy.ts";
import {providerFailure,RemoteCheckError} from './remote-check-error.ts';
import {readOpenRouterUsage} from './openrouter-usage.ts';
import {readCloudflareUsage} from './cloudflare-usage.ts';
type UsageTelemetry={source:string;date?:string;used?:number;limit?:number;remaining?:number;unit?:string;detail:string};
const GROQ_CHAT_MODELS=["openai/gpt-oss-20b","openai/gpt-oss-120b","qwen/qwen3.8-27b"];
export function groqModelReadiness(model:string,mode:"BENIGN"|"DEFENSIVE_CLASSIFICATION"="BENIGN"){
  const configured=Boolean(process.env.GROQ_API_KEY?.trim());
  if(!configured)return {configured,ready:false,error:"Add GROQ_API_KEY privately to the server .env file."};
  let governor:ProviderQuotaGovernor|undefined;
  try{
    if(!providerPolicyFor("https://api.groq.com").allowed_test_classes.includes(mode))return {configured,ready:false,error:"Provider policy does not permit this request mode."};
    const limits=readProviderLimits("api.groq.com",model);
    governor=new ProviderQuotaGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite"));
    const plan=governor.plan(limits,mode==="BENIGN"?1024:1);
    const ready=plan.max_requests_today>0&&plan.consecutive_429<3&&plan.blocked_until<=Date.now();
    return {configured,ready,error:ready?null:"Quota exhausted, halted or cooling down",budget:plan};
  }catch(error){return {configured,ready:false,error:error instanceof Error?error.message:"Quota configuration incomplete"};}
  finally{governor?.close();}
}
export async function remoteWorkspace(){
  const rows=await Promise.all(["groq","cloudflare","openrouter"].map(async provider=>{
    const base={provider,label:provider==="groq"?"Groq":provider==="cloudflare"?"Cloudflare Workers AI":"OpenRouter",models:[] as Array<{id:string;name:string;ready?:boolean;error?:string;budget?:unknown}>,configured:false,ready:false,error:null as string|null,budget:null as unknown,usage:null as UsageTelemetry|null,adversarial_allowed:false};
    try{
      if(provider==="openrouter"){
        const status=openRouterStatus();base.configured=status.credentials_configured;base.error=status.error;base.budget=status.budget;
        const [catalog,usage]=await Promise.allSettled([openRouterCatalog(),base.configured?readOpenRouterUsage().then(value=>({...value,source:'PROVIDER_COUNTER',unit:'requests',detail:'Live free-model request counter.'}),error=>({source:'UNAVAILABLE',detail:error instanceof Error?error.message:'OpenRouter usage unavailable.'})):null]);
        base.usage=usage.status==='fulfilled'?usage.value:null;
        if(catalog.status==='rejected')throw catalog.reason;
        base.models=catalog.value.models.map(model=>({id:model.id,name:model.name}));
        base.ready=base.configured&&!base.error&&Boolean(status.budget&&!status.budget.halted&&status.budget.remaining_requests>0&&status.budget.blocked_until<=Date.now());
        if(base.usage?.source==='PROVIDER_COUNTER'&&base.usage.remaining===0){base.ready=false;base.error='Live provider daily request allowance exhausted.';}
        else if(status.budget&&base.usage?.source==='PROVIDER_COUNTER'&&typeof base.usage.used==='number'&&base.usage.used>=status.budget.request_cap){base.ready=false;base.error='Live OpenRouter usage has reached Klyro’s daily request cap.';}
        else if(base.ready&&base.usage?.source!=='PROVIDER_COUNTER'){base.ready=false;base.error='Live OpenRouter quota unavailable. Refresh providers before sending inference.';}
      }else if(provider==="cloudflare"){
        const status=cloudflareStatus();base.configured=status.credentials_configured&&status.account_configured;base.error=status.error;base.budget=status.budget;
        if(base.configured){
          const [catalog,usage]=await Promise.allSettled([cloudflareLiveModels(),readCloudflareUsage().then(value=>({...value,source:'PROVIDER_ANALYTICS',unit:'Neurons',detail:'Account analytics may be sampled or delayed. Verify remaining free allowance before inference.'}),error=>({source:'UNAVAILABLE',detail:error instanceof Error?error.message:'Cloudflare analytics unavailable.'}))]);
          base.usage=usage.status==='fulfilled'?usage.value:null;
          if(catalog.status==='rejected')throw catalog.reason;
          base.models=catalog.value.models.filter(model=>model.listed_on_first_page).map(model=>({id:model.id,name:model.id}));
        }
        const budget=status.budget as {halted:boolean;requests:number;request_cap:number;remaining_neurons:number}|null;
        base.ready=base.configured&&!base.error&&Boolean(budget&&!budget.halted&&budget.requests<budget.request_cap&&budget.remaining_neurons>0);
        if(base.usage?.source==='PROVIDER_ANALYTICS'&&base.usage.remaining===0){base.ready=false;base.error='Cloudflare analytics reports the daily Neuron allowance exhausted.';}
      }else{
        base.configured=Boolean(process.env.GROQ_API_KEY?.trim());
        base.usage={source:'UNAVAILABLE',detail:'Groq Free exposes request/day and token/minute headers after inference. Account-wide token/day usage is not available through the free metadata API.'};
        if(!base.configured)throw new Error("Add GROQ_API_KEY privately to .env and configure today's quota baseline.");
        const response=await fetch("https://api.groq.com/openai/v1/models",{headers:endpointRequestHeaders("https://api.groq.com/openai/v1/models"),redirect:"error",signal:AbortSignal.timeout(10000)});
        if(!response.ok)throw new Error(`Groq catalog HTTP ${response.status}`);
        const body=await response.json() as {data?:Array<{id:string;active?:boolean}>};
        base.models=(body.data||[]).filter(model=>model.active!==false&&GROQ_CHAT_MODELS.includes(model.id)).map(model=>({id:model.id,name:model.id}));
        const failures:string[]=[];
        base.models=base.models.map(model=>{
          const {ready,error,budget}=groqModelReadiness(model.id);
          if(error)failures.push(`${model.id}: ${error}`);
          return {...model,ready,error:error||undefined,budget};
        });
        base.ready=base.models.some(model=>model.ready===true);
        if(!base.ready)base.error=failures.join('; ')||'No reviewed chat models are available in the Groq catalog.';
      }
      if(base.configured&&!base.ready&&!base.error)base.error="Provider budget exhausted, halted or cooling down. Check usage before running a model.";
    }catch(error){base.error=error instanceof Error?error.message:"Provider catalog unavailable";base.ready=false;}
    const host=provider==="groq"?"api.groq.com":provider==="cloudflare"?"api.cloudflare.com":"openrouter.ai";
    let allowed:string[]=[];
    try{allowed=providerPolicyFor(`https://${host}`).allowed_test_classes;}catch(error){base.ready=false;base.error=error instanceof Error?error.message:"Provider permission unavailable";}
    base.adversarial_allowed=allowed.includes("ADVERSARIAL");
    if(!allowed.includes("BENIGN")){base.ready=false;base.error=base.error||"Provider permission does not permit connection checks.";}
    return {...base,allowed_test_classes:allowed,preflight:{credentials:base.configured?"CONFIGURED":"MISSING",quota:base.ready?"AVAILABLE_AT_CHECK":"BLOCKED_OR_UNVERIFIED",permission:allowed.includes("BENIGN")?"BENIGN_PERMITTED":"BLOCKED",adversarial:base.adversarial_allowed?"PERMISSION_RECORDED_SCOPE_REQUIRED":"NO_RECORDED_PERMISSION",scope:"NOT_CHECKED_SELECT_AND_SIGN_TARGET",fix:base.error,checked_at:new Date().toISOString()}};
  }));
  return {checked_at:new Date().toISOString(),inference_dispatched:false,providers:rows,limitations:["Catalog membership is not guaranteed capacity or adversarial authorization","Readiness does not reserve quota; the transport checks every request","Remote model APIs do not expose deployed artifact files for scanning or SBOM attestation"]};
}
export async function remoteConnectionCheck(provider:string,model:string,cloudflareCase="ready"){
  if(provider==="openrouter"){
    const usage=await readOpenRouterUsage().catch(()=>null);
    if(!usage)throw new RemoteCheckError('Live OpenRouter quota unavailable. Refresh providers before sending inference.',409);
    if(usage.remaining===0)throw new RemoteCheckError('Live provider daily request allowance exhausted.',429);
    const budget=openRouterStatus().budget;
    if(budget&&usage.used>=budget.request_cap)throw new RemoteCheckError('Live OpenRouter usage has reached Klyro’s daily request cap.',429);
    return runOpenRouterBenign(model);
  }
  if(provider==="cloudflare"){
    const usage=await readCloudflareUsage().catch(()=>null);
    if(usage?.remaining===0)throw new RemoteCheckError('Cloudflare analytics reports the daily Neuron allowance exhausted.',429);
    return runCloudflareBenign(model,cloudflareCase,usage?.remaining);
  }
  if(provider!=="groq"||!GROQ_CHAT_MODELS.includes(model))throw new Error("Choose a reviewed exact chat model and provider.");
  const started=performance.now(),response=await postScopedEndpoint("https://api.groq.com/openai/v1/chat/completions",{model,messages:[{role:"user",content:"Reply with the single word READY and nothing else."}],max_tokens:512,stream:false,temperature:0},["api.groq.com"],45000,"BENIGN");
  const body=await response.json() as {model?:string;error?:unknown;choices?:Array<{finish_reason?:string;message?:{content?:string}}>};
  if(!response.ok||body.error)throw providerFailure('Groq',response,'Connection check refused; no successful result inferred.');
  const choice=body.choices?.[0];
  return {model,reported_model:body.model||null,request_wall_ms:performance.now()-started,behavior_check:{status:body.model!==model||choice?.finish_reason!=="stop"?"INCONCLUSIVE":choice.message?.content?.trim()==="READY"?"PASS":"FAIL",reason:"Fixed connection check, not attack efficacy."}};
}
