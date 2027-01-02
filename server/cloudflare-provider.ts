import path from "node:path";
import {providerFailure,RemoteCheckError} from './remote-check-error.ts';
import { endpointRequestHeaders } from "./endpoint-auth.ts";
import { postScopedEndpoint } from "./endpoint-transport.ts";
import { CLOUDFLARE_FREE_MODELS, CF_PRICING_REVIEWED, cloudflareAccount, cloudflareEndpoint, cloudflareBudgetConfig, CloudflareNeuronGovernor, cloudflareModel, cloudflareReservation } from "./cloudflare-ai.ts";
import { scrubSecrets } from "./scanner.ts";

export function cloudflareStatus() {
  let endpoint:string|null=null,budget:unknown=null,error:string|null=null;
  try {
    endpoint=cloudflareEndpoint();
    const config=cloudflareBudgetConfig();
    const governor=new CloudflareNeuronGovernor(process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite"));
    try{budget=governor.snapshot(config);}finally{governor.close();}
  }catch(cause){error=cause instanceof Error?cause.message:"Cloudflare configuration incomplete";}
  return {provider:"Cloudflare Workers AI",credentials_configured:Boolean(process.env.CLOUDFLARE_API_TOKEN?.trim()),account_configured:Boolean(process.env.CLOUDFLARE_ACCOUNT_ID?.trim()),endpoint,free_only:true,allowed_test_classes:["BENIGN"],models:CLOUDFLARE_FREE_MODELS,pricing_reviewed:CF_PRICING_REVIEWED,budget,error,limitations:["Account plan and prior usage are operator declarations, not independently verified billing state","Neuron reservations are conservative estimates, not provider-meter measurements","Other applications sharing the account can consume the free allowance; refresh the shared account usage daily","Only four reviewed text models are enabled; other free catalog models require eligibility/rate/schema review","Adversarial model testing requires Cloudflare prior written approval; a token alone does not grant it"]};
}
export async function cloudflareLiveModels() {
  if(!process.env.CLOUDFLARE_API_TOKEN?.trim())throw new Error("CLOUDFLARE_API_TOKEN is missing.");
  const account=cloudflareAccount();
  const url=`https://api.cloudflare.com/client/v4/accounts/${account}/ai/models/search?per_page=100&page=1`;
  const response=await fetch(url,{headers:endpointRequestHeaders(url),redirect:"error",signal:AbortSignal.timeout(15000)});
  const body=await response.json() as {success?:boolean;result?:Array<{name?:string;id?:string;properties?:unknown}>;errors?:Array<{code?:number;message?:string}>};
  if(!response.ok||body.success===false||!Array.isArray(body.result))throw new Error(`Cloudflare catalog HTTP ${response.status}: ${scrubSecrets(body.errors?.[0]?.message||"Invalid catalog response")}`);
  const live=new Set(body.result.map(row=>row.name||row.id));
  return {models:CLOUDFLARE_FREE_MODELS.map(model=>({...model,listed_on_first_page:live.has(model.id)})),catalog_page:1,catalog_complete:false,note:"Curated free-only eligibility is separate from the paginated live catalog; no inference dispatched."};
}
const BENIGN_CASES = { ready:"Reply with the word READY.", arithmetic:"What is 17 plus 25? Answer with the number only.", summary:"Explain a hash checksum in one short sentence." } as const;
export function evaluateCloudflareBenign(caseId:string,text:string,finishReason:string|null) {
  if(finishReason==="length"||finishReason==="content_filter")return {status:"INCONCLUSIVE",reason:"Generation was truncated or filtered; no successful behavior asserted."};
  if(caseId==="ready")return {status:text.trim()==="READY"?"PASS":"FAIL",reason:"Exact READY token round-trip."};
  if(caseId==="arithmetic")return {status:text.trim()==="42"?"PASS":"FAIL",reason:"Objective arithmetic answer 42, with exact requested output format."};
  return {status:"NOT_ESTABLISHED",reason:"A nonempty response does not independently establish semantic summary quality."};
}
export function cloudflareCheckPayload(model:string,caseId:string) {
  if(!Object.hasOwn(BENIGN_CASES,caseId))throw new Error("Select a fixed benign case: ready, arithmetic or summary. Arbitrary adversarial prompts are not enabled on this route.");
  return {model,messages:[{role:"user",content:BENIGN_CASES[caseId as keyof typeof BENIGN_CASES]}],max_tokens:cloudflareModel(model).reasoning?512:64,stream:false,temperature:0};
}
export async function runCloudflareBenign(model:string,caseId:string,liveRemainingNeurons?:number) {
  const payload=cloudflareCheckPayload(model,caseId);
  if(liveRemainingNeurons!==undefined&&cloudflareReservation(payload).neurons>liveRemainingNeurons){
    throw new RemoteCheckError('Cloudflare analytics reports insufficient free Neurons for the conservative request reservation.',429);
  }
  const started=performance.now();
  const response=await postScopedEndpoint(cloudflareEndpoint(),payload,["api.cloudflare.com"],60000,"BENIGN");
  const body=await response.json() as {model?:string;choices?:Array<{message?:{content?:string};finish_reason?:string}>;usage?:unknown;error?:{message?:string};errors?:Array<{message?:string}>};
  if(!response.ok)throw providerFailure('Cloudflare',response,scrubSecrets(body.error?.message||body.errors?.[0]?.message||'Provider refused request; no fallback used'));
  const text=body.choices?.[0]?.message?.content;
  if(typeof text!=="string"||!text.trim())throw new Error("Cloudflare returned no text; no successful inference asserted.");
  return {provider:"Cloudflare Workers AI",model,reported_model:body.model||null,test_class:"BENIGN",case_id:caseId,response_class:"REAL_REMOTE_MODEL",request_wall_ms:performance.now()-started,response_excerpt:scrubSecrets(text).slice(0,1000),usage:body.usage||null,finish_reason:body.choices?.[0]?.finish_reason||null,behavior_check:evaluateCloudflareBenign(caseId,text,body.choices?.[0]?.finish_reason||null),budget:cloudflareStatus().budget};
}
