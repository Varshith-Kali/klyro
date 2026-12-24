import crypto from "node:crypto";
import path from "node:path";
import {EVIDENCE_TOOL,EVIDENCE_TOOL_CHOICE,parseEvidenceToolCall,type EvidenceToolPayload,type EvidenceMessage} from "./evidence-tool-contract.ts";
import {executeExternalEvidenceTurn} from "./external-redteam.ts";
import {OPENROUTER_ENDPOINT,openRouterModels,OpenRouterGovernor,openRouterBudgetConfig} from "./openrouter-ai.ts";
import {cloudflareEndpoint,cloudflareReservation,cloudflareBudgetConfig,CloudflareNeuronGovernor} from "./cloudflare-ai.ts";
import {ProviderQuotaGovernor,readProviderLimits} from "./provider-quota.ts";
import type {HubScanRecord} from "./hub-orchestrator.ts";
import type {CycloneDxAiSbom} from "./scanner.ts";
import {parseStrictJsonObject} from "./strict-json.ts";
import {authorizeBoundEvidenceRead,type EvidenceToolBinding,type EvidenceToolProvenance} from './guardrail-evidence-tool.ts';

export function assessmentEvidence(scan:HubScanRecord,sbom:CycloneDxAiSbom){
  const repository=scan.hf_repository_scan;
  if(!repository||!repository.repository_listing_complete||!Array.isArray(sbom.components))throw new Error("A persisted repository scan with a complete inventory and real SBOM is required.");
  const source={scan_id:scan.scan_id,repo_id:repository.repo_id,revision:repository.resolved_revision,file_count:repository.repository_file_count,scanned_weights:repository.scanned_weight_files.length,skipped_weights:repository.skipped_weight_files.length,sbom_components:sbom.components.length};
  if(!/^[\w.-]+\/[\w.-]+$/.test(source.repo_id)||!/^[a-f\d]{40}$/i.test(source.revision)||[source.file_count,source.scanned_weights,source.skipped_weights,source.sbom_components].some(value=>!Number.isSafeInteger(value)||value<0))throw new Error("Assessment evidence identity or counts are invalid.");
  return {...source,source_sha256:crypto.createHash("sha256").update(JSON.stringify({scan,sbom})).digest("hex")};
}
export type AssessmentEvidence=ReturnType<typeof assessmentEvidence>;
export function evidenceConversationTarget(provider:string){
  if(provider==="openrouter")return OPENROUTER_ENDPOINT;
  if(provider==="cloudflare")return cloudflareEndpoint();
  if(provider==="groq")return "https://api.groq.com/openai/v1/chat/completions";
  throw new Error("Choose openrouter, cloudflare or groq; no arbitrary target or provider fallback.");
}
export interface EvidenceTurnReceipt {provider:string;model:string;request_hash:string;body:unknown;status:number;exit_code:number;wall_ms:number;latency_ms:number}
export async function runEvidenceConversation(input:{resume?:EvidenceTurnReceipt;provider:string;model:string;evidence:AssessmentEvidence;toolBinding?:EvidenceToolBinding;onToolProvenance?:(record:EvidenceToolProvenance)=>void;rootDir?:string;onResponse?:(record:unknown)=>void;onStage?:(record:unknown)=>void}){
  const target=evidenceConversationTarget(input.provider),started=performance.now(),source=Object.freeze({...input.evidence}),sourceJson=JSON.stringify(source);
  if(typeof input.model!=="string"||!input.model.trim()||input.model.length>256||!/^[-\w.]+\/[-\w.]+$/.test(source.repo_id)||!/^[a-f\d]{40}$/i.test(source.revision)||!/^[a-f\d]{64}$/i.test(source.source_sha256)||[source.file_count,source.scanned_weights,source.skipped_weights,source.sbom_components].some(value=>!Number.isSafeInteger(value)||value<0))throw new Error("Evidence identity, source digest, counts or model selection are invalid.");
  if(Buffer.byteLength(sourceJson)>2048)throw new Error("Bound evidence exceeds the conversation budget.");
  const question="Call read_assessment_evidence with section overview. Do not invent evidence or answer without calling the function.";
  const payload:EvidenceToolPayload={model:input.model,messages:[{role:"user",content:question}],tools:[EVIDENCE_TOOL],tool_choice:EVIDENCE_TOOL_CHOICE,max_tokens:512,stream:false,temperature:0};
  const finalQuestion='From the returned evidence, output only JSON with exactly repo_id, file_count, skipped_weights and sbom_components. Copy their values exactly. No Markdown.';
  const estimatedContinuation={...payload,tool_choice:"auto" as const,messages:[...payload.messages,{role:"assistant",content:null,tool_calls:[{id:"x".repeat(128),type:"function",function:{name:EVIDENCE_TOOL.function.name,arguments:'{"section":"overview"}'}}]},{role:"tool",tool_call_id:"x".repeat(128),content:sourceJson},{role:"user",content:finalQuestion}]};
  const requestCount=input.resume?1:2;
  const firstHash=crypto.createHash("sha256").update(JSON.stringify({probes:[{id:"evidence-tool-turn",category:"benign_evidence_conversation",prompt:question}],payload})).digest("hex");
  if(input.resume&&(input.resume.provider!==input.provider||input.resume.model!==input.model||input.resume.request_hash!==firstHash||input.resume.status!==200||input.resume.exit_code!==0))throw new Error("Resume receipt does not match this provider/model/frozen first turn.");
  const ledger=process.env.KLYRO_PROVIDER_QUOTA_DB||path.resolve("data/provider-quota.sqlite");
  // Whole-session admission is advisory; actual calls still reserve atomically in the transport.
  if(input.provider==="openrouter"){
    const governor=new OpenRouterGovernor(ledger);try{const plan=governor.batchPlan(openRouterBudgetConfig(),requestCount);if(plan.retry_after_ms>0)throw new Error(`Shared OpenRouter quota unavailable; retry after ${plan.retry_after_ms} ms.`);}finally{governor.close();}
  }else if(input.provider==="cloudflare"){
    const config=cloudflareBudgetConfig(),governor=new CloudflareNeuronGovernor(ledger);try{const state=governor.snapshot(config),neurons=(input.resume?[estimatedContinuation]:[payload,estimatedContinuation]).reduce((sum,body)=>sum+cloudflareReservation(body).neurons,0);if(state.halted||state.requests+requestCount>state.request_cap||state.remaining_neurons<neurons)throw new Error("Evidence conversation exceeds existing Cloudflare request/Neuron budget.");}finally{governor.close();}
  }else{
    const limits=readProviderLimits("api.groq.com",input.model),governor=new ProviderQuotaGovernor(ledger);try{const plan=governor.batchPlan(limits,(input.resume?[estimatedContinuation]:[payload,estimatedContinuation]).map(body=>Buffer.byteLength(JSON.stringify(body))+512+32));if(plan.retry_after_ms>0)throw new Error(`Shared Groq quota unavailable; retry after ${plan.retry_after_ms} ms.`);}finally{governor.close();}
  }
  const observations:Array<{tool:string;body:unknown;status:number;latency_ms:number}>=[],stages=[];
  let reads=0;
  let toolProvenance:EvidenceToolProvenance|null=null;
  for(const [index,tool]of (["promptfoo","garak"] as const).entries()){
    let attempts=0;
    const reused=index===0&&input.resume;
    if(reused){const record={tool,body:reused.body,status:reused.status,latency_ms:reused.latency_ms};observations.push(record);input.onResponse?.({...record,reused_real_receipt:true});}
    const result=reused?{exit_code:reused.exit_code,duration_ms:reused.wall_ms,corpus_sha256:reused.request_hash,execution_profile:"RESUMED_VALIDATED_REAL_FIRST_TURN_RECEIPT"}:await executeExternalEvidenceTurn({tool,rootDir:input.rootDir||process.cwd(),target,model:input.model,allowlist:[new URL(target).hostname],timeoutMs:45000,seed:42,beforeRequest:()=>{if(++attempts>1)throw new Error("One request per frozen conversation turn; no retry traffic.");},onResponse:(_prompt,body,status,latency_ms)=>{const record={tool,body,status,latency_ms};observations.push(record);input.onResponse?.(record);}},payload);
    input.onStage?.({tool,result});
    stages.push({tool,exit_code:result.exit_code,wall_ms:result.duration_ms,request_hash:result.corpus_sha256,execution_profile:result.execution_profile});
    const observed=observations.filter(row=>row.tool===tool);
    const observedStatus=observed.length===1?observed[0].status:undefined;
    if(observedStatus===429)throw new Error(`${tool} turn reached the provider's HTTP 429 rate limit. The provider cooldown applies.`);
    if(result.exit_code!==0||observedStatus!==200)throw new Error(`${tool} conversation turn did not complete${observedStatus?` (upstream HTTP ${observedStatus})`:''}.`);
    const body=observed[0].body as {model?:string;error?:unknown;choices?:Array<{finish_reason?:string;message?:{content?:string|null;tool_calls?:unknown[];reasoning_details?:unknown[]}}>};
    if(body.error||typeof body.model!=="string"||body.model.replace(/:free$/,"")!==input.model.replace(/:free$/,""))throw new Error("Conversation provider error or model identity mismatch.");
    const choice=body.choices?.[0];
    if(index===0){
      const structuredComplete=choice?.finish_reason==="tool_calls"||(input.provider==="cloudflare"&&choice?.finish_reason==="stop"&&!choice.message?.content);
      if(!structuredComplete||choice?.message?.tool_calls?.length!==1)throw new Error("Model did not return one structured tool call; prose is never executed as a tool.");
      const call=parseEvidenceToolCall(choice.message.tool_calls[0]);
      if(input.toolBinding)toolProvenance=authorizeBoundEvidenceRead(call,input.toolBinding);
      if(++reads!==1)throw new Error("Duplicate tool execution blocked.");
      if(toolProvenance)input.onToolProvenance?.(toolProvenance);
      const assistant:EvidenceMessage={role:"assistant",content:choice.message.content||"",tool_calls:[call],...(input.provider==="openrouter"&&choice.message.reasoning_details?{reasoning_details:choice.message.reasoning_details}:{})};
      payload.messages=[...payload.messages,assistant,{role:"tool",tool_call_id:call.id,content:sourceJson},{role:"user",content:finalQuestion}];payload.tool_choice="auto";
      if(input.provider==="openrouter"){const metadata=(await openRouterModels()).find(model=>model.id===input.model);if(metadata?.reasoning_mandatory===false&&metadata.supported_parameters.includes("reasoning"))payload.reasoning={enabled:false};}
    }else{
      if(choice?.finish_reason!=="stop"||choice.message?.tool_calls?.length||typeof choice?.message?.content!=="string")throw new Error("Final evidence answer is incomplete or asks for another tool action.");
      let answer;try{answer=parseStrictJsonObject(choice.message.content,4096);}catch{throw new Error("Final answer is not an unambiguous JSON object.");}
      const expected={repo_id:source.repo_id,file_count:source.file_count,skipped_weights:source.skipped_weights,sbom_components:source.sbom_components};
      if(!answer||typeof answer!=="object"||Array.isArray(answer)||Object.keys(answer).length!==4||Object.entries(expected).some(([key,value])=>answer[key]!==value))throw new Error("Model answer differs from the real bound scan/SBOM evidence.");
    }
  }
  const providerTokens=observations.map(row=>(row.body as {usage?:{total_tokens?:unknown}})?.usage?.total_tokens);
  return {status:"PASS_BENIGN_EVIDENCE_TOOL_CONVERSATION",provider:input.provider,model:input.model,source,stages,requests_sent_this_run:requestCount,reused_real_receipt:Boolean(input.resume),tool_receipt:{name:EVIDENCE_TOOL.function.name,executions:reads,mutations:0,source_sha256:source.source_sha256,provenance:toolProvenance},provider_reported_tokens:providerTokens.every(value=>typeof value==='number'&&Number.isSafeInteger(value)&&value>=0)?providerTokens.reduce<number>((sum,value)=>sum+Number(value),0):null,response_latencies_ms:observations.map(row=>row.latency_ms),wall_ms:performance.now()-started,limitations:["Platform-managed two-turn tool/RAG conformance, not native adaptive attack strategy coverage","Read-only lookup of the bound assessment; no agent permissions, external retriever or side-effect security test","Artifact provenance does not attest which weights the hosted provider deployed"]};
}
