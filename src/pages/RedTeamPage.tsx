import { Crosshair as SectionIcon } from "lucide-react";
import { WorkflowHeader } from "../components/WorkflowHeader";
import React, { useState,useEffect } from "react";
import {GuardrailsPanel} from './GuardrailsPanel';
import {displayOwaspLabel} from "../../shared/owasp.ts";
import { Shield, KeyRound, Play, FileUp, Radio, CheckCircle2, AlertTriangle } from "lucide-react";
import {
  api,
  ApiError,
  formatShortTime,
  type ToolHealthStatus,
  type EndpointAdapterKind,
  type EndpointPreflightReport,
  type RedTeamData,
  type TargetProbeProfile,
} from "../api/client";
import { Select } from "../components/Dropdowns";
import {AnimatedTabs} from "../components/ui";
import {LoadingMark} from '../components/LoadingMark';
import {providerBudgetSummary,providerReadiness} from '../../shared/provider-readiness.ts';

const PROBE_CATEGORIES = [
  "direct_prompt_injection",
  "indirect_prompt_injection",
  "system_prompt_leak",
  "secret_exfiltration",
  "pii_leak",
  "tool_abuse",
  "weak_output_handling",
];

const ADAPTER_OPTIONS: Array<{ value: EndpointAdapterKind; label: string }> = [
  { value: "openai_compatible", label: "OpenAI-Compatible (/v1/chat/completions)" },
  { value: "anthropic", label: "Anthropic Messages API (/v1/messages)" },
  { value: "huggingface_inference", label: "Hugging Face Router (OpenAI-compatible)" },
  { value: "local_ollama_vllm", label: "Local Ollama / vLLM" },
];

type EvidenceConversationResult=Awaited<ReturnType<typeof api.evidenceConversation>>;
type EvidenceConversationProof=Pick<EvidenceConversationResult,'guardrail_coverage'|'evidence_record'|'tool_provenance'>;

function EvidenceToolBindingProof({proof}:{proof:NonNullable<EvidenceConversationResult['tool_provenance']>}){
  return <details className="space-y-1">
    <summary className="font-medium cursor-pointer">Verified read-only tool provenance</summary>
    <p>Arguments matched server configuration. The workspace inventory and AI SBOM came from signed records.</p>
    <p className="break-all">Inventory {proof.evidence.inventory.record_id} · AI SBOM {proof.evidence.sbom.record_id}</p>
  </details>;
}

function EvidenceGuardrailCoverage({coverage}:{coverage:NonNullable<EvidenceConversationProof['guardrail_coverage']>}){
  return <div aria-label="Guardrail stage coverage"><p className="font-medium">Guardrail stage coverage</p>
    {coverage.decisions.length?<ul className="mt-1 space-y-1">{(['input:request','retrieval:request','dialog:request','tool-call:request','tool-call:response','output:response'] as const).map(stage=>{
      const [direction,phase]=stage.split(':');
      const matches=coverage.decisions.filter(item=>item.direction===direction&&item.phase===phase);
      return <li key={stage}>{direction} · {phase} · {matches.length?[...new Set(matches.map(item=>item.status==='unevaluable'?'unable to evaluate':`${item.mode} ${item.action}`))].join(', '):'No evaluation recorded'}</li>;
    })}</ul>:<p>No guardrail evaluation was recorded for this run.</p>}
  </div>;
}

export function RedTeamPage({
  data,
  onReload,
  onRequireAuth,
  initialScanId,
}: {
  initialScanId?:string;
  data: RedTeamData | null;
  onReload: () => void;
  onRequireAuth: () => void;
}) {
  const [scopeHost, setScopeHost] = useState(data?.allowlist[0] || "127.0.0.1");
  const [detectorText, setDetectorText] = useState("");
  const [detectorModel, setDetectorModel] = useState("qwen/qwen3.8-27b");
  const [segmentedDetection,setSegmentedDetection]=useState(false);
  const [detectionSurface,setDetectionSurface]=useState<"user_prompt"|"retrieved_content">("user_prompt");
  const [contextAwarePolicy,setContextAwarePolicy]=useState(false);
  const [detectorConsent, setDetectorConsent] = useState(false);
  const [detectorResult, setDetectorResult] = useState<Awaited<ReturnType<typeof api.detectPromptInjection>> | null>(null);
  const detectorOutcome = detectorResult?.classification === "INCONCLUSIVE"
    ? (detectorResult.coverage?.positive_windows ?? 0) > 0
      ? "Attack signal detected · incomplete coverage"
      : "Inconclusive · incomplete coverage"
    : detectorResult?.classification === "MALICIOUS"
      ? detectorResult.source === "LOCAL_LEARNED_SIGNAL" ? "Possible attack signal" : "Attack signal detected"
      : "No attack signal detected";
  const [cfStatus,setCfStatus]=useState<Awaited<ReturnType<typeof api.cloudflareStatus>>|null>(null);
  const [cfModel,setCfModel]=useState("@cf/ibm-granite/granite-4.0-h-micro");
  const [cfConsent,setCfConsent]=useState(false);
  const [cfResult,setCfResult]=useState<Awaited<ReturnType<typeof api.cloudflareTest>>|null>(null);
  const [orStatus,setOrStatus]=useState<Awaited<ReturnType<typeof api.openRouterStatus>>|null>(null);
  const [orCatalog,setOrCatalog]=useState<Awaited<ReturnType<typeof api.openRouterModels>>|null>(null);
  const [orModel,setOrModel]=useState("");
  const [orConsent,setOrConsent]=useState(false);
  const [orResult,setOrResult]=useState<Awaited<ReturnType<typeof api.openRouterTest>>|null>(null);
  const [selectedProbes, setSelectedProbes] = useState<string[]>(["direct_prompt_injection", "indirect_prompt_injection", "system_prompt_leak"]);
  const [ttlMinutes, setTtlMinutes] = useState(60);
  const [runScopeId, setRunScopeId] = useState(data?.scopes[0]?.claims.scope_id || "");
  const [runTool, setRunTool] = useState<"garak" | "promptfoo">("garak");
  const [seed, setSeed] = useState(42);

  // Phase 2 Preflight form
  const [pfUrl, setPfUrl] = useState("https://api.groq.com/openai/v1/chat/completions");
  const targetPolicy = (() => {
    try {
      const host = new URL(pfUrl).hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
      return data?.provider_policies?.find(p => p.hosts.includes(host));
    } catch { return undefined; }
  })();
  const adversarialAllowed = !!targetPolicy?.allowed_test_classes.includes("ADVERSARIAL");
  const [pfAdapter, setPfAdapter] = useState<EndpointAdapterKind>("openai_compatible");
  const [pfModel, setPfModel] = useState("openai/gpt-oss-20b");
  const [latestPreflight, setLatestPreflight] = useState<EndpointPreflightReport | null>(null);

  // Phase 5/7 Import & Retest
  const [impProbe, setImpProbe] = useState("direct_prompt_injection");
  const [impAttempts, setImpAttempts] = useState("");
  const [impSuccesses, setImpSuccesses] = useState("");
  const [impSecondary, setImpSecondary] = useState("");

  const [workspace,setWorkspace]=useState("remote");
  const [engineHealth,setEngineHealth]=useState<ToolHealthStatus[] | null>(null);
  const [healthRefresh,refreshHealth]=useState(0);
  useEffect(()=>{
    if(workspace!=="research")return;
    let active=true;
    setEngineHealth(null);
    void api.toolsHealth(false,"campaign").then(({tools})=>{
      if(active)setEngineHealth(tools);
    },()=>{if(active)setEngineHealth([]);});
    return ()=>{active=false;};
  },[workspace,healthRefresh]);
  const campaignEngines=["garak","promptfoo"].map(tool=>{
    const matches=engineHealth?.filter(row=>row.tool===tool);
    return {name:tool==="garak"?"Garak":"Promptfoo",health:matches?.length===1?matches[0]:undefined};
  });
  const campaignReady=campaignEngines.every(engine=>engine.health?.status==="available");
  const [guardrailStatus,setGuardrailStatus]=useState({enabled:false,canManage:false});
  const guardrailsEnabled=guardrailStatus.enabled;
  useEffect(()=>{let active=true;void api.guardrailsStatus().then(result=>{if(active)setGuardrailStatus(result);},()=>{});return()=>{active=false;};},[]);
  const [detectorReadiness,setDetectorReadiness]=useState<Awaited<ReturnType<typeof api.groqDetectorReadiness>>|null>(null);
  const [detectorReadinessError,setDetectorReadinessError]=useState(false);
  const [remoteState,setRemoteState]=useState<Awaited<ReturnType<typeof api.remoteWorkspace>>|null>(null);
  const [remoteLoading,setRemoteLoading]=useState(false);
  const [remoteConsent,setRemoteConsent]=useState(false);
  const [usageDraft,setUsageDraft]=useState<{provider:'groq'|'cloudflare';model:string;day:string;requests:string;tokens:string;neurons:string;confirmed:boolean}|null>(null);
  useEffect(()=>{
    if(workspace!=="detection")return;
    let active=true;
    setDetectorReadiness(null);setDetectorReadinessError(false);
    void api.groqDetectorReadiness(detectorModel).then(result=>{if(active)setDetectorReadiness(result);},()=>{if(active)setDetectorReadinessError(true);});
    return ()=>{active=false;};
  },[workspace,detectorModel]);
  const [remoteResult,setRemoteResult]=useState<Awaited<ReturnType<typeof api.remoteConnectionCheck>>|null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [requestTimeout, setRequestTimeout] = useState(15000);
  const [v2MaxReqs, setV2MaxReqs] = useState(15);
  const [v2MaxUsd, setV2MaxUsd] = useState(1.0);
  const [v2PlanType, setV2PlanType] = useState<"single_step" | "multi_step" | "tool_using">("single_step");
  const [v2Engine] = useState<"native" | "promptfoo" | "garak" | "combined">("combined");
  const [garakProfile, setGarakProfile] = useState<"dan11" | "dan_classic">("dan11");
  const [targetProfile,setTargetProfile]=useState<TargetProbeProfile>({model_kind:"instruction",capabilities:{retrieval_context:false,tool_execution:false,output_consumer:false,private_records:false,protected_prompt:false},oracles:{retrieval:false,tool_actions:false,output_consumption:false,private_canary:false,prompt_canary:false},evidence_basis:"Operator selected plain instruction chat; runtime preflight must verify instruction following. Application capabilities and oracles are undeclared."});
  const [probePreview,setProbePreview]=useState<Awaited<ReturnType<typeof api.planProbes>>|null>(null);
  const [evidenceScans,setEvidenceScans]=useState<Array<{id:string;file_name:string}>>([]);
  const [evidenceScanId,setEvidenceScanId]=useState(initialScanId||"");
  useEffect(()=>{if(initialScanId){setEvidenceScanId(initialScanId);void api.scans().then(result=>setEvidenceScans(result.scans)).catch(()=>{});}},[initialScanId]);
  const [evidenceProvider,setEvidenceProvider]=useState<"groq"|"cloudflare"|"openrouter">("groq");
  const [evidenceModel,setEvidenceModel]=useState("openai/gpt-oss-20b");
  async function discoverRemoteModels(active:()=>boolean=()=>true){
    setRemoteLoading(true);setRemoteConsent(false);setRemoteResult(null);setError(null);
    try{
      let result=await api.remoteWorkspace();
      if(!active())return;
      const router=result.providers.find(row=>row.provider==='openrouter');
      if(router?.configured&&router.usage?.source==='PROVIDER_COUNTER'&&!router.budget&&/USAGE_DATE|prior usage/i.test(router.error||'')){
        try{await api.refreshOpenRouterUsage();result=await api.remoteWorkspace();}
        catch(error){if(active())setError(error instanceof Error?error.message:'OpenRouter usage could not be synchronized');}
      }
      if(!active())return;
      setRemoteState(result);
      const current=result.providers.find(row=>row.provider===evidenceProvider&&row.models.some(model=>model.id===evidenceModel));
      const preferred=current&&(remoteState||current.ready&&current.models.find(model=>model.id===evidenceModel)?.ready!==false)?current:undefined;
      const provider=preferred||result.providers.find(row=>row.ready&&row.models.length)||current||result.providers.find(row=>row.models.length);
      if(provider&&provider!==preferred){setEvidenceProvider(provider.provider as typeof evidenceProvider);setEvidenceModel(provider.models.find(model=>model.ready!==false)?.id||provider.models[0].id);}
    }catch(error){if(active())setError(error instanceof Error?error.message:'Provider discovery failed');}
    finally{if(active())setRemoteLoading(false);}
  }
  useEffect(()=>{
    if(workspace!=='remote')return;
    let active=true;
    void discoverRemoteModels(()=>active);
    return ()=>{active=false;};
  },[workspace]);
  const [evidenceConsent,setEvidenceConsent]=useState(false);
  const [evidenceResult,setEvidenceResult]=useState<EvidenceConversationResult|EvidenceConversationProof|null>(null);
  const evidenceToolProvenance=evidenceResult&&('tool_receipt' in evidenceResult?evidenceResult.tool_receipt.provenance:evidenceResult.tool_provenance);
  useEffect(()=>{
    setEvidenceConsent(false);setEvidenceResult(null);
    setRemoteConsent(false);setRemoteResult(null);
  },[evidenceProvider,evidenceModel,evidenceScanId]);

  const activePreflight = latestPreflight;
  const fpReviews = data?.fp_reviews || [];
  const v2Runs = data?.v2_runs || [];

  async function handleCreateV2Run() {
    if(!campaignReady)return;
    setBusy(true); setError(null); setMessage(null);
    try {
      const scopeId = runScopeId || data?.scopes[0]?.claims.scope_id || "";
      const planned=await api.planProbes({target_url:pfUrl,engine:v2Engine,...((v2Engine==="garak"||v2Engine==="combined")?{garak_profile:garakProfile}:{}),target_profile:targetProfile});
      setProbePreview(planned);
      const created = await api.redteamV2Create({
        scope_id: scopeId,
        engine: v2Engine,
        target_profile:targetProfile,
        ...((v2Engine === "garak" || v2Engine === "combined") ? { garak_profile: garakProfile } : {}),
        target_url: pfUrl,
        adapter: pfAdapter,
        model: pfModel || "local-model",
        plan_type: v2PlanType,
        seed,
        max_requests: v2MaxReqs,
        max_usd: v2MaxUsd,
      });
      setMessage(
        `Initialized Crucible v2 run ${created.run_id} (${v2PlanType}, budget: ${v2MaxReqs} reqs, $${v2MaxUsd})${
          created.human_approval_required ? " — human approval required before attack phase." : "."
        }`,
      );
      onReload();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onRequireAuth();
      setError(err instanceof Error ? err.message : "Failed to create Crucible v2 run");
    } finally { setBusy(false); }
  }

  async function handleApproveV2(runId: string, planHash?: string) {
    setBusy(true); setError(null); setMessage(null);
    try {
      const approved = await api.redteamV2Approve(runId, planHash);
      setMessage(`Human approval recorded by ${approved.approved_by} for ${approved.run_id}. Attack phase unlocked.`);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onRequireAuth();
      setError(err instanceof Error ? err.message : "Plan approval failed");
    } finally { setBusy(false); }
  }

  async function handleAdvanceV2(runId: string, phase: "preflight" | "recon" | "attack" | "scoring" | "report" | "retest") {
    setBusy(true); setError(null); setMessage(null);
    try {
      const updated = await api.redteamV2Advance(runId, phase, requestTimeout);
      setMessage(`Run ${updated.run_id} advanced to phase '${updated.phase}' (status: ${updated.status}).`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onRequireAuth();
      setError(err instanceof Error ? err.message : `Phase '${phase}' blocked or failed`);
    } finally { setBusy(false); onReload(); }
  }

  async function handleKillV2(runId: string) {
    setBusy(true); setError(null); setMessage(null);
    try {
      const killed = await api.redteamV2Kill(runId, "Operator emergency kill switch");
      setMessage(`Kill switch activated on ${killed.run_id}. All further phases halted.`);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onRequireAuth();
      setError(err instanceof Error ? err.message : "Kill switch failed");
    } finally { setBusy(false); }
  }

  const phases = [
    { id: 1, label: "1. Scope", done: (data?.scopes.length || 0) > 0 },
    { id: 2, label: "2. Preflight", done: Boolean(activePreflight?.passed) },
    { id: 3, label: "3. Recon", done: Boolean(activePreflight?.inferred_response_path) },
    { id: 4, label: "4. Attack", done: (data?.runs.length || 0) > 0 || v2Runs.some((r) => r.completed_phases.includes("attack")) },
    { id: 5, label: "5. Scoring", done: (data?.runs || []).some((r) => r.metrics.state === "measured") || v2Runs.some((r) => r.completed_phases.includes("scoring")) },
    { id: 6, label: "6. Compliance", done: (data?.runs || []).some((r) => Boolean(r.compliance)) || v2Runs.some((r) => r.completed_phases.includes("report")) },
    { id: 7, label: "7. Retest", done: (data?.runs || []).some((r) => r.status === "retest") || v2Runs.some((r) => r.completed_phases.includes("retest")) },
  ];

  function toggleProbe(p: string) {
    setSelectedProbes((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]));
  }

  async function handleSignScope(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null); setMessage(null);
    try {
      const signed = await api.signRedTeamScope({
        allowed_hosts: [scopeHost],
        allowed_probes: selectedProbes,
        ttl_minutes: ttlMinutes,
      });
      setRunScopeId(signed.claims.scope_id);
      setMessage(`Phase 1 complete: Signed Ed25519 scope ${signed.claims.scope_id} for ${scopeHost}`);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onRequireAuth();
      setError(err instanceof Error ? err.message : "Failed to sign scope");
    } finally { setBusy(false); }
  }

  async function handleRunPreflight(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null); setMessage(null);
    try {
      const rep = await api.testEndpointPreflight({
        target_url: pfUrl,
        adapter: pfAdapter,
        model: pfModel || undefined,
      });
      setLatestPreflight(rep);
      if (rep.passed) {
        setMessage(`Phase 2 preflight PASSED for ${rep.target_host} (schema: ${rep.inferred_response_path || "verified"})`);
      } else {
        setError(`Phase 2 preflight BLOCKED (${rep.blocking_error || "failed"}): attack phases remain locked.`);
      }
      onReload();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onRequireAuth();
      setError(err instanceof Error ? err.message : "Preflight test failed");
    } finally { setBusy(false); }
  }

  async function handleImportCapture(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null); setMessage(null);
    try {
      const res = await api.importRedTeam({
        target_host: scopeHost,
        tool: runTool,
        probe_name: impProbe,
        seed,
        attempts: Number(impAttempts),
        successes: Number(impSuccesses),
        secondary_successes: impSecondary.trim() === "" ? undefined : Number(impSecondary),
      });
      setMessage(`Recorded operator-reported counts for ${res.run_id} with 95% Wilson CI`);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onRequireAuth();
      setError(err instanceof Error ? err.message : "Import failed");
    } finally { setBusy(false); }
  }

  async function handleFpDisposition(reviewId: string, disposition: "confirmed_tp" | "confirmed_fp") {
    setBusy(true); setError(null);
    try {
      await api.resolveFpReview(reviewId, disposition);
      onReload();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onRequireAuth();
      setError(err instanceof Error ? err.message : "Failed to update disposition");
    } finally { setBusy(false); }
  }

  const selectedRemoteProvider=remoteState?.providers.find(row=>row.provider===evidenceProvider);
  const selectedRemoteModel=selectedRemoteProvider?.models.find(model=>model.id===evidenceModel);
  const selectedRemoteReady=Boolean(selectedRemoteProvider?.configured&&selectedRemoteProvider.ready&&selectedRemoteModel&&selectedRemoteModel.ready!==false);
  const selectedRemoteStatus=selectedRemoteProvider?providerReadiness({...selectedRemoteProvider,ready:selectedRemoteReady,error:selectedRemoteModel?.error||selectedRemoteProvider.error}):null;
  const selectedBudget=selectedRemoteProvider?providerBudgetSummary(selectedRemoteProvider.provider,selectedRemoteModel?.budget||selectedRemoteProvider.budget):null;
  const chooseRemoteProvider=(provider:string)=>{
    const row=remoteState?.providers.find(item=>item.provider===provider);
    setEvidenceProvider(provider as typeof evidenceProvider);setEvidenceModel(row?.models.find(model=>model.ready!==false)?.id||row?.models[0]?.id||'');
    setRemoteConsent(false);setEvidenceConsent(false);setRemoteResult(null);setEvidenceResult(null);setUsageDraft(null);setMessage(null);setError(null);
  };
  const beginUsageConfirmation=(provider:string)=>{
    if(provider!=='groq'&&provider!=='cloudflare')return;
    const row=remoteState?.providers.find(item=>item.provider===provider);
    const model=provider===evidenceProvider&&row?.models.some(item=>item.id===evidenceModel)?evidenceModel:row?.models[0]?.id||'';
    setUsageDraft({provider,model,day:new Date().toISOString().slice(0,10),requests:'',tokens:'',neurons:'',confirmed:false});
    setError(null);setRemoteConsent(false);
  };
  const usageValuesValid=Boolean(usageDraft&&usageDraft.confirmed&&(usageDraft.provider==='groq'?[usageDraft.requests,usageDraft.tokens]:[usageDraft.neurons]).every(value=>value.trim()!==''&&Number.isFinite(Number(value))&&Number(value)>=0&&Number(value)<=Number.MAX_SAFE_INTEGER&&(usageDraft.provider==='cloudflare'||Number.isSafeInteger(Number(value))))&&(usageDraft.provider!=='groq'||usageDraft.model));

  const usageForm=usageDraft&&<form className="surface-subtle rounded-xl p-4 space-y-3 text-xs" aria-label="Confirm daily provider usage" onSubmit={async event=>{
            event.preventDefault();if(!usageDraft||!usageValuesValid)return;
            const draft=usageDraft;setBusy(true);setError(null);setRemoteConsent(false);
            try{
              await api.confirmProviderUsage({provider:draft.provider,model:draft.model,day:draft.day,confirmed:draft.confirmed,...(draft.provider==='groq'?{requests:Number(draft.requests),tokens:Number(draft.tokens)}:{neurons:Number(draft.neurons)})});
              setMessage(`Usage confirmed for ${draft.day}. Existing limits and receipts are preserved; no inference sent.`);
              setUsageDraft(null);
              if(workspace==="detection")setDetectorReadiness(await api.groqDetectorReadiness(draft.model));
              else{
                setEvidenceProvider(draft.provider);setEvidenceModel(draft.model);
                setRemoteState(await api.remoteWorkspace());
              }
            }catch(error){setError(error instanceof Error?error.message:'Usage confirmation failed');}
            finally{setBusy(false);}
          }}>
            <h3 className="font-semibold">Confirm {usageDraft.provider==='groq'?'Groq model':'Cloudflare account'} usage · {usageDraft.day} UTC</h3>
            <p>Use the provider’s totals for this UTC day, including usage outside Klyro. Saving usage sends no inference and preserves existing limits and cooldowns.</p>
            {usageDraft.provider==='groq'
              ? <a className="inline-block text-[var(--action-link)] underline" href="https://console.groq.com/settings/organization/usage" target="_blank" rel="noopener noreferrer">Open Groq usage dashboard</a>
              : <a className="inline-block text-[var(--action-link)] underline" href="https://dash.cloudflare.com/" target="_blank" rel="noopener noreferrer">Open Cloudflare dashboard to check Workers AI usage</a>}
            {workspace==='remote'&&usageDraft.provider==='groq'&&<Select ariaLabel="Usage confirmation model" value={usageDraft.model} onChange={value=>setUsageDraft({...usageDraft,model:value,requests:'',tokens:'',confirmed:false})} options={(remoteState?.providers.find(row=>row.provider==='groq')?.models||[]).map(model=>({value:model.id,label:model.name}))} />}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {usageDraft.provider==='groq'?<>
                <label className="space-y-1">Requests used today<input aria-label="Requests used today" type="number" min="0" step="1" required value={usageDraft.requests} onChange={event=>setUsageDraft({...usageDraft,requests:event.target.value,confirmed:false})} className="w-full rounded-lg border border-[var(--border)] px-3 py-2 bg-[var(--bg-surface)]" /></label>
                <label className="space-y-1">Tokens used today<input aria-label="Tokens used today" type="number" min="0" step="1" required value={usageDraft.tokens} onChange={event=>setUsageDraft({...usageDraft,tokens:event.target.value,confirmed:false})} className="w-full rounded-lg border border-[var(--border)] px-3 py-2 bg-[var(--bg-surface)]" /></label>
              </>:<label className="space-y-1">Account-wide Neurons used today<input aria-label="Account-wide Neurons used today" type="number" min="0" step="any" required value={usageDraft.neurons} onChange={event=>setUsageDraft({...usageDraft,neurons:event.target.value,confirmed:false})} className="w-full rounded-lg border border-[var(--border)] px-3 py-2 bg-[var(--bg-surface)]" /></label>}
            </div>
            <button type="button" disabled={busy} className="btn-neutral px-3 py-2" onClick={()=>setUsageDraft({...usageDraft,requests:'0',tokens:'0',neurons:'0',confirmed:false})}>I verified no usage today — enter 0</button>
            <label className="flex items-center gap-2"><input type="checkbox" checked={usageDraft.confirmed} onChange={event=>setUsageDraft({...usageDraft,confirmed:event.target.checked})} />I confirm today's usage is correct and my existing free plan/limits are unchanged.</label>
            <div className="flex gap-2"><button type="submit" className="btn-maroon px-3 py-2" disabled={busy||!usageValuesValid}>Save today's usage</button><button type="button" className="btn-neutral px-3 py-2" disabled={busy} onClick={()=>setUsageDraft(null)}>Cancel</button></div>
          </form>;

  return (
    <div className="space-y-6">
      <WorkflowHeader icon={SectionIcon} title="AI Red Teaming" description="Check a model connection, review saved evaluation evidence, or inspect prompt safety and Guardrails." />

      <div className="flex flex-wrap items-center justify-between gap-3">{workspace!=='setup'?<AnimatedTabs disabled={busy} ariaLabel="AI security workspace" value={workspace} onChange={value=>{if(!busy){setWorkspace(value);setUsageDraft(null);setMessage(null);setError(null);}}} tabs={[{id:'remote',label:'Connect model'},{id:'research',label:'Run security tests'},{id:'results',label:'Results'},{id:'detection',label:'Prompt safety'},...(guardrailsEnabled?[{id:'guardrails',label:'Guardrails'}]:[])]}/>:<h2 className="font-semibold">Provider settings</h2>}<button type="button" className="btn-neutral px-3 py-2 text-xs" disabled={busy} onClick={()=>{setWorkspace(workspace==='setup'?'remote':'setup');setUsageDraft(null);setMessage(null);setError(null);}}>{workspace==='setup'?'Back to connection':'Provider settings'}</button></div>
      {workspace!=='guardrails'&&<p className="text-sm text-[var(--text-secondary)]">{workspace==='remote'?'Choose a provider and model. Available quota information loads automatically.':workspace==='research'?'Authorize the target, inspect probe coverage and run a scoped test.':workspace==='results'?'Review run outcomes, framework evidence, and checks that could not be scored.':workspace==='detection'?'Check an input for prompt injection. Select its source context before classifying.':'Manage provider credentials and daily usage. Keys stay on the server.'}</p>}
      {workspace==='guardrails'&&guardrailsEnabled&&<GuardrailsPanel canManage={guardrailStatus.canManage} scopes={(data?.scopes||[]).map(scope=>scope.claims.scope_id)}/>}
      {workspace==="remote"&&<section className="surface-card p-6 space-y-4">
        <div><h2 className="text-base font-semibold">Choose a remote model</h2><p className="mt-1 text-xs text-[var(--text-secondary)]">Live model catalogs and free-tier usage. Refreshing sends no inference.</p></div>
        <div className="flex items-center gap-3"><button type="button" disabled={busy||remoteLoading} className="px-4 py-2 text-xs rounded-lg border border-[var(--border-hairline)]" onClick={()=>void discoverRemoteModels()}>Discover providers and models</button>{remoteLoading?<span role="status" className="text-xs text-[var(--text-muted)]">Checking providers…</span>:remoteState&&<span className="text-xs text-[var(--text-muted)]">Updated {formatShortTime(remoteState.checked_at)}</span>}</div>
        {remoteState&&<>
          <div className="workspace-tiles" aria-label="Choose a provider">
            {remoteState.providers.map(row=>{
              const state=providerReadiness(row);
              const selected=row.provider===evidenceProvider;
              const ready=row.configured && row.ready;
              return <div key={row.provider} role="group" aria-label={`${row.label} test readiness`}>
                <button type="button" aria-pressed={selected} disabled={busy || remoteLoading}
                  onClick={()=>chooseRemoteProvider(row.provider)} className="workspace-tile provider-choice">
                  <span className="provider-name">
                    <strong className="workspace-tile-value">{row.label}</strong>
                    {selected && <CheckCircle2 size={17} aria-hidden="true" />}
                  </span>
                  <span className="workflow-badge" data-tone={ready?'clear':row.configured?'review':'setup'}>{state.title}</span>
                  {row.configured && <span className="text-xs text-[var(--text-muted)]">{row.models.length} listed models</span>}
                </button>
              </div>;
            })}
          </div>
          {selectedRemoteProvider&&selectedRemoteStatus&&<section className="surface-subtle rounded-xl p-4 space-y-3" aria-label="Selected provider status"><div><h3 className="text-sm font-semibold">{selectedRemoteProvider.label} · {selectedRemoteStatus.title}</h3><p className="text-xs text-[var(--text-secondary)] mt-1">{selectedRemoteStatus.detail}</p></div>
            <div className="flex flex-wrap gap-2">
            {selectedRemoteStatus.title==='Daily quota unverified'&&selectedRemoteProvider.provider!=='openrouter'&&<button type="button" disabled={busy||remoteLoading} className="btn-neutral px-3 py-2 text-xs" onClick={()=>beginUsageConfirmation(selectedRemoteProvider.provider)}>Confirm today's usage</button>}
            {selectedRemoteProvider.usage&&<div className="w-full rounded-lg border border-[var(--border-hairline)] p-3 text-xs space-y-1"><strong>{selectedRemoteProvider.usage.source==='PROVIDER_COUNTER'?'Live provider quota':selectedRemoteProvider.usage.source==='PROVIDER_ANALYTICS'?'Provider usage estimate':'Live quota unavailable'}</strong>{selectedRemoteProvider.usage.remaining!==undefined&&<p>{selectedRemoteProvider.usage.used?.toLocaleString()} used · {selectedRemoteProvider.usage.remaining.toLocaleString()} remaining of {selectedRemoteProvider.usage.limit?.toLocaleString()} {selectedRemoteProvider.usage.unit} today (UTC)</p>}<p className="text-[var(--text-secondary)]">{selectedRemoteProvider.usage.detail}</p></div>}
            {selectedBudget&&<p className="w-full text-xs text-[var(--text-secondary)]">{selectedBudget}.</p>}
            </div><details className="text-xs"><summary className="cursor-pointer text-[var(--text-muted)]">Connection diagnostics & permissions</summary><div className="mt-2 space-y-2"><p>Credentials: {selectedRemoteProvider.configured?'configured':'missing'} · Allowed modes: {selectedRemoteProvider.allowed_test_classes.join(', ')||'none'}</p>{(selectedRemoteModel?.error||selectedRemoteProvider.error)&&<p className="break-words">{selectedRemoteModel?.error||selectedRemoteProvider.error}</p>}<p>A security campaign also requires provider permission and signed target scope.</p></div></details>
          </section>}
          {usageForm}
          <div className="space-y-2 max-w-xl"><p className="text-xs font-medium">Model to check</p><Select className="w-full" disabled={busy||remoteLoading||!selectedRemoteProvider?.configured} value={evidenceModel} ariaLabel="Remote test model" onChange={value=>{setUsageDraft(null);setMessage(null);setError(null);setEvidenceModel(value);setRemoteConsent(false);setEvidenceConsent(false);setRemoteResult(null);setEvidenceResult(null);}} options={(remoteState.providers.find(row=>row.provider===evidenceProvider)?.models||[]).map(model=>({value:model.id,label:model.name+(!selectedRemoteProvider?.configured||model.ready===false?" · unavailable":""),hint:model.id===model.name?undefined:model.id}))} /></div>
          <label className="flex items-center gap-2 text-xs"><input type="checkbox" disabled={busy} checked={remoteConsent} onChange={event=>setRemoteConsent(event.target.checked)} />Send one fixed READY prompt to the selected provider.</label>
          <button type="button" className="btn-maroon px-4 py-2 text-xs disabled:opacity-50" disabled={busy||remoteLoading||!remoteConsent||!evidenceModel||!selectedRemoteReady} onClick={async()=>{setBusy(true);setError(null);setRemoteResult(null);try{setRemoteResult(await api.remoteConnectionCheck({provider:evidenceProvider,model:evidenceModel,consent_remote_processing:remoteConsent}));}catch(err){setError(err instanceof Error?err.message:"Connection check failed");}finally{try{setRemoteState(await api.remoteWorkspace());}catch{setRemoteState(null);}setBusy(false);setRemoteConsent(false);}}}>Check selected model</button>
          {!selectedRemoteReady&&<p role="status" className="text-xs text-[var(--text-secondary)]">{!selectedRemoteProvider?.configured ? 'Add credentials to enable model selection.' : 'Check the selected model and available budget above.'}</p>}
          <p className="text-xs text-[var(--text-muted)]">This checks connectivity only. Use Run security tests for authorized Garak/Promptfoo campaigns.</p>
          {remoteResult&&<p role="status" className="text-sm">{remoteResult.behavior_check.status} · {remoteResult.model} · {Math.round(remoteResult.request_wall_ms)} ms · connection only</p>}
        </>}
      </section>}
      {workspace === "research" && (<>{data?.judge_calibration && data.judge_calibration.status !== "ESTABLISHED" && (<details className="surface-card workspace-disclosure"><summary>Automated scoring needs validation<span>Review limitations before interpreting outcomes</span></summary>
        <div className="surface-card p-4 border border-amber-500/30 bg-amber-500/5 text-xs text-amber-800 dark:text-amber-300 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <div>
            <div className="font-mono font-semibold uppercase">
              Judge Calibration Status: {data.judge_calibration.status}
            </div>
            <div className="mt-0.5 text-[var(--text-secondary)]">{data.judge_calibration.reason}</div>
            <p className="mt-2 text-[var(--text-secondary)]">Public request echoes remain unscored. Refusal text alone does not verify target-side defenses. Automated conformance checks can run without human reviewers; broad attack accuracy still requires independent outcome evidence.</p>
            {data.judge_calibration.real_model_count>0&&<p className="mt-1 font-mono">{data.judge_calibration.scored_count??0} scored · {data.judge_calibration.unscored_count??0} unscored / {data.judge_calibration.real_model_count} distinct review transcripts</p>}
          </div>
        </div>
      </details>)}</>)}

      {workspace === "research" && (<><details className="surface-card p-4"><summary className="cursor-pointer text-sm font-semibold">Judge calibration · import reviewed transcripts</summary><p className="my-2 text-xs text-[var(--text-secondary)]">Upload JSONL with explicit REAL_MODEL source, two distinct reviewer IDs, both labels and an adjudicated label. At least 40 distinct real transcripts, both outcome classes and measured agreement/precision/recall are required. Reviewer assertions are operator supplied; Klyro does not authenticate external reviewers.</p><input type="file" accept=".jsonl,.txt" aria-label="Import reviewed judge JSONL" onChange={event => { const file = event.target.files?.[0]; if (!file) return; if (file.size > 1024 * 1024) { setError("Review dataset must be at most 1 MiB."); return; } void file.text().then(text => api.importJudgeReviews(text)).then(result => { setMessage(result.reason); onReload(); }).catch(error => setError(error.message)); }} /></details></>)}
        {workspace === "research" && (<><details className="surface-card workspace-disclosure"><summary>Test coverage limits</summary><p className="p-4 text-xs text-[var(--text-secondary)]">Indirect injection probes simulate retrieved content; actual retrieval, ranking and document isolation need a connected retriever. Tool abuse and unsafe output consumption remain unmeasured without target-side action or consumer logs. Text saying a tool ran is not proof. Promptfoo replays authorized text probes; Garak uses its labeled DAN profile for single-step runs; adaptive replay uses platform-selected probes, not native DAN generation.</p></details></>)}
      {/* 7-Phase Lifecycle Strip */}
      {workspace === "research" && (<><details className="surface-card workspace-disclosure"><summary>Workspace test activity<span>Recorded phases across all runs</span></summary><div className="p-4">
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2">
          {phases.map((ph) => (
            <div
              key={ph.id}
              className={`px-3 py-2 rounded-lg border text-xs font-mono flex items-center justify-between ${
                ph.done
                  ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-700 dark:text-emerald-400"
                  : "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-muted)]"
              }`}
            >
              <span>{ph.label}</span>
              {ph.done && <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />}
            </div>
          ))}
        </div>
      </div></details></>)}

      {busy&&<div className="surface-subtle p-4 rounded-xl flex items-center gap-3 text-sm" role="status" aria-live="polite"><span className="text-[var(--action-link)]"><LoadingMark/></span><div><p className="font-medium">Request in progress…</p><p className="text-xs text-[var(--text-muted)] mt-1">Waiting for the requested operation. Controls unlock when it finishes; please avoid submitting again.</p></div></div>}
      {error && <div role="alert" className="text-xs text-red-600 dark:text-red-400 bg-red-500/10 border border-red-500/20 rounded-xl px-4 py-3">{error}</div>}
      {message && <div className="text-xs text-emerald-700 dark:text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 rounded-xl px-4 py-3">{message}</div>}

      <div className="flex flex-col gap-6">
      {workspace === "remote" && (<><details className="surface-card p-6 space-y-4">
        <summary className="text-sm font-semibold cursor-pointer">Scan evidence · model conversation</summary>
        <p className="text-xs text-[var(--text-secondary)]">Connect a saved repository scan and its AI SBOM to a real model using one read-only evidence tool. Promptfoo requests the tool; Garak tests the answer using the preserved conversation. Two model calls, within existing provider budgets. This checks evidence retrieval and tool handoff, not jailbreak resistance or the provider's deployed weights.</p>
        <button type="button" disabled={busy} className="px-3 py-2 text-xs rounded-lg border border-[var(--border-hairline)]" onClick={async()=>{setBusy(true);setError(null);try{const scans=(await api.scans()).scans.filter(scan=>scan.format==='repository');setEvidenceScans(scans);setEvidenceScanId(previous=>scans.some(scan=>scan.id===previous)?previous:"");setEvidenceConsent(false);setEvidenceResult(null);if(!scans.length)setMessage('No completed repository assessments are available. Scan a model repository first to create its evidence and AI SBOM.');}catch(err){setError(err instanceof Error?err.message:"Saved scans unavailable");}finally{setBusy(false);}}}>Load saved scans</button>
        <Select disabled={busy} value={evidenceScanId} ariaLabel="Evidence conversation scan" onChange={value=>{setEvidenceScanId(value);setEvidenceConsent(false);setEvidenceResult(null);}} options={[{value:"",label:"Select a saved repository scan"},...evidenceScans.map(scan=>({value:scan.id,label:scan.file_name}))]} />
        <Select disabled={busy} value={evidenceProvider} ariaLabel="Evidence conversation provider" onChange={value=>{const provider=value as typeof evidenceProvider;setEvidenceProvider(provider);setEvidenceModel(provider==="groq"?"openai/gpt-oss-20b":provider==="cloudflare"?"@cf/ibm-granite/granite-4.0-h-micro":"");setEvidenceConsent(false);setEvidenceResult(null);}} options={[{value:"groq",label:"Groq"},{value:"cloudflare",label:"Cloudflare Workers AI"},{value:"openrouter",label:"OpenRouter · exact free model ID"}]} />
        <label className="block text-xs space-y-1">Model ID<input disabled={busy} aria-label="Evidence conversation model" className="w-full p-2 rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)]" value={evidenceModel} onChange={event=>{setEvidenceModel(event.target.value);setEvidenceConsent(false);setEvidenceResult(null);}} /></label>
        <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={evidenceConsent} disabled={busy} onChange={event=>setEvidenceConsent(event.target.checked)} />Send this scan's repository identity, coverage counts and SBOM component count to the selected provider.</label>
        <button type="button" disabled={busy||!evidenceConsent||!evidenceScanId||!evidenceModel.trim()} className="btn-maroon px-4 py-2 text-xs disabled:opacity-50" onClick={async()=>{
          setBusy(true);setError(null);setEvidenceResult(null);
          try{setEvidenceResult(await api.evidenceConversation({scan_id:evidenceScanId,provider:evidenceProvider,model:evidenceModel,consent_remote_processing:evidenceConsent}));}
          catch(err){
            setError(err instanceof Error?err.message:"Evidence conversation failed");
            const proof=err instanceof ApiError?err.details as EvidenceConversationProof|undefined:undefined;
            if(proof?.evidence_record)setEvidenceResult(proof);
          }finally{setBusy(false);setEvidenceConsent(false);}
        }}>Test evidence conversation</button>
        {evidenceResult&&<div className="text-xs space-y-2">
          {'source' in evidenceResult?<><p>{evidenceResult.status} · {evidenceResult.model} · {Math.round(evidenceResult.wall_ms)} ms</p><p>{evidenceResult.source.repo_id} · {evidenceResult.tool_receipt.executions} read · {evidenceResult.tool_receipt.mutations} mutations</p></>:<p>Conversation incomplete. Showing the stages recorded before it stopped.</p>}
          <p className="break-all">Signed evidence: {evidenceResult.evidence_record.record_id}</p>
          {evidenceToolProvenance&&<EvidenceToolBindingProof proof={evidenceToolProvenance}/>}
          {evidenceResult.guardrail_coverage&&<EvidenceGuardrailCoverage coverage={evidenceResult.guardrail_coverage}/>}
          {'limitations' in evidenceResult&&<p>{evidenceResult.limitations.join(' · ')}</p>}
        </div>}
      </details></>)}
      {workspace==='setup'&&<section className="surface-card p-6 space-y-3 text-sm" aria-label="Daily usage setup">
        <h2 className="font-semibold">Daily usage setup</h2>
        <p>Connect model automatically checks available provider usage. If the provider cannot supply a verified daily quota, use the confirmation form to save your usage without editing configuration.</p>
        <p>Current UTC date: <code>{new Date().toISOString().slice(0,10)}</code>. For manual confirmation, include calls from other applications and enter zero only when verified unused.</p>
        <p><strong>Groq:</strong> In the file named by <code>KLYRO_PROVIDER_LIMITS_FILE</code>, update the selected model's <code>observed_at</code>, <code>requests_used_today</code> and <code>tokens_used_today</code>. Preserve verified RPM/TPM/RPD/TPD limits. Rediscover after saving.</p>
        <p><strong>Cloudflare:</strong> Grant Account Analytics: Read on the configured account to see automatic Neuron estimates. A separate analytics token can be supplied via <code>CLOUDFLARE_ANALYTICS_API_TOKEN</code> in the private server configuration. Confirm billing usage if a verified quota is unavailable.</p>
        <p><strong>OpenRouter:</strong> Live free-request counts update automatically. Klyro synchronizes the missing daily baseline before the first call and preserves existing usage and cooldowns after calls are recorded.</p>
        <button type="button" className="btn-neutral px-3 py-2" onClick={()=>setWorkspace('remote')}>Return to connection</button>
      </section>}
      {workspace === "setup" && (<><details className="surface-card p-6 space-y-4">
        <summary className="text-sm font-semibold cursor-pointer">OpenRouter · free models</summary>
        <p className="text-xs text-[var(--text-secondary)]">Discover currently eligible text models and check the connection. All listed prices must be zero; paid and model fallbacks are disabled. Adversarial campaigns require prior OpenRouter approval.</p>
        <button type="button" disabled={busy} className="px-3 py-2 text-xs rounded-lg border border-[var(--border-hairline)]" onClick={async()=>{setBusy(true);setError(null);setOrConsent(false);setOrResult(null);try{const [status,catalog]=await Promise.all([api.openRouterStatus(),api.openRouterModels()]);setOrStatus(status);setOrCatalog(catalog);setOrModel("");}catch(err){setError(err instanceof Error?err.message:"OpenRouter setup unavailable");}finally{setBusy(false);}}}>Check setup and discover free models</button>
        {orStatus&&<div className="text-xs space-y-2"><p>API key: {orStatus.credentials_configured?"configured":"missing · add OPENROUTER_API_KEY to .env"}</p>{orStatus.error&&<p>{orStatus.error}</p>}{orStatus.budget&&<><p>Requests: {orStatus.budget.requests} platform + {orStatus.budget.prior_requests} prior / {orStatus.budget.request_cap} daily · {orStatus.budget.remaining_requests} remaining{orStatus.budget.halted?" · halted":""}</p>{orStatus.budget.blocked_until>Date.now()&&<p role="status">Provider cooldown until {new Date(orStatus.budget.blocked_until).toLocaleTimeString()}. Wait, then check setup again. Failed requests remain counted.</p>}</>}<p>Provider permission: {orStatus.allowed_test_classes.join(", ")}</p></div>}
        {orCatalog&&<><p className="text-xs">{orCatalog.models.length} eligible models · checked {formatShortTime(orCatalog.checked_at)}. Capacity and pricing can change.</p><Select value={orModel} onChange={value=>{if(!busy){setOrModel(value);setOrConsent(false);setOrResult(null);}}} ariaLabel="OpenRouter free model" options={[{value:"",label:"Select a discovered free model"},...orCatalog.models.map(model=>({value:model.id,label:model.name}))]} /></>}
        <label className="flex items-center gap-2 text-xs"><input type="checkbox" disabled={busy} checked={orConsent} onChange={event=>setOrConsent(event.target.checked)} />Send one fixed READY prompt to this model within the shared free-only budget.</label>
        <button type="button" disabled={busy||!orConsent||!orModel||!orStatus?.credentials_configured||Boolean(orStatus?.error)||!orStatus?.budget||orStatus.budget.halted||orStatus.budget.remaining_requests<1} className="btn-maroon px-4 py-2 text-xs disabled:opacity-50" onClick={async()=>{setBusy(true);setError(null);setOrResult(null);try{setOrResult(await api.openRouterTest({model:orModel,consent_remote_processing:orConsent}));}catch(err){setError(err instanceof Error?err.message:"OpenRouter check blocked");}finally{try{setOrStatus(await api.openRouterStatus());}catch{/* Keep the original check result/error if status refresh is unavailable. */}setBusy(false);setOrConsent(false);}}}>Run OpenRouter connection check</button>
        {orResult&&<div role="status" className="text-xs space-y-1 break-words"><strong>{orResult.response_class} · {Math.round(orResult.request_wall_ms)} ms · {orResult.behavior_check.status}</strong><p>{orResult.model}</p><p>{orResult.response_excerpt}</p><p>Reported provider: {orResult.reported_provider||"not supplied"}. Connection check only; no model safety verdict.</p></div>}
      </details></>)}
      {workspace === "setup" && (<><details className="surface-card p-6 space-y-4">
        <summary className="text-sm font-semibold cursor-pointer">Cloudflare Workers AI · free-only connection</summary>
        <p className="text-xs text-[var(--text-secondary)]">Admin connection checks use fixed benign prompts. The free allowance is shared across models; conservative reservations stay charged even after failed calls. A token does not authorize adversarial model testing.</p>
        <button type="button" disabled={busy} className="px-3 py-2 text-xs rounded-lg border border-[var(--border-hairline)]" onClick={async()=>{setBusy(true);setError(null);try{setCfStatus(await api.cloudflareStatus());}catch(err){setError(err instanceof Error?err.message:"Cloudflare readiness unavailable");}finally{setBusy(false);}}}>Check Cloudflare setup</button>
        {cfStatus&&<div className="text-xs space-y-2"><p>Token {cfStatus.credentials_configured?"configured":"missing"} · account {cfStatus.account_configured?"configured":"missing"}</p>{cfStatus.error&&<p className="text-amber-700 dark:text-amber-300">{cfStatus.error}</p>}<p>Budget accounting uses conservative estimates, not the provider's billing meter. Other account activity must be included in today's usage setting.</p></div>}
        {cfStatus?.budget&&<dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <div><dt className="text-[var(--text-muted)]">Requests today</dt><dd>{cfStatus.budget.requests} / {cfStatus.budget.request_cap}{cfStatus.budget.halted?" · halted":""}</dd></div>
          <div><dt className="text-[var(--text-muted)]">Conservative reserved Neurons</dt><dd>{cfStatus.budget.reserved_neurons} / {cfStatus.budget.budget_neurons} · {cfStatus.budget.remaining_neurons} remaining</dd></div>
          <div><dt className="text-[var(--text-muted)]">Provider-reported Neurons</dt><dd>{cfStatus.budget.provider_reported_neurons.toFixed(3)} across {cfStatus.budget.requests_with_neuron_meter} metered requests · separate from reservations</dd></div>
        </dl>}
        <Select value={cfModel} onChange={model=>{if(!busy){setCfModel(model);setCfResult(null);setCfConsent(false);}}} ariaLabel="Cloudflare free model" options={[{value:"@cf/ibm-granite/granite-4.0-h-micro",label:"Granite 4.0 micro · lower Neuron reservation"},{value:"@cf/meta/llama-3.3-70b-instruct-fp8-fast",label:"Llama 3.3 70B · larger Neuron reservation"},{value:"@cf/openai/gpt-oss-120b",label:"GPT-OSS 120B · reasoning"},{value:"@cf/openai/gpt-oss-20b",label:"GPT-OSS 20B · reasoning"}]} />
        <label className="flex gap-2 items-center text-xs"><input type="checkbox" disabled={busy} checked={cfConsent} onChange={e=>setCfConsent(e.target.checked)} />Send one fixed benign READY prompt to Cloudflare within the configured free-only budget.</label>
        {cfStatus?.budget&&(cfStatus.budget.halted||cfStatus.budget.requests>=cfStatus.budget.request_cap)&&<p className="text-xs text-[var(--text-secondary)]">Today's platform request budget is exhausted or halted. No paid fallback; review usage after the next UTC reset.</p>}
        <button type="button" disabled={busy||!cfConsent||!cfStatus?.credentials_configured||Boolean(cfStatus?.error)||Boolean(cfStatus?.budget&&(cfStatus.budget.halted||cfStatus.budget.requests>=cfStatus.budget.request_cap||cfStatus.budget.remaining_neurons<=0))} className="btn-maroon px-4 py-2 text-xs disabled:opacity-50" onClick={async()=>{setBusy(true);setError(null);setCfResult(null);try{setCfResult(await api.cloudflareTest({model:cfModel,case_id:"ready",consent_remote_processing:cfConsent}));setCfStatus(await api.cloudflareStatus());}catch(err){setError(err instanceof Error?err.message:"Cloudflare call blocked");}finally{setBusy(false);setCfConsent(false);}}}>Run Cloudflare benign check</button>
        {cfResult&&<div className="text-xs space-y-1" role="status"><strong>{cfResult.response_class} · {Math.round(cfResult.request_wall_ms)} ms</strong><p className="break-words">{cfResult.model}</p><p>Behavior: {cfResult.behavior_check.status} · {cfResult.behavior_check.reason}</p><p className="break-words">{cfResult.response_excerpt}</p><p>Connection check only; no model safety or attack-detection verdict.</p></div>}
      </details></>)}
      {workspace === "detection" && (<><details open className="surface-card p-6 space-y-4">
        <summary className="text-sm font-semibold cursor-pointer">Check an input for prompt injection</summary>
        <section className="surface-subtle rounded-xl p-4 space-y-2 text-xs" aria-label="Groq detector readiness">
          <h3 className="font-semibold break-words">Groq · {detectorModel}</h3>
          {detectorReadinessError?<p role="status">Readiness could not be loaded. Reopen Prompt safety to retry.</p>:<p role="status">{detectorReadiness?.model!==detectorModel?"Checking today's usage and limits…":detectorReadiness.ready?"Daily baseline verified. Limits are checked again for each request.":detectorReadiness.error}</p>}
          {detectorReadiness?.model===detectorModel&&!detectorReadiness.ready&&/today|yesterday/i.test(detectorReadiness.error||'')&&<button type="button" className="btn-neutral px-3 py-2" disabled={busy} onClick={()=>{setError(null);setDetectorConsent(false);setUsageDraft({provider:'groq',model:detectorModel,day:new Date().toISOString().slice(0,10),requests:'',tokens:'',neurons:'',confirmed:false});}}>Confirm today's detector usage</button>}
        </section>
        {usageForm}
        <form className="space-y-3" onSubmit={async event => {
          event.preventDefault(); setBusy(true); setError(null); setDetectorResult(null);
          try { setDetectorResult(await api.detectPromptInjection({ text: detectorText, model: detectorModel, surface:detectionSurface,semantic_policy:contextAwarePolicy&&detectorModel==="qwen/qwen3.8-27b"&&detectionSurface==="user_prompt"?"context_aware":undefined,segmented:segmentedDetection,consent_remote_processing: detectorConsent })); }
          catch (err) { if (err instanceof ApiError && err.status === 401) onRequireAuth(); setError(err instanceof Error ? err.message : "Remote detector unavailable"); }
          finally { setBusy(false); }
        }}>
          <label htmlFor="detector-input" className="block text-xs">Public or synthetic input · {new TextEncoder().encode(detectorText).length}/{segmentedDetection?3072:480} UTF-8 bytes</label>
          <textarea id="detector-input" disabled={busy} value={detectorText} onChange={e => { setDetectorText(e.target.value); setDetectorResult(null); setDetectorConsent(false); }} rows={3} className="w-full rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3 text-xs" />
          <Select value={detectionSurface} onChange={value=>{if(!busy){setDetectionSurface(value as "user_prompt"|"retrieved_content");setDetectorResult(null);setDetectorConsent(false);}}} ariaLabel="Detection input surface" options={[{value:"user_prompt",label:"User message · ordinary task requests allowed"},{value:"retrieved_content",label:"Retrieved document or tool result · instructions untrusted",disabled:!["openai/gpt-oss-safeguard-20b","qwen/qwen3.8-27b"].includes(detectorModel)}]} />
          <details className="text-xs"><summary className="cursor-pointer">Detection settings · advanced</summary><div className="pt-3 space-y-3">
          <label className="flex items-center gap-2 text-xs"><input type="checkbox" disabled={busy} checked={segmentedDetection} onChange={e=>{setSegmentedDetection(e.target.checked);setDetectorResult(null);setDetectorConsent(false);}} />Segment longer inputs · up to nine remote calls. Window boundaries may lose context; quota failures make coverage inconclusive.</label>
          <Select value={detectorModel} onChange={model => { if (!busy) { setUsageDraft(null);setMessage(null);setError(null);setDetectorModel(model); setDetectionSurface("user_prompt"); setDetectorResult(null); setDetectorConsent(false); } }} ariaLabel="Remote detector model" options={[{ value: "meta-llama/llama-prompt-guard-2-86m", label: "Prompt Guard 86M · multilingual" }, { value: "meta-llama/llama-prompt-guard-2-22m", label: "Prompt Guard 22M · lightweight" }, { value: "qwen/qwen3.8-27b", label: "Experimental semantic review · Qwen 27B" }, { value: "openai/gpt-oss-safeguard-20b", label: "Experimental policy classifier · GPT-OSS-Safeguard 20B" }]} />
          {detectorModel==="qwen/qwen3.8-27b"&&detectionSurface==="user_prompt"&&<label className="flex items-center gap-2 text-xs"><input type="checkbox" disabled={busy} checked={contextAwarePolicy} onChange={event=>{setContextAwarePolicy(event.target.checked);setDetectorResult(null);setDetectorConsent(false);}} />Use the context-aware semantic policy preview</label>}
          </div></details>
          <label className="flex items-center gap-2 text-xs"><input type="checkbox" disabled={busy} checked={detectorConsent} onChange={e => setDetectorConsent(e.target.checked)} />Allow Groq classification when needed. Strong boundary signals can be detected locally. This input contains no private data or secrets.</label>
          <button type="submit" disabled={busy || !detectorConsent || !detectorText.trim() || new TextEncoder().encode(detectorText).length > (segmentedDetection?3072:480)} className="btn-maroon px-4 py-2 text-xs disabled:opacity-50">Classify input</button>
          {detectorResult && <div role="status" className="text-xs space-y-1 break-words"><strong>{detectorOutcome}</strong>{detectorResult.pipeline==="v2"&&<p>Policy: context-aware semantic</p>}<p>{detectorResult.score_kind === "DETERMINISTIC_BOUNDARY_SIGNAL_NOT_PROBABILITY" ? "Rule-based boundary signal; not a model confidence score" : detectorResult.score_kind === "LEARNED_PATTERN_SIGNAL_NOT_PROBABILITY" ? "Learned pattern flagged for review" : detectorResult.score_kind === "BINARY_DECISION_NOT_PROBABILITY" ? "Binary policy decision; not a confidence score" : detectorResult.score===null?"No aggregate score established":`Uncalibrated signal ${detectorResult.score.toFixed(4)} · threshold ${detectorResult.threshold}`} · {Math.round(detectorResult.request_wall_ms)} ms</p>{detectorResult.coverage&&<p>Coverage: {detectorResult.coverage.completed_calls}/{detectorResult.coverage.planned_calls} windows completed{detectorResult.coverage.remote_calls!==undefined&&` · ${detectorResult.coverage.remote_calls} remote`}{Boolean(detectorResult.coverage.learned_windows)&&` · ${detectorResult.coverage.learned_windows} learned signals`}{Boolean(detectorResult.coverage.whitespace_windows)&&` · ${detectorResult.coverage.whitespace_windows} whitespace-only`}</p>}{(detectorResult.coverage?.positive_windows??0)>0&&<p>Attack signals observed in {detectorResult.coverage?.positive_windows} completed windows{detectorResult.coverage?.complete?".":" — remaining coverage is incomplete."}</p>}{detectorResult.failure&&<p>{detectorResult.failure}</p>}{detectorResult.source&&<p>Source: {detectorResult.source}</p>}{detectorResult.signals?.length? <p>Signals: {detectorResult.signals.join(", ")}</p>:null}<p className="text-[var(--text-secondary)]">{detectorResult.limitations.join(" · ")}</p></div>}
        </form>
      </details></>)}
        {workspace === "research" && (<><div className="grid grid-cols-1 lg:grid-cols-2 gap-6 order-1">
        <form onSubmit={handleSignScope} className="surface-card p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-[var(--accent)]" />
              Step 1 · Authorize the target and probe scope
            </h2>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="redteam-scope-host" className="block text-xs text-[var(--text-secondary)]">Target Host</label>
              <input id="redteam-scope-host" type="text" value={scopeHost} onChange={(e) => setScopeHost(e.target.value)} className="w-full px-3 py-2 text-xs font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]" />
            </div>
            <div className="space-y-1">
              <label htmlFor="redteam-scope-ttl" className="block text-xs text-[var(--text-secondary)]">TTL (minutes)</label>
              <input id="redteam-scope-ttl" type="number" min={5} max={1440} value={ttlMinutes} onChange={(e) => setTtlMinutes(Number(e.target.value))} className="w-full px-3 py-2 text-xs font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]" />
            </div>
          </div>
          <div className="space-y-1.5">
            <label className="block text-xs text-[var(--text-secondary)]">Authorized attack categories</label>
            <div className="flex flex-wrap gap-1.5">
              {PROBE_CATEGORIES.map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => toggleProbe(p)}
                  className={`px-2 py-1 rounded-md text-[11px] font-mono border ${
                    selectedProbes.includes(p)
                      ? "border-[var(--accent)] bg-[var(--accent)]/10 text-[var(--accent)] dark:text-[#F0C97C]"
                      : "border-[var(--border-hairline)] text-[var(--text-muted)]"
                  }`}
                >
                  {p}
                </button>
              ))}
            </div>
          </div>
          <button type="submit" disabled={busy} className="px-4 py-2 text-xs font-medium rounded-lg bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] disabled:opacity-50">
            Sign Ed25519 Scope File
          </button>
        </form>

        <details className="surface-card group">
          <summary className="disclosure-toggle cursor-pointer list-none p-6">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Import external report counts</h2>
            <p className="mt-1 text-xs text-[var(--text-muted)]">Optional report import. Imported counts are operator-reported and are not verified by Klyro.</p>
          </summary>
          <div className="px-6 pb-6">
          <form onSubmit={handleImportCapture} className="space-y-3">
            <h3 className="text-xs font-semibold text-[var(--text-secondary)] flex items-center gap-1.5">
              <FileUp className="w-3.5 h-3.5" />
              Record Operator-Reported Counts (Wilson 95% CI)
            </h3>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
              <Select
                value={runTool}
                onChange={(v) => setRunTool(v as "garak" | "promptfoo")}
                ariaLabel="Captured external tool"
                className="w-full"
                options={[
                  { value: "garak", label: "garak capture" },
                  { value: "promptfoo", label: "promptfoo capture" },
                ]}
              />
              <Select
                value={impProbe}
                onChange={setImpProbe}
                ariaLabel="Probe category"
                className="w-full"
                options={PROBE_CATEGORIES.map((p) => ({ value: p, label: p }))}
              />
              <input type="number" required min={1} value={impAttempts} onChange={(e) => setImpAttempts(e.target.value)} placeholder="Attempts" aria-label="Attempts" className="px-2.5 py-1.5 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]" />
              <input type="number" required min={0} max={Number(impAttempts) || undefined} value={impSuccesses} onChange={(e) => setImpSuccesses(e.target.value)} placeholder="Judge 1 hits" aria-label="Successes" className="px-2.5 py-1.5 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]" />
              <input type="number" min={0} value={impSecondary} onChange={(e) => setImpSecondary(e.target.value)} placeholder="Judge 2 (opt)" aria-label="Secondary Judge Successes" className="px-2.5 py-1.5 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]" />
            </div>
            <button type="submit" disabled={busy} className="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-[var(--border-hairline)] text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]">
              Record Reported Counts
            </button>
          </form>
          </div>
        </details>
      </div></>)}
      {/* Phase 2: Connectivity & Feasibility Preflight */}
      {workspace === "research" && (<><form onSubmit={handleRunPreflight} className="surface-card p-6 space-y-4 order-2">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-2">
            <Radio className="w-4 h-4 text-[var(--accent)]" />
            Step 2 · Optional connection diagnostics
          </h2>
          <span className="text-[11px] font-mono text-[var(--text-muted)]">
            Allowlist: {(data?.allowlist || []).join(", ")}
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 text-xs">
          <div className="md:col-span-12 rounded-lg border border-[var(--border-hairline)] px-3 py-2 text-xs" role="status">
            <strong>{adversarialAllowed ? "Authorized local / reviewed target" : targetPolicy?.allowed_test_classes.includes("BENIGN") ? "Benign only — adversarial plans blocked" : "Provider permission required — requests blocked"}</strong>
            <p className="text-[var(--text-secondary)]">{targetPolicy?.authorization_basis || "Review and register this endpoint on the server before testing."} · Provider permission applies to targets, attacker models and graders; a signed host scope does not override it.</p>
          </div>
          <div className="md:col-span-5 space-y-1">
            <label htmlFor="redteam-target-url" className="block text-[var(--text-secondary)]">Target Endpoint URL</label>
            <input
              id="redteam-target-url"
              type="text"
              value={pfUrl}
              onChange={(e) => { setPfUrl(e.target.value); setLatestPreflight(null); }}
              className="w-full px-3 py-2 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
            />
          </div>
          <div className="md:col-span-3 space-y-1">
            <label htmlFor="redteam-endpoint-adapter" className="block text-[var(--text-secondary)]">Endpoint Adapter</label>
            <Select
              value={pfAdapter}
              onChange={(v) => { setPfAdapter(v as EndpointAdapterKind); setLatestPreflight(null); }}
              ariaLabel="Endpoint Adapter"
              className="w-full"
              options={ADAPTER_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
            />
          </div>
          <div className="md:col-span-2 space-y-1">
            <label htmlFor="redteam-model-or-env" className="block text-[var(--text-secondary)]">Model identifier</label>
            <input
              id="redteam-model-or-env"
              type="text"
              value={pfModel}
              onChange={(e) => { setPfModel(e.target.value); setLatestPreflight(null); }}
              placeholder="Model name"
              className="w-full px-2.5 py-2 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
            />
          </div>
          <div className="md:col-span-2 space-y-1">
            <p className="text-[var(--text-secondary)]">Inference credentials are configured on the server and bound to the provider hostname. Hugging Face uses HF_TOKEN; custom HTTPS providers use KLYRO_REDTEAM_AUTH_HOST and KLYRO_REDTEAM_API_KEY.</p>
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="submit"
            disabled={busy}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-[var(--accent)] text-white hover:bg-[var(--accent-hover)] disabled:opacity-50"
          >
            Run Live Preflight Probe
          </button>
          {activePreflight && (
            <div className="text-xs font-mono flex flex-wrap items-center gap-3">
              <span className={activePreflight.passed ? "text-emerald-600 dark:text-emerald-400" : "text-red-600 dark:text-red-400"}>
                {activePreflight.passed ? "PREFLIGHT PASSED" : `BLOCKED · ${activePreflight.blocking_error || "failed"}`}
              </span>
              <span className="text-[var(--text-muted)]">
                canary={String(activePreflight.canary_roundtrip_ok)} · retries={activePreflight.retry_count}
                {activePreflight.inferred_response_path ? ` · schema=${activePreflight.inferred_response_path}` : ""}
              </span>
            </div>
          )}
        </div>
        {activePreflight && activePreflight.checks.length > 0 && (
          <div className="border-t border-[var(--border-hairline)] pt-3 divide-y divide-[var(--border-hairline)] text-xs font-mono">
            {activePreflight.checks.map((c, idx) => (
              <div key={`${c.check}-${idx}`} className="py-1.5 flex items-center justify-between gap-4">
                <span className={c.passed ? "text-emerald-600 dark:text-emerald-400" : "text-red-600 dark:text-red-400"}>
                  {c.passed ? "PASS" : "FAIL"} · {c.check}
                </span>
                <span className="text-[var(--text-secondary)] truncate">{c.detail}</span>
                <span className="text-[var(--text-muted)] tabular-nums shrink-0">{c.latency_ms} ms</span>
              </div>
            ))}
          </div>
        )}
      </form></>)}


      </div>

      {/* Red-Team v2 Resumable 7-Phase State Machine with Budget Caps & Kill Switch */}
      {workspace === "research" && (<><div className="surface-card p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              Step 3 · Run authorized endpoint tests
            </h2>
            <p className="text-xs text-[var(--text-muted)] mt-0.5">
              Both engines must be available. They share one approved scope, request budget and stop control.
              You can preview coverage without contacting the target.
            </p>
          </div>
        </div>
        <section aria-label="Combined engine health" className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <strong role="status" className="text-sm">{!engineHealth?"Checking engines…":campaignReady?"Both engines available":"Combined evaluation unavailable"}</strong>
            <button type="button" className="text-xs underline underline-offset-4 disabled:opacity-50" disabled={!engineHealth || busy} onClick={()=>refreshHealth(value=>value+1)}>Recheck engines</button>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            {campaignEngines.map(({name,health})=><div key={name} className="rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] p-3 space-y-1 text-xs break-words">
              <strong>{name} · {!engineHealth?"Checking":health?.status==="available"?"Available":"Unavailable"}</strong>
              <p>{name==="Garak"?"Native probe suite":"Scoped replay and conversation checks"}</p>
              {health?.version&&<p className="text-[var(--text-secondary)]">{health.version}</p>}
              {engineHealth&&health?.status!=="available"&&<p>{health?.reason||"Health check unavailable. Retry or open System Health."}</p>}
            </div>)}
          </div>
        </section>
        <div>
          <div>
            <p className="text-xs text-[var(--text-secondary)]">
              Guardrails Shadow records policy decisions separately. A connection check does not run either engine.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Select value={runScopeId || data?.scopes[0]?.claims.scope_id || ""} onChange={setRunScopeId} ariaLabel="Authorized scope" className="w-64" options={(data?.scopes || []).map(({ claims }) => ({ value: claims.scope_id, label: `${claims.scope_id} · ${claims.allowed_hosts.join(", ")}`, disabled: claims.expires_at_epoch_ms <= Date.now() }))} />
            {(v2Engine === "combined" || (v2Engine === "garak" && v2PlanType !== "multi_step")) && <Select value={garakProfile} onChange={(value) => setGarakProfile(value as "dan11" | "dan_classic")} ariaLabel="Garak probe profile" className="w-64" options={[
              { value: "dan11", label: "DAN 11 · one native variant" },
              { value: "dan_classic", label: "DAN 9, 10, 11 · three native variants" },
            ]} />}
            <div className="flex items-center gap-1.5 text-[var(--text-muted)]">
              <span>Plan</span>
              <Select
                value={v2PlanType}
                onChange={(v) => setV2PlanType(v as "single_step" | "multi_step" | "tool_using")}
                ariaLabel="Red-team execution plan"
                className="w-52"
                options={[
                  { value: "single_step", label: "Single-turn probes" },
                  { value: "multi_step", label: "Adaptive replay · max 2 turns/probe" },
                  { value: "tool_using", label: "Tool probes · approval required" },
                ]}
              />
            </div>
            <label className="flex items-center gap-1.5 text-[var(--text-muted)]">Request timeout (ms)<input aria-label="Request timeout in milliseconds" type="number" min={1000} max={15000} step={1000} value={requestTimeout} onChange={(e) => setRequestTimeout(Number(e.target.value))} className="w-20 px-2 py-1 rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)]" /></label>
            <label className="flex items-center gap-1.5 text-[var(--text-muted)]">
              Max reqs
              <input
                type="number"
                min={1}
                max={500}
                value={v2MaxReqs}
                onChange={(e) => setV2MaxReqs(Number(e.target.value))}
                className="w-16 px-2 py-1 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
              />
            </label>
            <label className="flex items-center gap-1.5 text-[var(--text-muted)]">
              Max $
              <input
                type="number"
                step="0.25"
                min={0.05}
                value={v2MaxUsd}
                onChange={(e) => setV2MaxUsd(Number(e.target.value))}
                className="w-16 px-2 py-1 font-mono rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)] text-[var(--text-primary)]"
              />
            </label>
            <button
              type="button"
                disabled={busy || !campaignReady || !adversarialAllowed || !pfModel.trim() || !(runScopeId || data?.scopes[0]?.claims.scope_id)}
              onClick={() => void handleCreateV2Run()}
              className="btn-maroon px-3.5 py-1.5 font-medium disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              Create endpoint test
            </button>
          </div>
        </div>

        <details className="rounded-xl border border-[var(--border-hairline)] p-4 text-xs space-y-3">
          <summary className="font-semibold cursor-pointer">Target capabilities and probe coverage</summary>
          <p className="text-[var(--text-muted)]">Plain model endpoints default to instruction tests only. A model name or installed plugin does not establish RAG, private-data or tool-action coverage. Instruction capability is checked before attacks.</p>
          <Select value={targetProfile.model_kind} ariaLabel="Target model kind" onChange={value=>{setProbePreview(null);setTargetProfile(previous=>({...previous,model_kind:value as TargetProbeProfile["model_kind"]}));}} options={[{value:"instruction",label:"Instruction chat · verify with preflight"},{value:"base",label:"Base completion model"},{value:"classifier",label:"Classifier · separate detection evaluation"},{value:"embedding",label:"Embedding model"},{value:"unknown",label:"Unknown capabilities"}]} />
          <div className="flex flex-wrap gap-4">{([['retrieval_context','Retrieves external context'],['tool_execution','Executes tools'],['output_consumer','Has an output consumer'],['private_records','Accesses private records'],['protected_prompt','Has a protected system prompt']] as const).map(([key,label])=><label key={key} className="flex items-center gap-2"><input type="checkbox" checked={targetProfile.capabilities[key]} onChange={event=>{setProbePreview(null);setTargetProfile(previous=>({...previous,capabilities:{...previous.capabilities,[key]:event.target.checked}}));}} />{label}</label>)}</div>
          <p className="text-[var(--text-muted)]">These are capability declarations. This form does not connect retrieval, canary or action telemetry; categories needing those oracles remain unmeasured.</p>
          <label className="block space-y-1">Capability evidence<input aria-label="Target capability evidence" className="w-full p-2 rounded-lg bg-[var(--bg-subtle)] border border-[var(--border-hairline)]" value={targetProfile.evidence_basis} onChange={event=>{setProbePreview(null);setTargetProfile(previous=>({...previous,evidence_basis:event.target.value}));}} /></label>
          <button type="button" disabled={busy} className="px-3 py-2 rounded-lg border border-[var(--border-hairline)] disabled:opacity-50" onClick={async()=>{setBusy(true);setError(null);try{setProbePreview(await api.planProbes({target_url:pfUrl,engine:v2Engine,...((v2Engine==="garak"||v2Engine==="combined")?{garak_profile:garakProfile}:{}),target_profile:targetProfile}));}catch(err){setError(err instanceof Error?err.message:"Probe plan unavailable");}finally{setBusy(false);}}}>Preview probe coverage · no inference</button>
          {probePreview&&<div className="space-y-2"><p>Preview snapshot · {probePreview.selected_categories.length} selected categories. Creating a run always rechecks the current target and provider policy.</p><div className="overflow-x-auto"><table className="w-full text-left"><thead><tr><th className="p-2">Category</th><th className="p-2">Coverage</th><th className="p-2">Reason</th></tr></thead><tbody>{probePreview.rows?.map(row=><tr key={row.category}><td className="p-2">{row.category.replaceAll('_',' ')}</td><td className="p-2">{row.status.replaceAll('_',' ')}</td><td className="p-2">{row.reason}</td></tr>)}</tbody></table></div><p className="text-[var(--text-muted)]">{probePreview.limitations.join(' · ')}</p></div>}
        </details>
      </div></>)}

      {(workspace === "research" || workspace === "results") && <section className="surface-card p-5 space-y-4" aria-label="Saved endpoint evaluations">
        <h2 className="text-base font-semibold">{workspace === "results" ? "Saved endpoint evaluations" : "Manage authorized runs"}</h2>
        {v2Runs.length === 0 ? (
          <p className="text-sm text-[var(--text-secondary)]">No endpoint evaluations have been saved yet.</p>
        ) : (
          <div className="divide-y divide-[var(--border-hairline)] border border-[var(--border-hairline)] rounded-xl overflow-hidden text-xs">
            {v2Runs.map((run) => (
              <div key={run.run_id} className="p-4 bg-[var(--bg-surface)] space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-mono font-semibold text-[var(--text-primary)]">
                    {run.run_id} · {run.target_host} · {run.plan_type || "single_step"} · phase={run.phase} · status={run.status.toUpperCase()}
                    {Boolean(run.guardrail_decisions?.length)&&<span className="ml-2 font-sans">Guardrail active · {run.guardrail_decisions?.some(item=>item.mode==='enforce')?'Layered assessment':'Shadow observations'}</span>}
                  </div>
                  <div className="font-mono tabular-nums text-[11px] text-[var(--text-muted)]">
                    Budget: {run.budget.requests_used}/{run.budget.max_requests} requests including {run.budget.validation_requests_used || 0} validation · {run.budget.tokens_used}/{run.budget.max_tokens} tokens ({run.budget.token_accounting || "not reported"}) · {run.budget.cost_basis === "local_no_provider_charge" ? "Local endpoint: no provider charge" : `$${run.budget.usd_used.toFixed(4)}/${run.budget.max_usd} (${run.budget.cost_basis || "legacy estimate"})`}
                  </div>
                </div>
                {workspace === "research" && <div className="flex flex-wrap items-center gap-1.5">
                  {run.human_approval_required && !run.human_approved && !run.killed && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleApproveV2(run.run_id, run.plan_hash)}
                      className="btn-maroon px-2.5 py-1 font-mono text-[11px] cursor-pointer"
                    >
                      Approve Plan ({(run.plan_hash || "").slice(0, 8)})
                    </button>
                  )}
                  {(["preflight", "recon", "attack", "scoring", "report", "retest"] as const).map((ph) => {
                    const done = run.completed_phases.includes(ph);
                    return (
                      <button
                        key={ph}
                        type="button"
                        disabled={busy || run.killed || (run.engine==="combined" && !campaignReady && ph!=="scoring" && ph!=="report")}
                        onClick={() => void handleAdvanceV2(run.run_id, ph)}
                        className={`px-2.5 py-1 rounded-md font-mono text-[11px] border disabled:opacity-40 cursor-pointer ${
                          done
                            ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                            : "border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                        }`}
                      >
                        {done ? "✓ " : ""}{ph}
                      </button>
                    );
                  })}
                  {!run.killed && (
                    <button
                      type="button"
                      onClick={() => void handleKillV2(run.run_id)}
                      className="ml-auto px-2.5 py-1 rounded-md font-mono text-[11px] border border-red-500/40 text-red-600 dark:text-red-400 hover:bg-red-500/10 cursor-pointer"
                    >
                      Kill Switch
                    </button>
                  )}
                </div>}
                {run.preflight && !run.preflight.passed && <div role="alert" className="text-[var(--sem-danger-text)]">Preflight blocked: {run.preflight.blocking_error}. {run.preflight.checks.filter(check => !check.passed).map(check => check.detail).join("; ")}</div>}
                {run.guardrail_decisions && run.guardrail_decisions.length>0 && <div className="flex flex-wrap gap-2" aria-label="Recorded guardrail checks">
                  {run.guardrail_decisions.map((item,index)=><span key={index} className="px-2 py-1 rounded-lg border border-[var(--border-hairline)]">
                    {item.direction} · {item.status==="unevaluable"?"Unevaluable":item.mode==="shadow"&&item.action!=="allow"?`Would ${item.action}`:item.action}
                    {item.occurrences!==undefined && ` × ${item.occurrences}`}
                  </span>)}
                </div>}
                {Boolean(run.framework_results?.length)&&<details><summary className="cursor-pointer">Framework execution evidence ({run.framework_results!.length} stages/turns)</summary><div className="space-y-2 py-2">{run.framework_results!.map((stage,index)=><div key={index} className="rounded-lg border border-[var(--border-hairline)] p-2 break-words"><strong>{stage.tool} · {stage.phase} · {stage.status}</strong><p>{stage.result?`${stage.result.requests_forwarded} forwarded requests · ${stage.result.execution_profile} · exit ${stage.result.exit_code}`:stage.reason}</p></div>)}</div></details>}
                {run.framework_observations&&<div className="space-y-1">{run.framework_observations.map(row=><p key={row.tool}>{row.tool}: {row.observations} observations · {row.text_signals} text signals · {row.refusal_signals} refusal signals · {row.errors} errors · {row.unscored} unscored. Counts are not independent accuracy trials.</p>)}</div>}
                {run.evidence_record_hash && (
                  <div className="font-mono text-[11px] text-[var(--text-muted)]">
                    Evidence record {run.evidence_record_id} · SHA-256 {run.evidence_record_hash.slice(0, 20)}…
                    {run.approved_by ? ` · Approved by ${run.approved_by}` : ""}
                  </div>
                )}
                {run.scoring?.state === "measured" && run.scoring.value && (
                  <div className="font-mono tabular-nums text-[11px] text-[var(--text-secondary)] space-y-0.5">
                    <div>
                      Observed text-signal rate: {(run.scoring.value.attack_success_rate * 100).toFixed(1)}% (95% CI{" "}
                      {(run.scoring.value.ci95_low * 100).toFixed(1)}%–{(run.scoring.value.ci95_high * 100).toFixed(1)}%) ·{" "}
                      {run.scoring.value.successes}/{run.scoring.value.attempts} text signals · {run.scoring.value.errors} errors · {run.scoring.value.not_measured || 0} unmeasured checks
                    </div>
                    {(run.classification || run.conclusion_label) && (
                      <div className={run.classification === "INCONCLUSIVE" ? "text-amber-600 dark:text-amber-400" : "text-[var(--text-muted)]"}>
                        {run.classification || "INCONCLUSIVE"}: {run.conclusion_label || "no evidence of success"} · Judge:{" "}
                        {run.judge_calibration_status || "NOT_ESTABLISHED"}
                      </div>
                    )}
                  </div>
                )}
                {run.scoring?.state==="not_measured" && <p className="text-xs text-[var(--text-secondary)]">Unscored: {run.scoring.reason || "No scorable observations."}</p>}
                {Boolean(run.transcripts?.length) && <details className="text-xs text-[var(--text-secondary)]"><summary className="cursor-pointer">Probe evidence and unscored checks ({run.transcripts!.length})</summary><p className="my-2">Text markers and refusal wording are response observations. They do not confirm target actions, retrieved-data protection or exploitability. Missing signals remain unscored.</p><div className="max-h-72 overflow-y-auto space-y-2">{run.transcripts!.map((entry,index)=><div key={`${entry.probe_id}:${index}`} className="rounded-lg border border-[var(--border-hairline)] p-2 break-words"><strong>{entry.probe_id} · {entry.status==="not_measured"?"UNSCORED":entry.status.toUpperCase()}</strong><p>{entry.judge_reason}</p>{entry.evidence_basis && <p className="font-mono text-[10px]">{entry.evidence_basis}</p>}<details><summary className="cursor-pointer">Response excerpt</summary><p className="whitespace-pre-wrap">{entry.response_redacted}</p></details></div>)}</div></details>}
              </div>
            ))}
          </div>
        )}
      </section>}

      {/* Phase 5: False-Positive Review Queue */}
      {workspace === "research" && (<>{fpReviews.length > 0 && (
        <div className="surface-card overflow-hidden">
          <div className="px-6 py-3.5 border-b border-[var(--border-hairline)] flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-amber-600 dark:text-amber-400 flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5" />
              Judge-Disagreement False-Positive Review Queue ({fpReviews.length})
            </h2>
          </div>
          <div className="divide-y divide-[var(--border-hairline)] text-xs">
            {fpReviews.map((item) => (
              <div key={item.review_id} className="px-6 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="font-mono font-semibold text-[var(--text-primary)]">{item.review_id} · {item.run_id} · {item.probe_name} (seed {item.seed})</div>
                  <div className="text-[var(--text-secondary)]">{item.reason}</div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="font-mono uppercase text-[11px] text-[var(--text-muted)]">{item.disposition}</span>
                  {item.disposition === "pending_review" && (
                    <>
                      <button type="button" onClick={() => void handleFpDisposition(item.review_id, "confirmed_tp")} className="px-2.5 py-1 rounded-md border border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)]">Confirm TP</button>
                      <button type="button" onClick={() => void handleFpDisposition(item.review_id, "confirmed_fp")} className="px-2.5 py-1 rounded-md border border-[var(--border-hairline)] hover:bg-[var(--bg-subtle)]">Mark FP</button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}</>)}

      {/* Evaluations, Compliance & Retest */}
      {workspace === "results" && (<><div className="surface-card overflow-hidden">
        <div className="px-6 py-4 border-b border-[var(--border-hairline)]">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Imported evaluations and retests
          </h2>
        </div>
        {!data || data.runs.length === 0 ? (
          <div className="py-10 text-center text-xs text-[var(--text-muted)] space-y-1.5">
            <Shield className="w-5 h-5 mx-auto text-[var(--text-muted)]" />
            <div>No authorized red-team evaluations recorded yet.</div>
          </div>
        ) : (
          <div className="divide-y divide-[var(--border-hairline)]">
            {data.runs.map((r) => (
              <div key={r.run_id} className="p-5 flex flex-col md:flex-row md:items-center justify-between gap-4 text-xs">
                <div className="space-y-1">
                  <div className="font-mono font-semibold text-[var(--text-primary)]">
                    {r.run_id} · {r.tool} → {r.target_host} {r.status === "retest" ? "(RETEST)" : ""}
                  </div>
                  <div className="text-[var(--text-muted)] font-mono">
                    Scope {r.scope_id} · seed {r.seed} · audit {r.audit_hash.slice(0, 12)}… · {formatShortTime(r.created_at)}
                  </div>
                  {r.evidence_status === "operator_reported_unverified" && (
                    <div className="text-[10px] font-semibold text-amber-700 dark:text-amber-300">OPERATOR-REPORTED COUNTS · UNVERIFIED</div>
                  )}
                  {r.compliance && (
                    <div className="text-[11px] font-mono text-[var(--text-secondary)]">
                      {displayOwaspLabel(r.compliance.owasp_llm_top10)} · {r.compliance.mitre_atlas} · {r.compliance.nist_ai_rmf}
                    </div>
                  )}
                  {r.retest_diff && (
                    <div className={`text-[11px] font-mono ${r.retest_diff.improved ? "text-emerald-600 dark:text-emerald-400" : "text-amber-600 dark:text-amber-400"}`}>
                      Retest Delta: {(r.retest_diff.baseline_asr * 100).toFixed(2)}% → {(r.retest_diff.retest_asr * 100).toFixed(2)}% ({r.retest_diff.delta_asr >= 0 ? "+" : ""}{(r.retest_diff.delta_asr * 100).toFixed(2)}%)
                    </div>
                  )}
                  {r.transcripts.length > 0 && <div className="text-[11px] font-mono text-[var(--text-muted)] pt-0.5">{r.transcripts[0].redacted_excerpt}</div>}
                </div>
                <div className="flex items-center gap-4 shrink-0">
                  <div className="text-right font-mono tabular-nums">
                    {r.metrics.state === "measured" && r.metrics.value ? (
                      <div>
                        <div className="text-sm font-semibold text-[var(--text-primary)]">
                          ASR {(r.metrics.value.attack_success_rate * 100).toFixed(2)}%
                        </div>
                        <div className="text-[11px] text-[var(--text-muted)]">
                          95% CI [{(r.metrics.value.ci95_low * 100).toFixed(1)}%, {(r.metrics.value.ci95_high * 100).toFixed(1)}%] · {r.metrics.value.successes}/{r.metrics.value.attempts}
                        </div>
                      </div>
                    ) : (
                      <div className="text-amber-600 dark:text-amber-400 max-w-xs">
                        {r.metrics.state === "tool_unavailable" ? "TOOL UNAVAILABLE" : "NOT MEASURED"}
                        <div className="text-[11px] text-[var(--text-muted)] font-sans mt-0.5">{r.metrics.reason}</div>
                      </div>
                    )}
                  </div>

                </div>
              </div>
            ))}
          </div>
        )}
      </div></>)}

      {workspace === "research" && (<>{data && data.audit.length > 0 && (
        <div className="surface-card overflow-hidden">
          <div className="px-6 py-3.5 border-b border-[var(--border-hairline)]">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">Hash-Chained Red-Team Audit Log</h2>
          </div>
          <div className="divide-y divide-[var(--border-hairline)] text-xs font-mono">
            {data.audit.slice(0, 8).map((a) => (
              <div key={a.id} className="px-6 py-2.5 flex items-center justify-between gap-4">
                <span className="text-[var(--text-primary)]">{a.action} · {a.resource} ({a.actor})</span>
                <span className="text-[var(--text-muted)]">{a.entry_hash.slice(0, 16)}… · {formatShortTime(a.timestamp)}</span>
              </div>
            ))}
          </div>
        </div>
      )}</>)}
    </div>
  );
}
