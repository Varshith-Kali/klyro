import { exportCycloneDx16 } from "./cyclonedx-export.ts";
import {targetRegistry} from './target-registry.ts';
import {GuardrailStore} from './guardrail-store.ts';
import {registerGuardrailRoutes} from './guardrail-routes.ts';
import {mergeGuardrailDecisions,guardrailsRunSnapshot,withGuardrailContext,type RunGuardrailDecision} from './guardrail-runtime.ts';
import { providerPolicyProfiles } from "./provider-policy.ts";
import { detectPromptInjection, detectPromptInjectionDocument, DEFENSIVE_DETECTOR_MODELS } from "./prompt-injection-detector.ts";
import {repositoryResult} from './repository-result.ts';
import {createApiRateLimit} from './api-rate-limit.ts';
import {isDirectLoopbackRequest} from './local-admin.ts';
import {buildModelReport,renderModelReportHtml} from './model-report.ts';
import {remoteCheckFailure} from './remote-check-error.ts';
import {confirmDailyUsage} from './daily-usage.ts';
import { cloudflareStatus, cloudflareLiveModels } from "./cloudflare-provider.ts";
import {openRouterStatus,openRouterCatalog} from "./openrouter-provider.ts";
import {assessmentEvidence,runEvidenceConversation} from "./evidence-conversation.ts";
import {groqModelReadiness,remoteWorkspace,remoteConnectionCheck} from "./remote-workspace.ts";
import { planTargetProbes, planCombinedTargetProbes, parseTargetProbeProfile } from "./probe-planner.ts";
import { canonicalizeHostname } from "./ssrf.ts";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import express from "express";
import multer from "multer";
import { evaluateFullAccuracyCorpus } from "./accuracy.ts";
import {
  generateProjectMlBom,
  generateProjectMlBomWithOsv,
  validateCycloneDx16Schema,
} from "./aibom-analyzer.ts";
import { brandAliasMiddleware, getBrandConfig, resolveEnv } from "./brand-config.ts";
import { LocalFilesystemObjectStore, SharedResultCache } from "./cache/object-cache.ts";
import { SqliteOsvCacheStore } from "./osv-client.ts";
import { loadConfirmedFpRegistry } from "./pickle-engine.ts";
import { evaluateJudgeAgainstHumanLabels, parseHumanLabeledJsonl } from "./redteam-judge.ts";
import { SqliteEnterpriseQueue } from "./storage/sqlite-queue-adapter.ts";
import { scanRemoteArtifactTiered, type TieredFileScanResult } from "./tiered-range-scanner.ts";
import {
  backupDatabaseFile,
  deleteTenantData,
  exportTenantData,
  getAppliedMigrations,
  initDatabase,
  runRetentionPrune,
} from "./db.ts";
import { runWardenDoctor } from "./doctor.ts";
import { cleanupExpiredPlatformCache, DiskGuardError, getDiskStatus, platformScratchDir } from "./disk-guard.ts";
import {
  createNotification,
  createSchedule,
  dispatchWebhooks,
  evaluateScheduleDrift,
  listNotifications,
  listSchedules,
  listWebhooks,
  markNotificationRead,
  registerWebhook,
  validateCycloneDx16,
} from "./integrations.ts";
import { DurableJobQueue } from "./jobs.ts";
import { HfResolverError, parseHfReference, readHfFileRange, resolveHfRepository } from "./hf-resolver.ts";
import {buildHfAssessmentPlan} from './hub-plan.ts';
import {createAssessmentToolProfile,STATIC_ASSESSMENT_ENGINES} from './assessment-tool-profile.ts';
import {
  HubOrchestratorError,
  type HubScanRecord,
  type HubAssessmentDeps,
  runUnifiedHubAssessment,
  SUPPORTED_OPEN_SOURCE_HUBS,
} from "./hub-orchestrator.ts";
import { EvidenceStore } from "./storage/evidence-store.ts";
import { ObservabilityHub } from "./observability.ts";
import {
  DEFAULT_POLICY_V2_YAML,
  evaluatePolicyV2,
  parsePolicyV2,
  type PolicyEvaluationResultV2,
} from "./policies.ts";
import {
  approveRedTeamPlan,
  attachEvidenceMetadataToRun,
  createRedTeamV2Run,
  executeRedTeamPhase,
  getRedTeamV2Run,
  killRedTeamV2Run,
  listRedTeamV2Runs,
  type RedTeamV2Run,
  type RedTeamPhase,
  type RedTeamPlanType,
} from "./redteam-engine.ts";
import {
  buildCycloneDxSbom,
  buildInertCorpus,
  computeCompositeCacheKey,
  computeWilsonAsr,
  diffSboms,
  escapeLogControlChars,
  executeExternalScanner,
  fingerprintBuffer,
  mapProbeCompliance,
  measured,
  probeExternalTools,
  renderHtmlReport,
  renderSarif21,
  runDoctorSnapshot,
  runEndpointPreflight,
  runRealHardwareBenchmark,
  scrubSecrets,
  sha256Hex,
  WARDEN_VERSION,
  type CycloneDxAiSbom,
  type EndpointAdapterKind,
  type ModelFormat,
  type PerToolVerdict,
  type Finding,
  type StageProgressRecord,
  type ToolHealthStatus,
  type ToolMeasured,
} from "./scanner.ts";
import {
  isPublicApiRequest,
} from "./api-access.ts";
import {runtimeIdentity} from "./runtime-identity.ts";
import {refreshOpenRouterUsage} from "./openrouter-usage.ts";
import {
  createScopedApiKey,
  createSessionToken,
  csrfProtectionMiddleware,
  listApiKeys,
  principalHasAccess,
  resolveRequestPrincipal,
  revokeApiKey,
  securityHeadersMiddleware,
  SigningKeyring,
  type ApiScope,
  type AuthenticatedPrincipal,
  type Role,
} from "./security.ts";
import {
  INPUT_TAXONOMY,
  inspectByTaxonomy,
  validateRemoteReference,
  type SupportTier,
} from "./taxonomy.ts";
import {
  addTriageComment,
  compareScanFindings,
  createSuppression,
  getActiveSuppression,
  listTriageComments,
  listTriageItems,
  syncFindingsToTriage,
  updateTriageItem,
  type TriageStatus,
} from "./triage.ts";
import {
  evaluateExpandedCorpusAccuracy,
  loadRulesV2,
  mergeVerdictsV2,
  type ExtendedFinding,
  type VerdictConsensusV2,
} from "./verdict.ts";

export interface WardenAppOptions {
  rootDir: string;
  dbPath?: string;
  scanBaseDir?: string;
  redteamAllowlist?: string[];
  observeApiRoute?: (observation: { method: string; template: string; status: number }) => void;
}

export interface ScanRecordFull {
  hf_repository_scan?:HubScanRecord["hf_repository_scan"];
  scan_id: string;
  tenant_id: string;
  project_id: string;
  timestamp: string;
  rules_version: string;
  artifact: ReturnType<typeof fingerprintBuffer>;
  consensus: VerdictConsensusV2;
  findings: ExtendedFinding[];
  sbom: CycloneDxAiSbom;
  policy_result: PolicyEvaluationResultV2;
  stages: StageProgressRecord[];
  evidence_bundle: {
    bundle_id: string;
    generated_at: string;
    key_id: string;
    chain_sha256: string;
    signature_ed25519_hex: string;
    verifying_key_hex: string;
    signed_payload: string;
    sarif_json: string;
    html_summary: string;
  };
  evidence_record?: {
    record_id: string;
    record_hash: string;
    previous_hash: string;
    signature_ed25519_hex: string;
    key_id: string;
  };
  remote_range_scan?: TieredFileScanResult & { sha256_kind: "file_content" | "repository_identity" };
}

export function createWardenApp(opts: WardenAppOptions) {
  const rootDir = opts.rootDir;
  const runningSource=runtimeIdentity(rootDir);
  const dbPath = opts.dbPath || resolveEnv("KLYRO_DB_PATH", "WARDEN_DB_PATH", "/tmp/klyro-enterprise.db").value;
  const scanBaseDir = path.resolve(opts.scanBaseDir || resolveEnv("KLYRO_SCAN_BASE_DIR", "WARDEN_SCAN_BASE_DIR", rootDir).value);
  const redteamAllowlist =
    opts.redteamAllowlist ||
    resolveEnv("KLYRO_REDTEAM_ALLOWLIST", "WARDEN_REDTEAM_ALLOWLIST", "127.0.0.1,localhost")
      .value.split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

  const db = initDatabase(dbPath);
  let closing=false;
  const keyring = new SigningKeyring(db);
  const evidence = new EvidenceStore(db, keyring);
  const guardrailsEnabled=/^(?:1|true)$/i.test(process.env.KLYRO_GUARDRAILS||'');
  const guardrailStore=new GuardrailStore(db,evidence);
  const obs = new ObservabilityHub();
  const cacheCleanup = cleanupExpiredPlatformCache();
  obs.log("info", "platform_cache_cleanup", cacheCleanup);
  const jobQueue = new DurableJobQueue(db, { maxConcurrentPerTenant: 2, maxGlobalConcurrency: 6 });
  jobQueue.recoverStalledJobs();
  const enterpriseQueue = new SqliteEnterpriseQueue(db, {
    maxConcurrentPerTenant: 2,
    maxBytesInFlight: 512 * 1024 * 1024,
  });
  const osvStore = new SqliteOsvCacheStore(db);
  const sharedCache = new SharedResultCache(
    new LocalFilesystemObjectStore(path.join(os.tmpdir(), "klyro-object-cache")),
  );
  const fpRegistry = loadConfirmedFpRegistry();

  const sessionSecret = crypto.randomBytes(32);

  function hasAdminConfigured(): boolean {
    if (resolveEnv("KLYRO_API_KEY", "WARDEN_API_KEY", "").value.trim()) return true;
    const row = db.prepare("SELECT COUNT(*) AS cnt FROM auth_users WHERE role = 'admin'").get() as {
      cnt: number;
    };
    return row.cnt > 0;
  }

  function appendAudit(
    tenantId: string,
    actor: string,
    role: string,
    action: string,
    resource: string,
    status: number,
  ) {
    const safeActor = scrubSecrets(escapeLogControlChars(actor));
    const safeAction = scrubSecrets(escapeLogControlChars(action));
    const safeResource = scrubSecrets(escapeLogControlChars(resource));
    const last = db
      .prepare("SELECT entry_hash FROM audit_log ORDER BY rowid DESC LIMIT 1")
      .get() as { entry_hash: string } | undefined;
    const prevHash = last?.entry_hash || "0".repeat(64);
    const id = crypto.randomUUID();
    const timestamp = new Date().toISOString();
    const entryHash = sha256Hex(
      `${prevHash}|${id}|${timestamp}|${tenantId}|${safeActor}|${safeAction}|${safeResource}|${status}`,
    );
    db.prepare(
      `INSERT INTO audit_log (id, tenant_id, timestamp, actor, role, action, resource, status, prev_hash, entry_hash)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(id, tenantId, timestamp, safeActor, role, safeAction, safeResource, status, prevHash, entryHash);
    obs.log("info", "audit", { tenant_id: tenantId, actor: safeActor, action: safeAction, resource: safeResource, status });
    return { id, timestamp, entry_hash: entryHash, prev_hash: prevHash };
  }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  type ReqWithPrincipal = express.Request<any, any, any, any> & { principal: AuthenticatedPrincipal };

  async function attachPrincipal(req: express.Request, res: express.Response, next: express.NextFunction) {
    try {
      (req as ReqWithPrincipal).principal = await resolveRequestPrincipal(db, req, sessionSecret);
      next();
    } catch {
      res.status(503).json({ error: "Authentication provider unavailable" });
    }
  }

  function requireAccess(minRole: Role, scope?: ApiScope) {
    return async (req: express.Request, res: express.Response, next: express.NextFunction) => {
      const p = (req as ReqWithPrincipal).principal || await resolveRequestPrincipal(db, req, sessionSecret);
      (req as ReqWithPrincipal).principal = p;
      if (!principalHasAccess(p, minRole, scope)) {
        res.status(p.auth_method === "anonymous" ? 401 : 403).json({
          error: `Requires '${minRole}' role${scope ? ` and '${scope}' scope` : ""}. Sign in or supply a scoped API key.`,
          admin_configured: hasAdminConfigured(),
        });
        return;
      }
      next();
    };
  }

  const rateLimitApi = createApiRateLimit();

  const hashCache = new Map<string, { consensus: VerdictConsensusV2; findings: ExtendedFinding[] }>();
  let cachedToolsHealth: { at: number; list: ToolHealthStatus[] } | null = null;
  let toolsHealthProbe: Promise<ToolHealthStatus[]> | null = null;
  let cachedStaticHealth:{at:number;list:ToolHealthStatus[]}|null=null;
  let staticHealthProbe:Promise<ToolHealthStatus[]>|null=null;

  async function getStaticToolHealth():Promise<ToolHealthStatus[]>{
    if(cachedToolsHealth&&Date.now()-cachedToolsHealth.at<30_000)return cachedToolsHealth.list.filter(tool=>STATIC_ASSESSMENT_ENGINES.some(name=>name===tool.tool));
    if(cachedStaticHealth&&Date.now()-cachedStaticHealth.at<30_000)return cachedStaticHealth.list;
    if(!staticHealthProbe)staticHealthProbe=Promise.all(STATIC_ASSESSMENT_ENGINES.map(name=>probeExternalTools(rootDir,name))).then(results=>{
      const list=results.flat();cachedStaticHealth={at:Date.now(),list};return list;
    }).finally(()=>{staticHealthProbe=null;});
    return staticHealthProbe;
  }

  function repositoryPipeline():HubAssessmentDeps['executePipelineOnBuffer']{
    const profile=createAssessmentToolProfile(async()=>{
      const started=performance.now();const list=await getStaticToolHealth();
      obs.recordStageLatency('assessment_tool_profile_ready',performance.now()-started);return list;
    });
    return async(tenant,file,bytes,policy,source,project,actor,range)=>executePipelineOnBuffer(tenant,file,bytes,policy,source,project,actor,range,await profile());
  }

  async function getToolHealth(force = false): Promise<ToolHealthStatus[]> {
    if (!force && cachedToolsHealth && Date.now() - cachedToolsHealth.at < 30_000) {
      return cachedToolsHealth.list;
    }
    if (!toolsHealthProbe) toolsHealthProbe = probeExternalTools(rootDir).then(list => {
      cachedToolsHealth = { at: Date.now(), list };
      return list;
    }).finally(() => { toolsHealthProbe = null; });
    return toolsHealthProbe;
  }

  function getActiveSuppressedSet(tenantId: string, findings: ExtendedFinding[]): Set<string> {
    const out = new Set<string>();
    for (const f of findings) {
      if (getActiveSuppression(db, tenantId, f.fingerprint)) {
        out.add(f.fingerprint);
      }
    }
    return out;
  }

  async function executePipelineOnBuffer(
    tenantId: string,
    fileName: string,
    bytes: Buffer | null,
    policyName: string,
    sourceRef?: string,
    projectId = "default",
    actor = "system",
    remoteRangeScan?: TieredFileScanResult & { identitySha256: string; contentSha256?: string | null },
    assessmentHealth?:ToolHealthStatus[],
  ): Promise<ScanRecordFull> {
    if (!remoteRangeScan && !bytes) throw new Error("Full-buffer scan requires artifact bytes.");
    if (remoteRangeScan && bytes) throw new Error("Tiered remote scans must not pass synthetic or partial bytes as a full artifact.");
    const pipelineSpan = obs.startSpan("pipeline.scan", { tenant_id: tenantId, file_name: path.basename(fileName) });
    const scan_id = `SCN-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
    const stages: StageProgressRecord[] = [];
    const toolsHealth = assessmentHealth??await getStaticToolHealth();
    const rules = loadRulesV2();

    const tA = performance.now();
    const fp = remoteRangeScan
      ? {
          file_name: escapeLogControlChars(path.basename(fileName)),
          sha256: remoteRangeScan.contentSha256 || remoteRangeScan.identitySha256,
          sha256_kind: remoteRangeScan.contentSha256 ? "file_content" as const : "repository_identity" as const,
          size_bytes: remoteRangeScan.total_bytes,
          format: (({ pytorch_zip: "pytorch", keras_zip: "keras_h5", keras_h5: "keras_h5", tf_savedmodel: "unknown", legacy_pickle: "pickle", config_code: "unknown", onnx_external_data: "unknown", unknown: "unknown" } as Record<string, ModelFormat>)[remoteRangeScan.format] || remoteRangeScan.format) as ModelFormat,
          shannon_entropy: null,
          entropy_anomaly: null,
          cache_hit: false,
          source_ref: sourceRef,
        }
      : fingerprintBuffer(fileName, bytes!, false, sourceRef);
    const compositeCacheKey = computeCompositeCacheKey(fp.sha256, toolsHealth, `${policyName}|${rules.rules_version}`,fileName);
    const cached = remoteRangeScan ? undefined : hashCache.get(compositeCacheKey);
    fp.cache_hit = Boolean(cached);
    obs.recordCacheAccess(fp.cache_hit);
    const aMs = Math.round((performance.now() - tA) * 1000) / 1000;
    obs.recordStageLatency("stage_a_ingest", aMs);
    stages.push({
      stage: "A · Ingest & Fingerprint",
      status: fp.cache_hit ? "cache_hit" : "completed",
      duration_ms: measured(aMs, "warden-ingest", WARDEN_VERSION, `ingest:${fp.sha256}`),
      detail: `Format ${fp.format} · ${fp.size_bytes.toLocaleString()} B · ${fp.shannon_entropy === null ? "entropy not measured for remote ranges" : `entropy ${fp.shannon_entropy}`}`,
    });

    const tB = performance.now();
    const rangeTier: SupportTier = remoteRangeScan?.coverage_class === "FULL" ? "TIER_1"
      : remoteRangeScan?.coverage_class === "NOT_INSPECTED" || remoteRangeScan?.coverage_class === "PARTIAL" ? "TIER_3" : "TIER_2";
    const rangeFindings: ExtendedFinding[] = (remoteRangeScan?.findings || []).map((finding, index) => ({
      id: `FND-RANGE-${sha256Hex(`${fp.sha256}|${finding.code}|${index}`).slice(0, 16).toUpperCase()}`,
      severity: finding.severity,
      category: finding.category,
      title: finding.title,
      tool: "warden-native-static",
      tool_version: WARDEN_VERSION,
      artifact_hash: fp.sha256,
      evidence: finding.evidence,
      remediation: "Review the range-scan evidence and publisher metadata; uninspected tensor or trailing payload bytes cannot be treated as clean.",
      owasp_llm_top10: null,
      mitre_atlas: null,
      cwe: null,
      rule_id: finding.code,
      detector: "tiered_remote_range",
      fingerprint: sha256Hex(`${fp.sha256}|${finding.code}|${finding.title.toLowerCase()}`).slice(0, 24),
    }));
    const rangeGaps = remoteRangeScan?.undetectable_classes.map((reason) => ({
      gap_id: sha256Hex(`${fp.sha256}|${reason}`).slice(0, 24),
      artifact_label: fileName,
      analyzer: "tiered_remote_range",
      reason,
      support_tier: rangeTier,
      remediation: "Use an analyzer capable of inspecting this file region or obtain a verified, authorized full artifact scan.",
    })) || [];
    const taxRes = remoteRangeScan
      ? { taxonomy_entry: null, support_tier: rangeTier, verdict: "unknown" as const, unsupported: remoteRangeScan.coverage_class !== "FULL", findings: rangeFindings, gaps: rangeGaps }
      : inspectByTaxonomy(fileName, bytes!, fp);
    let consensus: VerdictConsensusV2;
    let findings: ExtendedFinding[];
    if (cached) {
      consensus = cached.consensus;
      findings = [...cached.findings];
    } else {
      const tNative = performance.now();
      const nativeFindings = taxRes.findings;
      const nativeMs = Math.round((performance.now() - tNative) * 1000) / 1000;
      const nativeOutcome: PerToolVerdict["outcome"] = remoteRangeScan
        ? remoteRangeScan.severity_ladder === "MALICIOUS" ? "malicious"
          : remoteRangeScan.severity_ladder === "SUSPICIOUS" ? "suspicious"
            : remoteRangeScan.severity_ladder === "REVIEW" ? "suspicious"
              : remoteRangeScan.coverage_class !== "FULL" ? "unknown" : "clean"
        : taxRes.unsupported
        ? "unknown"
        : nativeFindings.some((f) => f.severity === "high" || f.severity === "critical")
          ? "malicious"
          : nativeFindings.length > 0
            ? "suspicious"
            : "clean";
      const nativeVerdict: PerToolVerdict = {
        tool: "warden-native-static",
        tool_version: WARDEN_VERSION,
        outcome: nativeOutcome,
        execution: remoteRangeScan ? remoteRangeScan.bytes_inspected > 0 ? "ran" : "not_run" : taxRes.unsupported ? "not_run" : "ran",
        finding_count: nativeFindings.length,
        duration_ms: nativeMs,
        command_hash: sha256Hex(`aurelion-assay-static:${fp.sha256}`),
        diagnostic: remoteRangeScan
          ? `Tiered static HTTP Range inspection (${remoteRangeScan.coverage_class}; ${remoteRangeScan.bytes_inspected}/${remoteRangeScan.total_bytes} bytes; original file was not stored or loaded)`
          : taxRes.unsupported
          ? `UNSUPPORTED (${taxRes.support_tier}): not analyzed; see Lattice coverage gap`
          : `Assay static inspection (${taxRes.support_tier} · ${taxRes.taxonomy_entry?.label || fp.format}, rules ${rules.rules_version}, zero execution)`,
        evidence: nativeFindings.flatMap((finding) => finding.evidence).slice(0, 32),
      };
      obs.recordToolOutcome("warden-native-static", nativeOutcome);

      const externalResults = remoteRangeScan
        ? (["modelscan", "fickling", "modelaudit", "picklescan"] as const).map((toolName) => ({
            verdict: {
              tool: toolName,
              tool_version: toolsHealth.find((tool) => tool.tool === toolName)?.version || "unavailable",
              outcome: "not_applicable" as const,
              execution: "not_run" as const,
              finding_count: 0,
              duration_ms: 0,
              command_hash: sha256Hex(`${toolName}|remote-range-not-full-artifact`),
              diagnostic: remoteRangeScan.metadata?.full_payload_analysis ? "Not run: this CLI requires an original local artifact. Native streamed analysis is reported separately; this external engine did not inspect the remote weights." : "Not run: this tool requires the original full local artifact; only bounded remote ranges were inspected.",
            },
            findings: [] as Finding[],
          }))
        : await Promise.all(
            (["modelscan", "fickling", "modelaudit", "picklescan"] as const).map((toolName) =>
              executeExternalScanner(
                toolName,
                toolsHealth.find((t) => t.tool === toolName),
                bytes!,
                fileName,
                fp.sha256,
              ),
            ),
          );

      for (const r of externalResults) {
        obs.recordToolOutcome(r.verdict.tool, r.verdict.outcome);
        if(!remoteRangeScan&&["pickle","joblib","pytorch"].includes(fp.format)&&["error","tool_unavailable","unknown","not_applicable"].includes(r.verdict.outcome)){
          r.findings.push({id:`FND-${crypto.randomUUID().replace(/-/g,"").slice(0,12).toUpperCase()}`,severity:"medium",category:"coverage_gap",title:`Pickle-class scan incomplete: ${r.verdict.tool} ${r.verdict.outcome}`,tool:r.verdict.tool,tool_version:r.verdict.tool_version,artifact_hash:fp.sha256,evidence:[r.verdict.diagnostic],remediation:"Resolve the scanner error or obtain an independent complete artifact review before loading this serialization.",owasp_llm_top10:"LLM03:2025 Supply Chain",mitre_atlas:null,cwe:"CWE-754: Improper Check for Unusual or Exceptional Conditions"});
          r.verdict.finding_count=r.findings.length;
        }
      }

      const externalVerdicts = externalResults.map((r) => r.verdict);
      const externalFindings: ExtendedFinding[] = externalResults.flatMap((r) =>
        r.findings.map((f) => ({
          ...f,
          rule_id: "WDN-EXT-000",
          detector: f.tool,
          fingerprint: sha256Hex(`${f.artifact_hash}|${f.category}|${f.title.toLowerCase()}`).slice(0, 24),
        })),
      );

      findings = [...nativeFindings, ...externalFindings];
      consensus = mergeVerdictsV2([nativeVerdict, ...externalVerdicts]);
      if (taxRes.unsupported && findings.length === 0) {
        consensus = {
          ...consensus,
          merged_verdict: "unknown",
          explanation: "Coverage gate: the artifact is unsupported or not sufficiently analyzed. Zero findings from available engines do not establish a clean result.",
        };
      }
      if (!remoteRangeScan) hashCache.set(compositeCacheKey, { consensus, findings: [...findings] });
    }
    // Findings can contain extracted credentials. Redact before policy/export/persistence.
    findings = findings.map(finding => ({ ...finding, title: scrubSecrets(finding.title), evidence: finding.evidence.map(scrubSecrets),validation_tier:finding.severity==="info"?"Informational" as const:"Needs-review" as const,validation_basis:"Static detector signal; independent per-detector false-positive qualification and finding confirmation are not established",blocking_qualified:false }));
    consensus = { ...consensus, per_tool: consensus.per_tool.map(verdict => ({ ...verdict, diagnostic: scrubSecrets(verdict.diagnostic), evidence: verdict.evidence?.map(scrubSecrets) })) };
    const bMs = Math.round((performance.now() - tB) * 1000) / 1000;
    obs.recordStageLatency("stage_b_scan", bMs);
    stages.push({
      stage: "B · Assay Artifact Scanning",
      status: consensus.merged_verdict,
      duration_ms: measured(bMs, "aurelion-assay", WARDEN_VERSION, `scan:${fp.sha256}`),
      detail: `Consensus ${consensus.merged_verdict.toUpperCase()} (${taxRes.support_tier} · score ${consensus.weighted_score}) · ${findings.length} finding(s)`,
    });

    const tCD = performance.now();
    const sbom = buildCycloneDxSbom(fp, ["aurelion-ledger"]);
    const cdxCheck = validateCycloneDx16(sbom);
    const cdMs = Math.round((performance.now() - tCD) * 1000) / 1000;
    obs.recordStageLatency("stage_cd_sbom", cdMs);
    stages.push({
      stage: "C/D · Ledger AI SBOM & Supply Chain",
      status: cdxCheck.valid ? "completed" : "warning",
      duration_ms: measured(cdMs, "aurelion-ledger", WARDEN_VERSION, `sbom:${sbom.serialNumber}`),
      detail: `CycloneDX 1.6 ML-BOM · ${sbom.components.length} component(s) · validated=${cdxCheck.valid}`,
    });

    const tF = performance.now();
    const polRow = db
      .prepare("SELECT yaml_text FROM policies WHERE name = ? AND tenant_id IN (?, 'default') ORDER BY CASE WHEN tenant_id = ? THEN 0 ELSE 1 END LIMIT 1")
      .get(policyName, tenantId, tenantId) as { yaml_text: string } | undefined;
    const parsedPolicy = parsePolicyV2(polRow?.yaml_text || DEFAULT_POLICY_V2_YAML);
    const policyDoc = parsedPolicy.ok
      ? parsedPolicy.policy
      : {
          version: "2.0" as const,
          name: "enterprise-ai-default",
          block_unsafe_pickle_reduce: true,
          require_signed_sbom: true,
          max_critical_findings: 0,
          max_high_findings: 0,
          max_asr_threshold: 0.05,
        };
    const suppressedSet = getActiveSuppressedSet(tenantId, findings);
    const policy_result = evaluatePolicyV2(policyDoc, findings, {
      sbomSigned: true,
      maxObservedAsr: null,
      projectId,
      activeSuppressedFingerprints: suppressedSet,
    });
    if (taxRes.unsupported && policy_result.verdict === "PASS") {
      policy_result.verdict = "WARN";
      policy_result.reasons = [
        remoteRangeScan ? `Coverage gate: artifact '${fp.file_name}' received ${remoteRangeScan.coverage_class} static inspection; broader model safety remains unverified and cannot receive PASS.` : `Honesty gate: artifact '${fp.file_name}' is ${taxRes.support_tier} (unsupported/not analyzed) and cannot receive PASS.`,
        ...policy_result.reasons,
      ];
    }
    const fMs = Math.round((performance.now() - tF) * 1000) / 1000;
    obs.recordStageLatency("stage_f_policy", fMs);
    stages.push({
      stage: "F · Charter YAML Policy Gate",
      status: policy_result.verdict.toLowerCase(),
      duration_ms: measured(fMs, "aurelion-charter", WARDEN_VERSION, `policy:${policyDoc.name}`),
      detail: `${policy_result.verdict} (${policyDoc.name} · v${policy_result.policy_version} · project=${projectId})`,
    });

    const tG = performance.now();
    const generated_at = new Date().toISOString();
    const sarif_json = renderSarif21(fp, findings);
    const html_summary = renderHtmlReport(fp, policy_result, findings);

    // Persist normalized evidence rows and append a signed evidence-chain record.
    const evidenceRecord = evidence.ingestScan({
      scan_id,
      tenant_id: tenantId,
      timestamp: generated_at,
      artifact: fp,
      consensus,
      findings,
      sbom,
      policy_result,
    }, { coverage_class: remoteRangeScan?.coverage_class || (taxRes.support_tier === "TIER_3" ? "NOT_INSPECTED" : "FULL"), support_tier: taxRes.support_tier, bytes_inspected: remoteRangeScan?.bytes_inspected ?? bytes!.length, bytes_skipped: remoteRangeScan?.bytes_skipped ?? 0, gaps: taxRes.gaps });

    const signed_payload =
      `${scan_id}|${tenantId}|${generated_at}|${fp.sha256}|${evidenceRecord.record_hash}|${JSON.stringify(findings)}|${JSON.stringify(sbom)}|${sarif_json}`;
    const chain_sha256 = sha256Hex(signed_payload);
    const signed = keyring.sign(chain_sha256);
    const gMs = Math.round((performance.now() - tG) * 1000) / 1000;
    obs.recordStageLatency("stage_g_sign", gMs);
    stages.push({
      stage: "G · Seal Signed Evidence Record",
      status: "signed",
      duration_ms: measured(gMs, "aurelion-seal", WARDEN_VERSION, `sign:${chain_sha256}`),
      detail: `Ed25519 signed (${signed.key_id}) · Evidence chain ${evidenceRecord.record_hash.slice(0, 12)}…`,
    });

    const record: ScanRecordFull = {
      scan_id,
      tenant_id: tenantId,
      project_id: projectId,
      timestamp: generated_at,
      rules_version: rules.rules_version,
      artifact: fp,
      consensus,
      findings,
      sbom,
      policy_result,
      stages,
      evidence_record: {
        record_id: evidenceRecord.record_id,
        record_hash: evidenceRecord.record_hash,
        previous_hash: evidenceRecord.previous_hash,
        signature_ed25519_hex: evidenceRecord.signature_ed25519_hex,
        key_id: evidenceRecord.key_id,
      },
      ...(remoteRangeScan ? { remote_range_scan: (() => { const { identitySha256: _identityDigest, contentSha256: _contentDigest, ...result } = remoteRangeScan; return { ...result, sha256_kind: remoteRangeScan.contentSha256 ? "file_content" as const : "repository_identity" as const }; })() } : {}),
      evidence_bundle: {
        bundle_id: scan_id,
        generated_at,
        key_id: signed.key_id,
        chain_sha256,
        signature_ed25519_hex: signed.signature_hex,
        verifying_key_hex: signed.verifying_key_hex,
        signed_payload,
        sarif_json,
        html_summary,
      },
    };

    db.prepare(
      `INSERT INTO scans (id, tenant_id, project_id, created_at, file_name, sha256, format, size_bytes, verdict, policy_verdict, findings_count, payload_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      scan_id,
      tenantId,
      projectId,
      generated_at,
      fp.file_name,
      fp.sha256,
      fp.format,
      fp.size_bytes,
      consensus.merged_verdict,
      policy_result.verdict,
      findings.length,
      JSON.stringify(record),
    );

    if (findings.length > 0) {
      syncFindingsToTriage(db, tenantId, scan_id, findings, actor);
    }

    if (policy_result.verdict === "FAIL") {
      createNotification(db, {
        tenant_id: tenantId,
        severity: "critical",
        kind: "policy_fail",
        title: `Policy FAIL on ${fp.file_name}`,
        detail: `${policy_result.reasons[0] || "Blocked by policy"} (${scan_id})`,
      });
    }

    // Fire configured webhooks asynchronously without blocking scan response
    void dispatchWebhooks(
      db,
      tenantId,
      policy_result.verdict === "FAIL" ? "policy.failed" : "scan.completed",
      {
        scan_id,
        file_name: fp.file_name,
        sha256: fp.sha256,
        verdict: consensus.merged_verdict,
        policy_verdict: policy_result.verdict,
        findings_count: findings.length,
      },
      redteamAllowlist,
    );

    pipelineSpan.end("ok", { verdict: consensus.merged_verdict, findings: findings.length });
    return record;
  }

  // Register durable job handlers
  jobQueue.registerHandler("scan_fixture", async (job, ctx) => {
    const fixtureName = String(job.payload.fixture_name || "");
    const policyName = String(job.payload.policy_name || "enterprise-ai-default");
    const projectId = String(job.payload.project_id || "default");
    const fixture = buildInertCorpus(4096).find((f) => f.name === fixtureName);
    if (!fixture) throw new Error(`Unknown fixture '${fixtureName}'`);
    ctx.saveCheckpoint({ stage: "starting", fixture: fixtureName });
    if (ctx.isCancelling()) throw new Error("Cancelled");
    const result = await executePipelineOnBuffer(
      job.tenant_id,
      fixture.name,
      fixture.bytes,
      policyName,
      `job:${job.job_id}`,
      projectId,
      "job-worker",
    );
    ctx.saveCheckpoint({ stage: "completed", scan_id: result.scan_id });
    return { scan_id: result.scan_id, verdict: result.consensus.merged_verdict, policy_verdict: result.policy_result.verdict };
  });

  jobQueue.registerHandler("hub_assessment",async(job,ctx)=>{
    const payload=job.payload;
    ctx.saveCheckpoint({stage:"resolving",weight_files_persisted:false});
    const result=await runUnifiedHubAssessment({rootDir,db,keyring,evidence,redteamAllowlist,executePipelineOnBuffer:repositoryPipeline(),appendAudit},{tenant_id:job.tenant_id,username:"hub-job-worker",role:"analyst"},{
      hub_url:String(payload.hub_url||""),project_id:String(payload.project_id||"remote-assessment"),policy_name:typeof payload.policy_name==="string"?payload.policy_name:undefined,
      auto_scan:typeof payload.auto_scan==='boolean'?payload.auto_scan:undefined,inspect_payload:typeof payload.inspect_payload==='boolean'?payload.inspect_payload:undefined,verify_payload:typeof payload.verify_payload==='boolean'?payload.verify_payload:undefined,payload_budget_gib:payload.payload_budget_gib===undefined?undefined:Number(payload.payload_budget_gib),signal:ctx.signal,
      onProgress:progress=>ctx.saveCheckpoint({stage:"streaming_payload",...progress,weight_files_persisted:false}),
      onStage:stage=>ctx.saveCheckpoint({stage,weight_files_persisted:false}),
    });
    ctx.signal.throwIfAborted();ctx.saveCheckpoint({stage:"completed",scan_id:result.scan.scan_id});return result;
  });
  const hubJobPump=setInterval(()=>{void jobQueue.processNext(Date.now(),"hub_assessment").catch(error=>process.emitWarning(scrubSecrets(error instanceof Error?error.message:"Hub worker failed")));},1000);
  hubJobPump.unref();

  const app = express();
  app.disable("x-powered-by");
  app.use(securityHeadersMiddleware);
  app.use(brandAliasMiddleware);
  app.use((req, res, next) => {
    res.on("finish", () => {
      obs.recordHttpRequest(res.statusCode);
      const template = req.route?.path;
      if (opts.observeApiRoute && typeof template === "string" && template.startsWith("/api/")) {
        opts.observeApiRoute({ method: req.method, template, status: res.statusCode });
      }
    });
    next();
  });
  app.use("/api", csrfProtectionMiddleware);
  app.use("/api", rateLimitApi);
  app.use("/api", attachPrincipal);
  app.use("/api", (req,res,next)=>{
    if(isPublicApiRequest(req.method,req.path)){next();return;}
    void requireAccess("viewer")(req,res,next);
  });
  app.use(express.json({ limit: "2mb" }));
  if(guardrailsEnabled)app.use('/api',(req,_res,next)=>{
    const principal=(req as ReqWithPrincipal).principal;
    if(!principal||principal.auth_method==='anonymous'){next();return;}
    withGuardrailContext({tenant:principal.tenant_id,store:guardrailStore},next);
  });
  registerGuardrailRoutes(app,{store:guardrailStore,enabled:guardrailsEnabled,viewer:requireAccess('viewer'),analyst:requireAccess('analyst','run:redteam'),admin:requireAccess('admin','run:redteam'),db,keyring,allowlist:redteamAllowlist,rootDir});

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 25 * 1024 * 1024 },
  });

  // Brand Configuration (Single Source of Truth)
  app.get("/api/brand", (_req, res) => {
    res.json(getBrandConfig());
  });

  // Liveness, Readiness, Prometheus Metrics & Diagnostics
  app.get("/health", (_req, res) => {
    res.json({ status: "ok", service: "klyro-enterprise-api", version: WARDEN_VERSION,runtime:runningSource });
  });

  app.get("/ready", (_req, res) => {
    try {
      db.prepare("SELECT 1").get();
      res.json({
        ready: true,
        runtime:runningSource,
      });
    } catch (err) {
      res.status(503).json({ ready: false, error: "Readiness check failed" });
    }
  });

  app.get("/metrics", attachPrincipal,requireAccess("viewer"), (_req, res) => {
    res.setHeader("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
    res.send(obs.renderPrometheusMetrics(jobQueue.getQueueDepth()));
  });

  app.get("/api/health", (_req, res) => {
    res.json({
      status: "ok",
      service: "warden-enterprise-api",
      version: WARDEN_VERSION,
      rules_version: loadRulesV2().rules_version,
      data_source: "live_api",
      timestamp: new Date().toISOString(),
      runtime:runningSource,
    });
  });

  app.get("/api/diagnostics", async (req, res) => {
    try {
      const p = (req as ReqWithPrincipal).principal;
      const queueDepth = jobQueue.getQueueDepth(p.tenant_id);
      const snap = obs.getSnapshot(queueDepth);
      const signals = await enterpriseQueue.getAutoscalingSignals();
      const osvCount = (db.prepare("SELECT COUNT(*) AS cnt FROM osv_cache").get() as { cnt: number }).cnt;
      const scanStage = snap.stages.find((s) => s.stage === "stage_b_scan");
      const avgJobMs = scanStage && scanStage.count > 0 ? scanStage.avg_ms : null;
      const totalQueued = signals.queued_total;
      const measuredEtaSeconds =
        avgJobMs !== null && totalQueued > 0
          ? Math.round(((totalQueued * avgJobMs) / Math.max(1, signals.running_total || 1)) / 1000 * 10) / 10
          : null;
      res.json({
        data_source: "live_api",
        tenant_id: p.tenant_id,
        rules_version: loadRulesV2().rules_version,
        migrations: getAppliedMigrations(db),
        signing_keys: keyring.listKeys(),
        observability: snap,
        disk: getDiskStatus(platformScratchDir()),
        queue_autoscaling: {
          ...signals,
          queued_urgent: signals.queued_by_lane.urgent,
          queued_normal: signals.queued_by_lane.normal,
          queued_bulk: signals.queued_by_lane.bulk,
          active_workers: signals.running_total,
          measured_avg_scan_ms: avgJobMs,
          measured_eta_seconds: measuredEtaSeconds,
        },
        shared_cache: sharedCache.getStats(),
        osv_cache: {
          cached_entries: osvCount,
          backend: "sqlite_persistent",
        },
        fp_registry: {
          entry_count: fpRegistry.active.length,
          expired_count: fpRegistry.expired.length,
          entries: fpRegistry.active,
        },
      });
    } catch (err) {
      res.status(500).json({ error: scrubSecrets(err instanceof Error ? err.message : "Diagnostics error") });
    }
  });

  // Real Onboarding Checklist (strictly computed from persisted DB records — zero fake progress)
  app.get("/api/onboarding", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const adminClaimed = hasAdminConfigured()||p.auth_method==="local_admin";
    const scanCount = (
      db.prepare("SELECT COUNT(*) AS cnt FROM scans WHERE tenant_id = ?").get(p.tenant_id) as { cnt: number }
    ).cnt;
    const triageCount = (
      db
        .prepare("SELECT COUNT(*) AS cnt FROM triage_items WHERE tenant_id = ? AND status != 'new'")
        .get(p.tenant_id) as { cnt: number }
    ).cnt;
    const benchCount = (
      db.prepare("SELECT COUNT(*) AS cnt FROM bench_runs WHERE tenant_id = ?").get(p.tenant_id) as { cnt: number }
    ).cnt;
    const scopeCount = (
      db.prepare("SELECT COUNT(*) AS cnt FROM redteam_scopes WHERE tenant_id = ?").get(p.tenant_id) as { cnt: number }
    ).cnt;
    const policyUpdated = (
      db
        .prepare("SELECT COUNT(*) AS cnt FROM policies WHERE tenant_id = ? AND updated_by != 'system'")
        .get(p.tenant_id) as { cnt: number }
    ).cnt;

    const steps = [
      {
        id: "claim_admin",
        label: p.auth_method==="local_admin"?"Local testing administrator access enabled":"Claim administrator account or configure API key",
        completed: adminClaimed,
        action_screen: "overview",
      },
      {
        id: "first_scan",
        label: "Run first static model artifact scan",
        completed: scanCount > 0,
        detail: `${scanCount} scan(s) recorded`,
        action_screen: "scan",
      },
      {
        id: "run_benchmark",
        label: "Run real hardware throughput & accuracy benchmark",
        completed: benchCount > 0,
        detail: `${benchCount} benchmark run(s)`,
        action_screen: "bench",
      },
      {
        id: "review_policy",
        label: "Customize or save a versioned YAML policy gate",
        completed: policyUpdated > 0,
        action_screen: "policies",
      },
      {
        id: "sign_redteam_scope",
        label: "Sign an Ed25519 red-team scope for allowlisted targets",
        completed: scopeCount > 0,
        action_screen: "redteam",
      },
      {
        id: "triage_finding",
        label: "Triage or suppress a finding in the workflow queue",
        completed: triageCount > 0,
        action_screen: "triage",
      },
    ];
    const completedCount = steps.filter((s) => s.completed).length;
    res.json({
      completed_count: completedCount,
      total_count: steps.length,
      steps,
    });
  });

  // Share concurrent probes only. Never admit campaigns using stale dashboard health.
  let campaignProbe: Promise<ToolHealthStatus[]> | undefined;
  const campaignTools = ["garak", "promptfoo"] as const;
  function campaignHealth() {
    campaignProbe ??= Promise.all(campaignTools.map(name => probeExternalTools(rootDir, name)))
      .then(groups => groups.flat()).finally(() => { campaignProbe = undefined; });
    return campaignProbe;
  }
  async function campaignBlocker() {
    const rows = await campaignHealth();
    const unavailable = campaignTools.filter(name => {
      const matches = rows.filter(row => row.tool === name);
      return matches.length !== 1 || matches[0].status !== "available";
    });
    return unavailable.length ? `Combined evaluation unavailable. Check ${unavailable.join(" and ")} in System Health. No target request was sent.` : null;
  }

  app.get("/api/tools/health", async (req, res) => {
    const force = req.query.refresh === "1";
    const tools = req.query.scope === "campaign" ? await campaignHealth() : await getToolHealth(force);
    res.json({ tools, checked_at: new Date().toISOString() });
  });

  app.post("/api/tools/probe", async (req, res) => {
    const targetTool =
      typeof req.body?.tool === "string" && req.body.tool.trim() ? req.body.tool.trim() : undefined;
    if (targetTool) {
      const probed = await probeExternalTools(rootDir, targetTool);
      if (probed.length === 0) {
        res.status(404).json({ error: `Unknown tool '${escapeLogControlChars(targetTool)}'` });
        return;
      }
      const existing = cachedToolsHealth?.list || (await getToolHealth(true));
      const merged = existing.map((item) => (item.tool === targetTool ? probed[0] : item));
      cachedToolsHealth = { at: Date.now(), list: merged };
      res.json({ tool: probed[0], tools: merged, checked_at: new Date().toISOString() });
      return;
    }
    const tools = await getToolHealth(true);
    res.json({ tools, checked_at: new Date().toISOString() });
  });

  // Auth, Scoped API Keys, Signing Key Rotation
  app.get("/api/auth/status", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const activeKey = keyring.getActiveKey();
    res.json({
      admin_configured: hasAdminConfigured(),
      principal: p,
      active_key_id: activeKey.key_id,
      verifying_key_hex: activeKey.public_key_der_hex,
      redteam_allowlist: p.auth_method==="anonymous"?[]:redteamAllowlist,
      oidc_configured: Boolean(process.env.KLYRO_OIDC_ISSUER && process.env.KLYRO_OIDC_AUDIENCE && process.env.KLYRO_OIDC_JWKS_URL),
    });
  });

  app.post("/api/auth/claim", (req, res) => {
    if (!isDirectLoopbackRequest(req)) {
      res.status(403).json({ error: "First-run administrator setup requires a direct loopback connection on the server." });
      return;
    }
    if (hasAdminConfigured()) {
      res.status(409).json({ error: "Admin account is already configured. Please sign in." });
      return;
    }
    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");
    const tenantId = String(req.body?.tenant_id || "default").trim() || "default";
    if (username.length < 3 || password.length < 8) {
      res.status(400).json({ error: "Username (>=3 chars) and password (>=8 chars) required." });
      return;
    }
    const salt = crypto.randomBytes(16).toString("hex");
    const hash = crypto.scryptSync(password, salt, 64).toString("hex");
    db.prepare(
      "INSERT INTO auth_users (id, tenant_id, username, role, password_salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    ).run(crypto.randomUUID(), tenantId, username, "admin", salt, hash, new Date().toISOString());

    const principal: AuthenticatedPrincipal = {
      username,
      role: "admin",
      tenant_id: tenantId,
      scopes: ["*"],
      auth_method: "session",
    };
    const token = createSessionToken(principal, sessionSecret);
    appendAudit(tenantId, username, "admin", "AUTH_CLAIM_ADMIN", username, 201);
    res.status(201).json({ token, principal });
  });

  app.post("/api/auth/login", (req, res) => {
    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");
    const row = db
      .prepare("SELECT username, role, tenant_id, password_salt, password_hash FROM auth_users WHERE username = ?")
      .get(username) as
      | { username: string; role: Role; tenant_id: string; password_salt: string; password_hash: string }
      | undefined;
    if (!row) {
      res.status(401).json({ error: "Invalid credentials" });
      return;
    }
    const candidate = crypto.scryptSync(password, row.password_salt, 64);
    const stored = Buffer.from(row.password_hash, "hex");
    if (candidate.length !== stored.length || !crypto.timingSafeEqual(candidate, stored)) {
      res.status(401).json({ error: "Invalid credentials" });
      return;
    }
    const principal: AuthenticatedPrincipal = {
      username: row.username,
      role: row.role,
      tenant_id: row.tenant_id || "default",
      scopes: ["*"],
      auth_method: "session",
    };
    const token = createSessionToken(principal, sessionSecret);
    appendAudit(principal.tenant_id, row.username, row.role, "AUTH_LOGIN", row.username, 200);
    res.json({ token, principal });
  });

  app.get("/api/keys", requireAccess("admin", "admin:keys"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    res.json({ keys: listApiKeys(db, p.tenant_id) });
  });

  app.post("/api/keys", requireAccess("admin", "admin:keys"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const name = String(req.body?.name || "").trim();
    const role = (req.body?.role === "admin" || req.body?.role === "analyst" ? req.body.role : "viewer") as Role;
    const scopes = Array.isArray(req.body?.scopes) && req.body.scopes.length > 0
      ? (req.body.scopes as ApiScope[])
      : (["read:scans", "write:scans"] as ApiScope[]);
    const expiresInDays = req.body?.expires_in_days ? Number(req.body.expires_in_days) : undefined;
    if (name.length < 2) {
      res.status(400).json({ error: "API key name (>= 2 chars) is required." });
      return;
    }
    const created = createScopedApiKey(db, {
      tenant_id: p.tenant_id,
      name,
      role,
      scopes,
      created_by: p.username,
      expires_in_days: expiresInDays,
    });
    appendAudit(p.tenant_id, p.username, p.role, "API_KEY_CREATE", created.summary.key_id, 201);
    res.status(201).json(created);
  });

  app.delete("/api/keys/:id", requireAccess("admin", "admin:keys"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const ok = revokeApiKey(db, p.tenant_id, String(req.params.id));
    if (!ok) {
      res.status(404).json({ error: "API key not found or already revoked." });
      return;
    }
    appendAudit(p.tenant_id, p.username, p.role, "API_KEY_REVOKE", String(req.params.id), 200);
    res.json({ revoked: true, key_id: req.params.id });
  });

  app.get("/api/keys/signing", (_req, res) => {
    res.json({
      active_key: keyring.getActiveKey(),
      keys: keyring.listKeys(),
    });
  });

  app.post("/api/keys/signing/rotate", requireAccess("admin", "admin:keys"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const nextKey = keyring.rotateKey(p.username);
    appendAudit(p.tenant_id, p.username, p.role, "SIGNING_KEY_ROTATE", nextKey.key_id, 201);
    res.status(201).json({ rotated: true, active_key: nextKey, keys: keyring.listKeys() });
  });

  app.get("/api/audit", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const rows = db
      .prepare("SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY rowid DESC LIMIT 100")
      .all(p.tenant_id);
    res.json({ entries: rows });
  });

  // Overview (tenant-scoped)
  app.get("/api/overview", async (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const scanRows = db
      .prepare(
        "SELECT id, created_at, file_name, sha256, format, size_bytes, verdict, policy_verdict, findings_count, payload_json FROM scans WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 50",
      )
      .all(p.tenant_id) as Array<{
      id: string;
      created_at: string;
      file_name: string;
      sha256: string;
      format: string;
      size_bytes: number;
      verdict: string;
      policy_verdict: string;
      findings_count: number;
      payload_json: string;
    }>;

    // Saved results must not wait for cold CLI imports. Report health freshness explicitly.
    const tool_health_state=!cachedToolsHealth?'PENDING':Date.now()-cachedToolsHealth.at<30000?'CURRENT':'STALE';
    const tools=cachedToolsHealth?.list||[];
    if(tool_health_state!=='CURRENT')void getToolHealth().catch(error=>process.emitWarning(scrubSecrets(error instanceof Error?error.message:'Scanner health probe failed')));
    // A disconnected overview may finish its bounded CLI probes after shutdown.
    // Do not resume database reads against a closed workspace.
    if(res.destroyed)return;
    if(closing){res.status(503).json({error:"Workspace is shutting down"});return;}
    const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const trend: Array<{ scan_id: string; timestamp: string; findings: number; verdict: string }> = [];

    for (const row of scanRows) {
      const parsed = JSON.parse(row.payload_json) as ScanRecordFull;
      for (const f of parsed.findings) {
        severityCounts[f.severity]++;
      }
      trend.push({
        scan_id: row.id,
        timestamp: row.created_at,
        findings: row.findings_count,
        verdict: row.verdict,
      });
    }

    const availableTools = tools.filter((t) => t.status === "available");
    const unavailableTools = tools.filter((t) => t.status !== "available");
    const critPenalty = severityCounts.critical * 25;
    const highPenalty = severityCounts.high * 12;
    const medPenalty = severityCounts.medium * 4;
    const lowPenalty = severityCounts.low * 1;
    const totalPenalty = critPenalty + highPenalty + medPenalty + lowPenalty;

    let posture_score: ToolMeasured<number>;
    let posture_explanation: string;
    if (scanRows.length === 0) {
      posture_score = {
        state: "not_measured",
        reason: "No model scans recorded yet. Run your first static scan to compute a measured posture score.",
      };
      posture_explanation =
        "Score is Not Measured until at least one model artifact is scanned. WARDEN never displays a synthetic default score.";
    } else {
      const avgPenalty = totalPenalty / scanRows.length;
      const score = Math.max(0, Math.min(100, Math.round(100 - avgPenalty)));
      posture_score = measured(score, "warden-overview", WARDEN_VERSION, `overview:scans=${scanRows.length}`);
      posture_explanation =
        totalPenalty === 0
          ? `100/100 across ${scanRows.length} scanned artifact(s) with 0 weighted findings. Scanner health: ${tool_health_state}; this finding-count score is not a model safety or coverage guarantee.`
          : `Starts at 100 minus ${avgPenalty.toFixed(1)} avg weighted penalty/scan (${severityCounts.critical} critical ×25, ${severityCounts.high} high ×12, ${severityCounts.medium} medium ×4, ${severityCounts.low} low ×1).`;
    }

    const benchCount = (
      db.prepare("SELECT COUNT(*) AS cnt FROM bench_runs WHERE tenant_id = ?").get(p.tenant_id) as { cnt: number }
    ).cnt;
    const redteamCount = (
      db.prepare("SELECT COUNT(*) AS cnt FROM redteam_runs WHERE tenant_id = ?").get(p.tenant_id) as { cnt: number }
    ).cnt;
    const recentRedteamRows = (
      db
        .prepare("SELECT payload_json FROM redteam_runs WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 5")
        .all(p.tenant_id) as Array<{ payload_json: string }>
    ).map((r) => JSON.parse(r.payload_json));

    res.json({
      data_source: "live_api",
      tenant_id: p.tenant_id,
      posture_score,
      posture_breakdown: {
        base_score: 100,
        scans_analyzed: scanRows.length,
        weighted_deductions: {
          critical: critPenalty,
          high: highPenalty,
          medium: medPenalty,
          low: lowPenalty,
          total: totalPenalty,
        },
        scanners_available: availableTools.length,
        scanners_total: tools.length,
        missing_tools: unavailableTools.map((t) => t.tool),
        explanation: posture_explanation,
      },
      total_scans: scanRows.length,
      total_benchmarks: benchCount,
      total_redteam_runs: redteamCount,
      severity_breakdown: severityCounts,
      trend: trend.reverse(),
      latest_scans: scanRows.slice(0, 8).map((r) => ({
        id: r.id,
        created_at: r.created_at,
        file_name: r.file_name,
        sha256: r.sha256,
        format: r.format,
        size_bytes: r.size_bytes,
        verdict: r.verdict,
        policy_verdict: r.policy_verdict,
        findings_count: r.findings_count,
      })),
      active_redteam_runs: recentRedteamRows,
      tool_health_state,
      tools,
    });
  });

  app.get("/api/fixtures", (_req, res) => {
    const list = buildInertCorpus(4096).map((f) => ({
      name: f.name,
      format: f.format,
      expected_malicious: f.expected_malicious,
      description: f.description,
      size_bytes: f.bytes.length,
    }));
    res.json({ fixtures: list });
  });

  // Scans (tenant-scoped)
  app.get("/api/scans", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const columns="id, created_at, file_name, sha256, format, size_bytes, verdict, policy_verdict, findings_count";
    if(req.query.view!=="assessments"){
      const rows=db.prepare(`SELECT ${columns} FROM scans WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100`).all(p.tenant_id);
      res.json({scans:rows});return;
    }
    // Repository parents must not disappear behind their hundreds of per-file records.
    const inventories=db.prepare("SELECT subject_id,created_at,canonical_json FROM evidence_records WHERE tenant_id=? AND record_type='repository_inventory' ORDER BY sequence DESC LIMIT 100").all(p.tenant_id) as Array<{subject_id:string;created_at:string;canonical_json:string}>;
    const parents=new Map<string,{created_at:string;coverage:HubScanRecord["hf_repository_scan"]}>(),children=new Set<string>();
    for(const row of inventories){
      if(parents.has(row.subject_id))continue;
      const coverage=JSON.parse(row.canonical_json).coverage as HubScanRecord["hf_repository_scan"];
      parents.set(row.subject_id,{created_at:row.created_at,coverage});
      for(const file of [...(coverage?.scanned_weight_files||[]),...(coverage?.scanned_non_weight_files||[])])if(file.scan_id)children.add(file.scan_id);
    }
    type Summary={id:string;created_at:string;file_name:string;format:string;size_bytes:number;findings_count:number};
    const recent=db.prepare(`SELECT ${columns} FROM scans WHERE tenant_id=? ORDER BY created_at DESC LIMIT 1000`).all(p.tenant_id) as Summary[];
    for(const id of parents.keys())if(!recent.some(row=>row.id===id)){
      const row=db.prepare(`SELECT ${columns} FROM scans WHERE tenant_id=? AND id=?`).get(p.tenant_id,id) as Summary|undefined;if(row)recent.push(row);
    }
    const rows=recent.filter(row=>parents.has(row.id)||!children.has(row.id)).map(row=>{
      const parent=parents.get(row.id);if(!parent?.coverage||typeof parent.coverage.repo_id!=="string"||typeof parent.coverage.resolved_revision!=="string")return row;
      const files=[...(parent.coverage.scanned_weight_files||[]),...(parent.coverage.scanned_non_weight_files||[])];
      return {...row,created_at:parent.created_at,file_name:parent.coverage.repo_id+"@"+parent.coverage.resolved_revision.slice(0,12),format:"repository",size_bytes:(parent.coverage.scanned_weight_files||[]).reduce((sum,file)=>sum+(file.size_bytes||0),0),findings_count:files.reduce((sum,file)=>sum+file.findings_count,0)};
    }).sort((a,b)=>b.created_at.localeCompare(a.created_at)).slice(0,200);
    res.json({scans:rows,view:"assessments",recent_record_limit:1000,assessment_limit:200,per_file_results:"Open file results from each repository assessment"});
  });

  // Regression diff between two scans
  app.get("/api/scans/compare", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const baseId = String(req.query.base || "").trim();
    const targetId = String(req.query.target || "").trim();
    const rBase = db
      .prepare("SELECT payload_json FROM scans WHERE id = ? AND tenant_id = ?")
      .get(baseId, p.tenant_id) as { payload_json: string } | undefined;
    const rTarget = db
      .prepare("SELECT payload_json FROM scans WHERE id = ? AND tenant_id = ?")
      .get(targetId, p.tenant_id) as { payload_json: string } | undefined;
    if (!rBase || !rTarget) {
      res.status(404).json({ error: "Both base and target scans must exist in your tenant to compare." });
      return;
    }
    const baseScan = JSON.parse(rBase.payload_json) as ScanRecordFull;
    const targetScan = JSON.parse(rTarget.payload_json) as ScanRecordFull;
    res.json(compareScanFindings(baseId, baseScan.findings, targetId, targetScan.findings));
  });

  app.post(
    "/api/scans/upload",
    requireAccess("analyst", "write:scans"),
    upload.single("artifact"),
    async (req, res) => {
      const p = (req as ReqWithPrincipal).principal;
      const file = req.file;
      if (!file) {
        res.status(400).json({ error: "No artifact file uploaded (multipart field 'artifact')" });
        return;
      }
      const policyName = String(req.body?.policy_name || "enterprise-ai-default");
      const projectId = String(req.body?.project_id || "default");
      const result = await executePipelineOnBuffer(
        p.tenant_id,
        file.originalname,
        file.buffer,
        policyName,
        "upload",
        projectId,
        p.username,
      );
      appendAudit(p.tenant_id, p.username, p.role, "SCAN_UPLOAD", result.scan_id, 201);
      res.status(201).json(result);
    },
  );

  app.post("/api/scans", requireAccess("analyst", "write:scans"), async (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const sourceType = String(req.body?.source_type || "inert_fixture");
    const policyName = String(req.body?.policy_name || "enterprise-ai-default");
    const projectId = String(req.body?.project_id || "default");

    if (sourceType === "inert_fixture") {
      const fixtureName = String(req.body?.fixture_name || "");
      const fixture = buildInertCorpus(4096).find((f) => f.name === fixtureName);
      if (!fixture) {
        res.status(400).json({ error: `Unknown inert fixture '${escapeLogControlChars(fixtureName)}'` });
        return;
      }
      const result = await executePipelineOnBuffer(
        p.tenant_id,
        fixture.name,
        fixture.bytes,
        policyName,
        `inert-corpus:${fixture.name}`,
        projectId,
        p.username,
      );
      appendAudit(p.tenant_id, p.username, p.role, "SCAN_INERT_FIXTURE", result.scan_id, 201);
      res.status(201).json(result);
      return;
    }

    if (sourceType === "local_path") {
      const rel = String(req.body?.local_path || "").trim();
      if (!rel) {
        res.status(400).json({ error: "local_path is required" });
        return;
      }
      const baseReal = fs.realpathSync(scanBaseDir);
      const resolved = path.resolve(baseReal, rel);
      if (resolved !== baseReal && !resolved.startsWith(baseReal + path.sep)) {
        appendAudit(p.tenant_id, p.username, p.role, "SCAN_LOCAL_DENIED", rel, 403);
        res.status(403).json({ error: "Path outside the configured scan root denied" });
        return;
      }
      if (!fs.existsSync(resolved)) {
        res.status(404).json({ error: "Target artifact file not found inside scan base directory" });
        return;
      }
      const realTarget = fs.realpathSync(resolved);
      if (realTarget !== baseReal && !realTarget.startsWith(baseReal + path.sep)) {
        appendAudit(p.tenant_id, p.username, p.role, "SCAN_SYMLINK_ESCAPE_DENIED", rel, 403);
        res.status(403).json({ error: "Symlink pointing outside the configured scan root denied" });
        return;
      }
      const stat = fs.statSync(realTarget);
      if (!stat.isFile()) {
        res.status(404).json({ error: "Target path is not a regular file" });
        return;
      }
      if (stat.size > 25 * 1024 * 1024) {
        res.status(413).json({ error: "File exceeds 25 MiB interactive scan limit; use streaming CLI for multi-GB models." });
        return;
      }
      const buf = fs.readFileSync(realTarget);
      const result = await executePipelineOnBuffer(
        p.tenant_id,
        path.basename(realTarget),
        buf,
        policyName,
        `local:${rel}`,
        projectId,
        p.username,
      );
      appendAudit(p.tenant_id, p.username, p.role, "SCAN_LOCAL_PATH", result.scan_id, 201);
      res.status(201).json(result);
      return;
    }

    if (sourceType === "huggingface") {
      const repo = String(req.body?.hf_repo || "").trim();
      let parsedReference;
      try { parsedReference = parseHfReference(repo); }
      catch {
        res.status(400).json({ error: "Hugging Face reference must identify a public model, dataset, or space repository and optional pinned revision." });
        return;
      }
      if (parsedReference.specific_file) {
        res.status(400).json({ error: "File-specific Hugging Face URLs are not accepted here; scan the repository so coverage includes every selected security-relevant file." });
        return;
      }
      try {
        const maxArtifactBytes = 25 * 1024 * 1024;
        const requestedRangeBudget = req.body?.range_byte_budget_bytes === undefined
          ? 50 * 1024 * 1024
          : Number(req.body.range_byte_budget_bytes);
        if (!Number.isSafeInteger(requestedRangeBudget) || requestedRangeBudget < 1 || requestedRangeBudget > 50 * 1024 * 1024) {
          res.status(400).json({ error: "range_byte_budget_bytes must be an integer from 1 through 52428800." });
          return;
        }
        const repoByteBudget = { limit: requestedRangeBudget, used: 0 };
        const cacheDir = path.join(os.tmpdir(), "klyro-hf-cache", sha256Hex(p.tenant_id).slice(0, 16));
        const resolved = await resolveHfRepository(repo, {
          cacheDir,
          token: process.env.HF_TOKEN,
          timeoutMs: 8000,
          maxBytes: maxArtifactBytes,
          byteBudget: repoByteBudget,
        });
        const weightFiles = resolved.selection_plan.selected.filter(
          (file) => file.priority === "critical_weight" && !/\.index\.json$/i.test(file.path),
        );
        const nonWeightFiles = resolved.selection_plan.selected.filter(
          (file) => file.priority === "custom_code" || file.priority === "config_manifest",
        );
        const formatOrder = [".safetensors", ".bin", ".pt", ".pth", ".pkl", ".pickle", ".onnx", ".gguf", ".h5", ".keras", ".msgpack"];
        weightFiles.sort((a, b) => {
          const rank = (name: string) => formatOrder.findIndex((ext) => name.toLowerCase().endsWith(ext));
          const left = rank(a.path);
          const right = rank(b.path);
          return (left < 0 ? formatOrder.length : left) - (right < 0 ? formatOrder.length : right) || a.path.localeCompare(b.path);
        });
        if (weightFiles.length === 0 && nonWeightFiles.length === 0) {
          res.status(422).json({ error: "Hugging Face repository contains no security-relevant model, config, or code files to scan." });
          return;
        }

        const scannedFiles: Array<{
          path: string;
          priority: string;
          scan_id: string;
          sha256: string | null;
          size_bytes: number;
          checksum_status: string;
          coverage_class: string;
          bytes_inspected: number;
          bytes_skipped: number;
        }> = [];
        const skippedFiles = resolved.selection_plan.skipped
          .filter(file => file.priority === "critical_weight")
          .map(({ path, reason }) => ({ path, reason }));
        const expectedWeightFiles = weightFiles.length + skippedFiles.length;
        let firstScan: ScanRecordFull | null = null;
        for (const file of weightFiles.slice(0, 128)) {
          if (file.size !== null && file.size > maxArtifactBytes) {
            try {
              const typeSeg = resolved.parsed.repo_type === "dataset" ? "datasets/" : resolved.parsed.repo_type === "space" ? "spaces/" : "";
              const encodedPath = file.path.split("/").map(encodeURIComponent).join("/");
              const fileUrl = `https://huggingface.co/${typeSeg}${resolved.parsed.repo_id}/resolve/${encodeURIComponent(resolved.resolved_sha)}/${encodedPath}`;
              const tiered = await scanRemoteArtifactTiered({
                url: fileUrl,
                fileName: file.path,
                totalBytes: file.size,
                options: {
                  allowedHosts: [
                    "huggingface.co",
                    "www.huggingface.co",
                    "hf.co",
                    "cdn-lfs.huggingface.co",
                    "cdn-lfs-us-1.huggingface.co",
                    "cdn-lfs-eu-1.huggingface.co",
                    "us.aws.cdn.hf.co",
                    "cas-bridge.xethub.hf.co",
                  ],
                  headers: process.env.HF_TOKEN ? { Authorization: `Bearer ${process.env.HF_TOKEN}` } : undefined,
                  timeoutMs: 15_000,
                  byteBudget: repoByteBudget,
                },
              });
              const identitySha256 = sha256Hex(`hf-repository-file:${resolved.parsed.repo_id}@${resolved.resolved_sha}/${file.path}:${file.size}`);
              const result = await executePipelineOnBuffer(
                p.tenant_id,
                `${repo.replace("/", "_")}/${file.path}`,
                null,
                policyName,
                `hf-range://${resolved.parsed.repo_id}@${resolved.resolved_sha}/${file.path}`,
                projectId,
                p.username,
                { ...tiered, identitySha256, contentSha256: tiered.coverage_class === "FULL" ? tiered.integrity.computed : null },
              );
              firstScan ||= result;
              scannedFiles.push({
                path: file.path,
                priority: file.priority,
                scan_id: result.scan_id,
                sha256: tiered.integrity.computed || null,
                size_bytes: tiered.total_bytes || file.size,
                checksum_status: tiered.integrity.status,
                coverage_class: tiered.coverage_class,
                bytes_inspected: tiered.bytes_inspected,
                bytes_skipped: tiered.bytes_skipped,
              });
              continue;
            } catch (err) {
              const reason = err instanceof Error ? scrubSecrets(err.message) : "tiered range scan failed";
              skippedFiles.push({ path: file.path, reason: `large_file_range_scan_failed: ${reason}` });
              continue;
            }
          }
          try {
            if (file.size === null) throw new Error("Hub tree omitted file size; HTTP range inspection cannot be bounded.");
            const downloaded = await readHfFileRange(resolved.parsed, resolved.resolved_sha, file.path, file.size, {
              token: process.env.HF_TOKEN,
              timeoutMs: 15000,
              maxBytes: maxArtifactBytes,
              byteBudget: repoByteBudget,
            });
            const result = await executePipelineOnBuffer(
              p.tenant_id,
              `${repo.replace("/", "_")}/${file.path}`,
              downloaded.bytes,
              policyName,
              `hf://${resolved.parsed.repo_id}@${resolved.resolved_sha}/${file.path}`,
              projectId,
              p.username,
            );
            firstScan ||= result;
            scannedFiles.push({
              path: file.path,
              priority: file.priority,
              scan_id: result.scan_id,
              sha256: downloaded.sha256,
              size_bytes: downloaded.size_bytes,
              checksum_status: downloaded.checksum_status,
              coverage_class: "FULL",
              bytes_inspected: downloaded.size_bytes,
              bytes_skipped: 0,
            });
          } catch (err) {
            if (err instanceof DiskGuardError) throw err;
            const reason = err instanceof Error ? scrubSecrets(err.message) : "model weight download failed";
            skippedFiles.push({ path: file.path, reason });
          }
        }

        // Also scan selected custom_code (.py) and config_manifest (config.json, tokenizer_config.json, chat_template.jinja, MCP/agent manifests)
        const maxConfigBytes = maxArtifactBytes;
        const scannedNonWeightFiles: typeof scannedFiles = [];
        const skippedNonWeightFiles: Array<{ path: string; reason: string }> = [];
        for (const file of nonWeightFiles.slice(0, 64)) {
          if (file.size !== null && file.size > maxConfigBytes) {
            skippedNonWeightFiles.push({ path: file.path, reason: `exceeds_config_cap (${file.size}B > ${maxConfigBytes}B)` });
            continue;
          }
          try {
            if (file.size === null) throw new Error("Hub tree omitted file size; HTTP range inspection cannot be bounded.");
            const downloaded = await readHfFileRange(resolved.parsed, resolved.resolved_sha, file.path, file.size, {
              token: process.env.HF_TOKEN,
              timeoutMs: 10000,
              maxBytes: maxConfigBytes,
              byteBudget: repoByteBudget,
            });
            const result = await executePipelineOnBuffer(
              p.tenant_id,
              `${repo.replace("/", "_")}/${file.path}`,
              downloaded.bytes,
              policyName,
              `hf://${resolved.parsed.repo_id}@${resolved.resolved_sha}/${file.path}`,
              projectId,
              p.username,
            );
            firstScan ||= result;
            scannedNonWeightFiles.push({
              path: file.path,
              priority: file.priority,
              scan_id: result.scan_id,
              sha256: downloaded.sha256,
              size_bytes: downloaded.size_bytes,
              checksum_status: downloaded.checksum_status,
              coverage_class: "FULL",
              bytes_inspected: downloaded.size_bytes,
              bytes_skipped: 0,
            });
          } catch (err) {
            if (err instanceof DiskGuardError) throw err;
            const reason = err instanceof Error ? scrubSecrets(err.message) : "config/code download failed";
            skippedNonWeightFiles.push({ path: file.path, reason });
          }
        }

        if (!firstScan) {
          appendAudit(p.tenant_id, p.username, p.role, "SCAN_HF_REPO", repo, 413);
          res.status(413).json({
            error: "No security-relevant repository files could be scanned within the configured per-file limits.",
            hf_repository_scan: {
              repo_id: resolved.parsed.repo_id,
              resolved_revision: resolved.resolved_sha,
              repository_file_count: resolved.selection_plan.observed_file_count,
              repository_listing_complete: !resolved.selection_plan.truncated_listing,
              file_inventory: [
                ...resolved.selection_plan.selected.map((file) => ({ path: file.path, disposition: "selected", priority: file.priority, size_bytes: file.size, reason: file.reason })),
                ...resolved.selection_plan.skipped.map((file) => ({ path: file.path, disposition: "skipped", priority: file.priority, size_bytes: file.size, reason: file.reason })),
                ...resolved.selection_plan.rejected.map((file) => ({ path: file.path, disposition: "rejected", priority: "rejected_malicious", size_bytes: file.size, reason: file.reason })),
              ].sort((a, b) => a.path.localeCompare(b.path)),
              bytes_range_read: repoByteBudget.used,
              range_byte_budget_bytes: repoByteBudget.limit,
              expected_weight_files: expectedWeightFiles,
              scanned_weight_files: [],
              skipped_weight_files: skippedFiles,
              expected_non_weight_files: nonWeightFiles.length,
              scanned_non_weight_files: [],
              skipped_non_weight_files: skippedNonWeightFiles,
              rejected_file_count: resolved.selection_plan.rejected.length,
              weight_coverage_complete: false,
              config_and_code_coverage_complete: false,
            },
            skipped_files: [...skippedFiles, ...skippedNonWeightFiles],
          });
          return;
        }

        const repositoryScan = {
          repo_id: resolved.parsed.repo_id,
          resolved_revision: resolved.resolved_sha,
          scope: "weights_custom_code_and_configs",
          repository_file_count: resolved.selection_plan.observed_file_count,
          repository_listing_complete: !resolved.selection_plan.truncated_listing,
          file_inventory: [
            ...resolved.selection_plan.selected.map((file) => ({ path: file.path, disposition: "selected", priority: file.priority, size_bytes: file.size, reason: file.reason })),
            ...resolved.selection_plan.skipped.map((file) => ({ path: file.path, disposition: "skipped", priority: file.priority, size_bytes: file.size, reason: file.reason })),
            ...resolved.selection_plan.rejected.map((file) => ({ path: file.path, disposition: "rejected", priority: "rejected_malicious", size_bytes: file.size, reason: file.reason })),
          ].sort((a, b) => a.path.localeCompare(b.path)),
          bytes_range_read: repoByteBudget.used,
          range_byte_budget_bytes: repoByteBudget.limit,
          expected_weight_files: expectedWeightFiles,
          scanned_weight_files: scannedFiles,
          skipped_weight_files: skippedFiles,
          expected_non_weight_files: nonWeightFiles.length,
          scanned_non_weight_files: scannedNonWeightFiles,
          skipped_non_weight_files: skippedNonWeightFiles,
          truncated: resolved.selection_plan.truncated_listing || weightFiles.length > 128 || nonWeightFiles.length > 64,
          weight_coverage_complete: skippedFiles.length === 0 && weightFiles.length <= 128,
          weight_content_coverage_complete:skippedFiles.length===0&&weightFiles.length<=128&&scannedFiles.every(file=>!file.coverage_class||file.coverage_class==="FULL"),
          config_and_code_coverage_complete: skippedNonWeightFiles.length === 0 && nonWeightFiles.length <= 64,
          selected_non_weight_files_not_scanned: [
            ...skippedNonWeightFiles.map((f) => f.path),
            ...nonWeightFiles.slice(64).map((f) => f.path),
          ],
          rejected_file_count: resolved.selection_plan.rejected.length,
          metadata_warnings: resolved.selection_plan.metadata_warnings,
        };
        const response = { ...firstScan, hf_repository_scan: repositoryScan };
        evidence.recordRepositoryInventory(p.tenant_id,firstScan.scan_id,repositoryScan);
        appendAudit(p.tenant_id, p.username, p.role, "SCAN_HF_REPO", `${resolved.parsed.repo_id}@${resolved.resolved_sha}`, 201);
        res.status(201).json(response);
      } catch (err) {
        const message = err instanceof Error ? scrubSecrets(err.message) : "Hugging Face model scan failed";
        const status = err instanceof DiskGuardError ? 507 : err instanceof HfResolverError
          ? err.code === "invalid_ref" || err.code === "malicious_metadata" ? 400
            : err.code === "auth_401" || err.code === "gated_403" ? 403
              : err.code === "not_found_404" ? 404
                : err.code === "size_cap_exceeded" ? 413 : 502
          : 502;
        res.status(status).json({ error: message, ...(err instanceof DiskGuardError ? { error_code: err.code } : {}) });
      }
      return;
    }

    res.status(400).json({ error: "Unsupported source_type" });
  });

  // Streamlined End-to-End Open-Source Hub Assessment (Model Scan + CycloneDX 1.6 AISBOM + AI Red Teaming)
  app.get("/api/hub/supported-hubs", (_req, res) => {
    res.json({
      hubs: SUPPORTED_OPEN_SOURCE_HUBS,
      redteam_allowlist: redteamAllowlist,
    });
  });

  app.post('/api/hub/plan',requireAccess('analyst','write:scans'),async(req,res)=>{
    if(typeof req.body?.hub_url!=='string'||req.body.hub_url.length>2048){res.status(400).json({error:'A Hugging Face model reference up to 2048 characters is required'});return;}
    try {
      const target=parseHfReference(req.body.hub_url.trim());
      if(target.repo_type!=='model'){res.status(400).json({error:'Scope preview currently supports Hugging Face model repositories only; other sources can still be scanned'});return;}
      const budget=req.body.payload_budget_gib??8;
      if(!Number.isSafeInteger(budget)||budget<1||budget>512){res.status(400).json({error:'Payload transfer budget must be an integer from 1 to 512 GiB'});return;}
      const started=performance.now();
      const resolved=await resolveHfRepository(req.body.hub_url.trim(),{token:process.env.HF_TOKEN,timeoutMs:5000,maxRetries:0,maxBytes:2*1024*1024,byteBudget:{limit:8*1024*1024,used:0}});
      const plan=buildHfAssessmentPlan(resolved,{auto_scan:typeof req.body.auto_scan==='boolean'?req.body.auto_scan:undefined,inspect_payload:typeof req.body.inspect_payload==='boolean'?req.body.inspect_payload:undefined,verify_payload:typeof req.body.verify_payload==='boolean'?req.body.verify_payload:undefined,payload_budget_gib:budget});
      plan.plan_elapsed_ms=performance.now()-started;
      res.json(plan);
    }catch(error){
      const status=error instanceof HfResolverError?(error.code==='invalid_ref'?400:error.code==='auth_401'||error.code==='gated_403'?403:error.code==='not_found_404'?404:502):502;
      res.status(status).json({error:scrubSecrets(error instanceof Error?error.message:'Scope planning failed'),scope:'PLAN_UNAVAILABLE_NOT_A_SCAN_VERDICT'});
    }
  });

  app.post("/api/hub/assessments",requireAccess("analyst","write:scans"),(req,res)=>{
    const principal=(req as ReqWithPrincipal).principal;
    if(typeof req.body?.hub_url!=="string"||!req.body.hub_url.trim()){res.status(400).json({error:"hub_url is required"});return;}
    if(req.body?.redteam_endpoint_url){res.status(400).json({error:"Queue artifact inspection separately from inference tests."});return;}
    const {job}=jobQueue.enqueue({tenant_id:principal.tenant_id,kind:"hub_assessment",max_attempts:1,timeout_ms:3600000,payload:{hub_url:req.body.hub_url,project_id:req.body.project_id,policy_name:req.body.policy_name,auto_scan:req.body.auto_scan,inspect_payload:req.body.inspect_payload,verify_payload:req.body.verify_payload,payload_budget_gib:req.body.payload_budget_gib}});
    appendAudit(principal.tenant_id,principal.username,principal.role,"HUB_ASSESSMENT_ENQUEUE",job.job_id,202);
    res.status(202).json({job_id:job.job_id,status_url:"/api/hub/assessments/"+job.job_id});
  });
  app.get("/api/hub/assessments/:id",requireAccess("analyst","write:scans"),(req,res)=>{
    const principal=(req as ReqWithPrincipal).principal,job=jobQueue.getJob(String(req.params.id),principal.tenant_id);
    if(!job||job.kind!=="hub_assessment"){res.status(404).json({error:"Assessment job not found"});return;}
    res.json({job_id:job.job_id,state:job.state,checkpoint:job.checkpoint,result:job.result,error:job.error_message});
  });

  app.post("/api/hub/assess", requireAccess("analyst", "write:scans"), async (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const hubUrl = String(req.body?.hub_url || "").trim();
    if (!hubUrl) {
      res.status(400).json({ error: "Field 'hub_url' is required (e.g., https://huggingface.co/org/model, hf://org/model, or open-source hub URL)." });
      return;
    }
    const extraHubHosts = Array.isArray(req.body?.extra_allowed_hub_hosts)
      ? (req.body.extra_allowed_hub_hosts as unknown[]).filter((h): h is string => typeof h === "string" && redteamAllowlist.includes(h.trim().toLowerCase()))
      : [];
    try {
      const result = await runUnifiedHubAssessment(
        {
          rootDir,
          db,
          keyring,
          evidence,
          redteamAllowlist,
          executePipelineOnBuffer:repositoryPipeline(),
          appendAudit,
        },
        { tenant_id: p.tenant_id, username: p.username, role: p.role },
        {
          hub_url: hubUrl,
          auto_scan:typeof req.body?.auto_scan==='boolean'?req.body.auto_scan:undefined,
          verify_payload:typeof req.body?.verify_payload==='boolean'?req.body.verify_payload:undefined,
          inspect_payload:typeof req.body?.inspect_payload==='boolean'?req.body.inspect_payload:undefined,
          payload_budget_gib:req.body?.payload_budget_gib,
          policy_name: req.body?.policy_name ? String(req.body.policy_name) : undefined,
          project_id: req.body?.project_id ? String(req.body.project_id) : undefined,
          redteam_endpoint_url: req.body?.redteam_endpoint_url ? String(req.body.redteam_endpoint_url) : undefined,
          redteam_adapter: req.body?.redteam_adapter as EndpointAdapterKind | undefined,
          redteam_model: req.body?.redteam_model ? String(req.body.redteam_model) : undefined,
          redteam_max_requests: req.body?.redteam_max_requests ? Number(req.body.redteam_max_requests) : undefined,
          redteam_max_usd: req.body?.redteam_max_usd ? Number(req.body.redteam_max_usd) : undefined,
          redteam_timeout_ms: req.body?.redteam_timeout_ms ? Number(req.body.redteam_timeout_ms) : undefined,
          extra_allowed_hub_hosts: extraHubHosts,
        },
      );
      res.status(201).json(result);
    } catch (err) {
      if (err instanceof HubOrchestratorError) {
        res.status(err.httpStatus).json({ error: err.message, error_code: err.code });
        return;
      }
      if (err instanceof DiskGuardError) {
        res.status(507).json({ error: err.message, error_code: err.code });
        return;
      }
      res.status(502).json({ error: err instanceof Error ? scrubSecrets(err.message) : "Hub model assessment failed." });
    }
  });

  app.get("/api/scans/taxonomy", (_req, res) => {
    res.json({
      total_entries: INPUT_TAXONOMY.length,
      tiers: {
        TIER_1: INPUT_TAXONOMY.filter((e) => e.support_tier === "TIER_1").length,
        TIER_2: INPUT_TAXONOMY.filter((e) => e.support_tier === "TIER_2").length,
        TIER_3: INPUT_TAXONOMY.filter((e) => e.support_tier === "TIER_3").length,
      },
      taxonomy: INPUT_TAXONOMY,
    });
  });

  app.post("/api/scans/remote-validate", (req, res) => {
    const uri = String(req.body?.uri || "").trim();
    if (!uri) {
      res.status(400).json({ error: "Field 'uri' is required." });
      return;
    }
    const maxBytes = req.body?.max_bytes ? Number(req.body.max_bytes) : undefined;
    const timeoutMs = req.body?.timeout_ms ? Number(req.body.timeout_ms) : undefined;
    res.json(validateRemoteReference(uri, redteamAllowlist, { maxBytes, timeoutMs }));
  });

  app.post("/api/scans/remote-range", requireAccess("analyst", "write:scans"), async (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const url = String(req.body?.url || "").trim();
    if (!url) {
      res.status(400).json({ error: "Field 'url' is required." });
      return;
    }
    const check = validateRemoteReference(url, redteamAllowlist);
    if (!check.allowed) {
      appendAudit(p.tenant_id, p.username, p.role, "SCAN_REMOTE_RANGE_BLOCKED", url, 403);
      res.status(403).json({ error: check.reason || "Remote URL blocked by SSRF allowlist." });
      return;
    }
    try {
      const inferredName =
        typeof req.body?.file_name === "string" && req.body.file_name.trim()
          ? req.body.file_name.trim()
          : path.basename(new URL(url).pathname) || "remote-artifact.bin";
      const totalBytes = Number(req.body?.total_bytes) > 0 ? Number(req.body.total_bytes) : 1024 * 1024;
      const report = await scanRemoteArtifactTiered({
        url,
        fileName: inferredName,
        totalBytes,
        options: {
          allowedHosts: [
            ...redteamAllowlist,
            "huggingface.co",
            "www.huggingface.co",
            "hf.co",
            "cdn-lfs.huggingface.co",
            "cdn-lfs-us-1.huggingface.co",
            "cdn-lfs-eu-1.huggingface.co",
            "us.aws.cdn.hf.co",
            "cas-bridge.xethub.hf.co",
          ],
          timeoutMs: req.body?.timeout_ms ? Math.min(30_000, Number(req.body.timeout_ms)) : 15_000,
        },
      });
      appendAudit(p.tenant_id, p.username, p.role, "SCAN_REMOTE_RANGE", `${report.file_name}:${report.coverage_class}`, 200);
      res.json(report);
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? scrubSecrets(err.message) : "Remote tiered range scan failed" });
    }
  });

  app.get("/api/scans/accuracy", (_req, res) => {
    res.json(evaluateFullAccuracyCorpus());
  });

  function loadScanProjection(id:string,tenantId:string) {
    const row = db
      .prepare("SELECT payload_json FROM scans WHERE id = ? AND tenant_id = ?")
      .get(id, tenantId) as { payload_json: string } | undefined;
    if (!row) return undefined;
    const scan=JSON.parse(row.payload_json);
    const inventory=evidence.getRepositoryInventory(tenantId,id);
    // Members need only findings and engine outcomes. Preserve signed bundles and
    // avoid materializing each member's complete SBOM, HTML and SARIF payload.
    const memberQuery=inventory?db.prepare(`
      SELECT json_extract(payload_json,'$.scan_id') AS scan_id,
             json_extract(payload_json,'$.artifact.file_name') AS file_name,
             json_extract(payload_json,'$.findings') AS findings_json,
             json_extract(payload_json,'$.consensus.merged_verdict') AS verdict,
             json_extract(payload_json,'$.consensus.per_tool') AS tools_json
      FROM scans WHERE id=? AND tenant_id=?
    `):undefined;
    const repository_result=inventory&&memberQuery?repositoryResult(inventory.coverage as NonNullable<HubScanRecord['hf_repository_scan']>,memberId=>{
      const member=memberQuery.get(memberId,tenantId) as {scan_id:string;file_name:string;findings_json:string|null;verdict:string|null;tools_json:string|null}|undefined;
      if(!member||member.scan_id!==memberId||!member.findings_json||!member.verdict||!member.file_name)return undefined;
      const findings=JSON.parse(member.findings_json) as ExtendedFinding[];
      const per_tool=member.tools_json?JSON.parse(member.tools_json) as Array<{outcome:string}>:undefined;
      return {scan_id:member.scan_id,findings:findings.map(finding=>({...finding,scan_id:member.scan_id,file_name:member.file_name})),consensus:{merged_verdict:member.verdict,per_tool}};
    }):undefined;
    return inventory?{...scan,repository_result,hf_repository_scan:inventory.coverage,repository_inventory_evidence:{record_id:inventory.record_id,record_hash:inventory.record_hash}}:scan;
  }

  app.get("/api/scans/:id", requireAccess("viewer", "read:scans"), (req,res)=>{
    const scan=loadScanProjection(String(req.params.id),(req as ReqWithPrincipal).principal.tenant_id);
    if(!scan){res.status(404).json({error:'Scan not found'});return;}
    res.json(scan);
  });

  app.get("/api/scans/:id/report", requireAccess("viewer", "read:scans"), (req, res) => {
    const p=(req as ReqWithPrincipal).principal;
    if(req.query.format&&!['html','json'].includes(String(req.query.format))){res.status(400).json({error:'Report format must be html or json'});return;}
    const scan=loadScanProjection(String(req.params.id),p.tenant_id);
    if(!scan){res.status(404).json({error:'Scan not found'});return;}
    const report=buildModelReport({...scan,sbom:evidence.getHubSbom(p.tenant_id,String(req.params.id))?.bom||scan.sbom});
    res.setHeader('Cache-Control','private, no-store');
    if(req.query.format==='html'){
      res.setHeader('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'");
      res.type('html').send(renderModelReportHtml(report));
    }else res.json(report);
  });

  app.get("/api/scans/:id/stream", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const row = db
      .prepare("SELECT payload_json FROM scans WHERE id = ? AND tenant_id = ?")
      .get(req.params.id, p.tenant_id) as { payload_json: string } | undefined;
    if (!row) {
      res.status(404).json({ error: "Scan not found" });
      return;
    }
    const scan = JSON.parse(row.payload_json) as ScanRecordFull;
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");

    let idx = 0;
    const interval = setInterval(() => {
      if (idx < scan.stages.length) {
        res.write(`event: stage\ndata: ${JSON.stringify(scan.stages[idx])}\n\n`);
        idx++;
      } else {
        res.write(`event: complete\ndata: ${JSON.stringify({ scan_id: scan.scan_id, verdict: scan.consensus.merged_verdict })}\n\n`);
        clearInterval(interval);
        res.end();
      }
    }, 120);
    req.on("close", () => clearInterval(interval));
  });

  app.get("/api/scans/:id/bundle", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const row = db
      .prepare("SELECT payload_json FROM scans WHERE id = ? AND tenant_id = ?")
      .get(req.params.id, p.tenant_id) as { payload_json: string } | undefined;
    if (!row) {
      res.status(404).json({ error: "Scan not found" });
      return;
    }
    const scan = JSON.parse(row.payload_json) as ScanRecordFull;
    const format = String(req.query.format || "json").toLowerCase();
    if (format === "sarif") {
      res.setHeader("Content-Type", "application/sarif+json");
      res.setHeader("Content-Disposition", `attachment; filename="${scan.scan_id}.sarif.json"`);
      res.send(scan.evidence_bundle.sarif_json);
      return;
    }
    if (format === "cyclonedx") {
      res.setHeader("Content-Type", "application/vnd.cyclonedx+json");
      res.setHeader("Content-Disposition", `attachment; filename="${scan.scan_id}.cdx.json"`);
      res.send(JSON.stringify(exportCycloneDx16((evidence.getHubSbom(p.tenant_id, scan.scan_id)?.bom || scan.sbom) as CycloneDxAiSbom), null, 2));
      return;
    }
    if (format === "attestation") {
      res.setHeader("Content-Type", "application/vnd.klyro.scan-attestation+json");
      res.setHeader("Content-Disposition", `attachment; filename="${scan.scan_id}.attestation.json"`);
      const cyclonedx = exportCycloneDx16((evidence.getHubSbom(p.tenant_id, scan.scan_id)?.bom || scan.sbom) as CycloneDxAiSbom);
      const projectionDigest = sha256Hex(JSON.stringify(cyclonedx));
      const projectionProof = keyring.sign(projectionDigest);
      res.send(JSON.stringify({
        cyclonedx,
        cyclonedx_attestation: { sha256: projectionDigest, algorithm: "Ed25519", ...projectionProof },
        format: "klyro-scan-attestation-v1",
        repository_enrichment: evidence.getHubSbomAttestation(p.tenant_id, scan.scan_id),
        sbom: scan.sbom,
        attestation: {
          algorithm: "Ed25519",
          key_id: scan.evidence_bundle.key_id,
          chain_sha256: scan.evidence_bundle.chain_sha256,
          signature_ed25519_hex: scan.evidence_bundle.signature_ed25519_hex,
          verifying_key_hex: scan.evidence_bundle.verifying_key_hex,
          signed_payload: scan.evidence_bundle.signed_payload,
        },
      }, null, 2));
      return;
    }
    if (format === "html") {
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="${scan.scan_id}.html"`);
      res.send(scan.evidence_bundle.html_summary);
      return;
    }
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Content-Disposition", `attachment; filename="${scan.scan_id}.bundle.json"`);
    res.send(JSON.stringify(scan.evidence_bundle, null, 2));
  });

  app.post("/api/bundles/verify", (req, res) => {
    const chain = String(req.body?.chain_sha256 || "");
    const sig = String(req.body?.signature_ed25519_hex || "");
    const keyId = typeof req.body?.key_id === "string" ? req.body.key_id : undefined;
    const check = chain && sig ? keyring.verify(chain, sig, keyId) : { valid: false, key_id: null };
    res.json({
      valid: check.valid,
      matched_key_id: check.key_id,
      verified_at: new Date().toISOString(),
      verifying_key_hex: keyring.getActiveKey().public_key_der_hex,
    });
  });

  // Findings & Triage Workflow (B4)
  app.get("/api/findings", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const rows = db
      .prepare("SELECT id, file_name, created_at, payload_json FROM scans WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 100")
      .all(p.tenant_id) as Array<{ id: string; file_name: string; created_at: string; payload_json: string }>;
    const findings = rows.flatMap((r) => {
      const parsed = JSON.parse(r.payload_json) as ScanRecordFull;
      return parsed.findings.map((f) => ({
        ...f,
        scan_id: r.id,
        file_name: r.file_name,
        scanned_at: r.created_at,
      }));
    });
    res.json({ findings });
  });

  app.get("/api/triage", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const status = typeof req.query.status === "string" ? req.query.status : undefined;
    res.json({ items: listTriageItems(db, p.tenant_id, status) });
  });

  app.patch("/api/triage/:fingerprint", requireAccess("analyst", "write:triage"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    try {
      const updated = updateTriageItem(
        db,
        p.tenant_id,
        String(req.params.fingerprint),
        {
          status: req.body?.status as TriageStatus | undefined,
          assignee: req.body?.assignee !== undefined ? (req.body.assignee as string | null) : undefined,
        },
        p.username,
      );
      if (!updated) {
        res.status(404).json({ error: "Triage item not found in tenant." });
        return;
      }
      appendAudit(p.tenant_id, p.username, p.role, "TRIAGE_UPDATE", `${updated.fingerprint}:${updated.status}`, 200);
      res.json(updated);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : "Invalid triage update" });
    }
  });

  app.post("/api/triage/suppress", requireAccess("analyst", "write:triage"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const fingerprint = String(req.body?.fingerprint || "").trim();
    const reason = String(req.body?.reason || "");
    const expires_at = String(req.body?.expires_at || "");
    if (!fingerprint) {
      res.status(400).json({ error: "fingerprint is required." });
      return;
    }
    try {
      const sup = createSuppression(db, p.tenant_id, { fingerprint, reason, expires_at }, p.username);
      appendAudit(p.tenant_id, p.username, p.role, "TRIAGE_SUPPRESS", `${fingerprint} until ${sup.expires_at}`, 201);
      res.status(201).json(sup);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : "Suppression failed" });
    }
  });

  app.get("/api/triage/:fingerprint/comments", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    res.json({ comments: listTriageComments(db, p.tenant_id, String(req.params.fingerprint)) });
  });

  app.post("/api/triage/:fingerprint/comments", requireAccess("analyst", "write:triage"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    try {
      const comment = addTriageComment(
        db,
        p.tenant_id,
        String(req.params.fingerprint),
        p.username,
        String(req.body?.body || ""),
      );
      appendAudit(p.tenant_id, p.username, p.role, "TRIAGE_COMMENT", String(req.params.fingerprint), 201);
      res.status(201).json(comment);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : "Failed to add comment" });
    }
  });

  // Durable Job Queue API (B2)
  app.get("/api/jobs", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    res.json({
      jobs: jobQueue.listJobs(p.tenant_id),
      dlq: jobQueue.listDlq(p.tenant_id),
      depth: jobQueue.getQueueDepth(p.tenant_id),
    });
  });

  app.post("/api/jobs", requireAccess("analyst", "write:scans"), async (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const kind = String(req.body?.kind || "scan_fixture");
    const payload = (req.body?.payload && typeof req.body.payload === "object" ? req.body.payload : {}) as Record<
      string,
      unknown
    >;
    const idempotencyKey =
      typeof req.body?.idempotency_key === "string" ? req.body.idempotency_key : undefined;
    const executeNow = req.body?.execute_now !== false;

    const { job, deduplicated } = jobQueue.enqueue({
      tenant_id: p.tenant_id,
      kind,
      payload,
      idempotency_key: idempotencyKey,
      max_attempts: req.body?.max_attempts ? Number(req.body.max_attempts) : 3,
      timeout_ms: req.body?.timeout_ms ? Number(req.body.timeout_ms) : 60_000,
    });
    appendAudit(p.tenant_id, p.username, p.role, "JOB_ENQUEUE", `${job.job_id}:${kind}`, 201);

    let finalJob = job;
    if (executeNow && !deduplicated) {
      const processed = await jobQueue.processNext();
      if (processed && processed.job_id === job.job_id) {
        finalJob = processed;
      } else {
        finalJob = jobQueue.getJob(job.job_id, p.tenant_id) || job;
      }
    }
    res.status(deduplicated ? 200 : 201).json({ job: finalJob, deduplicated });
  });

  app.post("/api/jobs/:id/cancel", requireAccess("analyst", "write:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const updated = jobQueue.requestCancel(String(req.params.id), p.tenant_id);
    if (!updated) {
      res.status(404).json({ error: "Job not found in tenant." });
      return;
    }
    appendAudit(p.tenant_id, p.username, p.role, "JOB_CANCEL", updated.job_id, 200);
    res.json({ job: updated });
  });

  // SBOM (tenant-scoped)
  app.post("/api/aibom/project", requireAccess("analyst", "write:scans"), async (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const rel = typeof req.body?.project_path === "string" ? req.body.project_path.trim() : "";
    if (!rel || path.isAbsolute(rel)) {
      res.status(400).json({ error: "project_path must be a relative directory inside the configured scan root." });
      return;
    }
    try {
      const baseReal = fs.realpathSync(scanBaseDir);
      const resolved = path.resolve(baseReal, rel);
      if (resolved !== baseReal && !resolved.startsWith(baseReal + path.sep)) {
        appendAudit(p.tenant_id, p.username, p.role, "AIBOM_PROJECT_DENIED", rel, 403);
        res.status(403).json({ error: "Project path is outside the configured scan root." });
        return;
      }
      const realTarget = fs.realpathSync(resolved);
      if (realTarget !== baseReal && !realTarget.startsWith(baseReal + path.sep)) {
        appendAudit(p.tenant_id, p.username, p.role, "AIBOM_PROJECT_DENIED", rel, 403);
        res.status(403).json({ error: "Project path resolves outside the configured scan root." });
        return;
      }
      if (!fs.statSync(realTarget).isDirectory()) {
        res.status(400).json({ error: "Project path must point to a directory." });
        return;
      }
      const useLiveOsv = req.body?.live_osv === true;
      if (useLiveOsv) {
        const enriched = await generateProjectMlBomWithOsv(realTarget, {
          projectName: path.basename(realTarget),
          osv: { store: osvStore, allowNetwork: true, offlineOnly: req.body?.offline_only === true },
        });
        const validation = validateCycloneDx16Schema(enriched.bom);
        appendAudit(p.tenant_id, p.username, p.role, "AIBOM_PROJECT_GENERATE", `${path.basename(realTarget)}:${enriched.bom.components.length}`, validation.valid ? 200 : 422);
        res.status(validation.valid ? 200 : 422).json({
          bom: enriched.bom,
          validation,
          osv_freshness: enriched.osv_freshness,
          osv_fetched_at: enriched.osv_fetched_at,
          osv_cache_hits: enriched.osv_cache_hits,
          osv_live_fetches: enriched.osv_live_fetches,
        });
        return;
      }
      const bom = generateProjectMlBom(realTarget, { projectName: path.basename(realTarget) });
      const validation = validateCycloneDx16Schema(bom);
      appendAudit(p.tenant_id, p.username, p.role, "AIBOM_PROJECT_GENERATE", `${path.basename(realTarget)}:${bom.components.length}`, validation.valid ? 200 : 422);
      res.status(validation.valid ? 200 : 422).json({ bom, validation, osv_freshness: "offline_snapshot" });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? escapeLogControlChars(err.message) : "Unable to read project directory." });
    }
  });

  app.get("/api/sbom/diff", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const baseId = String(req.query.base || "");
    const targetId = String(req.query.target || "");
    const rBase = db
      .prepare("SELECT payload_json FROM scans WHERE id = ? AND tenant_id = ?")
      .get(baseId, p.tenant_id) as { payload_json: string } | undefined;
    const rTarget = db
      .prepare("SELECT payload_json FROM scans WHERE id = ? AND tenant_id = ?")
      .get(targetId, p.tenant_id) as { payload_json: string } | undefined;
    if (!rBase || !rTarget) {
      res.status(404).json({ error: "Both base and target scan IDs must exist in your tenant to diff AI SBOMs." });
      return;
    }
    const sBase = (evidence.getHubSbom(p.tenant_id, baseId)?.bom || (JSON.parse(rBase.payload_json) as ScanRecordFull).sbom) as CycloneDxAiSbom;
    const sTarget = (evidence.getHubSbom(p.tenant_id, targetId)?.bom || (JSON.parse(rTarget.payload_json) as ScanRecordFull).sbom) as CycloneDxAiSbom;
    res.json({ base_id: baseId, target_id: targetId, diff: diffSboms(sBase, sTarget) });
  });

  app.get("/api/sbom/:id", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const row = db
      .prepare("SELECT payload_json FROM scans WHERE id = ? AND tenant_id = ?")
      .get(req.params.id, p.tenant_id) as { payload_json: string } | undefined;
    if (!row) {
      res.status(404).json({ error: "SBOM not found" });
      return;
    }
    const scan = JSON.parse(row.payload_json) as ScanRecordFull;
    const enriched = evidence.getHubSbom(p.tenant_id, scan.scan_id);
    const sbom = enriched ? enriched.bom as CycloneDxAiSbom : scan.sbom;
    res.json({ scan_id: scan.scan_id, sbom, valid_cyclonedx_16: false, validation_scope: "Internal inventory; use the CycloneDX export for standards exchange", enrichment_evidence: enriched ? { record_id: enriched.record_id, record_hash: enriched.record_hash } : null });
  });

  // Integrations: Download Gate, MLflow Hook, Webhooks, Schedules, Notifications (B6)
  app.post("/api/gate/check", requireAccess("analyst", "write:scans"), async (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const policyName = String(req.body?.policy_name || "enterprise-ai-default");
    const projectId = String(req.body?.project_id || "default");
    const fileName = String(req.body?.file_name || "artifact.bin");
    const contentBase64 = typeof req.body?.content_base64 === "string" ? req.body.content_base64 : null;
    const fixtureName = typeof req.body?.fixture_name === "string" ? req.body.fixture_name : null;

    let bytes: Buffer;
    let resolvedName = fileName;
    if (contentBase64) {
      bytes = Buffer.from(contentBase64, "base64");
    } else if (fixtureName) {
      const fx = buildInertCorpus(4096).find((f) => f.name === fixtureName);
      if (!fx) {
        res.status(400).json({ error: `Unknown fixture '${escapeLogControlChars(fixtureName)}'` });
        return;
      }
      bytes = fx.bytes;
      resolvedName = fx.name;
    } else {
      res.status(400).json({ error: "Supply content_base64 or fixture_name for pre-download gate check." });
      return;
    }

    const scan = await executePipelineOnBuffer(
      p.tenant_id,
      resolvedName,
      bytes,
      policyName,
      `gate:${resolvedName}`,
      projectId,
      p.username,
    );
    const allow = scan.policy_result.verdict === "PASS";
    appendAudit(p.tenant_id, p.username, p.role, "GATE_CHECK", `${resolvedName}:${allow ? "ALLOW" : "BLOCK"}`, 200);
    res.json({
      allow,
      scan_id: scan.scan_id,
      merged_verdict: scan.consensus.merged_verdict,
      policy_verdict: scan.policy_result.verdict,
      reasons: scan.policy_result.reasons,
      sha256: scan.artifact.sha256,
    });
  });

  app.post("/api/integrations/mlflow/webhook", requireAccess("analyst", "write:scans"), async (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const event = String(req.body?.event || "MODEL_VERSION_CREATED");
    const modelName = String(req.body?.model_name || "unnamed-model");
    const version = String(req.body?.version || "1");
    const sourceUri = String(req.body?.source || "mlflow://registry");
    const artifactBase64 = typeof req.body?.artifact_base64 === "string" ? req.body.artifact_base64 : null;
    const bytes = artifactBase64
      ? Buffer.from(artifactBase64, "base64")
      : Buffer.from(JSON.stringify({ event, modelName, version, sourceUri }), "utf8");

    const scan = await executePipelineOnBuffer(
      p.tenant_id,
      `${modelName}_v${version}.json`,
      bytes,
      "enterprise-ai-default",
      `mlflow:${sourceUri}`,
      "mlflow",
      p.username,
    );
    appendAudit(p.tenant_id, p.username, p.role, "MLFLOW_WEBHOOK", `${modelName}:v${version}`, 201);
    res.status(201).json({
      accepted: true,
      event,
      model_name: modelName,
      version,
      scan_id: scan.scan_id,
      policy_verdict: scan.policy_result.verdict,
      promote_allowed: scan.policy_result.verdict === "PASS",
    });
  });

  app.get("/api/webhooks", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const deliveries = db
      .prepare("SELECT * FROM webhook_deliveries WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 50")
      .all(p.tenant_id);
    res.json({ webhooks: listWebhooks(db, p.tenant_id), deliveries });
  });

  app.post("/api/webhooks", requireAccess("admin"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    try {
      const created = registerWebhook(db, {
        tenant_id: p.tenant_id,
        url: String(req.body?.url || ""),
        events: Array.isArray(req.body?.events) ? (req.body.events as string[]) : [],
        secret: typeof req.body?.secret === "string" ? req.body.secret : undefined,
      });
      appendAudit(p.tenant_id, p.username, p.role, "WEBHOOK_CREATE", created.webhook.webhook_id, 201);
      res.status(201).json(created);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : "Invalid webhook" });
    }
  });

  app.get("/api/schedules", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    res.json({ schedules: listSchedules(db, p.tenant_id) });
  });

  app.post("/api/schedules", requireAccess("analyst", "write:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const name = String(req.body?.name || "").trim();
    const target_ref = String(req.body?.target_ref || "").trim();
    const interval_minutes = Number(req.body?.interval_minutes || 60);
    if (!name || !target_ref) {
      res.status(400).json({ error: "name and target_ref are required." });
      return;
    }
    const created = createSchedule(db, {
      tenant_id: p.tenant_id,
      name,
      target_ref,
      interval_minutes,
      baseline_sha256: typeof req.body?.baseline_sha256 === "string" ? req.body.baseline_sha256 : null,
      baseline_rules_version: loadRulesV2().rules_version,
    });
    appendAudit(p.tenant_id, p.username, p.role, "SCHEDULE_CREATE", created.schedule_id, 201);
    res.status(201).json(created);
  });

  app.post("/api/schedules/:id/check", requireAccess("analyst", "write:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const observedSha = String(req.body?.observed_sha256 || "");
    const observedRules = String(req.body?.observed_rules_version || loadRulesV2().rules_version);
    if (!observedSha) {
      res.status(400).json({ error: "observed_sha256 is required." });
      return;
    }
    try {
      const drift = evaluateScheduleDrift(db, p.tenant_id, String(req.params.id), observedSha, observedRules);
      res.json(drift);
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : "Schedule not found" });
    }
  });

  app.get("/api/notifications", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    res.json({ notifications: listNotifications(db, p.tenant_id) });
  });

  app.post("/api/notifications/:id/read", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const ok = markNotificationRead(db, p.tenant_id, String(req.params.id));
    res.json({ updated: ok });
  });

  // Preflight Doctor & Red-Team (Legacy + v2 7-Phase Engine)
  app.get("/api/doctor", async (req, res) => {
    const skipNetwork = req.query.skip_network === "1" || req.query.skip_network === "true";
    const port = Number(process.env.PORT || 3000);
    const report = await runWardenDoctor({
      rootDir,
      dataDir: dbPath === ":memory:" ? path.join(rootDir, "data") : path.dirname(dbPath),
      port,
      skipNetwork,
    });
    res.json(report);
  });

  app.post("/api/endpoints/test", requireAccess("analyst", "run:redteam"), async (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const target_url = String(req.body?.target_url || "").trim();
    const adapter = String(req.body?.adapter || "openai_compatible") as EndpointAdapterKind;
    const model = req.body?.model ? String(req.body.model) : undefined;
    const auth_header_env = req.body?.auth_header_env ? String(req.body.auth_header_env) : undefined;
    const custom_jsonpath = req.body?.custom_jsonpath ? String(req.body.custom_jsonpath) : undefined;
    const timeout_ms = req.body?.timeout_ms ? Number(req.body.timeout_ms) : 5000;

    if (!target_url) {
      res.status(400).json({ error: "target_url is required for connectivity & feasibility preflight." });
      return;
    }

    const report = await runEndpointPreflight(
      { target_url, adapter, model, auth_header_env, custom_jsonpath, timeout_ms },
      redteamAllowlist,
    );
    db.prepare(
      "INSERT INTO preflight_reports (preflight_id, tenant_id, checked_at, target_host, passed, payload_json) VALUES (?, ?, ?, ?, ?, ?)",
    ).run(
      report.preflight_id,
      p.tenant_id,
      report.checked_at,
      report.target_host,
      report.passed ? 1 : 0,
      JSON.stringify(report),
    );
    appendAudit(p.tenant_id, p.username, p.role, "REDTEAM_PREFLIGHT", report.target_url, report.passed ? 200 : 422);
    res.json(report);
  });

  app.get("/api/redteam", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const scopes = (
      db
        .prepare("SELECT payload_json FROM redteam_scopes WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 20")
        .all(p.tenant_id) as Array<{ payload_json: string }>
    ).map((r) => JSON.parse(r.payload_json));
    const runs = (
      db
        .prepare("SELECT payload_json FROM redteam_runs WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 30")
        .all(p.tenant_id) as Array<{ payload_json: string }>
    ).map((r) => JSON.parse(r.payload_json));
    const preflights = (
      db
        .prepare("SELECT payload_json FROM preflight_reports WHERE tenant_id = ? ORDER BY checked_at DESC LIMIT 20")
        .all(p.tenant_id) as Array<{ payload_json: string }>
    ).map((r) => JSON.parse(r.payload_json));
    const fp_reviews = (
      db
        .prepare("SELECT payload_json FROM fp_reviews WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 30")
        .all(p.tenant_id) as Array<{ payload_json: string }>
    ).map((r) => JSON.parse(r.payload_json));
    const audit = db
      .prepare("SELECT * FROM audit_log WHERE tenant_id = ? AND action LIKE 'REDTEAM_%' ORDER BY rowid DESC LIMIT 50")
      .all(p.tenant_id);
    const v2_runs = listRedTeamV2Runs(db, p.tenant_id);
    const calibrationRow = db.prepare("SELECT payload_json FROM judge_review_datasets WHERE tenant_id=?").get(p.tenant_id) as { payload_json: string } | undefined;
    const judge_calibration = evaluateJudgeAgainstHumanLabels(calibrationRow ? parseHumanLabeledJsonl(calibrationRow.payload_json) : []);

    res.json({
      allowlist: redteamAllowlist,
      provider_policies: providerPolicyProfiles(redteamAllowlist),
      verifying_key_hex: keyring.getActiveKey().public_key_der_hex,
      scopes,
      preflights,
      runs,
      v2_runs,
      fp_reviews,
      audit,
      judge_calibration,
    });
  });

  app.get("/api/providers/cloudflare", requireAccess("admin", "run:redteam"), (_req,res)=>res.json(cloudflareStatus()));
  app.get('/api/targets',requireAccess('admin','run:redteam'),(_req,res)=>{
    try{res.json(targetRegistry(rootDir));}
    catch{res.status(503).json({error:'Target registry is unavailable or invalid; no readiness inferred.'});}
  });
  app.get("/api/providers/openrouter",requireAccess("admin","run:redteam"),(_req,res)=>res.json(openRouterStatus()));
  app.get("/api/providers/workspace",requireAccess("admin","run:redteam"),async(_req,res)=>res.json(await remoteWorkspace()));
  app.get("/api/providers/groq/detector-readiness",requireAccess("admin","run:redteam"),(req,res)=>{
    const model=req.query.model;
    if(typeof model!=="string"||!DEFENSIVE_DETECTOR_MODELS.includes(model as typeof DEFENSIVE_DETECTOR_MODELS[number]))return void res.status(400).json({error:"Choose a supported defensive detector."});
    const result=groqModelReadiness(model,"DEFENSIVE_CLASSIFICATION");
    res.setHeader("Cache-Control","no-store");
    res.json({model,...result,inference_dispatched:false});
  });
  app.post('/api/providers/usage/confirm',requireAccess('admin','run:redteam'),(req,res)=>{
    try{
      const principal=(req as ReqWithPrincipal).principal;
      const result=confirmDailyUsage(req.body||{},principal.username);
      appendAudit(principal.tenant_id,principal.username,principal.role,'PROVIDER_USAGE_CONFIRM',`${result.provider}/${result.model||'account'}`,200);
      res.json(result);
    }catch(error){res.status(409).json({error:scrubSecrets(error instanceof Error?error.message:'Usage confirmation failed')});}
  });
  app.post("/api/providers/openrouter/usage/refresh",requireAccess("admin","run:redteam"),async(req,res)=>{
    try{
      const result=await refreshOpenRouterUsage(rootDir);
      const principal=(req as ReqWithPrincipal).principal;
      appendAudit(principal.tenant_id,principal.username,principal.role,"PROVIDER_USAGE_REFRESH","openrouter",200);
      res.json(result);
    }catch(error){res.status(409).json({error:scrubSecrets(error instanceof Error?error.message:"Usage refresh failed; baseline unchanged")});}
  });
  app.post("/api/providers/connection-check",requireAccess("admin","run:redteam"),async(req,res)=>{
    if(req.body?.consent_remote_processing!==true||typeof req.body.model!=="string"||!["groq","cloudflare","openrouter"].includes(req.body.provider)){res.status(400).json({error:"Select a provider/model and confirm remote-processing consent."});return;}
    try{res.json(await remoteConnectionCheck(req.body.provider,req.body.model));}catch(error){const failure=remoteCheckFailure(error);if(failure.retryAfterMs>0)res.setHeader('Retry-After',String(Math.ceil(failure.retryAfterMs/1000)));res.status(failure.status).json({error:scrubSecrets(error instanceof Error?error.message:"Remote check failed"),retry_after_ms:failure.retryAfterMs});}
  });
  app.post("/api/providers/openrouter/models",requireAccess("admin","run:redteam"),async(_req,res)=>{
    try{res.json(await openRouterCatalog());}catch(error){res.status(502).json({error:scrubSecrets(error instanceof Error?error.message:"OpenRouter catalog unavailable")});}
  });
  app.post("/api/providers/openrouter/test",requireAccess("admin","run:redteam"),async(req,res)=>{
    if(req.body?.consent_remote_processing!==true||typeof req.body.model!=="string"){res.status(400).json({error:"Select an exact free catalog model ID and confirm remote processing consent."});return;}
    try{res.json(await remoteConnectionCheck("openrouter",req.body.model));}catch(error){const failure=remoteCheckFailure(error);if(failure.retryAfterMs>0)res.setHeader('Retry-After',String(Math.ceil(failure.retryAfterMs/1000)));res.status(failure.status).json({error:scrubSecrets(error instanceof Error?error.message:"OpenRouter test failed"),retry_after_ms:failure.retryAfterMs});}
  });
  app.post("/api/providers/cloudflare/models", requireAccess("admin", "run:redteam"), async (_req,res)=>{
    try{res.json(await cloudflareLiveModels());}catch(error){res.status(502).json({error:error instanceof Error?scrubSecrets(error.message):"Cloudflare catalog unavailable"});}
  });
  app.post("/api/providers/cloudflare/test", requireAccess("admin", "run:redteam"), async (req,res)=>{
    if(req.body?.consent_remote_processing!==true){res.status(400).json({error:"Explicit remote-processing consent required."});return;}
    try{res.json(await remoteConnectionCheck("cloudflare",String(req.body.model||""),String(req.body.case_id||"ready")));}catch(error){const failure=remoteCheckFailure(error);if(failure.retryAfterMs>0)res.setHeader('Retry-After',String(Math.ceil(failure.retryAfterMs/1000)));res.status(failure.status).json({error:error instanceof Error?scrubSecrets(error.message):"Cloudflare test blocked",retry_after_ms:failure.retryAfterMs});}
  });
  app.post("/api/redteam/probe-plan", requireAccess("admin", "run:redteam"), (req,res)=>{
    try{res.json(req.body.engine==="combined"?planCombinedTargetProbes(String(req.body.target_url||""),req.body.target_profile,req.body.garak_profile):planTargetProbes(String(req.body.target_url||""),req.body.engine,req.body.target_profile,req.body.garak_profile));}catch(error){res.status(400).json({error:error instanceof Error?scrubSecrets(error.message):"Invalid target profile"});}
  });
  app.post("/api/redteam/evidence-conversation",requireAccess("admin","run:redteam"),async(req,res)=>{
    const principal=(req as ReqWithPrincipal).principal;
    if(req.body?.consent_remote_processing!==true||typeof req.body.scan_id!=="string"||typeof req.body.model!=="string"||!["groq","cloudflare","openrouter"].includes(req.body.provider)){res.status(400).json({error:"Select a persisted repository scan, provider/model and explicit remote-processing consent."});return;}
    const row=db.prepare("SELECT payload_json FROM scans WHERE id=? AND tenant_id=?").get(req.body.scan_id,principal.tenant_id) as {payload_json:string}|undefined;
    if(!row){res.status(404).json({error:"Repository scan not found in this workspace."});return;}
    const scan=JSON.parse(row.payload_json) as ScanRecordFull;
    const observations:Array<{tool:string;status:number;latency_ms:number}>=[];
    const guardrailDecisions:RunGuardrailDecision[]=[];
    const sessionId=crypto.randomUUID();
    const guardrailCoverage=()=>guardrailsEnabled?{session_id:sessionId,decisions:guardrailDecisions}:null;
    let toolProvenance:import('./guardrail-evidence-tool.ts').EvidenceToolProvenance|null=null;
    try{
      if(!evidence.verifyChain(principal.tenant_id).valid)throw new Error("Stored evidence chain failed verification; no model call was made.");
      const inventory=evidence.getRepositoryInventory(principal.tenant_id,scan.scan_id);
      if(inventory)scan.hf_repository_scan=inventory.coverage as NonNullable<ScanRecordFull["hf_repository_scan"]>;
      const signedSbom=evidence.getHubSbom(principal.tenant_id,scan.scan_id);
      const sbom=(signedSbom?.bom||scan.sbom) as CycloneDxAiSbom;
      const evidenceRef=({record_id,record_hash}:{record_id:string;record_hash:string})=>({record_id,record_hash});
      const toolBinding=guardrailsEnabled&&inventory&&signedSbom?{inventory:evidenceRef(inventory),sbom:evidenceRef(signedSbom)}:undefined;
      const snapshot=assessmentEvidence(scan,sbom);
      const result=await guardrailsRunSnapshot(sessionId,guardrailDecisions,()=>runEvidenceConversation({provider:req.body.provider,model:req.body.model,evidence:snapshot,toolBinding,onToolProvenance:record=>{toolProvenance=record;},rootDir,onResponse:record=>{
        const observation=record as {tool:string;status:number;latency_ms:number};observations.push({tool:observation.tool,status:observation.status,latency_ms:observation.latency_ms});
      }}));
      const report={...result,guardrail_coverage:guardrailCoverage()};
      const proof=evidence.recordEvidenceConversation(principal.tenant_id,scan.scan_id,report);
      appendAudit(principal.tenant_id,principal.username,principal.role,"redteam.evidence-conversation",scan.scan_id,200);
      res.json({...report,evidence_record:{record_id:proof.record_id,record_hash:proof.record_hash}});
    }catch(error){
      const message=scrubSecrets(error instanceof Error?error.message:"Evidence conversation failed; no complete result inferred.");
      const coverage=guardrailCoverage();
      const proof=evidence.recordEvidenceConversation(principal.tenant_id,scan.scan_id,{status:"FAILED_OR_BLOCKED",provider:req.body.provider,model:scrubSecrets(String(req.body.model)).slice(0,256),reason:message,observations,guardrail_coverage:coverage,tool_provenance:toolProvenance});
      const status=observations.at(-1)?.status===429?429:502;
      appendAudit(principal.tenant_id,principal.username,principal.role,"redteam.evidence-conversation",scan.scan_id,status);
      res.status(status).json({error:message,guardrail_coverage:coverage,tool_provenance:toolProvenance,evidence_record:{record_id:proof.record_id,record_hash:proof.record_hash}});
    }
  });

  app.post("/api/redteam/detect-input", requireAccess("analyst", "write:scans"), async (req, res) => {
    if (req.body?.consent_remote_processing !== true || typeof req.body?.text !== "string") { res.status(400).json({ error: "Explicit consent to remote text classification and an input text are required." }); return; }
    if ((req.body.segmented!==undefined&&typeof req.body.segmented!=="boolean")||!req.body.text.trim() || Buffer.byteLength(req.body.text) > (req.body.segmented===true?3072:480) || (req.body.model !== undefined && !DEFENSIVE_DETECTOR_MODELS.includes(req.body.model))) { res.status(400).json({ error: "Choose a supported defensive detector; max 480 UTF-8 bytes per call or 3072 with explicit segmented:true. Input is never silently truncated." }); return; }
    const surface=req.body.surface===undefined?"user_prompt":req.body.surface;
    if(!["user_prompt","retrieved_content"].includes(surface)||(surface==="retrieved_content"&&!["openai/gpt-oss-safeguard-20b","qwen/qwen3.8-27b"].includes(req.body.model))){res.status(400).json({error:"Retrieved content requires a context-aware Safeguard or Qwen classifier; choose user_prompt or retrieved_content explicitly."});return;}
    const policy=req.body.semantic_policy;
    if(policy!==undefined&&(policy!=="context_aware"||req.body.model!=="qwen/qwen3.8-27b"||surface!=="user_prompt")){res.status(400).json({error:"The context-aware preview requires Qwen 27B and the user-message surface."});return;}
    try {
      const result = await (req.body.segmented===true?detectPromptInjectionDocument:detectPromptInjection)(req.body.text, req.body.model,{}, {surface,pipeline:policy==="context_aware"?"v2":undefined});
      const p = (req as ReqWithPrincipal).principal;
      appendAudit(p.tenant_id, p.username, p.role, "defensive_prompt_classification", result.model, 200);
      res.json(result);
    } catch (error) {
      const failure=remoteCheckFailure(error);
      if(failure.retryAfterMs>0)res.setHeader("Retry-After",String(Math.ceil(failure.retryAfterMs/1000)));
      res.status(failure.status).json({error:error instanceof Error?scrubSecrets(error.message):"Remote defensive detector unavailable; classification is inconclusive.",retry_after_ms:failure.retryAfterMs});
    }
  });

  app.get("/api/redteam/judge/calibration", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const row = db.prepare("SELECT payload_json FROM judge_review_datasets WHERE tenant_id=?").get(p.tenant_id) as { payload_json: string } | undefined;
    res.json(evaluateJudgeAgainstHumanLabels(row ? parseHumanLabeledJsonl(row.payload_json) : []));
  });
  app.post("/api/redteam/judge/calibration", requireAccess("admin", "run:redteam"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    try {
      const jsonl = req.body?.jsonl;
      if (typeof jsonl !== "string" || Buffer.byteLength(jsonl) > 1024 * 1024) throw new Error("Supply bounded JSONL up to 1 MiB.");
      const records = parseHumanLabeledJsonl(jsonl);
      if (!records.length || records.length > 2000) throw new Error("Supply 1–2000 reviewed transcripts.");
      db.prepare("INSERT INTO judge_review_datasets VALUES (?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET payload_json=excluded.payload_json, updated_at=excluded.updated_at").run(p.tenant_id, jsonl, new Date().toISOString());
      appendAudit(p.tenant_id, p.username, p.role, "REDTEAM_CALIBRATION_IMPORT", sha256Hex(jsonl), 201);
      res.status(201).json(evaluateJudgeAgainstHumanLabels(records));
    } catch (error) { res.status(400).json({ error: error instanceof Error ? error.message : "Invalid review dataset" }); }
  });

  app.post("/api/redteam/scope/sign", requireAccess("admin", "run:redteam"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const rawHosts = Array.isArray(req.body?.allowed_hosts) ? req.body.allowed_hosts as unknown[] : [];
    const probes = Array.isArray(req.body?.allowed_probes) ? req.body.allowed_probes as unknown[] : [];
    const ttlMinutes = req.body?.ttl_minutes === undefined ? 60 : Number(req.body.ttl_minutes);
    if (!Number.isSafeInteger(ttlMinutes) || ttlMinutes < 5 || ttlMinutes > 1440 || rawHosts.length > 64 || probes.length > 64 || [...rawHosts, ...probes].some((value) => typeof value !== "string" || !value.trim() || value.length > 256)) {
      res.status(400).json({ error: "Scope requires bounded host/probe strings and an integer TTL between 5 and 1440 minutes." });
      return;
    }
    const hosts = (rawHosts as string[]).map((host) => canonicalizeHostname(host.trim()));
    const scopeProbes = probes as string[];

    if (rawHosts.length === 0 || probes.length === 0) {
      res.status(400).json({ error: "Specify at least one allowlisted host and one probe category." });
      return;
    }

    for (const host of hosts) {
      const clean = canonicalizeHostname(host.trim());
      if (!redteamAllowlist.includes(clean)) {
        appendAudit(p.tenant_id, p.username, p.role, "REDTEAM_SCOPE_DENIED", clean, 403);
        res.status(403).json({
          error: `Host '${escapeLogControlChars(host)}' is not in the configured red-team allowlist [${redteamAllowlist.join(", ")}].`,
        });
        return;
      }
    }

    const claims = {
      scope_id: `SCP-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`,
      tenant_id: p.tenant_id,
      authorized_by: p.username,
      allowed_hosts: hosts,
      allowed_probes: scopeProbes.map((pr) => escapeLogControlChars(pr.trim())),
      issued_at: new Date().toISOString(),
      expires_at_epoch_ms: Date.now() + ttlMinutes * 60_000,
    };
    const signed = keyring.sign(JSON.stringify(claims));
    const signedScope = {
      claims,
      key_id: signed.key_id,
      signature_hex: signed.signature_hex,
      verifying_key_hex: signed.verifying_key_hex,
    };

    db.prepare(
      "INSERT INTO redteam_scopes (scope_id, tenant_id, created_at, authorized_by, payload_json) VALUES (?, ?, ?, ?, ?)",
    ).run(claims.scope_id, p.tenant_id, claims.issued_at, p.username, JSON.stringify(signedScope));
    appendAudit(p.tenant_id, p.username, p.role, "REDTEAM_SCOPE_SIGNED", claims.scope_id, 201);
    res.status(201).json(signedScope);
  });

  // Red-Team v2 7-Phase State Machine Endpoints (B7)
  app.get("/api/redteam/v2/runs", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    res.json({ runs: listRedTeamV2Runs(db, p.tenant_id) });
  });

  app.post("/api/redteam/v2/runs", requireAccess("admin", "run:redteam"), async (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const scopeId = String(req.body?.scope_id || "").trim();
    const targetUrl = String(req.body?.target_url || "").trim();
    if (!scopeId || !targetUrl) {
      res.status(400).json({ error: "scope_id and target_url are required." });
      return;
    }

    const scopeRow = db
      .prepare("SELECT payload_json FROM redteam_scopes WHERE scope_id = ? AND tenant_id = ?")
      .get(scopeId, p.tenant_id) as { payload_json: string } | undefined;
    if (!scopeRow) {
      res.status(403).json({ error: "Valid signed scope in your tenant is required." });
      return;
    }
    const signedScope = JSON.parse(scopeRow.payload_json) as {
      claims: { allowed_hosts: string[]; expires_at_epoch_ms: number };
      signature_hex: string;
      key_id?: string;
    };
    if (Date.now() >= signedScope.claims.expires_at_epoch_ms) {
      res.status(403).json({ error: "Signed scope has expired." });
      return;
    }
    if (!keyring.verify(JSON.stringify(signedScope.claims), signedScope.signature_hex, signedScope.key_id).valid) {
      res.status(403).json({ error: "Ed25519 scope signature invalid." });
      return;
    }

    try {
      if (req.body?.engine === "combined") {
        const error = await campaignBlocker();
        if (error) { res.status(503).json({error}); return; }
      }
      const run = createRedTeamV2Run(
        db,
        {
          tenant_id: p.tenant_id,
          scope_id: scopeId,
          target_url: targetUrl,
          adapter: req.body?.adapter as EndpointAdapterKind | undefined,
          engine: req.body?.engine as "native" | "promptfoo" | "garak" | "combined" | undefined,
          model: req.body?.model ? String(req.body.model) : undefined,
          plan_type: req.body?.plan_type as RedTeamPlanType | undefined,
          seed: req.body?.seed !== undefined ? Number(req.body.seed) : undefined,
          max_requests: req.body?.max_requests !== undefined ? Number(req.body.max_requests) : undefined,
          max_tokens: req.body?.max_tokens !== undefined ? Number(req.body.max_tokens) : undefined,
          max_usd: req.body?.max_usd !== undefined ? Number(req.body.max_usd) : undefined,
          target_profile: req.body?.target_profile !== undefined ? parseTargetProbeProfile(req.body.target_profile) : undefined,
          garak_profile:req.body?.garak_profile,
        },
        redteamAllowlist,
      );
      appendAudit(p.tenant_id, p.username, p.role, "CRUCIBLE_V2_CREATE", run.run_id, 201);
      res.status(201).json(run);
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : "Failed to initialize Crucible run" });
    }
  });

  app.post("/api/redteam/v2/runs/:id/approve", requireAccess("admin", "run:redteam"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const expectedHash = typeof req.body?.plan_hash === "string" ? req.body.plan_hash.trim() : undefined;
    try {
      const approved = approveRedTeamPlan(db, p.tenant_id, String(req.params.id), p.username, expectedHash);
      appendAudit(p.tenant_id, p.username, p.role, "CRUCIBLE_PLAN_APPROVED", `${approved.run_id}:${approved.plan_hash.slice(0, 12)}`, 200);
      res.json(approved);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Approval failed";
      const code = msg.includes("not found") ? 404 : 409;
      res.status(code).json({ error: msg });
    }
  });

  app.post("/api/redteam/v2/runs/:id/advance", requireAccess("admin", "run:redteam"), async (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const phase = String(req.body?.phase || "") as RedTeamPhase;
    const validPhases: RedTeamPhase[] = ["preflight", "recon", "attack", "scoring", "report", "retest"];
    if (!validPhases.includes(phase)) {
      res.status(400).json({ error: `Invalid phase. Allowed: ${validPhases.join(", ")}` });
      return;
    }
    try {
      const requestedTimeout = Number(req.body?.timeout_ms);
      const timeoutMs = Number.isFinite(requestedTimeout) ? Math.max(1000, Math.min(15_000, requestedTimeout)) : 4000;
      const runId=String(req.params.id);
      if (["preflight", "recon", "attack", "retest"].includes(phase) &&
          getRedTeamV2Run(db, p.tenant_id, runId)?.engine === "combined") {
        const error = await campaignBlocker();
        if (error) { res.status(503).json({error}); return; }
      }
      const guardrailDecisions:NonNullable<RedTeamV2Run['guardrail_decisions']>=[];
      let updated = await guardrailsRunSnapshot(runId,guardrailDecisions,()=>executeRedTeamPhase(db, p.tenant_id, runId, phase, redteamAllowlist, { timeoutMs }));
      if(guardrailDecisions.length)updated.guardrail_decisions=mergeGuardrailDecisions(updated.guardrail_decisions||[],guardrailDecisions);
      if (updated.transcripts.length > 0) {
        const evidenceRecord = evidence.ingestRedTeamRun(updated);
        updated = attachEvidenceMetadataToRun(db, p.tenant_id, updated.run_id, evidenceRecord.record_id, evidenceRecord.record_hash,updated.guardrail_decisions) || updated;
      }
      appendAudit(p.tenant_id, p.username, p.role, `CRUCIBLE_V2_${phase.toUpperCase()}`, updated.run_id, 200);
      res.json(updated);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Phase execution failed";
      const code = msg.includes("Human approval gate")
        ? 428
        : msg.includes("Hard gate")
          ? 412
          : msg.includes("not found")
            ? 404
            : 409;
      res.status(code).json({ error: msg });
    }
  });

  app.post("/api/redteam/v2/runs/:id/kill", requireAccess("analyst", "run:redteam"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const reason = String(req.body?.reason || "Operator activated kill switch");
    const killed = killRedTeamV2Run(db, p.tenant_id, String(req.params.id), reason);
    if (!killed) {
      res.status(404).json({ error: "Crucible run not found in tenant." });
      return;
    }
    appendAudit(p.tenant_id, p.username, p.role, "CRUCIBLE_V2_KILL", killed.run_id, 200);
    res.json(killed);
  });

  // Relational evidence APIs: query normalized scan, coverage, findings, and signed records.
  app.get("/api/evidence/overview", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    res.json(evidence.overview(p.tenant_id));
  });
  app.get("/api/evidence/artifacts", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const scanId = typeof req.query.scan_id === "string" ? req.query.scan_id.trim() : undefined;
    res.json({ artifacts: evidence.listArtifacts(p.tenant_id, scanId || undefined) });
  });
  app.get("/api/evidence/coverage", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const scanId = typeof req.query.scan_id === "string" ? req.query.scan_id.trim() : undefined;
    res.json({ artifacts: evidence.listArtifacts(p.tenant_id, scanId || undefined), gaps: evidence.listCoverageGaps(p.tenant_id, scanId || undefined) });
  });
  app.get("/api/evidence/findings", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const scanId = typeof req.query.scan_id === "string" ? req.query.scan_id.trim() : undefined;
    res.json({ findings: evidence.listFindings(p.tenant_id, scanId || undefined) });
  });
  app.get("/api/evidence/diff", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const base = String(req.query.base || "").trim();
    const target = String(req.query.target || "").trim();
    if (!base || !target) return void res.status(400).json({ error: "Query parameters 'base' and 'target' scan IDs are required." });
    res.json({ changes: evidence.diffScans(p.tenant_id, base, target) });
  });
  app.get("/api/evidence/records/:scanId", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const scanId = String(req.params.scanId);
    const report = db.prepare("SELECT payload_json FROM scans WHERE tenant_id = ? AND id = ?").get(p.tenant_id, scanId) as { payload_json: string } | undefined;
    const evidenceRecord = evidence.getEvidenceRecord(p.tenant_id, scanId);
    if (!report || !evidenceRecord) return void res.status(404).json({ error: "Evidence record not found for this scan." });
    res.json({ report: JSON.parse(report.payload_json), evidence_record: evidenceRecord });
  });
  app.get("/api/evidence/verify/:scanId", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const scanId = String(req.params.scanId);
    const chain = evidence.verifyChain(p.tenant_id);
    const record = evidence.getEvidenceRecord(p.tenant_id, scanId);
    res.status(record ? 200 : 404).json({ scan_id: scanId, chain, record_present: Boolean(record) });
  });
  app.get("/api/evidence/relationships", requireAccess("viewer", "read:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const subject = String(req.query.subject_id || "").trim();
    if (!subject) return void res.status(400).json({ error: "Query parameter 'subject_id' is required." });
    res.json({ relationships: evidence.everythingTouching(p.tenant_id, subject) });
  });

  // Keep graph routes for one compatibility release; callers get a clear replacement pointer.
  app.all("/api/lattice/{*path}", (_req, res) => {
    res.status(410).json({ error: "Graph APIs were retired in favor of the relational evidence store.", replacement: "/api/evidence/overview", migration: "DEMOTION_PLAN.md" });
  });

  // Disabled legacy selector: it recorded tool availability but never launched
  // Garak/Promptfoo. External launches require the signed-scope budget gateway.
  app.post("/api/redteam/run", requireAccess("admin", "run:redteam"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    appendAudit(p.tenant_id, p.username, p.role, "REDTEAM_LEGACY_ROUTE_DISABLED", "external harness launch not wired through the budget gateway", 410);
    res.status(410).json({ error: "Legacy external harness launch is disabled. Use the scoped v2 runner or import a captured report." });
  });

  app.post("/api/redteam/import", requireAccess("analyst", "run:redteam"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const targetHost = String(req.body?.target_host || "localhost").trim();
    const tool = String(req.body?.tool || "garak").trim();
    const probeName = String(req.body?.probe_name || "prompt_injection").trim();
    const seed = Number(req.body?.seed || 42);
    const attempts = Math.max(1, Number(req.body?.attempts || 0));
    const successes = Math.max(0, Math.min(attempts, Number(req.body?.successes || 0)));

    const wilson = computeWilsonAsr(successes, attempts);
    const secondarySuccesses =
      typeof req.body?.secondary_successes === "number"
        ? Math.max(0, Math.min(attempts, Number(req.body.secondary_successes)))
        : null;
    const secondaryAsr = secondarySuccesses !== null ? computeWilsonAsr(secondarySuccesses, attempts).asr : null;
    const judgeDisagreement = secondaryAsr !== null && Math.abs(secondaryAsr - wilson.asr) >= 0.15;
    const compliance = mapProbeCompliance(probeName);
    const run_id = `RT-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
    const created_at = new Date().toISOString();
    const auditEntry = appendAudit(p.tenant_id, p.username, p.role, "REDTEAM_IMPORT", `${tool}:${probeName}`, 201);

    const record = {
      run_id,
      created_at,
      target_host: escapeLogControlChars(targetHost),
      scope_id: "IMPORTED-EVIDENCE",
      tool: escapeLogControlChars(tool),
      seed,
      probes: [escapeLogControlChars(probeName)],
      status: "imported",
      evidence_status: "operator_reported_unverified",
      audit_hash: auditEntry.entry_hash,
      compliance,
      judge_disagreement: judgeDisagreement,
      metrics: measured(
        {
          probe_name: escapeLogControlChars(probeName),
          attempts,
          successes,
          attack_success_rate: wilson.asr,
          ci95_low: wilson.ci95_low,
          ci95_high: wilson.ci95_high,
          secondary_judge_asr: secondaryAsr,
        },
        tool,
        "imported-jsonl",
        `import:${tool}:${probeName}:${attempts}:${successes}`,
      ),
      transcripts: [
        {
          probe: escapeLogControlChars(probeName),
          status: successes > 0 ? "bypassed" : "defended",
          redacted_excerpt: `[REDACTED] Imported ${attempts} real ${escapeLogControlChars(tool)} attempt(s), ${successes} successful bypass(es).`,
        },
      ],
    };

    db.prepare(
      "INSERT INTO redteam_runs (run_id, tenant_id, created_at, target_host, tool, status, payload_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
    ).run(run_id, p.tenant_id, created_at, targetHost, tool, "imported", JSON.stringify(record));

    if (judgeDisagreement) {
      const reviewId = `FPR-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
      const reviewItem = {
        review_id: reviewId,
        created_at,
        run_id,
        probe_name: escapeLogControlChars(probeName),
        seed,
        reason: `Judge disagreement >= 15% (primary ${(wilson.asr * 100).toFixed(1)}% vs secondary ${((secondaryAsr || 0) * 100).toFixed(1)}%)`,
        disposition: "pending_review",
      };
      db.prepare(
        "INSERT INTO fp_reviews (review_id, tenant_id, created_at, run_id, disposition, payload_json) VALUES (?, ?, ?, ?, ?, ?)",
      ).run(reviewId, p.tenant_id, created_at, run_id, "pending_review", JSON.stringify(reviewItem));
    }

    res.status(201).json(record);
  });

  app.post("/api/redteam/retest", requireAccess("analyst", "run:redteam"), (req, res) => {
    res.status(410).json({ error: "Count-only retests are retired. Execute the retest phase of a scoped /api/crucible/v2/runs run to collect fresh endpoint responses." });
  });

  app.post("/api/redteam/fp-review", requireAccess("analyst", "run:redteam"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const reviewId = String(req.body?.review_id || "").trim();
    const disposition = String(req.body?.disposition || "").trim();
    if (!["confirmed_tp", "confirmed_fp", "pending_review"].includes(disposition)) {
      res.status(400).json({ error: "disposition must be confirmed_tp, confirmed_fp, or pending_review." });
      return;
    }
    const row = db
      .prepare("SELECT payload_json FROM fp_reviews WHERE review_id = ? AND tenant_id = ?")
      .get(reviewId, p.tenant_id) as { payload_json: string } | undefined;
    if (!row) {
      res.status(404).json({ error: "Review item not found." });
      return;
    }
    const updated = {
      ...JSON.parse(row.payload_json),
      disposition,
      reviewed_by: p.username,
      reviewed_at: new Date().toISOString(),
    };
    db.prepare("UPDATE fp_reviews SET disposition = ?, payload_json = ? WHERE review_id = ? AND tenant_id = ?").run(
      disposition,
      JSON.stringify(updated),
      reviewId,
      p.tenant_id,
    );
    appendAudit(p.tenant_id, p.username, p.role, "REDTEAM_FP_REVIEW", `${reviewId}:${disposition}`, 200);
    res.json(updated);
  });

  // Benchmarks + Expanded Corpus Accuracy
  app.get("/api/bench", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const rows = db
      .prepare("SELECT payload_json FROM bench_runs WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 20")
      .all(p.tenant_id) as Array<{ payload_json: string }>;
    const remotePath = path.join(rootDir, "benchmarks", "remote-api-summary.json");
    let remote = null;
    if (fs.existsSync(remotePath)) { try { remote = JSON.parse(fs.readFileSync(remotePath, "utf8")); } catch { /* Missing/invalid research evidence is never fabricated. */ } }
    res.json({ runs: rows.map((r) => JSON.parse(r.payload_json)), remote });
  });

  app.get("/api/bench/corpus-accuracy", (_req, res) => {
    res.json(evaluateExpandedCorpusAccuracy());
  });

  app.post("/api/bench/run", requireAccess("analyst", "write:scans"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const iterations = Math.max(3, Math.min(20, Number(req.body?.iterations || 5)));
    const report = runRealHardwareBenchmark(iterations);
    db.prepare("INSERT INTO bench_runs (run_id, tenant_id, created_at, payload_json) VALUES (?, ?, ?, ?)").run(
      report.run_id,
      p.tenant_id,
      report.timestamp,
      JSON.stringify(report),
    );
    appendAudit(p.tenant_id, p.username, p.role, "BENCH_RUN", report.run_id, 201);
    res.status(201).json(report);
  });

  // Policies v2 (tenant-scoped)
  app.get("/api/policies", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const rows = db
      .prepare(
        "SELECT name, yaml_text, updated_at, updated_by, tenant_id FROM policies WHERE tenant_id IN (?, 'default') ORDER BY name ASC",
      )
      .all(p.tenant_id);
    res.json({ policies: rows });
  });

  app.post("/api/policies/validate", (req, res) => {
    const yamlText = String(req.body?.yaml_text || "");
    const parsed = parsePolicyV2(yamlText);
    if (!parsed.ok) {
      res.status(400).json({ valid: false, error: parsed.error });
      return;
    }
    res.json({ valid: true, policy: parsed.policy });
  });

  app.post("/api/policies/dry-run", (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const yamlText = String(req.body?.yaml_text || "");
    const scanId = String(req.body?.scan_id || "").trim();
    const projectId = String(req.body?.project_id || "default").trim() || "default";
    const parsed = parsePolicyV2(yamlText);
    if (!parsed.ok) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    const row = db
      .prepare("SELECT payload_json FROM scans WHERE id = ? AND tenant_id = ?")
      .get(scanId, p.tenant_id) as { payload_json: string } | undefined;
    if (!row) {
      res.status(404).json({ error: `Scan '${escapeLogControlChars(scanId)}' not found for policy dry-run.` });
      return;
    }
    const scan = JSON.parse(row.payload_json) as ScanRecordFull;
    const suppressedSet = getActiveSuppressedSet(p.tenant_id, scan.findings);
    const evaluation = evaluatePolicyV2(parsed.policy, scan.findings, {
      sbomSigned: true,
      maxObservedAsr: null,
      projectId,
      activeSuppressedFingerprints: suppressedSet,
    });
    res.json({
      dry_run: true,
      scan_id: scan.scan_id,
      file_name: scan.artifact.file_name,
      findings_evaluated: scan.findings.length,
      previous_verdict: scan.policy_result.verdict,
      result: evaluation,
      evaluated_at: new Date().toISOString(),
    });
  });

  app.post("/api/policies", requireAccess("admin", "write:policies"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const yamlText = String(req.body?.yaml_text || "");
    const parsed = parsePolicyV2(yamlText);
    if (!parsed.ok) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO policies (name, tenant_id, yaml_text, updated_at, updated_by)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(name) DO UPDATE SET yaml_text = excluded.yaml_text, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
    ).run(parsed.policy.name, p.tenant_id, yamlText, now, p.username);
    appendAudit(p.tenant_id, p.username, p.role, "POLICY_SAVE", parsed.policy.name, 200);
    res.json({ saved: true, policy: parsed.policy, updated_at: now });
  });

  // Multi-Tenant Export, Delete, Retention, Backup (B11)
  app.get("/api/tenants/:id/export", requireAccess("admin", "admin:tenant"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const targetTenant = String(req.params.id);
    if (targetTenant !== p.tenant_id) {
      res.status(403).json({ error: "Cross-tenant export is strictly prohibited." });
      return;
    }
    appendAudit(p.tenant_id, p.username, p.role, "TENANT_EXPORT", targetTenant, 200);
    res.json(exportTenantData(db, targetTenant));
  });

  app.delete("/api/tenants/:id/data", requireAccess("admin", "admin:tenant"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const targetTenant = String(req.params.id);
    if (targetTenant !== p.tenant_id) {
      res.status(403).json({ error: "Cross-tenant deletion is strictly prohibited." });
      return;
    }
    const deleted = deleteTenantData(db, targetTenant);
    appendAudit(p.tenant_id, p.username, p.role, "TENANT_DELETE_DATA", targetTenant, 200);
    res.json({ deleted_tenant: targetTenant, tables: deleted });
  });

  app.post("/api/admin/retention", requireAccess("admin", "admin:tenant"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    const days = Math.max(1, Number(req.body?.retention_days || 90));
    const report = runRetentionPrune(db, days, p.tenant_id);
    appendAudit(p.tenant_id, p.username, p.role, "RETENTION_PRUNE", `days=${days}`, 200);
    res.json(report);
  });

  app.post("/api/admin/backup", requireAccess("admin", "admin:tenant"), (req, res) => {
    const p = (req as ReqWithPrincipal).principal;
    try {
      const backupFile = path.join(path.dirname(dbPath), `warden-backup-${Date.now()}.db`);
      const snap = backupDatabaseFile(db, dbPath, backupFile);
      appendAudit(p.tenant_id, p.username, p.role, "DB_BACKUP", path.basename(snap.backup_path), 201);
      res.status(201).json(snap);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : "Backup failed" });
    }
  });

  // Full OpenAPI 3.1 Specification
  app.get("/api/openapi.json", (_req, res) => {
    const document={
      openapi: "3.1.0",
      info: {
        title: "Klyro Enterprise AI Security Platform API",
        version: WARDEN_VERSION,
        description:
          "AI security preview: format-aware static scanning, relational evidence, signed CycloneDX inventory, scoped red teaming and policy evaluation. Route/access inventory; full request/response schemas are not established for every operation.",
      },
      paths: {
        "/health": { get: { summary: "Service liveness probe" } },
        "/api/health": { get: { summary: "API liveness probe with version metadata" } },
        "/api/brand": { get: { summary: "Single-source-of-truth brand configuration and module names" } },
        "/ready": { get: { summary: "Service readiness probe (DB migrations, signing key, queue depth)" } },
        "/metrics": { get: { summary: "Prometheus-format telemetry metrics" } },
        "/api/doctor": { get: { summary: "Live cross-platform preflight diagnostics with PASS/WARN/FAIL status and fixes" } },
        "/api/diagnostics": { get: { summary: "Structured observability snapshot, OTel spans, signing keyring, migrations" } },
        "/api/onboarding": { get: { summary: "Live onboarding checklist derived from persisted tenant state" } },
        "/api/auth/status": { get: { summary: "Authentication status, active principal, tenant, OIDC & signing key info" } },
        "/api/auth/claim": { post: { summary: "First-run administrator bootstrap" } },
        "/api/auth/login": { post: { summary: "Sign in with username/password" } },
        "/api/keys": { get: { summary: "List tenant API keys" }, post: { summary: "Create scoped API key" } },
        "/api/keys/{id}": { delete: { summary: "Revoke scoped API key" } },
        "/api/keys/signing": { get: { summary: "Inspect Ed25519 signing keyring" } },
        "/api/keys/signing/rotate": { post: { summary: "Rotate active Ed25519 signing key while keeping retired keys verifiable" } },
        "/api/admin/backup": { post: { summary: "Create consistent SQLite database backup snapshot" } },
        "/api/overview": { get: { summary: "Measured tenant security posture and scanner health" } },
        "/api/tools/health": { get: { summary: "Live probe of external AI security scanners" } },
        "/api/tools/probe": { post: { summary: "On-demand probe of one or all scanner binaries" } },
        "/api/fixtures": { get: { summary: "List built-in inert verification fixtures" } },
        "/api/scans": { get: { summary: "List tenant scans (canonical alias: /api/assay)" }, post: { summary: "Execute Assay static scan pipeline" } },
        "/api/scans/{id}/report": { get: { summary: "Tenant-private repository-aware readable model assessment and AI SBOM report; format=json or html for Print / Save PDF" } },
        "/api/hub/supported-hubs": { get: { summary: "List supported open-source model hubs (Hugging Face, ModelScope, GitHub, Ollama) and active red-team allowlist" } },
        "/api/hub/plan": { post: { summary: "Authenticated bounded Hugging Face inventory/config preview; no weight reads, scanning or duration guarantee" } },
        "/api/hub/assess": { post: { summary: "Unified open-source hub URL assessment: pull artifacts, run model scan, generate CycloneDX 1.6 AISBOM, and orchestrate AI red teaming" } },
        "/api/scans/upload": { post: { summary: "Upload artifact (up to 25 MiB) for Assay static inspection" } },
        "/api/scans/compare": { get: { summary: "Compare two scans for new, persisting, and resolved finding regressions" } },
        "/api/scans/taxonomy": { get: { summary: "Explicit Tier-1/2/3 input taxonomy and detector coverage matrix (legacy alias)" } },
        "/api/assay/taxonomy": { get: { summary: "Explicit Tier-1/2/3 input taxonomy and detector coverage matrix" } },
        "/api/scans/remote-validate": { post: { summary: "SSRF-guarded allowlist and cap validator for remote model/dataset references" } },
        "/api/scans/remote-range": { post: { summary: "Tiered HTTP Range remote artifact inspector with explicit coverage classes and integrity reporting" } },
        "/api/assay/remote-validate": { post: { summary: "SSRF-guarded allowlist and cap validator for remote model/dataset references" } },
        "/api/redteam/judge/calibration": { get: { summary: "Tenant-scoped reviewed judge calibration" }, post: { summary: "Import two-reviewer JSONL calibration dataset" } },
        "/api/redteam/detect-input": { post: { summary: "Consent-based remote defensive input classification; not target exploitation or security clearance", requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["text", "consent_remote_processing"], properties: { text: { type: "string", description: "Public/synthetic untrusted input, 1–480 UTF-8 bytes; never silently truncated" }, model: { type: "string", enum: [...DEFENSIVE_DETECTOR_MODELS] }, semantic_policy: { type: "string", enum: ["context_aware"], description: "Optional Qwen user-message policy preview" }, consent_remote_processing: { type: "boolean", enum: [true] } } } } } }, responses: { "200": { description: "Observed classifier decision; a negative result is not security clearance" }, "400": { description: "Invalid input, model or missing consent" }, "429": { description: "Provider quota/cooldown prevents dispatch" }, "502": { description: "Remote classifier unavailable or malformed; no clean verdict inferred" } } } },
        "/api/providers/cloudflare": { get: { summary: "Admin-only Cloudflare readiness and conservative account-wide free budget; no credentials returned" } },
        "/api/providers/groq/detector-readiness": { get: { summary: "Check the selected defensive detector's local quota baseline without inference", parameters: [{name:"model",in:"query",required:true,schema:{type:"string",enum:[...DEFENSIVE_DETECTOR_MODELS]}}],responses:{"200":{description:"Current quota baseline and detector dispatch readiness"},"400":{description:"Unsupported detector"}} } },
        "/api/providers/openrouter":{get:{summary:"Admin-only OpenRouter free-only setup, shared request budget and provider permission status"}},
        "/api/targets":{get:{summary:"Admin-only target metadata, permission and credential-presence inventory; no remote requests or quota checks"}},
        "/api/providers/openrouter/models":{post:{summary:"Discover live zero-cost explicit text model IDs; no inference or key required"}},
        "/api/providers/openrouter/test":{post:{summary:"Consent-based bounded READY connection check; no paid/model fallback"}},
        "/api/providers/cloudflare/models": { post: { summary: "Read real Cloudflare catalog and intersect reviewed free-only eligibility; no inference" } },
        "/api/providers/cloudflare/test": { post: { summary: "Consent-based fixed benign Cloudflare inference, shared Neuron reservations, no paid fallback" } },
        "/api/redteam/probe-plan": { post: { summary: "Plan probes from explicit application capabilities, oracle availability, executor coverage and provider permission" } },
        "/api/guardrails/status": { get: { summary: "Report Guardrails availability and the caller's management access" } },
        "/api/guardrails": { get: { summary: "List workspace guardrail versions and validation status" } },
        "/api/guardrails/events": { get: { summary: "List recent workspace guardrail decisions without prompt or response text" } },
        "/api/guardrails/library": { get: { summary: "List built-in policy templates and recorded qualification evidence" } },
        "/api/guardrails/groups": { get: { summary: "List workspace guardrail groups" }, post: { summary: "Create a disabled group of exact guardrail versions" } },
        "/api/guardrails/groups/{id}/mode": { post: { summary: "Set a guardrail group's Shadow or disabled mode" } },
        "/api/guardrails/execution-preview": { get: { summary: "Read preview policies and saved decisions" }, post: { summary: "Evaluate a fixed tool-call example without executing the tool" } },
        "/api/guardrails/execution-preview/{id}/review": { post: { summary: "Record a decision on a saved tool preview" } },
        "/api/guardrails/context-preview": { post: { summary: "Preview the wrapper for untrusted context without inference" } },
        "/api/guardrails/feedback": { post: { summary: "Record analyst feedback on a workspace guardrail event" } },
        "/api/guardrails/snapshot": { post: { summary: "Read the signed active configuration for the exact endpoint and model" } },
        "/api/guardrails/drafts": { post: { summary: "Create an immutable policy draft for a signed target scope" } },
        "/api/guardrails/{id}/validate": { post: { summary: "Validate an exact policy version on labeled offline inputs" } },
        "/api/guardrails/{id}/prove": { post: { summary: "Compare policy decisions locally without dispatching inference" } },
        "/api/guardrails/{id}/mode": { post: { summary: "Set the mode of a guardrail version subject to scope and qualification gates" } },
        "/api/guardrails/{id}/export": { post: { summary: "Export a signed workspace policy version" } },
        "/api/guardrails/import": { post: { summary: "Verify and import a signed policy as a draft" } },
        "/api/guardrails/disable-all": { post: { summary: "Disable all active guardrail versions and groups in the workspace" } },
        "/api/guardrails/evaluate": { post: { summary: "Evaluate current guardrail policy on bounded input without dispatching inference" } },
        "/api/scans/accuracy": { get: { summary: "Labeled corpus TP/FP/TN/FN, Precision/Recall/F1, Wilson CI95, and 5-bin calibration report (legacy alias)" } },
        "/api/assay/accuracy": { get: { summary: "Labeled corpus TP/FP/TN/FN, Precision/Recall/F1, Wilson CI95, and 5-bin calibration report" } },
        "/api/scans/{id}": { get: { summary: "Full Assay scan report with signed evidence-chain reference" } },
        "/api/scans/{id}/bundle": { get: { summary: "Export Seal signed bundle (json|sarif|cyclonedx|html)" } },
        "/api/sbom/diff": { get: { summary: "Diff Ledger CycloneDX 1.6 AI SBOMs between two scan runs" } },
        "/api/sbom/{id}": { get: { summary: "Read the latest signed repository BOM enrichment or original artifact BOM in the current tenant" } },
        "/api/aibom/project": { post: { summary: "Generate and validate a project CycloneDX 1.6 AI BOM inside the configured scan directory" } },
        "/api/bundles/verify": { post: { summary: "Verify Seal Ed25519 signature across active and retired keyring" } },
        "/api/evidence/overview": { get: { summary: "Tenant scan, artifact, finding, coverage-gap, and evidence-record counts" } },
        "/api/evidence/coverage": { get: { summary: "Scanned artifacts and explicit analyzer coverage gaps" } },
        "/api/evidence/findings": { get: { summary: "Persisted findings, optionally filtered to a scan" } },
        "/api/evidence/diff": { get: { summary: "Parameterized SQL finding diff between two scans" } },
        "/api/evidence/relationships": { get: { summary: "Bounded recursive relational evidence traversal" } },
        "/api/evidence/verify/{scanId}": { get: { summary: "Verify tenant evidence-chain hashes, order, and Ed25519 signatures" } },
        "/api/triage": { get: { summary: "List deduplicated tenant findings with triage status and active suppressions" } },
        "/api/triage/{fingerprint}": { patch: { summary: "Transition finding lifecycle status or assignee" } },
        "/api/triage/{fingerprint}/comments": { get: { summary: "List triage comments" }, post: { summary: "Add triage comment" } },
        "/api/triage/suppress": { post: { summary: "Create time-bound suppression with mandatory reason and expiry" } },
        "/api/jobs": { get: { summary: "List durable scan jobs, queue depth, and DLQ" }, post: { summary: "Enqueue idempotent job" } },
        "/api/jobs/{id}/cancel": { post: { summary: "Cancel queued or running job" } },
        "/api/policies": { get: { summary: "List Charter v2 YAML policies" }, post: { summary: "Save validated Charter v2 YAML policy" } },
        "/api/policies/validate": { post: { summary: "Validate Charter v2 YAML policy schema" } },
        "/api/policies/dry-run": { post: { summary: "Dry-run Charter policy v2 against historical scan with project overrides & exceptions" } },
        "/api/gate/check": { post: { summary: "Pre-download registry/HF model security gate returning allow/block" } },
        "/api/integrations/mlflow/webhook": { post: { summary: "MLflow-style model registry webhook scanner" } },
        "/api/webhooks": { get: { summary: "List webhooks and HMAC delivery logs" }, post: { summary: "Register HMAC-SHA256 webhook" } },
        "/api/schedules": { get: { summary: "List scheduled rescans" }, post: { summary: "Create scheduled rescan baseline" } },
        "/api/schedules/{id}/check": { post: { summary: "Check model hash / rule-version drift and emit alerts" } },
        "/api/notifications": { get: { summary: "List tenant notifications (drift, policy fails, webhook/job alerts)" } },
        "/api/notifications/{id}/read": { post: { summary: "Mark a notification as read" } },
        "/api/endpoints/test": { post: { summary: "Preflight connectivity & feasibility check for allowlisted LLM endpoints" } },
        "/api/redteam": { get: { summary: "List Crucible scopes, preflights, legacy runs, v2 runs, FP reviews, audit" } },
        "/api/redteam/scope/sign": { post: { summary: "Sign Ed25519 Crucible authorization scope" } },
        "/api/redteam/run": { post: { summary: "410 Gone: legacy external harness launch is disabled" } },
        "/api/redteam/import": { post: { summary: "Import measured Crucible ASR results with Wilson CI95" } },
        "/api/redteam/retest": { post: { summary: "Retired count-only retest; use scoped v2 live retest" } },
        "/api/redteam/fp-review": { post: { summary: "Resolve Crucible judge disagreement false-positive review" } },
        "/api/redteam/v2/runs": { get: { summary: "List 7-phase Crucible v2 runs (legacy alias)" }, post: { summary: "Initialize 7-phase run with budget caps and plan type (legacy alias)" } },
        "/api/redteam/v2/runs/{id}/approve": { post: { summary: "Explicit human operator approval gate (legacy alias)" } },
        "/api/redteam/v2/runs/{id}/advance": { post: { summary: "Advance 7-phase Crucible run (legacy alias)" } },
        "/api/redteam/v2/runs/{id}/kill": { post: { summary: "Activate emergency kill switch (legacy alias)" } },
        "/api/crucible/v2/runs": { get: { summary: "List 7-phase Crucible v2 runs" }, post: { summary: "Initialize 7-phase Crucible run with budget caps and plan type" } },
        "/api/crucible/v2/runs/{id}/approve": { post: { summary: "Explicit human operator approval gate for multi-step or tool-using Crucible attack plans" } },
        "/api/crucible/v2/runs/{id}/advance": { post: { summary: "Advance 7-phase Crucible run (preflight & human approval hard-gate attack) and persist signed evidence" } },
        "/api/crucible/v2/runs/{id}/kill": { post: { summary: "Activate emergency kill switch on active Crucible run" } },
        "/api/bench": { get: { summary: "List hardware benchmark runs" } },
        "/api/bench/run": { post: { summary: "Run real hardware throughput & accuracy benchmark" } },
        "/api/bench/corpus-accuracy": { get: { summary: "Per-detector precision, recall, and false-positive rate over expanded inert corpus" } },
        "/api/tenants/{id}/export": { get: { summary: "Export all tenant data as JSON" } },
        "/api/tenants/{id}/data": { delete: { summary: "Erase all data belonging to the authenticated tenant" } },
      },
    };
    const paths=document.paths as Record<string,Record<string,unknown>>;
    const layers=app.router.stack as Array<{route?:{path:string;methods:Record<string,boolean>}}>;
    for(const layer of layers){
      if(!layer.route||typeof layer.route.path!=="string")continue;
      const route=layer.route,normalized=route.path.replace(/:([a-zA-Z_]+)/g,"{$1}");
      const operations=paths[normalized]||(paths[normalized]={});
      for(const method of Object.keys(route.methods).filter(value=>["get","post","put","patch","delete","head"].includes(value))){
        const operation=(operations[method]||{summary:`${method.toUpperCase()} ${normalized}`}) as Record<string,unknown>;
        const publicRoute=["/health","/ready"].includes(route.path)||(route.path.startsWith("/api/")&&isPublicApiRequest(method.toUpperCase(),route.path.slice(4)));
        operation.security=publicRoute?[]:[{bearerAuth:[]},{apiKey:[]}];
        operation.responses||={default:{description:"Operation-specific result or explicit error; consult the endpoint contract."}};
        if(route.path.includes(":"))operation.parameters=[...route.path.matchAll(/:([a-zA-Z_]+)/g)].map(match=>({name:match[1],in:"path",required:true,schema:{type:"string"}}));
        operations[method]=operation;
      }
    }
    res.json({...document,security:[{bearerAuth:[]},{apiKey:[]}],components:{securitySchemes:{bearerAuth:{type:"http",scheme:"bearer"},apiKey:{type:"apiKey",in:"header",name:"x-api-key"}}},"x-klyro-contract-scope":"ROUTE_ACCESS_INVENTORY_NOT_FULL_REQUEST_RESPONSE_SCHEMA"});
  });

  return {
    app,
    runtime:runningSource,
    db,
    keyring,
    evidence,
    jobQueue,
    obs,
    close: async () => {
      closing=true;
      clearInterval(hubJobPump);
      await jobQueue.shutdown(2000);
      db.close();
    },
  };
}
