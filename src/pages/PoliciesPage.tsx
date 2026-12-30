import { ShieldCheck as SectionIcon } from "lucide-react";
import { WorkflowHeader } from "../components/WorkflowHeader";
import {ScanExportLink} from "../components/ScanExportLink";
import React, { useEffect, useState } from "react";
import { CheckCircle2, Download, ShieldCheck, AlertCircle, Play, SlidersHorizontal } from "lucide-react";
import {
  api,
  ApiError,
  formatShortTime,
  type PolicyRow,
  type PolicyVerdict,
  type ScanSummary,
} from "../api/client";
import { Select } from "../components/Dropdowns";
import {
  AnimatedTabs,
  EmptyStateIllustration,
  GoldRangeSlider,
  ToggleSwitch,
  useToast,
} from "../components/ui";

function extractYamlNumber(yaml: string, key: string, fallback: number): number {
  const re = new RegExp(`^\\s*${key}\\s*:\\s*([0-9.]+)`, "m");
  const m = yaml.match(re);
  if (!m) return fallback;
  const n = Number(m[1]);
  return Number.isFinite(n) ? n : fallback;
}

function extractYamlBool(yaml: string, key: string, fallback: boolean): boolean {
  const re = new RegExp(`^\\s*${key}\\s*:\\s*(true|false)`, "im");
  const m = yaml.match(re);
  if (!m) return fallback;
  return m[1].toLowerCase() === "true";
}

function upsertYamlKey(yaml: string, key: string, value: string): string {
  const re = new RegExp(`^(\\s*${key}\\s*:\\s*)([^\\n#]+)`, "m");
  if (re.test(yaml)) {
    return yaml.replace(re, `$1${value}`);
  }
  const trimmed = yaml.replace(/\s+$/, "");
  return `${trimmed}\n${key}: ${value}\n`;
}

export function PoliciesPage({
  policies,
  scans,
  onReload,
  onRequireAuth,
}: {
  policies: PolicyRow[];
  scans: ScanSummary[];
  onReload: () => void;
  onRequireAuth: () => void;
}) {
  const { pushToast } = useToast();
  const [yamlText, setYamlText] = useState(policies[0]?.yaml_text || "");
  const [validationMsg, setValidationMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [saving, setSaving] = useState(false);

  const [dryRunScanId, setDryRunScanId] = useState(scans[0]?.id || "");
  const [dryRunProject, setDryRunProject] = useState("default");
  const [dryRunLoading, setDryRunLoading] = useState(false);
  const [dryRunResult, setDryRunResult] = useState<{
    scan_id: string;
    file_name: string;
    findings_evaluated: number;
    previous_verdict: PolicyVerdict;
    result: {
      policy_name: string;
      policy_version?: string;
      project_id?: string;
      verdict: PolicyVerdict;
      reasons: string[];
      applied_exceptions?: string[];
      expired_exceptions?: string[];
    };
  } | null>(null);

  const [selectedScanId, setSelectedScanId] = useState(scans[0]?.id || "");
  const [verifyResult, setVerifyResult] = useState<{
    valid: boolean;
    chain: string;
    sig: string;
    key: string;
  } | null>(null);

  useEffect(() => {
    if (!yamlText && policies.length > 0) setYamlText(policies[0].yaml_text);
  }, [policies, yamlText]);

  useEffect(() => {
    if (!selectedScanId && scans.length > 0) setSelectedScanId(scans[0].id);
    if (!dryRunScanId && scans.length > 0) setDryRunScanId(scans[0].id);
  }, [scans, selectedScanId, dryRunScanId]);

  // Two-way synced slider/toggle values derived directly from YAML
  const maxCritical = extractYamlNumber(yamlText, "max_critical_findings", 0);
  const maxHigh = extractYamlNumber(yamlText, "max_high_findings", 0);
  const maxAsrPct = Math.round(extractYamlNumber(yamlText, "max_asr_threshold", 0.1) * 100);
  const blockPickle = extractYamlBool(yamlText, "block_unsafe_pickle_reduce", true);
  const requireSignedSbom = extractYamlBool(yamlText, "require_signed_sbom", true);

  const handleValidate = async () => {
    setValidationMsg(null);
    try {
      await api.validatePolicy(yamlText);
      setValidationMsg({ ok: true, text: "YAML policy v2 schema is valid." });
      pushToast({ tone: "success", title: "Policy YAML validated" });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Invalid YAML";
      setValidationMsg({ ok: false, text: msg });
      pushToast({ tone: "danger", title: "Policy validation failed", detail: msg });
    }
  };

  const handleDryRun = async () => {
    if (!dryRunScanId) return;
    setDryRunLoading(true);
    setValidationMsg(null);
    try {
      const res = await api.dryRunPolicy(yamlText, dryRunScanId, dryRunProject.trim() || "default");
      setDryRunResult(res);
      pushToast({
        tone: res.result.verdict === "PASS" ? "success" : res.result.verdict === "WARN" ? "warning" : "danger",
        title: `Dry-Run Verdict: ${res.result.verdict}`,
        detail: `Evaluated ${res.findings_evaluated} finding(s) on ${res.file_name}`,
      });
    } catch (err) {
      setDryRunResult(null);
      setValidationMsg({ ok: false, text: err instanceof Error ? err.message : "Dry-run failed" });
    } finally {
      setDryRunLoading(false);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    setValidationMsg(null);
    try {
      await api.savePolicy(yamlText);
      setValidationMsg({ ok: true, text: "Policy saved and persisted to SQLite." });
      pushToast({ tone: "success", title: "Policy saved", detail: "Persisted to tenant policy store." });
      onReload();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        onRequireAuth();
      }
      setValidationMsg({ ok: false, text: err instanceof Error ? err.message : "Failed to save policy" });
    } finally {
      setSaving(false);
    }
  };

  const handleVerifyScanBundle = async () => {
    if (!selectedScanId) return;
    try {
      const detail = await api.scanDetail(selectedScanId);
      const res = await api.verifyBundle(
        detail.evidence_bundle.chain_sha256,
        detail.evidence_bundle.signature_ed25519_hex,
      );
      setVerifyResult({
        valid: res.valid,
        chain: detail.evidence_bundle.chain_sha256,
        sig: detail.evidence_bundle.signature_ed25519_hex,
        key: res.verifying_key_hex,
      });
      pushToast({
        tone: res.valid ? "success" : "danger",
        title: res.valid ? "Ed25519 signature verified" : "Invalid signature",
      });
    } catch {
      setVerifyResult(null);
    }
  };

  const [policyView,setPolicyView]=useState('rules');
  return (
    <div className="space-y-8 animate-fade-in">
      <WorkflowHeader icon={SectionIcon} title="Policies & Evidence" description="Release rules turn evidence from a saved scan into a Pass, Warn, or Fail decision. Preview a draft against a scan before applying it." />

      <AnimatedTabs ariaLabel="Policy sections" value={policyView} onChange={setPolicyView} tabs={[{id:'rules',label:'Policy rules'},{id:'evidence',label:'Verify an export'}]}/>
      {policyView==='rules'&&<>
      <section className="surface-card p-5 space-y-3" aria-label="How policy decisions work">
        <h2 className="text-sm font-semibold">How to read a policy decision</h2>
        <dl className="grid gap-4 sm:grid-cols-3 text-sm text-[var(--text-secondary)]">
          <div><dt className="workflow-badge" data-tone="clear">Pass</dt><dd className="mt-2">The evidence met the configured rules.</dd></div>
          <div><dt className="workflow-badge" data-tone="review">Warn</dt><dd className="mt-2">Review the policy reasons before release.</dd></div>
          <div><dt className="workflow-badge" data-tone="finding">Fail</dt><dd className="mt-2">The evidence breached a blocking rule.</dd></div>
        </dl>
      </section>
      {/* Visual Policy Threshold Controls (GoldRangeSlider + ToggleSwitch synced with YAML) */}
      <div className="surface-card p-6 space-y-5">
        <div className="flex items-center gap-2">
          <SlidersHorizontal className="w-4 h-4 text-[var(--maroon-700)] dark:text-[#D3A761]" />
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              Interactive Gate Thresholds
            </h2>
            <p className="text-xs text-[var(--text-muted)]">
              Adjusting any slider or switch updates the YAML policy draft below in real time.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-1">
          <GoldRangeSlider
            label="Max Critical Findings"
            description="Block release when critical findings exceed limit"
            value={Math.min(10, Math.max(0, maxCritical))}
            min={0}
            max={10}
            step={1}
            onChange={(v) => setYamlText((y) => upsertYamlKey(y, "max_critical_findings", String(v)))}
          />
          <GoldRangeSlider
            label="Max High Findings"
            description="Block or warn when high-severity findings exceed limit"
            value={Math.min(25, Math.max(0, maxHigh))}
            min={0}
            max={25}
            step={1}
            onChange={(v) => setYamlText((y) => upsertYamlKey(y, "max_high_findings", String(v)))}
          />
          <GoldRangeSlider
            label="Max Red-Team ASR"
            description="Maximum tolerable attack success rate"
            value={Math.min(50, Math.max(0, maxAsrPct))}
            min={0}
            max={50}
            step={1}
            unit="%"
            onChange={(v) =>
              setYamlText((y) => upsertYamlKey(y, "max_asr_threshold", (v / 100).toFixed(2)))
            }
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-3 border-t border-[var(--border-hairline)]">
          <ToggleSwitch
            label="Block Unsafe Pickle GLOBAL/REDUCE"
            description="Fail gate immediately on arbitrary code execution opcodes"
            checked={blockPickle}
            onChange={(next) =>
              setYamlText((y) => upsertYamlKey(y, "block_unsafe_pickle_reduce", String(next)))
            }
          />
          <ToggleSwitch
            label="Require Signed CycloneDX 1.6 AISBOM"
            description="Mandate Ed25519-attested AISBOM bundle for every release"
            checked={requireSignedSbom}
            onChange={(next) =>
              setYamlText((y) => upsertYamlKey(y, "require_signed_sbom", String(next)))
            }
          />
        </div>
      </div>

      {/* Policy Editor + Dry-Run */}
      <div className="surface-card p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Review & save policy</h2>
            {policies[0] && (
              <p className="text-xs text-[var(--text-muted)] mt-0.5">
                Last saved {formatShortTime(policies[0].updated_at)} by {policies[0].updated_by}
              </p>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleValidate()}
              className="btn-neutral px-3.5 py-2 text-xs cursor-pointer"
            >
              Validate YAML
            </button>
            <button
              type="button"
              onClick={() => void handleSave()}
              disabled={saving}
              className="btn-maroon px-4 py-2 text-xs cursor-pointer"
            >
              {saving ? "Saving…" : "Save Policy"}
            </button>
          </div>
        </div>

        <details className="text-xs"><summary className="cursor-pointer text-[var(--text-secondary)]">Edit raw policy · advanced</summary><div className="pt-3">
        <textarea
          value={yamlText}
          onChange={(e) => setYamlText(e.target.value)}
          rows={10}
          spellCheck={false}
          aria-label="YAML security policy editor"
          className="w-full p-4 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)] font-mono text-xs text-[var(--text-primary)] leading-relaxed"
        />
        </div></details>

        {validationMsg && (
          <div
            className="text-xs flex items-center gap-2 font-medium"
            style={{ color: validationMsg.ok ? "var(--sem-success-text)" : "var(--sem-danger-text)" }}
          >
            {validationMsg.ok ? <CheckCircle2 className="w-4 h-4" /> : <AlertCircle className="w-4 h-4" />}
            {validationMsg.text}
          </div>
        )}

        {/* Dry-Run Policy against any persisted scan */}
        <div className="pt-4 border-t border-[var(--border-hairline)] space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <div className="text-xs font-semibold text-[var(--text-primary)]">
                Non-Destructive Policy Dry-Run
              </div>
              <p className="text-[11px] text-[var(--text-muted)] mt-0.5">
                Test the draft YAML above against an existing scan before committing changes.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={dryRunProject}
                onChange={(e) => setDryRunProject(e.target.value)}
                placeholder="project_id (e.g. default)"
                aria-label="Project ID for policy override"
                className="w-36 px-3 py-1.5 text-xs font-mono rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-hairline)]"
              />
              <Select
                value={dryRunScanId}
                onChange={setDryRunScanId}
                disabled={scans.length === 0}
                ariaLabel="Select scan for policy dry-run"
                placeholder="No scans available"
                className="min-w-[220px]"
                options={scans.map((s) => ({
                  value: s.id,
                  label: `${s.file_name} (${s.findings_count} findings · ${s.policy_verdict})`,
                }))}
              />
              <button
                type="button"
                onClick={() => void handleDryRun()}
                disabled={!dryRunScanId || dryRunLoading}
                className="btn-neutral px-3.5 py-1.5 text-xs inline-flex items-center gap-1.5 disabled:opacity-50 cursor-pointer"
              >
                <Play className="w-3.5 h-3.5 text-[var(--maroon-700)] dark:text-[#D3A761]" />
                {dryRunLoading ? "Evaluating…" : "Dry-Run Policy"}
              </button>
            </div>
          </div>

          {dryRunResult && (
            <div className="surface-subtle p-4 space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-medium text-[var(--text-primary)]">
                  Dry-Run on <code className="font-mono">{dryRunResult.file_name}</code> (
                  {dryRunResult.findings_evaluated} finding(s))
                </div>
                <div className="font-mono font-semibold">
                  <span className="text-[var(--text-muted)]">Previous: {dryRunResult.previous_verdict}</span>
                  <span className="mx-2 text-[var(--text-muted)]">&rarr;</span>
                  <span
                    style={{
                      color:
                        dryRunResult.result.verdict === "FAIL"
                          ? "var(--sem-danger-text)"
                          : dryRunResult.result.verdict === "WARN"
                            ? "var(--sem-warning-text)"
                            : "var(--sem-success-text)",
                    }}
                  >
                    Draft: {dryRunResult.result.verdict}
                  </span>
                </div>
              </div>
              <ul className="space-y-1 text-[var(--text-secondary)]">
                {dryRunResult.result.reasons.map((r, i) => (
                  <li key={i} className="leading-relaxed break-words">
                    • {r}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>

      </>}
      {policyView==='evidence'&&<>
      {/* Signed Evidence Bundle Verification */}
      <div className="surface-card p-6 space-y-5">
        <div>
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Signed Evidence Bundle Export &amp; Ed25519 Verification
          </h2>
          <p className="text-xs text-[var(--text-muted)] mt-0.5">
            Every scan generates a hash-chained evidence bundle signed with Ed25519 (JSON, SARIF 2.1.0, CycloneDX 1.6, HTML).
          </p>
        </div>

        {scans.length === 0 ? (
          <EmptyStateIllustration
            title="No signed evidence bundles yet"
            description="Run a model scan first to export and cryptographically verify its Ed25519 evidence bundle."
          />
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              <Select
                value={selectedScanId}
                onChange={(v) => {
                  setSelectedScanId(v);
                  setVerifyResult(null);
                }}
                ariaLabel="Select scan evidence bundle"
                className="min-w-[240px]"
                options={scans.map((s) => ({
                  value: s.id,
                  label: `${s.file_name} · ${s.id} (${s.policy_verdict})`,
                }))}
              />

              <button
                type="button"
                onClick={() => void handleVerifyScanBundle()}
                className="btn-maroon px-3.5 py-2 text-xs inline-flex items-center gap-1.5 cursor-pointer"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Verify Ed25519 Signature
              </button>

              {(["json", "sarif", "cyclonedx", "html"] as const).map((fmt) => (
                <ScanExportLink
                  key={fmt}
                  href={`/api/scans/${encodeURIComponent(selectedScanId)}/bundle?format=${fmt}`}
                  className="btn-neutral px-3 py-2 text-xs inline-flex items-center gap-1.5 uppercase"
                >
                  <Download className="w-3.5 h-3.5" />
                  {fmt}
                </ScanExportLink>
              ))}
            </div>

            {verifyResult && (
              <div
                className="p-4 rounded-xl border text-xs font-mono space-y-1.5"
                style={{
                  borderColor: verifyResult.valid ? "var(--sem-success)" : "var(--sem-danger)",
                  backgroundColor: verifyResult.valid ? "var(--sem-success-bg)" : "var(--sem-danger-bg)",
                  color: verifyResult.valid ? "var(--sem-success-text)" : "var(--sem-danger-text)",
                }}
              >
                <div className="font-semibold">
                  {verifyResult.valid
                    ? "VERIFIED: Ed25519 signature matches SHA-256 evidence chain"
                    : "INVALID SIGNATURE"}
                </div>
                <div className="break-all">chain_sha256: {verifyResult.chain}</div>
                <div className="break-all">signature: {verifyResult.sig}</div>
                <div className="break-all">verifying_key_der: {verifyResult.key}</div>
              </div>
            )}
          </div>
        )}
      </div>
      </>}
    </div>
  );
}
