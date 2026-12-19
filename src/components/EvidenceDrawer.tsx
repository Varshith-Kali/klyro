import React, { useEffect } from "react";
import {displayOwaspLabel} from "../../shared/owasp.ts";
import {findingValidationTier} from "../../shared/finding-validation.ts";
import { X, ShieldAlert, CheckCircle2 } from "lucide-react";
import type { FindingRecord } from "../api/client";

export function EvidenceDrawer({
  finding,
  onClose,
}: {
  finding: FindingRecord | null;
  onClose: () => void;
}) {
  useEffect(() => {
    if (!finding) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [finding, onClose]);

  if (!finding) return null;

  const sevColor =
    finding.severity === "critical"
      ? "text-red-600 dark:text-red-400"
      : finding.severity === "high"
        ? "text-amber-600 dark:text-amber-400"
        : "text-[var(--text-secondary)]";

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/30 backdrop-blur-[2px]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Finding evidence details"
    >
      <div
        className="w-full max-w-xl h-full bg-[var(--bg-surface)] border-l border-[var(--border-hairline)] p-6 overflow-y-auto flex flex-col gap-6"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 pb-4 border-b border-[var(--border-hairline)]">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider">
              <ShieldAlert className={`w-4 h-4 ${sevColor}`} />
              <span className={`font-semibold ${sevColor}`}>{finding.severity}</span>
              <span className="text-[var(--text-muted)]">·</span>
              <span className="text-[var(--text-muted)]">{finding.id}</span>
            </div>
            <h3 className="text-lg font-semibold text-[var(--text-primary)] leading-snug">
              {finding.title}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-2 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]"
            aria-label="Close evidence drawer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <dl className="grid grid-cols-2 gap-4 text-xs">
          <div>
            <dt className="text-[var(--text-muted)]">Scanner & Version</dt>
            <dd className="mt-1 font-mono text-[var(--text-primary)]">
              {finding.tool} · {finding.tool_version}
            </dd>
          </div>
          <div>
            <dt className="text-[var(--text-muted)]">Category</dt>
            <dd className="mt-1 font-mono text-[var(--text-primary)]">{finding.category}</dd>
          </div>
          <div className="col-span-2">
            <dt className="text-[var(--text-muted)]">Artifact SHA-256</dt>
            <dd className="mt-1 font-mono text-[var(--text-primary)] break-all">
              {finding.artifact_hash}
            </dd>
          </div>
        </dl>

        <div className="space-y-2">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            Taxonomy Mappings
          </h4>
          <div className="surface-subtle p-3.5 space-y-1.5 text-xs text-[var(--text-secondary)] font-mono">
            <div>Validation: {findingValidationTier(finding)} · Blocking qualification: {finding.blocking_qualified?"Recorded":"Not established"}</div>
            <div>{finding.validation_basis||"Historical observation has no independent finding confirmation; original signed evidence is unchanged."}</div>
            <div title={`Original recorded label: ${finding.owasp_llm_top10 || "Not mapped"}`}>OWASP LLM Top 10: {displayOwaspLabel(finding.owasp_llm_top10) || "Not mapped"}</div>
            <div>MITRE ATLAS: {finding.mitre_atlas || "Not mapped"}</div>
            <div>CWE: {finding.cwe || "Not mapped"}</div>
          </div>
        </div>

        <div className="space-y-2">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            Sanitized Static Evidence ({finding.evidence.length} item{finding.evidence.length === 1 ? "" : "s"})
          </h4>
          <pre className="surface-subtle p-4 text-xs font-mono text-[var(--text-primary)] overflow-x-auto whitespace-pre-wrap leading-relaxed">
            {finding.evidence.length > 0 ? finding.evidence.join("\n") : "No raw snippet recorded."}
          </pre>
        </div>

        <div className="space-y-2">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)] flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
            Remediation Guidance
          </h4>
          <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
            {finding.remediation}
          </p>
        </div>
      </div>
    </div>
  );
}
