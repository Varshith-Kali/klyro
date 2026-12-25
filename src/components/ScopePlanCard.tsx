import React from 'react';
import {formatBytes} from '../api/client';
type Plan=ReturnType<typeof import('../../server/hub-plan.ts').buildHfAssessmentPlan>;

export function ScopePlanCard({plan}:{plan:Plan}) {
  const excluded=plan.files.filter(file=>!file.planned);
  const strategy=plan.scan_strategy;
  const strategyTitle=plan.analysis_mode==='STATIC_WITH_SELECTIVE_PAYLOAD'?'Adaptive scan with selected full payloads':plan.analysis_mode==='STATIC_WITH_NUMERICAL_EXTENSION'?'Deep scan with full supported payloads':plan.analysis_mode==='STATIC_WITH_SAFETENSORS_DIGEST'?'Static scan with full-byte integrity':'Format-aware static scan';
  return <section aria-label="Repository scope preview" className="surface-subtle rounded-xl p-4 space-y-3">
    <div className="space-y-1"><h2 className="text-sm font-semibold">Scope preview · not a scan result</h2><p className="text-xs font-mono break-all">{plan.repo_id}@{plan.revision}</p></div>
    <dl className="workspace-tiles">
      <div className="workspace-tile"><dt className="workspace-tile-label">Files planned</dt><dd className="workspace-tile-value">{plan.selected_files} / {plan.repository_file_count}</dd></div>
      <div className="workspace-tile"><dt className="workspace-tile-label">Files excluded</dt><dd className="workspace-tile-value">{plan.excluded_files}</dd></div>
      <div className="workspace-tile"><dt className="workspace-tile-label">Declared repository size</dt><dd className="workspace-tile-value">{formatBytes(plan.repository_declared.known_bytes)}</dd>{plan.repository_declared.unknown_size_files>0&&<dd className="text-xs text-[var(--text-secondary)]">{plan.repository_declared.unknown_size_files} files with unknown sizes</dd>}</div>
      <div className="workspace-tile"><dt className="workspace-tile-label">Planned payload transfer</dt><dd className="workspace-tile-value">{formatBytes(strategy.planned_payload_bytes)}</dd></div>
    </dl>
    <div className="rounded-lg border border-[var(--border-hairline)] p-3 text-xs space-y-1" aria-label="Selected scan strategy"><strong>{strategyTitle}</strong><p>{strategy.reason}</p><p>{strategy.payload_files} / {strategy.eligible_payload_files} supported weight files planned for full payload checks. Supplemental budget: {formatBytes(strategy.payload_budget_bytes)}. Structural and metadata reads have separate limits.</p></div>
    <p className="text-xs text-[var(--text-secondary)]">{plan.inventory_complete?'Repository listing complete':'Repository listing incomplete'} · Duration not estimated. These are publisher-declared sizes; no weight bytes have been read by this preview. The scan will use this pinned revision and generate an AI SBOM automatically.</p>
    <details className="text-xs"><summary className="cursor-pointer font-medium">Files and exclusions ({plan.files.length})</summary><ul className="mt-2 max-h-64 overflow-y-auto space-y-1">{plan.files.slice(0,200).map(file=><li key={file.path} className="break-all"><span className="font-mono">{file.path}</span> · {file.planned?'planned':'excluded'} · {file.plan_reason}</li>)}</ul>{plan.files.length>200&&<p>Showing 200 of {plan.files.length} entries; the API preview contains the complete bounded inventory.</p>}<p className="mt-2">{excluded.length} excluded. Planning can change after parser limits or external tensor references are discovered.</p></details>
    <details className="text-xs"><summary className="cursor-pointer font-medium">Coverage limits and permissions</summary><ul className="mt-2 space-y-1">{plan.limitations.map(limit=><li key={limit}>{limit}</li>)}</ul><p className="mt-2">{plan.permissions.artifact}</p><p>{plan.permissions.inference}</p></details>
  </section>;
}
