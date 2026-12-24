import React from 'react';
import {BrandMark} from './BrandMark';

/** Indeterminate loading only. Never displays invented percentages or task completion. */
export function WorkspaceLoading({title='Loading workspace section…',detail='Preparing this view and its saved data.'}:{title?:string;detail?:string}){
  return <div className="workspace-loading surface-card p-6 sm:p-8" role="status" aria-live="polite" aria-busy="true">
    <div className="flex items-center gap-4"><div className="brand-loading"><BrandMark className="h-11 w-11" decorative/></div><div><p className="text-sm font-semibold">{title}</p><p className="mt-1 text-xs text-[var(--text-muted)]">{detail}</p></div></div>
    <div className="loading-track mt-6" aria-hidden="true"><span/></div>
    <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 mt-6" aria-hidden="true">{[0,1,2].map(index=><div key={index} className="loading-placeholder"><span/><span/></div>)}</div>
  </div>;
}
