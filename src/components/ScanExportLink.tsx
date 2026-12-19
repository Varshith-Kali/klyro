import React,{useState} from "react";
import {fetchScanExport} from "../api/client";

/** Private exports use the same in-memory credential as API reads, never URL tokens. */
export function ScanExportLink({href,children,className}:{href:string;children:React.ReactNode;className?:string}){
  const [busy,setBusy]=useState(false),[error,setError]=useState<string|null>(null);
  async function download(event:React.MouseEvent<HTMLAnchorElement>){
    event.preventDefault();if(busy)return;setBusy(true);setError(null);
    try{
      const match=/^\/api\/scans\/([^/]+)\/bundle\?format=(json|sarif|cyclonedx|attestation|html)$/.exec(href);
      if(!match)throw new Error("Unsupported scan export link.");
      const id=decodeURIComponent(match[1]),format=match[2],blob=await fetchScanExport(id,format),url=URL.createObjectURL(blob);
      const anchor=document.createElement("a");anchor.href=url;anchor.download=`${id}.${format=== "html"?"html":format+".json"}`;
      document.body.appendChild(anchor);anchor.click();anchor.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
    }catch(reason){setError(reason instanceof Error?reason.message:"Download failed. Please try again.");}
    finally{setBusy(false);}
  }
  return <><a href={href} onClick={download} aria-disabled={busy} aria-busy={busy} className={className}>{children}</a>{error&&<span role="alert" className="text-xs text-[var(--sem-danger-text)]">{error}</span>}</>;
}
