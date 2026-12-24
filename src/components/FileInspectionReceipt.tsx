import React from "react";
import {scannerExecutionLabel, type ScannerResult} from "../../shared/scanner-execution";

export function FileInspectionReceipt({bytesRead, scanners, selection}:{
  bytesRead?:number;
  scanners?:ScannerResult[];
  selection?:string;
}) {
  return <div className="w-full min-w-0 space-y-1 text-[11px] text-[var(--text-secondary)]">
    <p data-file-bytes title="Includes repeated reads such as the header and a later full stream.">File bytes received: {bytesRead==null?"Not recorded":bytesRead.toLocaleString("en-US")+" B"}</p>
    {selection&&<p>{selection}</p>}
    <p data-file-scanners className="break-words">
      {scanners?.length?scanners.map(scanner=>`${scanner.tool}: ${scannerExecutionLabel(scanner)} (${scanner.outcome.replace(/_/g," ")})`).join(" · "):"Per-file execution summary not recorded. Open the file result for available diagnostics."}
    </p>
  </div>;
}
