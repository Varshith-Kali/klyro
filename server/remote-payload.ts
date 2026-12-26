import {readHttpRange,RangeReadError,type RangeReadOptions} from "./range-scan.ts";

/** Bounded parallel transport; consumers always receive validated bytes in file order. */
export async function inspectRemotePayload(url:string,totalBytes:number,options:RangeReadOptions,consume:(bytes:Buffer,offset:number)=>void){
  const windowBytes=4*1024*1024,parallelRanges=8;
  const signal=options.payloadSignal?(options.signal?AbortSignal.any([options.signal,options.payloadSignal]):options.payloadSignal):options.signal;
  let processed=0,requests=0;
  options.onPayloadProgress?.(0);
  for(let batchStart=0;batchStart<totalBytes;batchStart+=windowBytes*parallelRanges){
    signal?.throwIfAborted();
    const windows=Array.from({length:Math.min(parallelRanges,Math.ceil((totalBytes-batchStart)/windowBytes))},(_,index)=>({start:batchStart+index*windowBytes,end:Math.min(totalBytes-1,batchStart+(index+1)*windowBytes-1)}));
    const reserved=windows.reduce((sum,range)=>sum+range.end-range.start+1,0),budget=options.payloadByteBudget||options.byteBudget;
    if(budget&&budget.used+reserved>budget.limit)throw new Error(`Cumulative range-read budget of ${budget.limit} bytes would be exceeded.`);
    if(budget)budget.used+=reserved;
    const counters=windows.map(range=>({used:0,limit:range.end-range.start+1}));
    const transfers=await Promise.allSettled(windows.map(async(range,index)=>{
      const counter=counters[index];
      const read=()=>{
        signal?.throwIfAborted();
        requests++;
        return readHttpRange(url,range.start,range.end,{...options,signal,maxBytes:windowBytes,byteBudget:counter});
      };
      try{return await read();}
      catch(error){
        // Retry only before any body bytes are accepted, within the same reserved range budget.
        if(!(error instanceof RangeReadError)||error.code!=="HEADER_TIMEOUT"||counter.used!==0)throw error;
        return read();
      }
    }));
    if(budget)budget.used+=counters.reduce((sum,counter)=>sum+counter.used,0)-reserved;
    for(let index=0;index<transfers.length;index++){
      const transfer=transfers[index];
      if(transfer.status!=="fulfilled")throw transfer.reason;
      if(transfer.value.total_bytes!==totalBytes)throw new Error("Remote artifact length changed during full inspection");
      consume(transfer.value.bytes,windows[index].start);processed+=transfer.value.bytes.length;
      options.onPayloadProgress?.(processed);
    }
  }
  return {bytes_processed:processed,range_requests:requests,payload_window_bytes:windowBytes*parallelRanges};
}
