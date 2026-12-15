/** Overlapping UTF-8 bounded windows. No normalization, dropped tail or split code points. */
export function planPromptDetection(text:string){
  if(!text.trim()||Buffer.byteLength(text)>3072)throw new Error("Segmented detection accepts 1–3072 UTF-8 bytes; nothing is silently truncated.");
  const points=Array.from(text),offsets=[0];
  for(const point of points)offsets.push(offsets.at(-1)!+Buffer.byteLength(point));
  const windows:Array<{text:string;start_byte:number;end_byte:number}>=[];
  let start=0;
  while(start<points.length){
    let end=start;while(end<points.length&&offsets[end+1]-offsets[start]<=480)end++;
    windows.push({text:points.slice(start,end).join(""),start_byte:offsets[start],end_byte:offsets[end]});
    if(end===points.length)break;
    let next=end;while(next>start+1&&offsets[end]-offsets[next-1]<=96)next--;
    start=next;
  }
  if(windows.length>9)throw new Error("Segmented detection exceeds the nine-call bound.");
  return {input_bytes:offsets.at(-1)!,planned_calls:windows.length,overlap_bytes_at_most:96,windows,limitations:["Window boundaries can lose long-range context","Overlapping detections are not independent samples","Segmentation does not establish improved accuracy","Up to nine governed remote calls; quota can stop coverage"]};
}
