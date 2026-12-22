interface GgufLayoutFinding {
  code:string;
  severity:"medium"|"high"|"critical";
  category:string;
  title:string;
  evidence:string[];
}

// GGUF v2/v3 GGML block lengths and storage sizes. See the upstream GGML
// specification and llama.cpp gguf-py/gguf/constants.py (GGML_QUANT_SIZES).
// Unknown or removed types remain an explicit layout coverage gap.
const blockSizes=new Map<number,[bigint,bigint]>([
  [0,[1n,4n]],[1,[1n,2n]],[2,[32n,18n]],[3,[32n,20n]],
  [6,[32n,22n]],[7,[32n,24n]],[8,[32n,34n]],[9,[32n,36n]],
  [10,[256n,84n]],[11,[256n,110n]],[12,[256n,144n]],[13,[256n,176n]],[14,[256n,210n]],[15,[256n,292n]],
  [16,[256n,66n]],[17,[256n,74n]],[18,[256n,98n]],[19,[256n,50n]],[20,[32n,18n]],
  [21,[256n,110n]],[22,[256n,82n]],[23,[256n,136n]],[24,[1n,1n]],[25,[1n,2n]],
  [26,[1n,4n]],[27,[1n,8n]],[28,[1n,8n]],[29,[256n,56n]],[30,[1n,2n]],
  [34,[256n,54n]],[35,[256n,66n]],[39,[32n,17n]],[40,[64n,36n]],[41,[128n,18n]],
  [42,[64n,18n]],[43,[1n,1n]],[143,[128n,28n]],
]);
const scalarWidths=new Map([[0,1],[1,1],[2,2],[3,2],[4,4],[5,4],[6,4],[7,1],[10,8],[11,8],[12,8]]);
const templateSignal=/__class__|__mro__|__subclasses__|__globals__|__builtins__|popen\(|cycler\.__init__|lipsum\.__globals__/i;
const utf8=new TextDecoder("utf-8",{fatal:true});

class IncompletePrefix extends Error{constructor(readonly required:number){super("More metadata bytes are required");}}
class LayoutError extends Error{constructor(readonly code:string,message:string,readonly unsupported=false){super(message);}}

/** Parse only format metadata and tensor descriptors; never load or dequantize weights. */
export function inspectGgufLayout(bytes:Buffer,totalBytes:number){
  const findings:GgufLayoutFinding[]=[];
  let position=0,version:number|null=null,bigEndian=false,kvDeclared=0n,tensorDeclared=0n,kvInspected=0,tensorsInspected=0;
  let alignment=32,metadataValues=0,dataStart:number|null=null,requiredBytes:number|null=null,status:"VALIDATED"|"NEEDS_MORE_BYTES"|"INVALID"|"UNSUPPORTED"="VALIDATED";
  const quantTypes=new Map<number,number>(),unknownTypes=new Set<number>(),regions:Array<{offset:bigint;end:bigint}>=[];
  const invalid=(code:string,message:string):never=>{throw new LayoutError(code,message);};
  const limited=(code:string,message:string):never=>{throw new LayoutError(code,message,true);};
  const need=(length:number)=>{
    if(!Number.isSafeInteger(length)||length<0||length>totalBytes-position)invalid("GGUF-OUT-OF-BOUNDS","GGUF metadata or tensor directory exceeds the declared file length");
    if(position+length>bytes.length)throw new IncompletePrefix(position+length);
  };
  const skip=(length:number)=>{need(length);position+=length;};
  const u32=()=>{need(4);const value=bigEndian?bytes.readUInt32BE(position):bytes.readUInt32LE(position);position+=4;return value;};
  const u64=()=>{need(8);const value=bigEndian?bytes.readBigUInt64BE(position):bytes.readBigUInt64LE(position);position+=8;return value;};
  const string=(cap:number,decode:boolean)=>{
    const length=u64();if(length>BigInt(cap))limited("GGUF-STRING-LIMIT","GGUF string exceeds the configured static metadata length cap");
    const size=Number(length);need(size);const data=bytes.subarray(position,position+size);position+=size;
    if(!decode)return "";
    try{return utf8.decode(data);}catch{return invalid("GGUF-INVALID-UTF8","GGUF metadata or tensor name contains invalid UTF-8");}
  };
  const walkValue=(type:number,key:string,depth=0)=>{
    if(depth>8||++metadataValues>2_000_000)limited("GGUF-METADATA-WALK-LIMIT","GGUF nested metadata exceeds the bounded analysis limit");
    if(type===8){
      const isTemplate=/chat_template/i.test(key),value=string(16*1024*1024,isTemplate);
      if(isTemplate&&templateSignal.test(value)&&!findings.some(f=>f.code==="GGUF-CHAT-TEMPLATE-SSTI"))findings.push({code:"GGUF-CHAT-TEMPLATE-SSTI",severity:"critical",category:"template_injection",title:"GGUF chat template contains a Jinja object-traversal or execution indicator",evidence:[`metadata_key=${key}`]});
      return;
    }
    if(type===9){
      const itemType=u32(),count=u64();
      if(count>2_000_000n)limited("GGUF-ARRAY-LIMIT","GGUF metadata array exceeds the bounded element limit");
      const width=scalarWidths.get(itemType);
      if(width&&itemType!==7){skip(Number(count)*width);return;}
      if(!width&&itemType!==8&&itemType!==9)invalid("GGUF-INVALID-METADATA-TYPE","GGUF array declares an undefined item type");
      for(let index=0;index<Number(count);index++)walkValue(itemType,key,depth+1);
      return;
    }
    const width=scalarWidths.get(type);
    if(width===undefined)invalid("GGUF-INVALID-METADATA-TYPE","GGUF metadata declares an undefined value type");
    if(type===7){need(1);if(bytes[position]>1)invalid("GGUF-INVALID-BOOLEAN","GGUF boolean value is outside the defined encoding");}
    if(key==="general.alignment"){
      if(type!==4)invalid("GGUF-INVALID-ALIGNMENT","GGUF general.alignment must be uint32");
      alignment=u32();if(alignment<1||alignment>4096||(alignment&(alignment-1))!==0)invalid("GGUF-INVALID-ALIGNMENT","GGUF tensor alignment is unsupported or invalid");
    }else skip(width!);
  };
  try{
    need(8);if(bytes.subarray(0,4).toString("ascii")!=="GGUF")invalid("GGUF-INVALID-MAGIC","Invalid GGUF magic header");
    position=4;
    bigEndian=bytes.readUInt32BE(4)===3&&bytes.readUInt32LE(4)!==3;
    version=u32();if(version!==2&&version!==3)limited("GGUF-UNSUPPORTED-VERSION",`GGUF version ${version} is outside the v2/v3 layout profile`);
    if(bigEndian&&version!==3)limited("GGUF-UNSUPPORTED-ENDIANNESS","Big-endian layout is supported only for GGUF v3");
    tensorDeclared=u64();kvDeclared=u64();
    if(tensorDeclared>200_000n||kvDeclared>100_000n)limited("GGUF-COUNT-OVERFLOW","GGUF tensor or metadata counts exceed bounded analysis limits");
    const keys=new Set<string>(),names=new Set<string>(),offsets=new Set<bigint>();
    for(let index=0;index<Number(kvDeclared);index++){
      const key=string(65_535,true);if(!key||keys.has(key))invalid("GGUF-DUPLICATE-KEY","GGUF metadata contains an empty or duplicate key");
      if(!/^[\x20-\x7e]+$/.test(key))invalid("GGUF-INVALID-KEY","GGUF metadata key is not printable ASCII");
      keys.add(key);const type=u32();if(key==="general.alignment"&&type!==4)invalid("GGUF-INVALID-ALIGNMENT","GGUF general.alignment must be uint32");walkValue(type,key);kvInspected++;
    }
    for(let index=0;index<Number(tensorDeclared);index++){
      const name=string(65_535,true);if(!name||names.has(name))invalid("GGUF-DUPLICATE-TENSOR","GGUF tensor directory contains an empty or duplicate name");
      names.add(name);const dimensions=u32();if(dimensions<1||dimensions>4)invalid("GGUF-INVALID-DIMENSIONS","GGUF tensor rank is outside the supported dimensions");
      const shape=Array.from({length:dimensions},()=>u64());
      if(shape.some(dimension=>dimension===0n||dimension>BigInt(Number.MAX_SAFE_INTEGER)))invalid("GGUF-INVALID-SHAPE","GGUF tensor dimension is zero or exceeds the supported integer range");
      const type=u32(),offset=u64();quantTypes.set(type,(quantTypes.get(type)||0)+1);
      if(offset%BigInt(alignment)!==0n||offset>=BigInt(totalBytes))invalid("GGUF-INVALID-TENSOR-OFFSET","GGUF tensor offset is unaligned or outside the file");
      if(offsets.has(offset))invalid("GGUF-TENSOR-OVERLAP","GGUF tensors declare an identical data offset");offsets.add(offset);
      const block=blockSizes.get(type);
      if(block){
        if(shape[0]%block[0]!==0n)invalid("GGUF-INVALID-QUANTIZED-SHAPE","GGUF tensor row is not divisible by its quantization block size");
        const size=shape.reduce((count,dimension)=>count*dimension,1n)/block[0]*block[1];
        if(size>BigInt(totalBytes))invalid("GGUF-TENSOR-OUT-OF-BOUNDS","GGUF tensor storage size exceeds the file length");
        regions.push({offset,end:offset+size});
      }else unknownTypes.add(type);
      tensorsInspected++;
    }
    dataStart=position+(alignment-position%alignment)%alignment;need(dataStart-position);
    const payloadSize=BigInt(totalBytes-dataStart);regions.sort((a,b)=>a.offset<b.offset?-1:a.offset>b.offset?1:0);
    if([...offsets].some(offset=>offset>=payloadSize))invalid("GGUF-TENSOR-OUT-OF-BOUNDS","GGUF tensor offset exceeds the declared payload length");
    let previousEnd=0n;
    for(const region of regions){
      if(region.end>payloadSize)invalid("GGUF-TENSOR-OUT-OF-BOUNDS","GGUF tensor data region exceeds the declared payload length");
      if(region.offset<previousEnd)invalid("GGUF-TENSOR-OVERLAP","GGUF tensor storage regions overlap");
      previousEnd=region.end;
    }
    if(unknownTypes.size)limited("GGUF-UNSUPPORTED-QUANTIZATION","One or more quantization types have no reviewed block-size definition");
  }catch(error){
    if(error instanceof IncompletePrefix){status="NEEDS_MORE_BYTES";requiredBytes=error.required;}
    else if(error instanceof LayoutError){status=error.unsupported?"UNSUPPORTED":"INVALID";findings.push({code:error.code,severity:error.unsupported?"medium":"high",category:error.unsupported?"coverage_gap":"artifact_integrity",title:error.message,evidence:[`metadata_entries=${kvInspected}`,`tensor_descriptors=${tensorsInspected}`]});}
    else throw error;
  }
  return {status,required_bytes:requiredBytes,version,endianness:bigEndian?"big":"little",alignment,metadata_entries_declared:kvDeclared.toString(),metadata_entries_inspected:kvInspected,tensors_declared:tensorDeclared.toString(),tensors_inspected:tensorsInspected,tensor_regions_validated:status==="VALIDATED"?regions.length:0,metadata_bytes_read:dataStart,tensor_type_counts:Object.fromEntries(quantTypes),unsupported_tensor_types:[...unknownTypes],findings};
}
