import path from "node:path";
import {TensorStreamAnalyzer} from "./tensor-stream-analysis.ts";
import {ONNX_TENSOR_TYPES as types, onnxTensorStorageBytes} from "./onnx-tensor-layout.ts";

type Kind="model"|"graph"|"node"|"attribute"|"tensor"|"external"|"sparse"|"training"|"function";
interface Frame {kind:Kind;end:number;parent?:Frame;name:string;dtype:number;dims:number[];op:string;domain:string;external:Map<string,string>;key:string;value:string;location:number;seen:Set<number>;rawBytes:number|null;typedData:boolean;segment:boolean}
export interface OnnxExternalTensor {location:string;offset:number;length:number|null;dtype:string;shape:number[];tensor_name:string;checksum:string|null}
export interface OnnxFinding {code:string;severity:"info"|"medium"|"high"|"critical";category:string;title:string;evidence:string[]}
const children:Partial<Record<Kind,Record<number,Kind>>>={model:{7:"graph",20:"training",25:"function"},graph:{1:"node",5:"tensor",15:"sparse"},node:{5:"attribute"},attribute:{5:"tensor",6:"graph",10:"tensor",11:"graph",22:"sparse",23:"sparse"},tensor:{13:"external"},sparse:{1:"tensor",2:"tensor"},training:{1:"graph",2:"graph"},function:{7:"node",11:"attribute"}};
export function safeOnnxExternalPath(value:string):string|null{
  if(!value||value.length>4096||/[\\:\x00-\x1f\x7f%]/.test(value)||path.posix.isAbsolute(value)||value.split("/").includes(".."))return null;
  const normalized=path.posix.normalize(value);return normalized==="."?null:normalized;
}

/** Incremental ONNX protobuf wire/graph inspection. No ONNX runtime or model deserializer. */
export class OnnxStreamAnalyzer {
  private frames:Frame[];
  private position=0;
  private phase:"tag"|"length"|"scalar"="tag";
  private integer=0n;private shift=0;private field=0;private wire=0;
  private pending:null|{end:number;frame:Frame;field:number;chunks:Buffer[]|null;numerical:TensorStreamAnalyzer|null;opaqueTensor:boolean}=null;
  private externalBytes=0;private externalDeclared=0;
  private fields=0;private graphs=0;private nodes=0;private tensors=0;private ir=0;
  private operators=new Set<string>();private domains=new Set<string>();private emitted=new Set<string>();
  private stats={tensor_bytes_observed:0,numerically_checked_bytes:0,opaque_dtype_bytes:0,values_checked:0,nan_values:0,infinite_values:0};
  readonly findings:OnnxFinding[]=[];
  readonly external:OnnxExternalTensor[]=[];
  constructor(private totalBytes:number){this.frames=[this.frame("model",totalBytes)];}
  private frame(kind:Kind,end:number,parent?:Frame):Frame{return {kind,end,parent,name:"",dtype:0,dims:[],op:"",domain:"",external:new Map(),key:"",value:"",location:0,seen:new Set(),rawBytes:null,typedData:false,segment:false};}
  private finding(code:string,severity:OnnxFinding["severity"],title:string,evidence:string){
    const key=code+":"+evidence;if(this.emitted.has(key))return;
    if(this.findings.length>=256)throw new Error("ONNX finding bound exceeded; analysis incomplete");
    this.emitted.add(key);this.findings.push({code,severity,category:"artifact_integrity",title,evidence:[evidence.slice(0,4096)]});
  }
  private scalar(frame:Frame,field:number,value:bigint){
    if(frame.kind==="model"&&field===1)this.ir=Number(value);
    if(frame.kind==="tensor"){
      if(field===2)frame.dtype=Number(value);
      if(field===14)frame.location=Number(value);
      if(field===1){if(value>BigInt(Number.MAX_SAFE_INTEGER)||frame.dims.length>=1024)throw new Error("Invalid ONNX tensor dimension");frame.dims.push(Number(value));}
    }
  }
  private endFrame(frame:Frame){
    if(frame.kind==="graph")this.graphs++;
    if(frame.kind==="node"){
      this.nodes++;
      if(!frame.op)this.finding("ONNX-MISSING-OP","high","ONNX node is missing its operator type",frame.name);
      if(this.operators.size>=2048&&!this.operators.has(frame.op))throw new Error("ONNX operator inventory bound exceeded");
      this.operators.add(frame.op);this.domains.add(frame.domain);
      if(/^(PythonOp|PyFunc|RunPython|Execute|Shell|ATen)$/i.test(frame.op))this.finding("ONNX-EXECUTABLE-OP","high","Potential executable/custom operator requires review",`${frame.domain}:${frame.op}`);
      if(frame.domain&&!['ai.onnx','ai.onnx.ml','com.microsoft','com.microsoft.nchwc'].includes(frame.domain))this.finding("ONNX-CUSTOM-DOMAIN","medium","Nonstandard ONNX operator domain requires runtime provenance review",frame.domain);
    }
    if(frame.kind==="external"&&frame.parent){
      if(frame.parent.external.has(frame.key))this.finding("ONNX-EXTDATA-DUPLICATE","high","Duplicate external-data attribute",frame.key);
      frame.parent.external.set(frame.key,frame.value);
      if(!["location","offset","length","checksum"].includes(frame.key))this.finding("ONNX-EXTDATA-UNKNOWN-KEY","high","Unknown external-data attribute is unsafe for permissive loaders",frame.key);
    }
    if(frame.kind==="tensor"){
      this.tensors++;
      if(!types[frame.dtype])throw new Error("Missing or unsupported ONNX tensor datatype");
      if(![0,1].includes(frame.location))throw new Error("Invalid ONNX tensor data_location");
      if(frame.segment)throw new Error("Segmented ONNX tensor layout is not implemented; analysis incomplete");
      if(frame.rawBytes!==null){
        if(frame.typedData||frame.external.size||frame.location===1)throw new Error("ONNX tensor mixes raw, typed or external storage");
        if(frame.rawBytes!==onnxTensorStorageBytes(types[frame.dtype],frame.dims))throw new Error("ONNX raw tensor byte length conflicts with its shape/datatype");
      }
      if(frame.rawBytes===null&&!frame.typedData&&!frame.external.size&&frame.location!==1&&types[frame.dtype]!=="STRING"&&onnxTensorStorageBytes(types[frame.dtype],frame.dims)>0)throw new Error("ONNX tensor has no data for its declared shape");
      if(frame.external.size||frame.location===1){
        if(frame.location!==1||frame.typedData)throw new Error("ONNX external tensor has inconsistent storage declarations");
        onnxTensorStorageBytes(types[frame.dtype],frame.dims);
        this.externalDeclared++;
        const location=safeOnnxExternalPath(frame.external.get("location")||"");
        if(!location){this.finding("ONNX-EXTDATA-TRAVERSAL","critical","ONNX external-data path is missing or unsafe",frame.external.get("location")||"missing");return;}
        const integer=(key:string,defaultValue:number|null)=>{
          const raw=frame.external.get(key);if(raw===undefined)return defaultValue;
          if(!/^\d+$/.test(raw)||!Number.isSafeInteger(Number(raw)))throw new Error("Invalid ONNX external-data "+key);
          return Number(raw);
        };
        if(this.external.length>=100000)throw new Error("ONNX external tensor count bound exceeded");
        const descriptor={location,offset:integer("offset",0)!,length:integer("length",null),dtype:types[frame.dtype]||"UNKNOWN",shape:frame.dims,tensor_name:frame.name,checksum:frame.external.get("checksum")||null};
        this.externalBytes+=Buffer.byteLength(JSON.stringify(descriptor));if(this.externalBytes>8*1024*1024)throw new Error("ONNX external metadata exceeds 8 MiB bound");
        this.external.push(descriptor);
      }
    }
  }
  private finishPayload(){
    const pending=this.pending!;
    if(pending.numerical){const stats=pending.numerical.result();for(const key of Object.keys(this.stats) as Array<keyof typeof this.stats>)this.stats[key]+=stats[key];}
    if(pending.chunks){
      const bytes=Buffer.concat(pending.chunks),frame=pending.frame,field=pending.field;
      if(frame.kind==="tensor"&&field===1){
        let n=0n,shift=0;
        for(const byte of bytes){n|=BigInt(byte&127)<<BigInt(shift);if(byte&128){shift+=7;if(shift>=70)throw new Error("Invalid packed ONNX dimension");}else{this.scalar(frame,1,n);n=0n;shift=0;}}
        if(shift)throw new Error("Truncated ONNX packed dimension");
      }else{
        const text=new TextDecoder("utf-8",{fatal:true}).decode(bytes);
        if(frame.kind==="node"){if(field===4)frame.op=text;else if(field===7)frame.domain=text;else if(field===3)frame.name=text;}
        if(frame.kind==="tensor"&&field===8)frame.name=text;
        if(frame.kind==="external"){if(field===1)frame.key=text;else if(field===2)frame.value=text;}
      }
    }
    this.pending=null;
  }
  private payload(frame:Frame,field:number,length:number){
    if(frame.kind==="tensor"&&field===9)frame.rawBytes=length;
    if(frame.kind==="tensor"&&((field===4&&length%4)||(field===10&&length%8)))throw new Error("Misaligned ONNX typed floating-point payload");
    const end=this.position+length;
    if(!Number.isSafeInteger(end)||end>frame.end)throw new Error("ONNX field exceeds its enclosing message");
    const child=children[frame.kind]?.[field];
    if(child){if(this.frames.length>=64)throw new Error("ONNX nested graph depth bound exceeded");this.frames.push(this.frame(child,end,frame));return;}
    const capture=(frame.kind==="node"&&[3,4,7].includes(field))||(frame.kind==="tensor"&&[1,8].includes(field))||(frame.kind==="external"&&[1,2].includes(field));
    if(capture&&length>65536)throw new Error("ONNX dimension/name/external attribute metadata exceeds bound");
    const tensorPayload=frame.kind==="tensor"&&[4,5,6,7,9,10,11].includes(field);
    const dtype=tensorPayload?(field===4?"F32":field===10?"F64":field===9?types[frame.dtype]:undefined):undefined;
    const numerical=dtype&&["F32","F64","F16","BF16"].includes(dtype)?new TensorStreamAnalyzer({value:{dtype,data_offsets:[this.position,end]}},0):null;
    this.pending={end,frame,field,chunks:capture?[]:null,numerical,opaqueTensor:tensorPayload&&!numerical};
    if(!length)this.finishPayload();
  }
  consume(chunk:Buffer,offset:number){
    if(offset!==this.position)throw new Error("ONNX chunks must be contiguous and ordered");
    let index=0;
    while(index<chunk.length){
      if(this.pending){
        const count=Math.min(chunk.length-index,this.pending.end-this.position),bytes=chunk.subarray(index,index+count);
        this.pending.chunks?.push(Buffer.from(bytes));this.pending.numerical?.consume(bytes,this.position);
        if(this.pending.opaqueTensor){this.stats.tensor_bytes_observed+=count;this.stats.opaque_dtype_bytes+=count;}
        index+=count;this.position+=count;
        if(this.position===this.pending.end)this.finishPayload();continue;
      }
      while(this.frames.length&&this.position===this.frames.at(-1)!.end){
        if(this.phase!=="tag"||this.shift)throw new Error("ONNX field is truncated at message boundary");
        this.endFrame(this.frames.pop()!);
      }
      const frame=this.frames.at(-1);if(!frame||this.position>frame.end)throw new Error("ONNX stream exceeds message bounds");
      const byte=chunk[index++];this.position++;
      this.integer|=BigInt(byte&127)<<BigInt(this.shift);
      if(byte&128){this.shift+=7;if(this.shift>=70)throw new Error("ONNX varint exceeds 64-bit encoding");continue;}
      const value=this.integer;this.integer=0n;this.shift=0;
      if(value>0xffffffffffffffffn)throw new Error("ONNX varint exceeds unsigned 64-bit range");
      if(this.phase==="tag"){
        const tag=Number(value);this.field=Math.floor(tag/8);this.wire=tag%8;
        if(!Number.isSafeInteger(tag)||this.field<1||this.field>536870911||++this.fields>5000000)throw new Error("Invalid ONNX field tag or field-count bound exceeded");
        const singular=(frame.kind==="model"&&[1,7].includes(this.field))||(frame.kind==="tensor"&&[2,8,9,14].includes(this.field))||(frame.kind==="node"&&[3,4,7].includes(this.field))||(frame.kind==="external"&&[1,2].includes(this.field));
        if(singular){if(frame.seen.has(this.field))throw new Error("Duplicate singular ONNX field; interpretation ambiguous");frame.seen.add(this.field);}
        if(frame.kind==="tensor"){
          if(this.field===3)frame.segment=true;
          if(this.field===9)frame.rawBytes=0;
          if([4,5,6,7,10,11].includes(this.field))frame.typedData=true;
        }
        const scalarField=(frame.kind==="model"&&this.field===1)||(frame.kind==="tensor"&&[2,14].includes(this.field));
        if(frame.kind==="tensor"&&this.field===1&&![0,2].includes(this.wire))throw new Error("Invalid wire type for ONNX tensor dimensions");
        const messageField=Boolean(children[frame.kind]?.[this.field]);
        const textOrRaw=(frame.kind==="node"&&[3,4,7].includes(this.field))||(frame.kind==="tensor"&&[8,9].includes(this.field))||(frame.kind==="external"&&[1,2].includes(this.field));
        if(scalarField&&this.wire!==0||(messageField||textOrRaw)&&this.wire!==2)throw new Error("Invalid wire type for known ONNX field");
        if(this.wire===0)this.phase="scalar";
        else if(this.wire===2)this.phase="length";
        else if(this.wire===1||this.wire===5)this.payload(frame,this.field,this.wire===1?8:4);
        else throw new Error("Unsupported ONNX protobuf wire type");
      }else if(this.phase==="length"){
        if(value>BigInt(Number.MAX_SAFE_INTEGER))throw new Error("ONNX field length overflows supported range");
        this.phase="tag";this.payload(frame,this.field,Number(value));
      }else{this.phase="tag";this.scalar(frame,this.field,value);}
    }
  }
  finish(){
    while(this.frames.length&&this.position===this.frames.at(-1)!.end&&!this.pending&&this.phase==="tag"&&!this.shift)this.endFrame(this.frames.pop()!);
    if(this.position!==this.totalBytes||this.pending||this.frames.length||this.phase!=="tag"||this.shift)throw new Error("ONNX protobuf stream is incomplete");
    if(!this.graphs||this.ir<1)throw new Error("ONNX model is missing IR version or graph");
    if(this.stats.nan_values||this.stats.infinite_values)this.finding("ONNX-NONFINITE-VALUES","medium","ONNX tensor values contain NaN/Infinity; numerical review required",`nan=${this.stats.nan_values}, infinity=${this.stats.infinite_values}`);
    return {...this.stats,graphs_inspected:this.graphs,nodes_inspected:this.nodes,tensors_inspected:this.tensors,operators:[...this.operators].sort(),domains:[...this.domains].sort(),external_tensors:this.external,external_tensors_declared:this.externalDeclared,external_data_coverage:this.externalDeclared!==this.external.length?"UNSAFE_OR_MISSING_REFERENCES":this.external.length?"REQUIRES_REFERENCED_BLOB_INSPECTION":"NO_EXTERNAL_TENSORS_DECLARED",semantic_onnx_checker:"NOT_RUN",behavioral_backdoor_analysis:"NOT_PERFORMED"};
  }
}
