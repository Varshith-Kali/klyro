/** Numerical health inspection, not a neural backdoor classifier. All offsets are absolute. */
export class TensorStreamAnalyzer {
  private tensors:Array<{dtype:string;start:number;end:number;carry:Buffer}>;
  private cursor=0;
  private counts={tensor_bytes_observed:0,numerically_checked_bytes:0,opaque_dtype_bytes:0,values_checked:0,nan_values:0,infinite_values:0};
  constructor(header:Record<string,unknown>,dataStart:number){
    this.tensors=Object.entries(header).filter(([name])=>name!=="__metadata__").map(([,raw])=>{
      const tensor=raw as {dtype:string;data_offsets:[number,number]};
      return {dtype:tensor.dtype,start:dataStart+tensor.data_offsets[0],end:dataStart+tensor.data_offsets[1],carry:Buffer.alloc(0)};
    }).sort((a,b)=>a.start-b.start||a.end-b.end);
  }
  consume(chunk:Buffer,offset:number){
    while(this.cursor<this.tensors.length){
      const tensor=this.tensors[this.cursor];
      if(tensor.end<=offset){this.cursor++;continue;}
      if(tensor.start>=offset+chunk.length)break;
      const bytes=chunk.subarray(Math.max(0,tensor.start-offset),Math.min(chunk.length,tensor.end-offset));
      this.counts.tensor_bytes_observed+=bytes.length;
      const width=({F64:8,F32:4,F16:2,BF16:2} as Record<string,number>)[tensor.dtype];
      if(!width)this.counts.opaque_dtype_bytes+=bytes.length;
      else {
        const data=tensor.carry.length?Buffer.concat([tensor.carry,bytes]):bytes;
        const end=data.length-data.length%width;
        for(let i=0;i<end;i+=width){
          let nan=false,infinite=false;
          if(tensor.dtype==="F32"||tensor.dtype==="F64"){
            const value=tensor.dtype==="F32"?data.readFloatLE(i):data.readDoubleLE(i);
            nan=Number.isNaN(value);infinite=!nan&&!Number.isFinite(value);
          }else{
            const bits=data.readUInt16LE(i),mantissa=tensor.dtype==="BF16"?0x7f:0x3ff,exponent=tensor.dtype==="BF16"?0x7f80:0x7c00;
            if((bits&exponent)===exponent){nan=(bits&mantissa)!==0;infinite=!nan;}
          }
          this.counts.values_checked++;if(nan)this.counts.nan_values++;if(infinite)this.counts.infinite_values++;
        }
        this.counts.numerically_checked_bytes+=end;
        tensor.carry=Buffer.from(data.subarray(end));
      }
      if(tensor.end<=offset+chunk.length){if(tensor.carry.length)throw new Error("Tensor scalar truncated at payload boundary");this.cursor++;}else break;
    }
  }
  result(){return {...this.counts,tensors:this.tensors.length,numerical_dtypes:["F16","BF16","F32","F64"],other_dtypes:"STREAMED_AND_HASHED_WITHOUT_NUMERICAL_INTERPRETATION",behavioral_backdoor_analysis:"NOT_PERFORMED"};}
}
