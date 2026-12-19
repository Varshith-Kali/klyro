/** Bounded operand/framing validation only. Never deserialize Python objects.
 * Stack semantics and callable resolution are handled separately by the static VM.
 */
export function inspectPickleWire(bytes:Buffer,maxOpcodes=200000){
  let offset=0,opcodes=0,streams=0,frameEnd:number|null=null,lastStop=false,requiresExternalContext=false,markRun=0,maxConsecutiveMarks=0;
  const need=(count:number)=>{if(!Number.isSafeInteger(count)||count<0||offset+count>bytes.length)throw Error(`Truncated pickle operand at ${offset}`);};
  const line=()=>{const end=bytes.indexOf(10,offset);if(end<offset||end-offset>=4096)throw Error(`Missing/bounded pickle line at ${offset}`);offset=end+1;};
  const fixed:Record<number,number>={0x80:1,0x4b:1,0x4d:2,0x4a:4,0x47:8,0x71:1,0x72:4,0x68:1,0x6a:4,0x82:1,0x83:2,0x84:4};
  const empty=new Set([0x28,0x2e,0x30,0x31,0x32,0x4e,0x51,0x52,0x61,0x62,0x64,0x65,0x6c,0x6f,0x73,0x74,0x75,0x7d,0x5d,0x29,0x81,0x85,0x86,0x87,0x88,0x89,0x8f,0x90,0x91,0x92,0x93,0x94,0x97,0x98]);
  try{
    while(offset<bytes.length){
      if(++opcodes>maxOpcodes)throw Error("Pickle wire opcode bound exceeded");
      if(frameEnd!==null&&offset===frameEnd)frameEnd=null;
      const start=offset,op=bytes[offset++];lastStop=false;
      markRun=op===0x28?markRun+1:0;maxConsecutiveMarks=Math.max(maxConsecutiveMarks,markRun);
      if([0x50,0x51,0x97,0x98].includes(op))requiresExternalContext=true;
      if(op===0x95){
        if(frameEnd!==null)throw Error("Pickle frame begins inside another frame");
        need(8);const length=bytes.readBigUInt64LE(offset);offset+=8;
        if(length>BigInt(bytes.length-offset))throw Error("Pickle frame exceeds available bytes");
        frameEnd=offset+Number(length);
      }else if(op in fixed){need(fixed[op]);if(op===0x80&&bytes[offset]>5)throw Error("Unsupported pickle protocol");offset+=fixed[op];}
      else if([0x63,0x69].includes(op)){line();line();}
      else if([0x49,0x4c,0x46,0x50,0x53,0x56,0x67,0x70].includes(op))line();
      else if([0x55,0x43,0x8c,0x8a].includes(op)){need(1);const length=bytes[offset++];need(length);offset+=length;}
      else if([0x54,0x58,0x42,0x8b].includes(op)){need(4);const length=bytes.readUInt32LE(offset);offset+=4;need(length);offset+=length;}
      else if([0x8d,0x8e,0x96].includes(op)){need(8);const length=bytes.readBigUInt64LE(offset);offset+=8;if(length>BigInt(bytes.length-offset))throw Error("Pickle 64-bit operand exceeds available bytes");offset+=Number(length);}
      else if(!empty.has(op))throw Error(`Unknown pickle opcode 0x${op.toString(16)} at ${start}`);
      if(frameEnd!==null&&offset>frameEnd)throw Error("Pickle opcode crosses its frame boundary");
      if(op===0x2e){streams++;lastStop=true;if(frameEnd!==null&&offset!==frameEnd)throw Error("Pickle STOP precedes declared frame end");frameEnd=null;}
    }
    if(!lastStop||!streams)throw Error("Pickle stream lacks a terminal STOP");
    return {valid:true,streams,opcodes,requiresExternalContext,max_consecutive_marks:maxConsecutiveMarks,error:null};
  }catch(error){return {valid:false,streams,opcodes,requiresExternalContext,max_consecutive_marks:maxConsecutiveMarks,error:error instanceof Error?error.message:"Pickle wire validation failed"};}
}
