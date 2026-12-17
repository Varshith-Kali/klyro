import {describe,it,expect} from "vitest";
import {TensorStreamAnalyzer} from "../../server/tensor-stream-analysis.ts";
import {inspectSafeTensorsHeader} from "../../server/range-scan.ts";
import http from "node:http";
import crypto from "node:crypto";
import {scanRemoteArtifactTiered} from "../../server/tiered-range-scanner.ts";
describe("generated full-stream numerical and format controls, not attack accuracy",()=>{
  it("streams a complete HTTP artifact, detects payload anomalies, verifies integrity and retains incomplete budgets",async()=>{
    const header=Buffer.from(JSON.stringify({w:{dtype:"F32",shape:[3],data_offsets:[0,12]}})),prefix=Buffer.alloc(8),values=Buffer.alloc(12);
    prefix.writeBigUInt64LE(BigInt(header.length));values.writeFloatLE(1,0);values.writeFloatLE(NaN,4);values.writeFloatLE(-Infinity,8);
    const file=Buffer.concat([prefix,header,values]);
    const server=http.createServer((req,res)=>{
      const range=/bytes=(\d+)-(\d+)/.exec(req.headers.range||"");
      if(!range){res.writeHead(400);res.end();return;}
      const start=Number(range[1]),end=Number(range[2]);
      res.writeHead(206,{"Content-Range":`bytes ${start}-${end}/${file.length}`,"Content-Length":end-start+1});
      res.end(file.subarray(start,end+1));
    });
    await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
    try{
      const url=`http://127.0.0.1:${(server.address() as {port:number}).port}/model.safetensors`;
      const params={url,fileName:"model.safetensors",totalBytes:file.length,expectedSha256:crypto.createHash("sha256").update(file).digest("hex"),options:{allowedHosts:["127.0.0.1"],allowLoopbackForTests:true,inspectFullPayload:true}};
      const result=await scanRemoteArtifactTiered(params);
      expect(result.metadata?.full_payload_analysis).toMatchObject({status:"COMPLETE_STATIC_PAYLOAD_CHECKS",numerically_checked_bytes:12,nan_values:1,infinite_values:1});
      expect(result.integrity.status).toBe("matched");expect(result.findings.some(finding=>finding.code==="ST-NONFINITE-TENSOR-VALUES")).toBe(true);
      const partial=await scanRemoteArtifactTiered({...params,options:{...params.options,byteBudget:{used:0,limit:file.length}}});
      expect(partial.metadata?.full_payload_analysis).toMatchObject({status:"INCOMPLETE"});expect(partial.integrity.computed).toBeNull();
    }finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));}
  });
  it("validates current packed SafeTensors dtypes, byte alignment and zero-dimension overflow",()=>{
    const inspect=(dtype:string,shape:number[],size:number)=>{const json=Buffer.from(JSON.stringify({w:{dtype,shape,data_offsets:[0,size]}})),prefix=Buffer.alloc(8);prefix.writeBigUInt64LE(BigInt(json.length));return inspectSafeTensorsHeader(prefix,json,8+json.length+size);};
    for(const [dtype,shape,size] of [["F4",[2],1],["F6_E2M3",[4],3],["F6_E3M2",[4],3],["F8_E8M0",[1],1],["C64",[1],8]] as Array<[string,number[],number]>)expect(inspect(dtype,shape,size).findings).toHaveLength(0);
    expect(inspect("F4",[1],1).findings.length).toBeGreaterThan(0);
    expect(inspect("F32",[0,Number.MAX_SAFE_INTEGER,Number.MAX_SAFE_INTEGER],0).findings).toContain("tensor_shape_overflow:w");
  });
  it("checks every scalar across arbitrary network chunk boundaries",()=>{
    const bytes=Buffer.alloc(12);bytes.writeFloatLE(1,0);bytes.writeFloatLE(NaN,4);bytes.writeFloatLE(Infinity,8);
    const analyzer=new TensorStreamAnalyzer({w:{dtype:"F32",data_offsets:[0,12]}},0);
    for(let i=0;i<bytes.length;i+=3)analyzer.consume(bytes.subarray(i,i+3),i);
    expect(analyzer.result()).toMatchObject({tensor_bytes_observed:12,numerically_checked_bytes:12,values_checked:3,nan_values:1,infinite_values:1});
  });
  it("reports opaque dtypes without claiming numerical interpretation",()=>{
    const analyzer=new TensorStreamAnalyzer({x:{dtype:"I8",data_offsets:[0,4]}},8);
    analyzer.consume(Buffer.alloc(12),0);
    expect(analyzer.result()).toMatchObject({opaque_dtype_bytes:4,numerically_checked_bytes:0,values_checked:0});
  });
  it("rejects duplicate keys, tensor holes and trailing unassigned payload",()=>{
    const inspect=(text:string,total:number)=>{const header=Buffer.from(text),prefix=Buffer.alloc(8);prefix.writeBigUInt64LE(BigInt(header.length));return inspectSafeTensorsHeader(prefix,header,8+header.length+total);};
    expect(inspect('{"w":{"dtype":"U8","shape":[1],"data_offsets":[0,1]},"w":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}',1).findings.some(code=>code.startsWith("duplicate_header_key"))).toBe(true);
    expect(inspect('{"w":{"dtype":"U8","shape":[1],"data_offsets":[1,2]}}',2).findings).toContain("tensor_payload_hole:w");
    expect(inspect('{"w":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}',2).findings).toContain("tensor_payload_trailing_or_unassigned_bytes");
  });
});
