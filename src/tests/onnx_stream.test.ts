import {describe,it,expect} from "vitest";
import {OnnxStreamAnalyzer,safeOnnxExternalPath} from "../../server/onnx-stream-analysis.ts";
import {scanRemoteArtifactTiered} from "../../server/tiered-range-scanner.ts";
import {scanOnnxExternalData} from "../../server/onnx-external-data.ts";
import {onnxTensorStorageBytes} from "../../server/onnx-tensor-layout.ts";
import crypto from "node:crypto";
import http from "node:http";
const v=(value:number)=>{let n=BigInt(value);const bytes=[];do{let b=Number(n&127n);n>>=7n;if(n)b|=128;bytes.push(b);}while(n);return Buffer.from(bytes);};
const scalar=(field:number,value:number)=>Buffer.concat([v(field*8),v(value)]);
const field=(id:number,value:Buffer|string)=>{const b=Buffer.from(value);return Buffer.concat([v(id*8+2),v(b.length),b]);};
const model=(graph:Buffer)=>Buffer.concat([scalar(1,9),field(7,graph)]);
const entry=(key:string,value:string)=>field(13,Buffer.concat([field(1,key),field(2,value)]));
function analyze(bytes:Buffer,chunkSize=3){const analyzer=new OnnxStreamAnalyzer(bytes.length);for(let i=0;i<bytes.length;i+=chunkSize)analyzer.consume(bytes.subarray(i,i+chunkSize),i);return {analyzer,result:analyzer.finish()};}
describe("generated ONNX format/security controls; not model detection accuracy",()=>{
 it("inspects late operators beyond the legacy prefix and all floating payload bytes",()=>{
  const weights=Buffer.alloc(600000);weights.writeFloatLE(NaN,weights.length-4);
  const tensor=Buffer.concat([scalar(1,weights.length/4),scalar(2,1),field(9,weights)]);
  const node=Buffer.concat([field(4,"PythonOp"),field(7,"untrusted.custom")]);
  const {analyzer,result}=analyze(model(Buffer.concat([field(5,tensor),field(1,node)])),7919);
  expect(result).toMatchObject({nodes_inspected:1,tensors_inspected:1,values_checked:150000,nan_values:1,numerically_checked_bytes:600000});
  expect(analyzer.findings.map(f=>f.code)).toEqual(expect.arrayContaining(["ONNX-EXECUTABLE-OP","ONNX-CUSTOM-DOMAIN","ONNX-NONFINITE-VALUES"]));
 });
 it("parses nested graphs, functions and external metadata across single-byte boundaries",()=>{
  const tensor=Buffer.concat([scalar(1,2),scalar(2,1),entry("location","weights.data"),entry("offset","4"),entry("length","8"),scalar(14,1)]);
  const node=field(4,"Add"),nested=field(1,Buffer.concat([field(4,"If"),field(5,field(6,field(1,node)))]));
  const bytes=Buffer.concat([model(Buffer.concat([field(5,tensor),nested])),field(25,field(7,node))]);
  const {result}=analyze(bytes,1);expect(result.graphs_inspected).toBe(2);expect(result.nodes_inspected).toBe(3);
  expect(result.external_tensors).toMatchObject([{location:"weights.data",offset:4,length:8,dtype:"F32",shape:[2]}]);
 });
 it("rejects traversal and malicious external attributes without following them",()=>{
  for(const name of ["../outside","/absolute","C:/drive","https://evil.test/x","%2e%2e/x","a\\b"])expect(safeOnnxExternalPath(name)).toBeNull();
  const {analyzer,result}=analyze(model(field(5,Buffer.concat([scalar(2,1),entry("location","../outside"),entry("arbitrary_attr","x"),scalar(14,1)]))));
  expect(result.external_data_coverage).toBe("UNSAFE_OR_MISSING_REFERENCES");expect(result.external_tensors).toHaveLength(0);
  expect(analyzer.findings.map(f=>f.code)).toEqual(expect.arrayContaining(["ONNX-EXTDATA-TRAVERSAL","ONNX-EXTDATA-UNKNOWN-KEY"]));
 });
 it("fails closed on duplicate interpretation, truncated and wrong-wire messages",()=>{
  expect(()=>analyze(model(field(5,Buffer.concat([scalar(2,1),scalar(2,10)]))))).toThrow(/Duplicate/);
  const bytes=model(field(1,field(4,"Add")));expect(()=>analyze(bytes.subarray(0,bytes.length-1))).toThrow();
  expect(()=>analyze(Buffer.concat([scalar(1,9),scalar(7,1)]))).toThrow(/wire/);
 });
 it("checks raw tensor layout regardless of protobuf field order and accepts empty/scalar tensors",()=>{
  for(const tensor of [Buffer.concat([field(9,Buffer.alloc(8)),scalar(2,1),scalar(1,2)]),Buffer.concat([scalar(2,1),field(9,Buffer.alloc(4))]),Buffer.concat([scalar(1,0),scalar(2,1),field(9,Buffer.alloc(0))])])expect(analyze(model(field(5,tensor)),1).result.tensors_inspected).toBe(1);
  for(const tensor of [Buffer.concat([scalar(1,2),scalar(2,1),field(9,Buffer.alloc(4))]),Buffer.concat([scalar(2,8),field(9,Buffer.alloc(0))]),Buffer.concat([scalar(2,1),field(9,Buffer.alloc(4)),field(4,Buffer.alloc(4))]),Buffer.concat([scalar(2,1),scalar(14,2)])])expect(()=>analyze(model(field(5,tensor)))).toThrow(/ONNX/);
 });
 it("validates modern packed datatypes without claiming numerical interpretation",()=>{
  for(const [dtype,width]of [[24,8],[25,2],[26,2],[27,6],[28,6]]){
   const length=Math.ceil(5*width/8),bytes=model(field(5,Buffer.concat([scalar(1,5),scalar(2,dtype),field(9,Buffer.alloc(length))])));
   expect(analyze(bytes,1).result.opaque_dtype_bytes).toBe(length);
   expect(()=>analyze(model(field(5,Buffer.concat([scalar(1,5),scalar(2,dtype),field(9,Buffer.alloc(length+1))]))))).toThrow(/length/);
  }
  expect(onnxTensorStorageBytes("U2",[5])).toBe(2);
  expect(()=>onnxTensorStorageBytes("UNKNOWN",[1])).toThrow(/Unsupported/);
  expect(()=>onnxTensorStorageBytes("F32",[Number.MAX_SAFE_INTEGER,2])).toThrow(/bounds/);
 });
 it("rejects inconsistent external storage before requesting blobs",()=>{
  for(const fields of [[scalar(2,1),entry("location","w.data")],[scalar(2,1),scalar(14,1),entry("location","w.data"),field(9,Buffer.alloc(4))],[scalar(2,8),scalar(14,1),entry("location","w.data")]])expect(()=>analyze(model(field(5,Buffer.concat(fields))))).toThrow(/ONNX/);
 });
 it("streams real HTTP ranges with full digest and external offsets, and preserves budget gaps",async()=>{
  const weights=Buffer.alloc(12);weights.writeFloatLE(Infinity,8);
  const graph=model(field(1,field(4,"Add"))),metal=Buffer.concat([Buffer.from("GPT-OSS v1.0"),Buffer.alloc(4),Buffer.alloc(8)]);
  const server=http.createServer((req,res)=>{const bytes=req.url==="/graph.onnx"?graph:req.url==="/metal.bin"?metal:weights;const match=/bytes=(\d+)-(\d+)/.exec(req.headers.range||"");if(!match){res.writeHead(400).end();return;}const start=Number(match[1]),end=Number(match[2]);res.writeHead(206,{"Content-Range":`bytes ${start}-${end}/${bytes.length}`,"Content-Length":end-start+1});res.end(bytes.subarray(start,end+1));});
  await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
  try{
   const base=`http://127.0.0.1:${(server.address() as {port:number}).port}`,options={allowedHosts:["127.0.0.1"],allowLoopbackForTests:true,inspectFullPayload:true};
   const result=await scanRemoteArtifactTiered({url:base+"/graph.onnx",fileName:"graph.onnx",totalBytes:graph.length,expectedSha256:crypto.createHash("sha256").update(graph).digest("hex"),options});
   expect(result.coverage_class).toBe("STRUCTURAL");expect(result.bytes_skipped).toBe(0);expect(result.integrity.status).toBe("matched");expect(result.metadata?.full_payload_analysis).toMatchObject({nodes_inspected:1});
   const unsupported=await scanRemoteArtifactTiered({url:base+"/metal.bin",fileName:"model.bin",totalBytes:metal.length,options});expect(unsupported.coverage_class).toBe("PARTIAL");expect(unsupported.findings.map(f=>f.code)).toContain("METAL-CONTAINER-UNSUPPORTED");
   const input={url:base+"/weights.data",fileName:"weights.data",totalBytes:weights.length,expectedSha256:crypto.createHash("sha256").update(weights).digest("hex"),tensors:[{location:"weights.data",offset:4,length:8,dtype:"F32",shape:[2],tensor_name:"w",checksum:null}],options};
   const blob=await scanOnnxExternalData(input);expect(blob.integrity.status).toBe("matched");expect(blob.metadata?.full_payload_analysis).toMatchObject({numerically_checked_bytes:8,infinite_values:1,non_tensor_or_padding_bytes:4});
   // A metadata-only structural result must not make even one payload request.
   const layout=await scanOnnxExternalData({...input,url:"http://not-contacted.invalid/weights.data",options:{...options,inspectFullPayload:false}});
   expect(layout.bytes_inspected).toBe(0);expect(layout.range_requests).toBe(0);expect(layout.integrity.computed).toBeNull();expect(layout.metadata?.full_payload_analysis).toMatchObject({layout_status:"DECLARED_REGIONS_VALIDATED",status:"NOT_REQUESTED",bytes_read:0});
   const invalid=await scanOnnxExternalData({...input,tensors:[{...input.tensors[0],offset:-1}],options:{...options,inspectFullPayload:false}});expect(invalid.coverage_class).toBe("PARTIAL");
   const limited=await scanOnnxExternalData({...input,options:{...options,byteBudget:{used:0,limit:2}}});expect(limited.coverage_class).toBe("PARTIAL");expect(limited.integrity.computed).toBeNull();
  }finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));}
 });
});
