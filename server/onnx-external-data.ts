import crypto from "node:crypto";
import {TensorStreamAnalyzer} from "./tensor-stream-analysis.ts";
import {inspectRemotePayload} from "./remote-payload.ts";
import type {OnnxExternalTensor} from "./onnx-stream-analysis.ts";
import type {RangeReadOptions} from "./range-scan.ts";
import type {TieredFileScanResult,TieredScanFinding} from "./tiered-range-scanner.ts";
import {onnxTensorStorageBytes} from "./onnx-tensor-layout.ts";

/** External tensor blobs are interpreted only from validated, pinned ONNX declarations. */
export async function scanOnnxExternalData(input:{url:string;fileName:string;totalBytes:number;expectedSha256?:string|null;tensors:OnnxExternalTensor[];options:RangeReadOptions}):Promise<TieredFileScanResult>{
  const findings:TieredScanFinding[]=[],widths:Record<string,number>={F32:4,F64:8,F16:2,BF16:2,U8:1,I8:1,BOOL:1,U16:2,I16:2,I32:4,U32:4,I64:8,U64:8,COMPLEX64:8,COMPLEX128:16};
  const hash=crypto.createHash("sha256"),sha1=crypto.createHash("sha1");let bytesRead=0;
  let layoutValidated=false;
  try{
    const regions=input.tensors.map(tensor=>{
      const expected=onnxTensorStorageBytes(tensor.dtype,tensor.shape);
      const length=tensor.length??expected;
      if(!Number.isSafeInteger(tensor.offset)||tensor.offset<0||!Number.isSafeInteger(length)||length<0||!Number.isSafeInteger(tensor.offset+length)||tensor.offset+length>input.totalBytes||length!==expected)throw new Error("External tensor declared length/shape exceeds the referenced blob or conflicts with its datatype");
      return {start:tensor.offset,end:tensor.offset+length,dtype:tensor.dtype};
    }).sort((a,b)=>a.start-b.start||a.end-b.end);
    const merged:typeof regions=[];
    for(const region of regions){
      const last=merged.at(-1);
      if(last&&region.start<last.end){
        const width=widths[last.dtype];
        if(last.dtype!==region.dtype||!width||(region.start-last.start)%width){last.dtype="OPAQUE_OVERLAP";if(!findings.some(finding=>finding.code==="ONNX-EXTDATA-OVERLAP"))findings.push({code:"ONNX-EXTDATA-OVERLAP",severity:"info",category:"coverage_gap",title:"Overlapping external tensor interpretations remain numerically opaque",evidence:[`offset=${region.start}`]});}
        last.end=Math.max(last.end,region.end);
      }else merged.push({...region});
    }
    const header=Object.fromEntries(merged.map((region,index)=>[String(index),{dtype:region.dtype,data_offsets:[region.start,region.end]}]));
    layoutValidated=true;
    if(!input.options.inspectFullPayload&&!input.options.verifyFullPayload){
      return {file_name:input.fileName,format:"onnx_external_data",tier_used:2,coverage_class:"STRUCTURAL",severity_ladder:"CLEAN",bytes_inspected:0,bytes_skipped:input.totalBytes,total_bytes:input.totalBytes,range_requests:0,coverage_reason:"Pinned ONNX datatype/shape/offset/length declarations checked against the external blob size. Payload bytes, digest and numerical values were not read.",undetectable_classes:["runtime_only_backdoors","unverified_external_tensor_contents","numerical_payload_not_requested"],integrity:{status:"not_verifiable",algorithm:"sha256",expected:input.expectedSha256||null,computed:null,note:"Publisher metadata is not a computed blob digest; enable full payload inspection to verify content."},findings,metadata:{full_payload_analysis:{status:"NOT_REQUESTED",inspection_profile:"ONNX_EXTERNAL_TENSOR_LAYOUT",layout_status:"DECLARED_REGIONS_VALIDATED",bytes_read:0,external_tensor_references:input.tensors.length,weight_file_persisted:false}}};
    }
    const analyzer=new TensorStreamAnalyzer(header,0),deadline=AbortSignal.timeout(30*60_000),signal=input.options.signal?AbortSignal.any([deadline,input.options.signal]):deadline;
    await inspectRemotePayload(input.url,input.totalBytes,{...input.options,signal},(bytes,offset)=>{hash.update(bytes);sha1.update(bytes);analyzer.consume(bytes,offset);bytesRead+=bytes.length;});
    const stats=analyzer.result(),digest=hash.digest("hex"),legacyDigest=sha1.digest("hex");
    if(input.expectedSha256&&digest!==input.expectedSha256.toLowerCase())findings.push({code:"ONNX-EXTDATA-HASH-MISMATCH",severity:"high",category:"artifact_integrity",title:"External tensor blob differs from publisher digest",evidence:[digest]});
    for(const checksum of new Set(input.tensors.map(tensor=>tensor.checksum).filter(Boolean))){
      if(!/^[a-f\d]{40}$/i.test(checksum!))findings.push({code:"ONNX-EXTDATA-CHECKSUM-UNSUPPORTED",severity:"info",category:"coverage_gap",title:"ONNX external checksum does not declare a supported SHA-1 digest",evidence:["Publisher SHA-256 is checked separately"]});
      else if(checksum!.toLowerCase()!==legacyDigest)findings.push({code:"ONNX-EXTDATA-DECLARED-CHECKSUM-MISMATCH",severity:"high",category:"artifact_integrity",title:"External blob does not match its ONNX-declared SHA-1 checksum",evidence:[legacyDigest]});
    }
    if(stats.nan_values||stats.infinite_values)findings.push({code:"ONNX-EXTDATA-NONFINITE",severity:"medium",category:"numerical_integrity",title:"External tensor values contain NaN/Infinity",evidence:[`nan=${stats.nan_values}, infinity=${stats.infinite_values}`]});
    return {file_name:input.fileName,format:"onnx_external_data",tier_used:2,coverage_class:"STRUCTURAL",severity_ladder:findings.some(f=>f.severity==="high")?"SUSPICIOUS":findings.some(f=>f.severity==="medium")?"REVIEW":"CLEAN",bytes_inspected:input.totalBytes,bytes_skipped:0,total_bytes:input.totalBytes,range_requests:Math.ceil(input.totalBytes/(4*1024*1024)),coverage_reason:"All bytes hashed; ONNX-declared tensor offsets/lengths checked against the pinned repository blob. Supported floating types inspected numerically. Padding, alias ambiguity and other dtypes remain explicitly opaque.",undetectable_classes:["runtime_only_backdoors","full_onnx_shape_and_operator_semantics"],integrity:{status:input.expectedSha256?(digest===input.expectedSha256.toLowerCase()?"matched":"mismatched"):"not_verifiable",algorithm:"sha256",expected:input.expectedSha256||null,computed:digest,note:"Full external blob SHA-256 compared with pinned publisher metadata when available."},findings,metadata:{full_payload_analysis:{status:"COMPLETE_STATIC_PAYLOAD_CHECKS",bytes_read:bytesRead,...stats,non_tensor_or_padding_bytes:input.totalBytes-stats.tensor_bytes_observed,external_tensor_references:input.tensors.length,weight_file_persisted:false},payload_verification:{status:"ALL_BYTES_HASHED",bytes_verified:bytesRead,sha256:digest}}};
  }catch(error){
    return {file_name:input.fileName,format:"onnx_external_data",tier_used:2,coverage_class:"PARTIAL",severity_ladder:"REVIEW",bytes_inspected:bytesRead,bytes_skipped:input.totalBytes-bytesRead,total_bytes:input.totalBytes,range_requests:Math.ceil(bytesRead/(4*1024*1024)),coverage_reason:"External tensor inspection incomplete; no complete digest claimed.",undetectable_classes:["unread_external_tensor_regions"],integrity:{status:"not_verifiable",algorithm:"sha256",expected:input.expectedSha256||null,computed:null,note:"Complete digest unavailable."},findings:[...findings,{code:"ONNX-EXTDATA-INCOMPLETE",severity:"medium",category:"coverage_gap",title:"ONNX external tensor inspection incomplete",evidence:[error instanceof Error?error.message:"Unknown error"]}],metadata:{full_payload_analysis:{status:"INCOMPLETE",layout_status:layoutValidated?'DECLARED_REGIONS_VALIDATED':'UNRESOLVED',bytes_read:bytesRead,reason:error instanceof Error?error.message:"Unknown error",weight_file_persisted:false}}};
  }
}
