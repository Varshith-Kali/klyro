/** ONNX TensorProto fixed-width storage, including packed IR 12–14 datatypes.
 * This validates byte layout; it does not implement operator/shape inference.
 */
export const ONNX_TENSOR_TYPES: Record<number, string> = {
  1: "F32", 2: "U8", 3: "I8", 4: "U16", 5: "I16", 6: "I32", 7: "I64",
  8: "STRING", 9: "BOOL", 10: "F16", 11: "F64", 12: "U32", 13: "U64",
  14: "COMPLEX64", 15: "COMPLEX128", 16: "BF16", 17: "F8_E4M3FN",
  18: "F8_E4M3FNUZ", 19: "F8_E5M2", 20: "F8_E5M2FNUZ", 21: "U4",
  22: "I4", 23: "F4_E2M1", 24: "F8_E8M0", 25: "U2", 26: "I2",
  27: "F6_E2M3", 28: "F6_E3M2",
};
const bits: Record<string, number> = {
  F32: 32, F64: 64, F16: 16, BF16: 16, U8: 8, I8: 8, BOOL: 8,
  U16: 16, I16: 16, U32: 32, I32: 32, U64: 64, I64: 64,
  COMPLEX64: 64, COMPLEX128: 128, U4: 4, I4: 4, F4_E2M1: 4,
  U2: 2, I2: 2, F6_E2M3: 6, F6_E3M2: 6,
};

export function onnxTensorStorageBytes(dtype: string, shape: number[]): number {
  const width = bits[dtype] || (/^F8_(E4M3FN|E4M3FNUZ|E5M2|E5M2FNUZ|E8M0)$/.test(dtype) ? 8 : 0);
  if (!width) throw new Error(`Unsupported ONNX raw/external tensor datatype: ${dtype}`);
  if (shape.some(dimension => !Number.isSafeInteger(dimension) || dimension < 0)) throw new Error("Invalid ONNX tensor dimension");
  // Validate even nonzero dimensions in empty tensors; no floating-point overflow.
  let elements = 1n;
  for (const dimension of shape.filter(dimension => dimension !== 0)) {
    elements *= BigInt(dimension);
    if (elements > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("ONNX tensor shape exceeds safe bounds");
  }
  if (shape.includes(0)) elements = 0n;
  const bytes = (elements * BigInt(width) + 7n) / 8n;
  if (bytes > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("ONNX tensor storage exceeds safe bounds");
  return Number(bytes);
}
