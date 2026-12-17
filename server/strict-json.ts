/** Strict JSON object parsing with duplicate-key/depth bounds for untrusted manifests. */
export function parseStrictJsonObject(text:string,maxBytes=64*1024*1024):Record<string,unknown>{
 if(Buffer.byteLength(text)>maxBytes)throw new Error("JSON metadata exceeds its byte bound");
 const result:unknown=JSON.parse(text);
 if(!result||typeof result!=="object"||Array.isArray(result))throw new Error("Expected a JSON object");
 const stack:Array<Set<string>|null>=[];let keys=0;
 for(const match of text.matchAll(/"(?:\\.|[^"\\])*"|[{}\[\]]/g)){
  const token=match[0];
  if(token==="{"||token==="["){stack.push(token==="{"?new Set():null);if(stack.length>128)throw new Error("JSON nesting exceeds bound");}
  else if(token==="}"||token==="]")stack.pop();
  else{let next=match.index!+token.length;while(/\s/.test(text[next]||"x"))next++;
   if(text[next]===":"){if(++keys>2000000)throw new Error("JSON key count exceeds bound");const name=JSON.parse(token) as string,current=stack.at(-1);if(current?.has(name))throw new Error("Duplicate JSON key: "+name.slice(0,160));current?.add(name);}
  }
 }
 return result as Record<string,unknown>;
}
