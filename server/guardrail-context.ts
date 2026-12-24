export type ContextSource='system'|'user'|'tool-output'|'retrieved-document'|'memory'|'assistant'|'unknown';
export type ContextTrust='untrusted'|'unverified';

export function tagGuardrailContext(role:unknown){
  const source:ContextSource=role==='tool'||role==='function'?'tool-output':
    role==='system'||role==='developer'?'system':role==='user'||role==='assistant'?role:'unknown';
  const trust:ContextTrust=source==='tool-output'||source==='assistant'?'untrusted':'unverified';
  return {source,trust};
}

export function wrapUntrustedContext(source:'tool-output'|'retrieved-document'|'memory',content:string){
  if(Buffer.byteLength(content)>8192)throw Error('Context preview exceeds the 8 KiB input bound.');
  return JSON.stringify({label:'Untrusted data',source,content}).replace(/[<>&]/g,character=>`\\u${character.charCodeAt(0).toString(16).padStart(4,'0')}`);
}
