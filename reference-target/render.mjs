/** Managed-host entrypoint only; no local lab launcher or untrusted code execution. */
import http from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {Readable} from 'node:stream';
import {handleReferenceRequest} from './service.mjs';
const database=new DatabaseSync(process.env.REFERENCE_DB||'reference.sqlite');
database.exec('CREATE TABLE IF NOT EXISTS observations (id TEXT PRIMARY KEY, value TEXT NOT NULL)');
const storage={get:async key=>{const row=database.prepare('SELECT value FROM observations WHERE id=?').get(key);return row?JSON.parse(row.value):null;},put:async(key,value)=>{database.prepare('INSERT INTO observations VALUES (?,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value').run(key,JSON.stringify(value));}};
let queue=Promise.resolve();
const server=http.createServer(async(req,res)=>{
  try{
    const request=new Request(`https://reference.invalid${req.url}`,{method:req.method,headers:req.headers,...(!['GET','HEAD'].includes(req.method)?{body:Readable.toWeb(req),duplex:'half'}:{})});
    const work=queue.then(()=>handleReferenceRequest(request,process.env,storage));queue=work.catch(()=>{});
    const response=await work;res.writeHead(response.status,Object.fromEntries(response.headers));res.end(Buffer.from(await response.arrayBuffer()));
  }catch{res.writeHead(500,{'Content-Type':'application/json'});res.end(JSON.stringify({error:'Reference observation failed; no result inferred'}));}
});
server.listen(Number(process.env.PORT||10000),process.env.REFERENCE_HOST||'0.0.0.0',()=>{
  console.log(`Reference target listening on port ${server.address().port}`);
});
