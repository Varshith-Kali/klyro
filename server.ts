import "./scripts/require-node.mjs";
import "./server/load-environment.ts";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createServer as createViteServer } from "vite";
import { createWardenApp } from "./server/app.ts";
import {validateListenerConfig} from "./server/listener-config.ts";
import {mountProductionUi} from "./server/production-ui.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const isProd = process.env.NODE_ENV === "production";
const {host:HOST,port:PORT}=validateListenerConfig(process.env,true);
if(isProd&&!fs.existsSync(path.join(__dirname,"dist","index.html")))throw new Error("Production UI is missing. Build the frontend before starting the production server.");
let warden:ReturnType<typeof createWardenApp>|undefined;
let requestListener:http.RequestListener|undefined;
const server=http.createServer((req,res)=>{
  if(requestListener)requestListener(req,res);
  else res.writeHead(503,{"Content-Type":"application/json","Connection":"close"}).end(JSON.stringify({error:"Klyro is starting."}));
});
let vite:Awaited<ReturnType<typeof createViteServer>>|undefined;
const closeResources=async()=>{
  try{await warden?.close();}
  finally{await vite?.close();}
};
try {
  // Bind before opening the database or recovering jobs. A duplicate launch on
  // an occupied port must never requeue work owned by the running instance.
  await new Promise<void>((resolve,reject)=>{
    server.once("error",reject);
    server.listen(PORT,HOST,()=>{server.off("error",reject);resolve();});
  });
  warden=createWardenApp({rootDir:__dirname});
  const {app,db}=warden;
  const configured=Boolean((process.env.KLYRO_API_KEY||process.env.WARDEN_API_KEY)?.trim())||Boolean(process.env.KLYRO_OIDC_ISSUER&&process.env.KLYRO_OIDC_AUDIENCE&&process.env.KLYRO_OIDC_JWKS_URL)||(db.prepare("SELECT COUNT(*) AS n FROM auth_users WHERE role='admin'").get() as {n:number}).n>0;
  validateListenerConfig(process.env,configured);
  if(isProd)mountProductionUi(app,path.join(__dirname,"dist"));
  else{
    vite=await createViteServer({server:{middlewareMode:true,hmr:false},appType:"spa"});
    app.use(vite.middlewares);
  }
  requestListener=app;
} catch(error) {
  if(server.listening)await new Promise<void>(resolve=>server.close(()=>resolve()));
  await closeResources();
  throw error;
}
console.log(`Klyro listening on http://${HOST}:${PORT}`);
console.log(JSON.stringify({event:"runtime_identity",...warden.runtime}));

let shuttingDown=false;
function gracefulShutdown(signal:string){
  if(shuttingDown)return;
  shuttingDown=true;
  console.log(`Received ${signal}; draining the durable job queue and shutting down Klyro.`);
  server.close((error)=>{
    if(error)console.error(error);
    void closeResources().then(()=>{process.exitCode=error?1:0;},failure=>{console.error(failure);process.exitCode=1;});
  });
}

process.on("SIGINT", () => void gracefulShutdown("SIGINT"));
process.on("SIGTERM", () => void gracefulShutdown("SIGTERM"));
