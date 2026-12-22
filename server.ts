import "./server/load-environment.ts";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import { createServer as createViteServer } from "vite";
import { createWardenApp } from "./server/app.ts";
import {validateListenerConfig} from "./server/listener-config.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const isProd = process.env.NODE_ENV === "production";
validateListenerConfig(process.env,true);
if(isProd&&!fs.existsSync(path.join(__dirname,"dist","index.html")))throw new Error("Production UI is missing. Build the frontend before starting the production server.");
const warden = createWardenApp({ rootDir: __dirname });
const { app } = warden;
const configured=Boolean((process.env.KLYRO_API_KEY||process.env.WARDEN_API_KEY)?.trim())||Boolean(process.env.KLYRO_OIDC_ISSUER&&process.env.KLYRO_OIDC_AUDIENCE&&process.env.KLYRO_OIDC_JWKS_URL)||(warden.db.prepare("SELECT COUNT(*) AS n FROM auth_users WHERE role='admin'").get() as {n:number}).n>0;
let listener:ReturnType<typeof validateListenerConfig>;
try{listener=validateListenerConfig(process.env,configured);}catch(error){await warden.close();throw error;}
const {host:HOST,port:PORT}=listener;

if (isProd) {
  app.use(express.static(path.join(__dirname, "dist")));
  app.get("/{*path}", (_req, res) => {
    res.sendFile(path.join(__dirname, "dist", "index.html"));
  });
} else {
  const vite = await createViteServer({
    server: { middlewareMode: true, hmr: false },
    appType: "spa",
  });
  app.use(vite.middlewares);
}

const server = app.listen(PORT, HOST, () => {
  console.log(`WARDEN Enterprise AI Security Platform listening on http://${HOST}:${PORT}`);
  console.log(JSON.stringify({event:"runtime_identity",...warden.runtime}));
});

async function gracefulShutdown(signal: string) {
  console.log(`Received ${signal}; draining durable job queue and shutting down WARDEN...`);
  server.close(async () => {
    await warden.close();
    process.exit(0);
  });
}

process.on("SIGINT", () => void gracefulShutdown("SIGINT"));
process.on("SIGTERM", () => void gracefulShutdown("SIGTERM"));
