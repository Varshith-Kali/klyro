import "./server/load-environment.ts";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import { createServer as createViteServer } from "vite";
import { createWardenApp } from "./server/app.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const warden = createWardenApp({ rootDir: __dirname });
const { app } = warden;

const isProd = process.env.NODE_ENV === "production";
if (isProd && fs.existsSync(path.join(__dirname, "dist"))) {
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

const HOST = process.env.HOST?.trim() || "127.0.0.1";
const server = app.listen(PORT, HOST, () => {
  console.log(`WARDEN Enterprise AI Security Platform listening on http://${HOST}:${PORT}`);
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
