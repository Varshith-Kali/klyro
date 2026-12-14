import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
if (!fs.existsSync(path.join(root, "dist", "index.html"))) {
  throw new Error("Built UI not found. Run `bun run build` before `bun start`.");
}

process.env.NODE_ENV = "production";
await import("../server.ts");
