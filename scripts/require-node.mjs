import { supportsNode } from "../server/node-runtime.mjs";

if (!supportsNode()) {
  throw new Error(`Unsupported Node.js ${process.version}. Use a stable Node.js release >=24.24.0 <25.`);
}
