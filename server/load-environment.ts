import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";

// Entrypoints load the repository environment before application imports. Explicit process
// variables win; library imports and isolated test apps never implicitly read production keys.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
dotenv.config({ path: path.join(root, ".env"), quiet: true, override: false });
