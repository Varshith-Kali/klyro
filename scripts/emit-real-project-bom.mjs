import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { generateProjectMlBom, validateCycloneDx16Schema } from "../server/aibom-analyzer.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const bom = generateProjectMlBom(root, { projectName: "platform" });
const validation = validateCycloneDx16Schema(bom);
const output = path.resolve(process.argv[2] || path.join(root, "evidence/runs/20261213T0141/platform-inhouse-project-ai.cdx.json"));
fs.writeFileSync(output, JSON.stringify(bom, null, 2) + "\n", "utf8");
console.log(JSON.stringify({
  evidence_class: "REAL_PROJECT + REAL_TOOL",
  project_path: root,
  bom_format: bom.bomFormat,
  spec_version: bom.specVersion,
  component_count: bom.components.length,
  dependency_count: bom.dependencies.length,
  warnings: bom.metadata.properties?.filter((p) => p.name.includes("warning")).map((p) => p.value) || [],
  schema_valid: validation.valid,
  output,
}));
if (!validation.valid) process.exitCode = 1;
