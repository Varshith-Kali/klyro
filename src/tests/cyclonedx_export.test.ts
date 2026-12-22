import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { describe, expect, it } from "vitest";
import { exportCycloneDx16 } from "../../server/cyclonedx-export.ts";

const require = createRequire(import.meta.url);
const schemaDirectory = path.resolve(".venvs/npm-tools/node_modules/@cdxgen/cdxgen/data");
describe.skipIf(!fs.existsSync(path.join(schemaDirectory, "bom-1.6.schema.json")))("CycloneDX export against the official bundled schema", () => {
  it("projects internal fields, licensing, tool metadata and vulnerability references correctly", () => {
    const Ajv = require(path.resolve(".venvs/npm-tools/node_modules/ajv/dist/ajv.js"));
    const ajv = new Ajv({ strict: false, allErrors: true });
    require(path.resolve(".venvs/npm-tools/node_modules/ajv-formats/dist/index.js"))(ajv);
    ajv.addSchema(JSON.parse(fs.readFileSync(path.join(schemaDirectory, "spdx.schema.json"), "utf8")));
    ajv.addSchema(JSON.parse(fs.readFileSync(path.join(schemaDirectory, "jsf-0.82.schema.json"), "utf8")));
    const validate = ajv.compile(JSON.parse(fs.readFileSync(path.join(schemaDirectory, "bom-1.6.schema.json"), "utf8")));
    const internal = { bomFormat: "CycloneDX" as const, specVersion: "1.6" as const, serialNumber: "urn:uuid:338b3edb-6acb-46f3-9f2d-071da8562222", version: 1, timestamp: new Date().toISOString(), generatorTools: ["klyro"], components: [{ type: "library", name: "torch", version: "2.0.0", licenses: [{ id: "BSD-3-Clause" }], hashes: [], properties: [] }], vulnerabilities: [{ id: "test-advisory-control", source: "OSV.dev", severity: "high" as const, component_name: "torch@2.0.0", summary: "Generated schema control" }] };
    expect(validate(internal)).toBe(false);
    const exported = exportCycloneDx16(internal);
    expect(validate(exported), JSON.stringify(validate.errors)).toBe(true);
    expect(exported.vulnerabilities[0].affects[0].ref).toBe(exported.components[0]["bom-ref"]);
    const collision=exportCycloneDx16({...internal,components:[{...internal.components[0],properties:[{name:"aibom:ecosystem",value:"PyPI"}]},{...internal.components[0],properties:[{name:"aibom:ecosystem",value:"npm"}]}],vulnerabilities:[{...internal.vulnerabilities[0],ecosystem:"PyPI"}]});
    expect(collision.vulnerabilities[0].affects).toEqual([{ref:collision.components[0]["bom-ref"]}]);
    expect(internal).toHaveProperty("generatorTools");
    const model=exportCycloneDx16({...internal,model_subject:{name:"generated/model",revision:"pinned-control",source_url:"https://huggingface.co/generated/model",architectures:["GeneratedControlArchitecture"],task:"text-generation",base_model:null,metadata_source:"generated_schema_control"}});
    expect(validate(model),JSON.stringify(validate.errors)).toBe(true);
    expect(model.metadata.component?.type).toBe("machine-learning-model");
    expect(model.dependencies?.[0].dependsOn).toContain(model.components[0]["bom-ref"]);
    expect(model.metadata.component?.properties).toContainEqual({name:"klyro:training_data_completeness",value:"NOT_ESTABLISHED"});
    const coverage={status:"INCOMPLETE",inventory_complete:true,repository_files:3,selected_files:2,inspected_files:1,excluded_files:1,gaps:[{path:"custom.bin",reason:"unsupported format"}],detection_guarantee:"NOT_ESTABLISHED"};
    const withCoverage=exportCycloneDx16({...internal,assessment_coverage:coverage});
    expect(validate(withCoverage),JSON.stringify(validate.errors)).toBe(true);
    expect(withCoverage.properties).toContainEqual({name:"klyro:assessment_coverage",value:JSON.stringify(coverage)});
  });
});
