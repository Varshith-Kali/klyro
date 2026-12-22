import type { CycloneDxAiSbom } from "./scanner.ts";

/** Standards projection; the internal inventory remains unchanged in source evidence. */
export function exportCycloneDx16(inventory: CycloneDxAiSbom) {
  const components = inventory.components.map((component, index) => ({
    "bom-ref": `component-${index}`,
    type: component.type,
    name: component.name,
    version: component.version,
    ...(component.purl ? { purl: component.purl } : {}),
    ...(component.hashes.length ? { hashes: component.hashes } : {}),
    licenses: component.licenses.filter(license => license.id && license.id !== "NOASSERTION").map(license => ({ license: { name: license.id } })),
    properties: component.properties,
  }));
  const componentsByIdentity=new Map<string,typeof components>();
  for(const component of components){
    for(const identity of [component.name,`${component.name}@${component.version}`]){
      const matches=componentsByIdentity.get(identity);
      if(matches)matches.push(component);
      else componentsByIdentity.set(identity,[component]);
    }
  }
  const subject=inventory.model_subject;
  const modelComponent=subject?{
    "bom-ref":"repository-model",type:"machine-learning-model",name:subject.name,version:subject.revision,
    externalReferences:[{type:"distribution",url:subject.source_url.startsWith("hf://")?`https://huggingface.co/${subject.name.split("@")[0]}`:subject.source_url}],
    properties:[
      {name:"klyro:model_metadata_source",value:subject.metadata_source},
      {name:"klyro:training_data_completeness",value:"NOT_ESTABLISHED"},
      ...(subject.base_model?[{name:"klyro:declared_base_model",value:subject.base_model}]:[]),
    ],
    modelCard:{modelParameters:{
      ...(subject.task?{task:subject.task}:{}),
      ...(subject.architectures.length?{modelArchitecture:subject.architectures.join(", ")}:{})
    }},
  }:undefined;
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: inventory.serialNumber,
    version: inventory.version,
    metadata: {
      timestamp:inventory.timestamp,
      tools:{components:inventory.generatorTools.map(name=>({type:"application",name}))},
      ...(modelComponent?{component:modelComponent}:{}),
    },
    components,
    ...(inventory.model_subject?{dependencies:[{ref:"repository-model",dependsOn:components.map(component=>component["bom-ref"])}]}:{}),
    vulnerabilities: inventory.vulnerabilities.map(vulnerability => ({
      id: vulnerability.id,
      source: { name: vulnerability.source },
      ratings: [{ severity: vulnerability.severity }],
      description: vulnerability.summary,
      affects: (componentsByIdentity.get(vulnerability.component_name)||[]).filter(component => !vulnerability.ecosystem||component.properties.some(property=>property.name==="aibom:ecosystem"&&property.value===vulnerability.ecosystem)).map(component => ({ ref: component["bom-ref"] })),
    })),
    properties: [
      ...(inventory.osv_cache_status ? [{ name: "klyro:osv_cache_status", value: JSON.stringify(inventory.osv_cache_status) }] : []),
      ...(inventory.assessment_coverage?[{name:"klyro:assessment_coverage",value:JSON.stringify(inventory.assessment_coverage)}]:[]),
      ...(inventory.sbom_tool_evidence?[{name:"klyro:sbom_tool_evidence",value:JSON.stringify(inventory.sbom_tool_evidence)}]:[]),
    ],
  };
}
