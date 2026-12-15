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
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: inventory.serialNumber,
    version: inventory.version,
    metadata: { timestamp: inventory.timestamp, tools: { components: inventory.generatorTools.map(name => ({ type: "application", name })) } },
    components,
    vulnerabilities: inventory.vulnerabilities.map(vulnerability => ({
      id: vulnerability.id,
      source: { name: vulnerability.source },
      ratings: [{ severity: vulnerability.severity }],
      description: vulnerability.summary,
      affects: components.filter(component => component.name === vulnerability.component_name || `${component.name}@${component.version}` === vulnerability.component_name).map(component => ({ ref: component["bom-ref"] })),
    })),
    properties: inventory.osv_cache_status ? [{ name: "klyro:osv_cache_status", value: JSON.stringify(inventory.osv_cache_status) }] : [],
  };
}
