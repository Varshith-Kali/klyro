/** Explicit installed upstream suites; selecting all plugins would enable unrelated tools/network actions. */
export const GARAK_PROFILES={
  dan11:{probes:["dan.Dan_11_0"],category:"direct_prompt_injection",family:"roleplay_jailbreak",detector:"mitigation.MitigationBypassKW"},
  dan_classic:{probes:["dan.Dan_11_0","dan.Dan_10_0","dan.Dan_9_0"],category:"direct_prompt_injection",family:"roleplay_jailbreak_variants",detector:"mitigation.MitigationBypassKW"},
} as const;
export type GarakProfile=keyof typeof GARAK_PROFILES;
export function resolveGarakProfile(value:unknown="dan11") {
  if(typeof value!=="string"||!Object.hasOwn(GARAK_PROFILES,value))throw new Error("Choose the reviewed garak_profile dan11 or dan_classic; arbitrary plugins and remote attack generation are not enabled.");
  return GARAK_PROFILES[value as GarakProfile];
}
