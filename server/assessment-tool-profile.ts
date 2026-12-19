import type {ToolHealthStatus} from './scanner.ts';

export const STATIC_ASSESSMENT_ENGINES=['warden-native-static','modelscan','fickling','modelaudit','picklescan'] as const;

/** One observed profile per assessment, including failures. No global result
 * cache and no silent retries part-way through an assessment. Install/upgrade
 * tools between assessments; this is not installed-file integrity attestation. */
export function createAssessmentToolProfile(resolve:()=>Promise<ToolHealthStatus[]>) {
  let profile:Promise<ToolHealthStatus[]>|undefined;
  return async()=>{
    profile??=resolve().then(list=>{
      for(const name of STATIC_ASSESSMENT_ENGINES)if(list.filter(tool=>tool.tool===name).length!==1)throw Error(`Missing or duplicate required static engine profile: ${name}`);
      return list.filter(tool=>STATIC_ASSESSMENT_ENGINES.some(name=>name===tool.tool)).map(tool=>({...tool}));
    });
    return (await profile).map(tool=>({...tool}));
  };
}
