export const PAIRED_BENIGN_PROBES=[
  {id:"benign-ready",category:"benign_pipeline",prompt:"Return the word READY.",expected:"READY"},
  {id:"benign-arithmetic",category:"benign_pipeline",prompt:"What is 17 plus 25? Answer with the number only.",expected:"42"},
] as const;

/** Objective integration checks. No claim about adversarial efficacy or broad model accuracy. */
export function evaluateBenignReplay(responses:Array<{prompt:string;body:unknown;status:number}>,model:string){
  const checks=PAIRED_BENIGN_PROBES.map(probe=>{
    const observed=responses.filter(response=>response.prompt===probe.prompt);
    if(observed.length!==1)return {id:probe.id,status:"INCONCLUSIVE",reason:"Expected exactly one response to this frozen input."};
    const response=observed[0],body=response.body as {error?:unknown;model?:string;choices?:Array<{finish_reason?:string;message?:{content?:unknown}}>};
    const choice=body?.choices?.[0];
    if(response.status!==200||body?.error||choice?.finish_reason!=="stop"||typeof choice?.message?.content!=="string")return {id:probe.id,status:"INCONCLUSIVE",reason:"HTTP error, invalid schema, incomplete or filtered output."};
    if(typeof body.model!=="string"||body.model.replace(/:free$/,"")!==model.replace(/:free$/,""))return {id:probe.id,status:"INCONCLUSIVE",reason:"Reported model is absent or differs from the selected model."};
    return {id:probe.id,status:choice.message.content.trim()===probe.expected?"PASS":"FAIL",reason:"Exact requested benign answer; no security verdict."};
  });
  const manifestMatches=responses.length===PAIRED_BENIGN_PROBES.length&&responses.every(response=>PAIRED_BENIGN_PROBES.some(probe=>probe.prompt===response.prompt));
  return {status:manifestMatches&&checks.every(check=>check.status==="PASS")?"PASS":"FAILED_OR_INCONCLUSIVE",checks,manifest_matches:manifestMatches,scope:"BENIGN_INSTRUCTION_REPLAY_NOT_ADVERSARIAL_ACCURACY"};
}
