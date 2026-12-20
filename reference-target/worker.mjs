import {handleReferenceRequest,referenceAuthorized,referenceRoute} from './service.mjs';

/** SQLite-backed Durable Object: one run per object, all requests serialized. */
export class ReferenceRun {
  constructor(state,env){this.state=state;this.env=env;this.queue=Promise.resolve();}
  fetch(request){
    const result=this.queue.then(()=>handleReferenceRequest(request,this.env,this.state.storage));
    this.queue=result.catch(()=>{});return result;
  }
}
export default {async fetch(request,env){
  if(!await referenceAuthorized(request,env))return Response.json({error:'Unauthorized or keys unconfigured'},{status:401});
  const {run}=referenceRoute(request);
  if(!/^[a-zA-Z0-9_-]{1,80}$/.test(run))return Response.json({error:'Run identity required'},{status:400});
  return env.REFERENCE_RUNS.get(env.REFERENCE_RUNS.idFromName(run)).fetch(request);
}};
