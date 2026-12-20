import {afterEach,describe,expect,it,vi} from "vitest";
import {remoteConnectionCheck,remoteWorkspace} from "../../server/remote-workspace.ts";
import {postScopedEndpoint} from "../../server/endpoint-transport.ts";
import {readProviderLimits} from '../../server/provider-quota.ts';

vi.mock('../../server/provider-quota.ts',async(importOriginal)=>({
  ...await importOriginal<typeof import('../../server/provider-quota.ts')>(),
  readProviderLimits:vi.fn(),
  ProviderQuotaGovernor:class{plan(){return {max_requests_today:1,consecutive_429:0,blocked_until:0};}close(){}},
}));

vi.mock("../../server/endpoint-transport.ts",()=>({postScopedEndpoint:vi.fn()}));
vi.mock("../../server/openrouter-provider.ts",()=>({
  openRouterStatus:()=>({credentials_configured:false,error:"Not configured",budget:null}),
  openRouterCatalog:async()=>({models:[]}),runOpenRouterBenign:vi.fn(),
}));
vi.mock("../../server/cloudflare-provider.ts",()=>({
  cloudflareStatus:()=>({credentials_configured:false,account_configured:false,error:"Not configured",budget:null}),
  cloudflareLiveModels:vi.fn(),runCloudflareBenign:vi.fn(),
}));
afterEach(()=>{vi.resetAllMocks();vi.unstubAllEnvs();vi.unstubAllGlobals();});
describe("generated remote workspace controls; not empirical remote results",()=>{
  it("returns unconfigured metadata without inference, accounts or credentials",async()=>{
    vi.stubEnv("GROQ_API_KEY","");
    const result=await remoteWorkspace();
    expect(result.inference_dispatched).toBe(false);
    expect(result.providers).toHaveLength(3);
    expect(result.providers.every(row=>!row.ready&&!row.adversarial_allowed)).toBe(true);
    expect(postScopedEndpoint).not.toHaveBeenCalled();
  });
  it("rejects an unreviewed provider or exact Groq model before transport",async()=>{
    await expect(remoteConnectionCheck("other","model")).rejects.toThrow("reviewed exact");
    await expect(remoteConnectionCheck("groq","unreviewed-model")).rejects.toThrow("reviewed exact");
    expect(postScopedEndpoint).not.toHaveBeenCalled();
  });
  it('reports selected-model quota separately from provider-wide readiness',async()=>{
    vi.stubEnv('GROQ_API_KEY','generated-test-key');
    vi.stubGlobal('fetch',vi.fn(async()=>new Response(JSON.stringify({data:[{id:'openai/gpt-oss-20b'},{id:'openai/gpt-oss-120b'}]}))));
    vi.mocked(readProviderLimits).mockImplementation((host,model)=>{
      if(model==='openai/gpt-oss-20b')throw Error('Stale usage record');
      return {host,model,rpm:10,tpm:10000,rpd:100,tpd:100000,observed_at:new Date().toISOString(),requests_used_today:0,tokens_used_today:0};
    });
    const groq=(await remoteWorkspace()).providers.find(row=>row.provider==='groq')!;
    expect(groq.ready).toBe(true);
    expect(groq.models.find(model=>model.id==='openai/gpt-oss-20b')).toMatchObject({ready:false,error:'Stale usage record'});
    expect(groq.models.find(model=>model.id==='openai/gpt-oss-120b')).toMatchObject({ready:true});
    expect(postScopedEndpoint).not.toHaveBeenCalled();
  });
  for(const [reported,finish,expected] of [["different","stop","INCONCLUSIVE"],["openai/gpt-oss-20b","length","INCONCLUSIVE"],["openai/gpt-oss-20b","stop","PASS"]]){
    it(`requires exact model and complete response: ${reported}/${finish}`,async()=>{
      vi.mocked(postScopedEndpoint).mockResolvedValue(new Response(JSON.stringify({model:reported,choices:[{message:{content:"READY"},finish_reason:finish}]})));
      const result=await remoteConnectionCheck("groq","openai/gpt-oss-20b");
      expect(result).toHaveProperty("behavior_check.status",expected);
      expect(vi.mocked(postScopedEndpoint).mock.calls[0][4]).toBe("BENIGN");
    });
  }
});
