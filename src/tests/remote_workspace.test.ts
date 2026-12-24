import {afterEach,describe,expect,it,vi} from "vitest";
import {remoteConnectionCheck,remoteWorkspace} from "../../server/remote-workspace.ts";
import {postScopedEndpoint} from "../../server/endpoint-transport.ts";
import {readProviderLimits} from '../../server/provider-quota.ts';
import {readOpenRouterUsage} from '../../server/openrouter-usage.ts';
import {readCloudflareUsage} from '../../server/cloudflare-usage.ts';
import {openRouterStatus,runOpenRouterBenign} from '../../server/openrouter-provider.ts';
import {cloudflareStatus,cloudflareLiveModels,runCloudflareBenign} from '../../server/cloudflare-provider.ts';

vi.mock('../../server/provider-quota.ts',async(importOriginal)=>({
  ...await importOriginal<typeof import('../../server/provider-quota.ts')>(),
  readProviderLimits:vi.fn(),
  ProviderQuotaGovernor:class{plan(){return {max_requests_today:1,consecutive_429:0,blocked_until:0};}close(){}},
}));

vi.mock("../../server/endpoint-transport.ts",()=>({postScopedEndpoint:vi.fn()}));
vi.mock("../../server/openrouter-provider.ts",()=>({
  openRouterStatus:vi.fn(()=>({credentials_configured:false,error:"Not configured",budget:null})),
  openRouterCatalog:async()=>({models:[]}),runOpenRouterBenign:vi.fn(),
}));
vi.mock("../../server/cloudflare-provider.ts",()=>({
  cloudflareStatus:vi.fn(()=>({credentials_configured:false,account_configured:false,error:"Not configured",budget:null})),
  cloudflareLiveModels:vi.fn(),runCloudflareBenign:vi.fn(),
}));
vi.mock('../../server/openrouter-usage.ts',()=>({readOpenRouterUsage:vi.fn()}));
vi.mock('../../server/cloudflare-usage.ts',()=>({readCloudflareUsage:vi.fn()}));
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
  it('uses live limits to veto a connection check even when the local budget shows room',async()=>{
    const date=new Date().toISOString().slice(0,10);
    vi.mocked(readOpenRouterUsage).mockResolvedValue({date,used:50,limit:50,remaining:0});
    vi.mocked(readCloudflareUsage).mockResolvedValue({date,used:10000,limit:10000,remaining:0});
    await expect(remoteConnectionCheck('openrouter','reviewed/free')).rejects.toMatchObject({status:429});
    await expect(remoteConnectionCheck('cloudflare','@cf/text/model')).rejects.toMatchObject({status:429});
    vi.mocked(readOpenRouterUsage).mockResolvedValue({date,used:40,limit:50,remaining:10});
    vi.mocked(openRouterStatus).mockReturnValue({...openRouterStatus(),budget:{request_cap:40} as NonNullable<ReturnType<typeof openRouterStatus>['budget']>});
    await expect(remoteConnectionCheck('openrouter','reviewed/free')).rejects.toMatchObject({status:429});
    expect(runOpenRouterBenign).not.toHaveBeenCalled();
    expect(runCloudflareBenign).not.toHaveBeenCalled();
  });
  it('requires an actual OpenRouter counter while leaving Cloudflare ledger enforcement in place',async()=>{
    vi.mocked(readOpenRouterUsage).mockRejectedValue(Error('metadata timeout'));
    vi.mocked(readCloudflareUsage).mockRejectedValue(Error('analytics unavailable'));
    await expect(remoteConnectionCheck('openrouter','reviewed/free')).rejects.toMatchObject({status:409});
    await remoteConnectionCheck('cloudflare','@cf/text/model');
    expect(runOpenRouterBenign).not.toHaveBeenCalled();
    expect(runCloudflareBenign).toHaveBeenCalledTimes(1);
  });
  it('renders exhausted provider telemetry as unavailable even with a local quota budget',async()=>{
    const date=new Date().toISOString().slice(0,10);
    vi.mocked(openRouterStatus).mockReturnValue({...openRouterStatus(),credentials_configured:true,error:null,budget:{remaining_requests:3,blocked_until:0} as NonNullable<ReturnType<typeof openRouterStatus>['budget']>});
    vi.mocked(cloudflareStatus).mockReturnValue({...cloudflareStatus(),credentials_configured:true,account_configured:true,error:null,budget:{requests:0,request_cap:2,remaining_neurons:100}});
    vi.mocked(cloudflareLiveModels).mockResolvedValue({models:[],catalog_page:1,catalog_complete:false,note:''});
    vi.mocked(readOpenRouterUsage).mockResolvedValue({date,used:50,limit:50,remaining:0});
    vi.mocked(readCloudflareUsage).mockResolvedValue({date,used:10000,limit:10000,remaining:0});
    const result=await remoteWorkspace();
    expect(result.providers.find(row=>row.provider==='openrouter')).toMatchObject({ready:false,error:expect.stringMatching(/allowance exhausted/)});
    expect(result.providers.find(row=>row.provider==='cloudflare')).toMatchObject({ready:false,error:expect.stringMatching(/allowance exhausted/)});
    expect(result.inference_dispatched).toBe(false);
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
