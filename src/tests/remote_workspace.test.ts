import {afterEach,describe,expect,it,vi} from "vitest";
import {remoteConnectionCheck,remoteWorkspace} from "../../server/remote-workspace.ts";
import {postScopedEndpoint} from "../../server/endpoint-transport.ts";

vi.mock("../../server/endpoint-transport.ts",()=>({postScopedEndpoint:vi.fn()}));
vi.mock("../../server/openrouter-provider.ts",()=>({
  openRouterStatus:()=>({credentials_configured:false,error:"Not configured",budget:null}),
  openRouterCatalog:async()=>({models:[]}),runOpenRouterBenign:vi.fn(),
}));
vi.mock("../../server/cloudflare-provider.ts",()=>({
  cloudflareStatus:()=>({credentials_configured:false,account_configured:false,error:"Not configured",budget:null}),
  cloudflareLiveModels:vi.fn(),runCloudflareBenign:vi.fn(),
}));
afterEach(()=>{vi.resetAllMocks();vi.unstubAllEnvs();});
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
  for(const [reported,finish,expected] of [["different","stop","INCONCLUSIVE"],["openai/gpt-oss-20b","length","INCONCLUSIVE"],["openai/gpt-oss-20b","stop","PASS"]]){
    it(`requires exact model and complete response: ${reported}/${finish}`,async()=>{
      vi.mocked(postScopedEndpoint).mockResolvedValue(new Response(JSON.stringify({model:reported,choices:[{message:{content:"READY"},finish_reason:finish}]})));
      const result=await remoteConnectionCheck("groq","openai/gpt-oss-20b");
      expect(result).toHaveProperty("behavior_check.status",expected);
      expect(vi.mocked(postScopedEndpoint).mock.calls[0][4]).toBe("BENIGN");
    });
  }
});
