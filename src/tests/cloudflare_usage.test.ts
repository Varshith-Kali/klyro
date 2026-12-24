import {afterEach,describe,expect,it,vi} from 'vitest';
import {readCloudflareUsage} from '../../server/cloudflare-usage.ts';

const env={CLOUDFLARE_ACCOUNT_ID:'a'.repeat(32),CLOUDFLARE_API_TOKEN:'inference-token',CLOUDFLARE_ANALYTICS_API_TOKEN:'analytics-token'};
afterEach(()=>vi.unstubAllGlobals());
describe('Cloudflare usage analytics',()=>{
  it('queries account-wide UTC Neurons using the read-only analytics credential',async()=>{
    const fetcher=vi.fn().mockResolvedValue(new Response(JSON.stringify({data:{viewer:{accounts:[{aiInferenceAdaptiveGroups:[{sum:{totalNeurons:42.5}}]}]}}})));
    vi.stubGlobal('fetch',fetcher);
    expect(await readCloudflareUsage(env)).toMatchObject({used:42.5,remaining:9957.5,limit:10000});
    const [url,options]=fetcher.mock.calls[0];
    expect(url).toBe('https://api.cloudflare.com/client/v4/graphql');
    expect(options.headers.Authorization).toBe('Bearer analytics-token');
    expect(JSON.parse(options.body).query).toContain(new Date().toISOString().slice(0,10));
  });
  it('rejects access errors and absent account data instead of assuming zero usage',async()=>{
    vi.stubGlobal('fetch',vi.fn().mockResolvedValue(new Response(JSON.stringify({errors:[{message:'not authorized'}]}))));
    await expect(readCloudflareUsage(env)).rejects.toThrow('Account Analytics: Read');
  });
  it('distinguishes an empty analytics response from an explicit zero',async()=>{
    const response=(groups:unknown[])=>new Response(JSON.stringify({data:{viewer:{accounts:[{aiInferenceAdaptiveGroups:groups}]}}}));
    vi.stubGlobal('fetch',vi.fn()
      .mockResolvedValueOnce(response([]))
      .mockResolvedValueOnce(response([{sum:{totalNeurons:0}}])));
    await expect(readCloudflareUsage(env)).rejects.toThrow('did not return an account-wide Neuron total');
    await expect(readCloudflareUsage(env)).resolves.toMatchObject({used:0});
  });
});
