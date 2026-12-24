import {describe,it,expect} from 'vitest';
import {providerReadiness,usageRefreshAllowed} from '../../shared/provider-readiness.ts';
describe('Provider UI readiness (generated controls, not provider capacity measurements)',()=>{
  const base={provider:'groq',configured:true,ready:false,error:null};
  it('turns repeated stale-record diagnostics into one actionable status',()=>{
    const result=providerReadiness({...base,error:"a: yesterday's record cannot establish today's usage; b: yesterday's record cannot establish today's usage"});
    expect(result.title).toBe('Daily quota unverified');
    expect(result.detail).toContain('stay unavailable');
    expect(result.detail).not.toContain('yesterday');
  });
  it('shows cooldown before generic budget/configuration messages',()=>{
    expect(providerReadiness({...base,provider:'openrouter',budget:{blocked_until:2000}},1000).title).toBe('Provider cooling down');
    expect(providerReadiness({...base,budget:{remaining_requests:0}}).title).toBe('Daily budget reached');
    expect(providerReadiness({...base,provider:'cloudflare',budget:{remaining_neurons:0}}).title).toBe('Daily budget reached');
    expect(providerReadiness({...base,provider:'cloudflare',error:'Cloudflare analytics reports the daily Neuron allowance exhausted.',budget:{remaining_neurons:100}}).title).toBe('Daily budget reached');
    expect(providerReadiness({...base,budget:{halted:true}}).title).toBe('Provider halted');
  });
  it('does not advertise missing credentials or unknown readiness as available',()=>{
    expect(providerReadiness({...base,configured:false}).title).toBe('Add credentials');
    expect(providerReadiness(base).title).toBe('Setup needs attention');
    expect(providerReadiness({...base,ready:true}).title).toBe('Ready for a connection check');
  });
  it('does not offer a baseline refresh after local requests were spent',()=>{
    expect(usageRefreshAllowed({...base,budget:{requests:1}})).toBe(false);
    expect(usageRefreshAllowed({...base,budget:{requests:0}})).toBe(true);
  });
});
