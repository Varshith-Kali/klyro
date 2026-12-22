import {QuotaBlockedError,retryAfterMs} from './provider-quota.ts';
import {OpenRouterQuotaError,openRouterCooldownMs} from './openrouter-ai.ts';
import {CloudflareRateLimitError} from './cloudflare-ai.ts';

export class RemoteCheckError extends Error {
  constructor(message:string,public status:number,public retryAfterMs=0){super(message);this.name='RemoteCheckError';}
}
export function providerFailure(provider:string,response:Response,message:string,body?:unknown){
  const retry=provider==='OpenRouter'&&response.status===429
    ? openRouterCooldownMs(response.headers,body)
    : retryAfterMs(response.headers.get('retry-after'));
  // Match the conservative shared-ledger cooldown even when upstream advertises a shorter wait.
  return new RemoteCheckError(`${provider} HTTP ${response.status}: ${message}`,response.status>=400?response.status:502,response.status===429?Math.max(60000,retry):retry);
}
export function remoteCheckFailure(error:unknown){
  const limited=error instanceof QuotaBlockedError||error instanceof OpenRouterQuotaError||error instanceof CloudflareRateLimitError;
  return {status:error instanceof RemoteCheckError?error.status:limited?429:502,retryAfterMs:error instanceof RemoteCheckError||limited?error.retryAfterMs:0};
}
