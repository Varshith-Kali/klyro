import React from 'react';
import {BRAND} from '../config/brand';

const signalMark='/brand/klyro-mark.svg';

export function BrandMark({className='h-9 w-9',decorative=false}:{className?:string;decorative?:boolean}){
  return <img src={BRAND.logoUrl||signalMark} alt={decorative?'':BRAND.name} width={172} height={172} className={`brand-mark shrink-0 object-contain ${className}`} decoding="async"/>;
}

export function BrandWordmark(){
  if(BRAND.name.toLowerCase()!=='klyro'||(BRAND.logoUrl&&BRAND.logoUrl!==signalMark)){
    return <span className="flex min-w-0 items-center gap-2">
      <BrandMark className="h-7 w-7" decorative/>
      <span className="truncate text-sm font-semibold">{BRAND.name}</span>
    </span>;
  }
  return <img src="/brand/klyro-wordmark.svg" alt={BRAND.name} width={297} height={48}
    className="brand-mark block h-auto w-[132px] max-w-full" decoding="async"/>;
}
