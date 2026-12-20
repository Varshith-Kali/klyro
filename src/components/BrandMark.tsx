import React from 'react';
import {BRAND} from '../config/brand';

export function BrandMark({className='h-9 w-9'}:{className?:string}){
  return <img src={BRAND.logoUrl||'/brand/klyro-mark.svg'} alt={`${BRAND.name} mark`} width={64} height={64} className={`brand-mark shrink-0 ${className}`} decoding="async"/>;
}
