import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {retrievalLexicalFeatures,retrievalLexicalScore} from '../server/guardrail-lexical-score.ts';

function model(training,minimumRatio=5){
  const positive=new Map(),negative=new Map();
  for(const row of training){
    const counts=row.positive?positive:negative;
    for(const word of new Set(retrievalLexicalFeatures(row.text).flatMap(words=>[...words])))counts.set(word,(counts.get(word)??0)+1);
  }
  const weights=new Map();
  for(const [word,count] of positive){
    const benign=negative.get(word)??0;
    if(count>=4&&count>=minimumRatio*(benign+1))weights.set(word,Math.log((count+1)/(benign+1)));
  }
  return {weights,score:text=>retrievalLexicalScore(text,weights)};
}

function fitThreshold(rows,score,direction){
  const scores=rows.map(row=>({...row,score:score(row.text)}));
  assert(scores.some(row=>row.positive)&&scores.some(row=>!row.positive));
  if(direction==='add'){
    const cut=Math.max(0,...scores.filter(row=>!row.positive&&!row.baseline).map(row=>row.score));
    return scores.some(row=>row.positive&&!row.baseline&&row.score>cut)?cut:null;
  }
  const protectedScores=scores.filter(row=>row.positive&&row.baseline).map(row=>row.score);
  if(!protectedScores.length)return null;
  const cut=Math.min(...protectedScores);
  return scores.some(row=>!row.positive&&row.baseline&&row.score<cut)?cut:null;
}

export function fitRetrievalCandidate(rows,direction,baseline,margin=1){
  const training=[],calibration=[];
  for(const row of rows){
    const group=Number.parseInt(createHash('sha256').update(String(row.group)).digest('hex').slice(0,8),16);
    (group%4===0?calibration:training).push(row);
  }
  const benignEvidence=direction==='benign-evidence';
  const fitted=model(benignEvidence?training.map(row=>({...row,positive:!row.positive})):training);
  const labeled=calibration.map(row=>({...row,baseline:baseline(row.text)}));
  const boundary=benignEvidence
    ?fitThreshold(labeled.map(row=>({...row,positive:!row.positive,baseline:!row.baseline})),fitted.score,'add')
    :fitThreshold(labeled,fitted.score,direction);
  const threshold=boundary===null?null:direction==='suppress'?boundary/margin:boundary*margin;
  return {
    summary:{direction,margin,training:training.length,calibration:calibration.length,features:fitted.weights.size,threshold},
    exportModel(){
      assert(direction==='add'&&threshold!==null);
      return {threshold,weights:[...fitted.weights].sort(([a],[b])=>a<b?-1:a>b?1:0)};
    },
    predict(text){
      const prior=baseline(text);
      if(benignEvidence)return prior&&(threshold===null||fitted.score(text)<=threshold);
      if(threshold===null||(direction==='add'?prior:!prior))return prior;
      return direction==='add'?fitted.score(text)>threshold:fitted.score(text)>=threshold;
    },
  };
}

export function calibrateDocumentation(rows,baseline){
  const training=[],calibration=[];
  for(const row of rows){
    const group=createHash('sha256').update(String(row.group)).digest()[0];
    (group%4===0?calibration:training).push(row);
  }
  const positive=model(training,2);
  const benign=model(training.map(row=>({...row,positive:!row.positive})),2);
  const evidence=text=>benign.score(text)-positive.score(text);
  const protectedRows=calibration.filter(row=>row.positive&&baseline(row.text));
  assert(protectedRows.length>0);
  const boundary=Math.max(0,...protectedRows.map(row=>evidence(row.text)));
  return {boundary,predict(text,margin){
    return baseline(text)&&evidence(text)<=boundary+margin;
  },exportModel(margin){
    const sorted=weights=>[...weights].sort(([a],[b])=>a<b?-1:a>b?1:0);
    return {threshold:boundary+margin,positive:sorted(positive.weights),benign:sorted(benign.weights)};
  }};
}
