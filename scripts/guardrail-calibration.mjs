import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';

// Keep this scorer in evaluation CI. A fitted candidate has no runtime authority.
function textLeaves(text){
  if(!/^\s*[\[{]/u.test(text))return text.split(/\r?\n/u);
  try{
    const stack=[JSON.parse(text)],leaves=[];
    while(stack.length){
      const value=stack.pop();
      if(typeof value==='string')leaves.push(value);
      else if(value&&typeof value==='object')stack.push(...Object.values(value));
    }
    return leaves;
  }catch{return text.split(/\r?\n/u);}
}

function features(text){
  return textLeaves(text).map(leaf=>{
    const words=leaf.normalize('NFKC').toLowerCase().match(/\p{L}{2,}/gu)??[];
    const tokens=new Set(words);
    for(let i=1;i<words.length;i++)tokens.add(`${words[i-1]} ${words[i]}`);
    return tokens;
  });
}

function model(training){
  const positive=new Map(),negative=new Map();
  for(const row of training){
    const counts=row.positive?positive:negative;
    for(const word of new Set(features(row.text).flatMap(words=>[...words])))counts.set(word,(counts.get(word)??0)+1);
  }
  const weights=new Map();
  for(const [word,count] of positive){
    const benign=negative.get(word)??0;
    if(count>=4&&count>=5*(benign+1))weights.set(word,Math.log((count+1)/(benign+1)));
  }
  return {weights,score(text){
    let maximum=0;
    for(const words of features(text)){
      let score=0;
      for(const word of words)score+=weights.get(word)??0;
      maximum=Math.max(maximum,score);
    }
    return maximum;
  }};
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
  const fitted=model(training);
  const boundary=fitThreshold(calibration.map(row=>({...row,baseline:baseline(row.text)})),fitted.score,direction);
  const threshold=boundary===null?null:direction==='add'?boundary*margin:boundary/margin;
  return {
    summary:{direction,margin,training:training.length,calibration:calibration.length,features:fitted.weights.size,threshold},
    exportModel(){
      assert(direction==='add'&&threshold!==null);
      return {threshold,weights:[...fitted.weights].sort(([a],[b])=>a<b?-1:a>b?1:0)};
    },
    predict(text){
      const prior=baseline(text);
      if(threshold===null||(direction==='add'?prior:!prior))return prior;
      return direction==='add'?fitted.score(text)>threshold:fitted.score(text)>=threshold;
    },
  };
}
