/** Bounded CSV reader for offline evaluation. Empty and duplicate rows are checked by validation. */
export function readGuardrailCsv(csv:unknown){
  if(typeof csv!=='string'||!csv.length||Buffer.byteLength(csv)>1024*1024)throw Error('CSV must be between 1 byte and 1 MiB.');
  const rows:string[][]=[],row:string[]=[];
  let field='',quoted=false,closed=false;
  for(let index=0;index<=csv.length;index++){
    const ch=csv[index];
    if(quoted){
      if(ch===undefined)throw Error('CSV has an unclosed quoted field.');
      if(ch==='"'){if(csv[index+1]==='"'){field+='"';index++;}else{quoted=false;closed=true;}}
      else field+=ch;
    }else if(ch===','||ch==='\n'||ch==='\r'||ch===undefined){
      row.push(field);field='';closed=false;
      if(ch===',')continue;
      if(ch==='\r'&&csv[index+1]==='\n')index++;
      if(row.length!==1||row[0]!=='')rows.push(row.splice(0));
      else row.length=0;
      if(rows.length>513)throw Error('CSV supports at most 512 validation cases.');
    }else{
      if(closed)throw Error('Unexpected content after a quoted CSV field.');
      if(ch==='"'){if(field)throw Error('CSV quotes must begin at the start of a field.');quoted=true;}
      else field+=ch;
    }
  }
  const header=rows.shift();
  if(header?.join(',')!=='split,direction,content'||rows.some(columns=>columns.length!==3))throw Error('Use CSV columns split,direction,content in this order.');
  return rows.map(([split,direction,content])=>({split,direction,content}));
}
