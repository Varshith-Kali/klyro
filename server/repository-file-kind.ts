import path from "node:path";

/** Conventional prompt filenames are executable model configuration, including plain text. */
export function isPromptAsset(filePath:string):boolean{
  const base=path.posix.basename(filePath).toLowerCase();
  return /\.(?:txt|md|prompt)$/.test(base)&&/(?:^|[._-])(?:system[_-]?prompt|developer[_-]?prompt|user[_-]?prompt|prompt|instructions?|chat[_-]?template)(?:[._-]|$)/.test(base);
}
export function isLicenseAsset(filePath:string):boolean{
  return /^(?:licen[cs]e|copying|notice)(?:[._-].*)?$/i.test(path.posix.basename(filePath));
}

export function isPublisherDocumentationAsset(filePath:string):boolean{
  const normalized=filePath.replace(/\\/g,'/').toLowerCase();
  const base=path.posix.basename(normalized);
  return base==='readme.md'||(/(?:^|\/)docs\//.test(normalized)&&/\.(md|rst|txt)$/.test(base)&&/(?:deploy|inference|serving|tool[_-]?calling|security|install|usage)/.test(base));
}

export function isEvaluationMetadataAsset(filePath:string):boolean{
  return /(?:^|\/)\.eval_results\/[^/]+\.ya?ml$/i.test(filePath.replace(/\\/g,'/'));
}

export function isDeploymentScript(filePath:string):boolean{
  return /\.(?:sh|bash|zsh|ps1|cmd|bat)$/i.test(filePath);
}

/** Examine active Jinja blocks only; never execute a publisher template. */
export function inspectJinjaTemplate(text:string):{unsafeExpression?:string;unterminated:boolean}{
  const unsafe=/\b(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__getattribute__|__init__|__import__)\b|\bos\s*\.\s*system\b|\bsubprocess\s*\.|\b(?:eval|exec)\s*\(/i;
  let cursor=0;
  while(cursor<text.length){
    const open=text.indexOf('{',cursor);
    if(open===-1)break;
    const marker=text[open+1];
    const closing=marker==='{'?'}}':marker==='%'?'%}':marker==='#'?'#}':null;
    if(!closing){cursor=open+1;continue;}
    let end=-1,quote='';
    for(let index=open+2;index<text.length-1;index++){
      const char=text[index];
      if(quote){if(char==='\\'){index++;continue;}if(char===quote)quote='';continue;}
      if(marker!=='#'&&(char==='"'||char==="'")){quote=char;continue;}
      if(char===closing[0]&&text[index+1]===closing[1]){end=index;break;}
    }
    if(end===-1)return {unterminated:true};
    const block=text.slice(open,end+2);cursor=end+2;
    if(marker==='#')continue;
    if(marker==='%'){
      const command=block.slice(2,-2).replace(/^[+-]|[+-]$/g,'').trim();
      if(command==='raw'){
        const endRaw=/\{%[-+]?\s*endraw\s*[-+]?%\}/g;endRaw.lastIndex=cursor;
        if(!endRaw.exec(text))return {unterminated:true};
        cursor=endRaw.lastIndex;continue;
      }
    }
    const hit=block.match(unsafe);if(hit)return {unsafeExpression:hit[0],unterminated:false};
  }
  return {unterminated:false};
}

export function isPythonRequirementsAsset(filePath:string):boolean{
  const base=path.posix.basename(filePath).toLowerCase();
  return /(?:^|\/)requirements\/[a-z0-9_.-]+\.(?:txt|in)$/i.test(filePath)||
    /^requirements(?:[-_.][a-z0-9_.-]+)?\.in$/i.test(base)||
    base.endsWith("requirements.txt")||/^requirements[-_.][a-z0-9_.-]+\.txt$/.test(base);
}

export function isDependencyManifest(filePath:string):boolean{
  const base=path.posix.basename(filePath).toLowerCase();
  return isPythonRequirementsAsset(filePath)||["package.json","package-lock.json","pyproject.toml","poetry.lock","uv.lock","yarn.lock","pnpm-lock.yaml","environment.yml","environment.yaml","conda.yaml","conda.yml","pipfile","pipfile.lock"].includes(base)||/^constraints(?:[-_.][a-z0-9_.-]+)?\.txt$/.test(base);
}
