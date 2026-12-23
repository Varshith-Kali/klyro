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

/** Examine active Jinja blocks only; never execute a publisher template. */
export function findUnsafeJinjaExpression(text:string):string|undefined{
  const blocks=/\{\{[\s\S]*?\}\}|\{%[\s\S]*?%\}|\{#[\s\S]*?#\}/g;
  const unsafe=/\b(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__getattribute__|__init__|__import__)\b|\bos\s*\.\s*system\b|\bsubprocess\s*\.|\b(?:eval|exec)\s*\(/i;
  let raw=false;
  for(const match of text.matchAll(blocks)){
    const block=match[0];
    if(block.startsWith('{#'))continue;
    if(block.startsWith('{%')){
      const command=block.slice(2,-2).replace(/^[+-]|[+-]$/g,'').trim();
      if(command==='raw'){raw=true;continue;}
      if(command==='endraw'){raw=false;continue;}
    }
    if(!raw){const hit=block.match(unsafe);if(hit)return hit[0];}
  }
  return undefined;
}

export function isPythonRequirementsAsset(filePath:string):boolean{
  const base=path.posix.basename(filePath).toLowerCase();
  return base.endsWith("requirements.txt")||/^requirements[-_.][a-z0-9_.-]+\.txt$/.test(base);
}

export function isDependencyManifest(filePath:string):boolean{
  const base=path.posix.basename(filePath).toLowerCase();
  return isPythonRequirementsAsset(base)||["package.json","package-lock.json","pyproject.toml","poetry.lock","uv.lock","yarn.lock","pnpm-lock.yaml","environment.yml","environment.yaml","conda.yaml","conda.yml","pipfile","pipfile.lock"].includes(base)||/^constraints(?:[-_.][a-z0-9_.-]+)?\.txt$/.test(base);
}
