import path from "node:path";

/** Conventional prompt filenames are executable model configuration, including plain text. */
export function isPromptAsset(filePath:string):boolean{
  const base=path.posix.basename(filePath).toLowerCase();
  return /\.(?:txt|md|prompt)$/.test(base)&&/(?:^|[._-])(?:system[_-]?prompt|developer[_-]?prompt|user[_-]?prompt|prompt|instructions?|chat[_-]?template)(?:[._-]|$)/.test(base);
}
export function isLicenseAsset(filePath:string):boolean{
  return /^(?:licen[cs]e|copying|notice)(?:[._-].*)?$/i.test(path.posix.basename(filePath));
}

export function isPythonRequirementsAsset(filePath:string):boolean{
  const base=path.posix.basename(filePath).toLowerCase();
  return base.endsWith("requirements.txt")||/^requirements[-_.][a-z0-9_.-]+\.txt$/.test(base);
}

export function isDependencyManifest(filePath:string):boolean{
  const base=path.posix.basename(filePath).toLowerCase();
  return isPythonRequirementsAsset(base)||["package.json","package-lock.json","pyproject.toml","poetry.lock","uv.lock","yarn.lock","pnpm-lock.yaml","environment.yml","environment.yaml","conda.yaml","conda.yml","pipfile","pipfile.lock"].includes(base)||/^constraints(?:[-_.][a-z0-9_.-]+)?\.txt$/.test(base);
}
