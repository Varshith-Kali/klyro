// Keep this check dependency-free so it can run before installation.
export function supportsNode(version = process.versions.node) {
  const match = /^24\.(\d+)\.\d+$/.exec(version);
  return Boolean(match && Number(match[1]) >= 24);
}
