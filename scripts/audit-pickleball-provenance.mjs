import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const [inputPath, outputPath] = process.argv.slice(2);
if (!inputPath || !outputPath || process.argv.length !== 4) {
  throw Error('Usage: node scripts/audit-pickleball-provenance.mjs <appendix-rows.json> <new-report.json>');
}
const inputStat = await fs.stat(inputPath);
if (!inputStat.isFile() || inputStat.size > 256 * 1024) throw Error('Expected an appendix file under 256 KiB.');
const input = await fs.readFile(inputPath);
if (input.length > 256 * 1024) throw Error('Appendix input exceeds 256 KiB.');
const rows = JSON.parse(input);
if (!Array.isArray(rows) || rows.length !== 252 || !rows.every(row =>
  typeof row?.repo === 'string' && /^[\w.-]+\/[\w.-]+$/.test(row.repo) &&
  row.repo.split('/').every(part => part !== '.' && part !== '..') &&
  (row.file === null || typeof row.file === 'string') &&
  typeof row.prefix === 'string' && /^(?:[a-f0-9]{7}|N\/A)$/.test(row.prefix) &&
  Number.isInteger(row.page) && row.page >= 19 && row.page <= 23
)) throw Error('Expected the 252 Appendix D rows with repository and revision fields.');

const revisions = new Map();
for (const row of rows) {
  if (row.prefix === 'N/A') continue;
  const key = `${row.repo.toLowerCase()}@${row.prefix}`;
  if (!revisions.has(key)) revisions.set(key, []);
  revisions.get(key).push(row);
}

const records = [];
const candidates = [];
let rateLimited = false;
const revisionQueue = [...revisions.values()];
async function auditNextRevisions() {
  while (revisionQueue.length && !rateLimited) {
    const group = revisionQueue.shift();
    const { repo, prefix } = group[0];
    const url = `https://huggingface.co/api/models/${repo.split('/').map(encodeURIComponent).join('/')}/revision/${prefix}?blobs=true`;
    const record = { repo, prefix, rows: group.length };
    records.push(record);
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(20_000), redirect: 'error' });
      record.http_status = response.status;
      if (response.status === 429) rateLimited = true;
      if (!response.ok) continue;
      const chunks = [];
      let length = 0;
      for await (const chunk of response.body) {
        length += chunk.byteLength;
        if (length > 4 * 1024 * 1024) throw new RangeError('Hub metadata exceeds 4 MiB.');
        chunks.push(chunk);
      }
      const metadata = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const identityMatches = metadata.id?.toLowerCase() === repo.toLowerCase() &&
        /^[a-f0-9]{40}$/.test(metadata.sha) && metadata.sha.startsWith(prefix);
      record.revision_verified = identityMatches;
      if (!identityMatches) continue;
      record.revision = metadata.sha;
      record.license = metadata.cardData?.license ?? null;
      record.public = !metadata.private && !metadata.gated;
      if (!record.public) continue;
      const files = (metadata.siblings ?? []).filter(file => /\.(?:bin|pkl|pickle|pt|pth|ckpt|joblib)$/i.test(file.rfilename));
      for (const row of group) {
        const matches = row.file === null ? files : files.filter(file =>
          file.rfilename === row.file || path.posix.basename(file.rfilename) === row.file);
        if (matches.length !== 1 || !/^[a-f0-9]{64}$/.test(matches[0].lfs?.sha256 ?? '')) continue;
        candidates.push({ repo: metadata.id, revision: metadata.sha, path: matches[0].rfilename,
          publisher_lfs_sha256: matches[0].lfs.sha256, license: record.license, appendix_page: row.page });
      }
    } catch (error) {
      record.error = error.name;
    }
  }
}
await Promise.all(Array.from({ length: 4 }, auditNextRevisions));

const byPath = new Map();
const byDigest = new Map();
for (const item of candidates) {
  byPath.set(`${item.repo.toLowerCase()}@${item.revision}/${item.path}`, item);
  if (!byDigest.has(item.publisher_lfs_sha256)) byDigest.set(item.publisher_lfs_sha256, new Set());
  byDigest.get(item.publisher_lfs_sha256).add(item.repo.toLowerCase());
}
const aliases = [...byDigest].filter(([, repos]) => repos.size > 1)
  .map(([publisher_lfs_sha256, repos]) => ({ publisher_lfs_sha256, repos: [...repos].sort() }))
  .sort((a, b) => a.publisher_lfs_sha256.localeCompare(b.publisher_lfs_sha256));
const repoRoots = new Map([...byPath.values()].map(item => {
  const repo = item.repo.toLowerCase();
  return [repo, repo];
}));
function rootOf(repo) {
  while (repoRoots.get(repo) !== repo) repo = repoRoots.get(repo);
  return repo;
}
for (const { repos } of aliases) {
  const root = rootOf(repos[0]);
  for (const repo of repos.slice(1)) repoRoots.set(rootOf(repo), root);
}
const report = {
  scope: 'PICKLEBALL_APPENDIX_AND_HUB_METADATA_ONLY', source: 'https://arxiv.org/abs/2508.15987v2',
  input_sha256: createHash('sha256').update(input).digest('hex'),
  appendix_rows: rows.length, rows_without_revision: rows.filter(row => row.prefix === 'N/A').length,
  distinct_pinned_repositories: new Set([...revisions.values()].map(group => group[0].repo.toLowerCase())).size,
  distinct_pinned_revisions: revisions.size, unqueried_revisions: revisionQueue.length, rate_limited: rateLimited,
  verified_revisions: records.filter(record => record.revision_verified).length,
  candidate_paths: byPath.size, distinct_candidate_digests: byDigest.size,
  candidate_repository_groups_after_digest_dedup: new Set([...repoRoots.keys()].map(rootOf)).size,
  release_qualified_families: 0, artifact_bytes_downloaded: 0, cross_repository_digest_aliases: aliases,
  candidates: [...byPath.values()].sort((a, b) => `${a.repo}/${a.path}`.localeCompare(`${b.repo}/${b.path}`)),
  revisions: records.sort((a, b) => `${a.repo}@${a.prefix}`.localeCompare(`${b.repo}@${b.prefix}`)),
};
await fs.writeFile(outputPath, JSON.stringify(report, null, 2) + '\n', { flag: 'wx' });
console.log(JSON.stringify({ ...report, candidates: undefined, revisions: undefined, cross_repository_digest_aliases: aliases.length }));
