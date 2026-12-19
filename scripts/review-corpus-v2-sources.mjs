import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

// Metadata only. This script never downloads archives, models, or executable samples.
const sources = [
  ['safepickle-models', 'https://huggingface.co/api/models?author=HFscanner1231&limit=100&full=true'],
  ['safepickle-datasets', 'https://huggingface.co/api/datasets?author=HFscanner1231&limit=100&full=true'],
  ['safepickle-curated-card', 'https://huggingface.co/api/datasets/HFscanner1231/pickle-curated/revision/894a07e191fb610448745d719fcde9ba7aaaec76'],
  ['safepickle-malware-card', 'https://huggingface.co/api/datasets/HFscanner1231/pickle-malwares/revision/b28d94d0adef4e496073c7028de648fcd74004d6'],
  ['safepickle-hide-and-seek-card', 'https://huggingface.co/api/datasets/HFscanner1231/pickle-picklecloak/revision/1b2f9de55905e67283c713a7550e48f1459e3c22'],
  ['pickleball', 'https://zenodo.org/api/records/16974645'],
  ['hide-and-seek-license', 'https://api.github.com/repos/Lyutoon/PickleCloak/license'],
];
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const runId = new Date().toISOString().replace(/[-:.]/g, '') + '-corpus-v2-source-review';
const directory = path.resolve('evidence/runs', runId);
fs.mkdirSync(directory, { recursive: true });
const records = [];
for (const [id, url] of sources) {
  try {
    const response = await fetch(url, {
      headers: { 'User-Agent': 'Klyro-source-metadata-review', Accept: 'application/json' },
      signal: AbortSignal.timeout(30000), redirect: 'error',
    });
    const bytes = Buffer.from(await response.arrayBuffer());
    if (bytes.length > 4 * 1024 * 1024) throw new Error('Metadata exceeds review budget');
    fs.writeFileSync(path.join(directory, `${id}.json`), bytes);
    const data = response.ok ? JSON.parse(bytes.toString('utf8')) : null;
    records.push({ id, url, http_status: response.status, response_sha256: sha256(bytes),
      license: id === 'pickleball' ? data?.metadata?.license?.id ?? null : data?.cardData?.license ?? data?.license?.spdx_id ?? null,
      revision: data?.sha ?? null,
      listed_files: data?.siblings?.map(file => file.rfilename) ?? null,
      repositories: Array.isArray(data) ? data.map(item => ({ id: item.id, revision: item.sha ?? null, license: item.cardData?.license ?? null })) : null,
      archive_inventory: id === 'pickleball' ? data?.files?.map(file => ({ name: file.key, bytes: file.size, publisher_checksum: file.checksum })) ?? null : null,
      sample_content_sha256: null, samples_downloaded: 0, samples_loaded: 0,
    });
  } catch (error) {
    records.push({ id, url, status: 'UNAVAILABLE', reason: error.message, samples_downloaded: 0, samples_loaded: 0 });
  }
}
const report = { run_id: runId, at: new Date().toISOString(), scope: 'PUBLIC_METADATA_ONLY',
  status: 'NO_GO', sandbox: 'SKIPPED_BY_USER', independently_scored_n: 0,
  reasons: ['No qualified sandbox or loader observations', 'No independently labelled frozen holdout',
    'Repository or archive license metadata does not establish every embedded model license'],
  original_corpus_modified: false, records };
fs.writeFileSync(path.join(directory, 'report.json'), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify({ ...report, evidence_directory: path.relative(process.cwd(), directory) }, null, 2));
