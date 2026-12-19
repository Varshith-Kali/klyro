# Independent corpus v2: readiness review

This is source discovery, not an accuracy benchmark or a completed Package 2.
The operator explicitly skipped Package 1 (Linux sandbox worker) in this session.
No model/archive samples were downloaded, loaded or executed. Windows static
scanning remains unchanged. General artifact accuracy, loader equivalence and
isolation qualification remain **NO-GO**, with independently scored n = 0.

## Public source metadata

The reproducible metadata-only script is `scripts/review-corpus-v2-sources.mjs`.
Run it with the supported repository-local Node runtime. It records HTTP failures,
revision IDs, response SHA-256 hashes and publisher archive inventories under an
ignored, fresh `evidence/runs/*-corpus-v2-source-review/` directory. It fetches only
the fixed JSON metadata endpoints, never follows artifact URLs, and never loads
samples. The checked-in snapshot is `benchmarks/corpus-v2-source-review.json`.
Response hashes are not sample content hashes; publisher MD5 checksums are not
substituted for independently computed SHA-256 sample identities.

| Source | Observation | Remaining prerequisite |
| --- | --- | --- |
| SafePickle curated | Paper-linked author resolves to `HFscanner1231/pickle-curated`, pinned at `894a07e191fb610448745d719fcde9ba7aaaec76`. API lists 648 benign paths and 256 malicious paths. | Reconcile membership against the paper's 727-file (648/79) subset before freezing a denominator. API license absent; verify permission and underlying model licenses. Path labels are publisher labels, not objective outcomes. |
| SafePickle malware | Pinned dataset metadata lists 5 malicious paths. | License and sandbox outcomes unverified. |
| SafePickle Hide-and-Seek reconstruction | Pinned dataset metadata lists 167 malicious paths. | This is not established as the paper's nine-file subset or identical to original authors' samples. License and membership unresolved. |
| PickleBall | Zenodo record 16974645 responds with source/benign/malicious archive inventory and CC-BY-4.0 declaration. | Sample content hashes, per-model licenses, acquisition into sandbox storage and outcomes unverified. |
| Original Hide-and-Seek | `Lyutoon/PickleCloak` license API returned HTTP 404. | An absent API license is unresolved permission, not proof of permission or prohibition. |

Primary references: [SafePickle paper and data reference](https://arxiv.org/html/2602.19818v1),
[PickleBall archive](https://zenodo.org/records/16974645), and
[Hide-and-Seek authors' repository](https://github.com/Lyutoon/PickleCloak).
The source snapshot retains the actual API responses' hashes and revisions;
the paper's results are not Klyro results.

## Stop disposition

Acquisition and dynamic qualification stop here: there is no qualified sandbox
store/loader oracle, dataset permissions and subset identities are unresolved,
and no independently scored holdout is available. Thresholds are not lowered to
make this pass. No detector is promoted to Confirmed or blocking. The frozen
2,200-case suite, its bytes/labels and earlier failures remain untouched as
malformed-input handling regression evidence; it does not become an independent
release accuracy denominator.

Packages 3–4 cannot be measured through this skipped prerequisite. Package 7's
explicit prerequisites are unmet. Packages 5–6 and the CI gate restructuring have
not been delivered by this source-readiness review. No enterprise qualification,
new authorized target, vendor parity or sandbox verification is claimed.
