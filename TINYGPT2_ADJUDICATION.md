# TinyGPT2 static adjudication

**Disposition:** structurally consistent with a tensor-only legacy PyTorch state dictionary; static evidence does not establish that the artifact is safe to load. It remains untrusted input and was never loaded during this adjudication.

## Artifact

- Repository path: `data/real-models/tiny-gpt2/pytorch_model.bin`
- SHA-256: `b706b24034032bdfe765ded5ab6403d201d295a995b790cb24c74becca5c04e6`
- Size: 2,514,146 bytes
- Model identity/revision from prior local inventory: `sshleifer/tiny-gpt2`, revision `5f91d94bd9cd7190a9f3216ff93cd1dd95f2c7be`

## Static pickle inspection

The file is in PyTorch's legacy serialization layout rather than a ZIP archive. Python `pickletools.genops` was applied to each sequential pickle segment, stopping at each `STOP` opcode; no unpickler, model framework, import resolution, or callable execution was used. The raw disassembly and allowlist comparison are in `evidence/runs/20261213T122849Z/phaseA1/tinygpt2-static-disassembly.raw.txt`. Five complete pickle segments were parsed before the following storage bytes, with these GLOBALs:

- `collections.OrderedDict`
- `torch._utils._rebuild_tensor_v2`
- `torch.FloatStorage`
- `torch.ByteStorage`

The tracked `tools/pytorch-safe-globals.json` is pinned to PyTorch `2.15.0+cpu`; all four names are present in that list. The installed PyTorch package metadata reports version `2.15.0`, and its `_weights_only_unpickler.py` source contains the `_rebuild_tensor_v2` registration. PyTorch's [serialization documentation](https://docs.pytorch.org/docs/stable/notes/serialization) describes `weights_only=True` as a restricted unpickler that does not dynamically import globals, and warns that it does not remove denial-of-service or all memory-corruption risks. This comparison is not an instruction to load the file.

## Real scanner worker results

The current worker was run against this exact file. Raw output is in the local ignored evidence transcript `evidence/runs/20261213T122849Z/phaseA1/real-static-scans.raw.txt`.

- `modelaudit_picklescan`: `suspicious`, five informational findings; 3,121.61 ms end to end.
- `modelaudit 0.3.0`: `suspicious`, tensor rebuild review finding plus `S902` (callable source could not be inspected); 5,990.95 ms end to end.
- `fickling 0.1.13`: `clean`, `LIKELY_SAFE`, no findings; 461.79 ms end to end. The adapter bug that previously raised on the `detailed_results` method is fixed.
- `modelscan`: `tool_unavailable`; importing its library attempts to import TensorFlow, which the mandatory worker guard blocks; 477.74 ms to failure. The guard was not weakened.

These outcomes disagree. The platform must surface the disagreement and must not convert it into a clean or malicious consensus verdict. The ModelAudit finding is a conservative review signal; the static GLOBAL inventory matches the pinned weights-only list, but neither fact proves absence of every parser, storage, or downstream-use risk. No additional false-positive suppression was added.

## Limitations

This is an adjudication of visible pickle globals and observed scanner outputs, not a full proof of checkpoint safety. The current static scanner does not parse storage payload semantics, PyTorch's full runtime implementation was not imported for this check, and ModelScan could not run under the hard no-runtime-import rule. Keep the model untrusted and retain raw tool outputs.
