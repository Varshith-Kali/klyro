# Contributing

Use the pinned native Node runtime from `.tools/node-v24.24.0/` on Windows. Keep model files static: tests must not load or execute model contents. Real model test files may not exceed 100 MB each or 1 GB total. Virtual registry results must be labeled `SYNTHETIC`; generated fixture metrics must be labeled `FIXTURE`.

Before submitting a change, run:

```powershell
bun run lint
bun run test
bun run build
bun run verify-all
```

`verify-all` includes the bounded local real-model scanner check and live OSV positive control. Its generated corpus and red-team judge metrics are regression fixtures, not independent accuracy estimates. Attach raw transcripts under `evidence/runs/<timestamp>/` and distinguish `REAL_MODEL`, `REAL_TOOL`, `SYNTHETIC`, `FIXTURE`, `NOT_RUN`, and `UNVERIFIED_LOCAL` results.
