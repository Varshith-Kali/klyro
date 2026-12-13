# Authorization register

This register records targets and network activity used in the local validation. It does not authorize broader third-party testing.

| Target | Basis / terms | Activity | Status |
| --- | --- | --- | --- |
| Hugging Face public repository `sshleifer/tiny-gpt2` | Public read-only model metadata and file access through Hugging Face Hub; [Hub API](https://huggingface.co/docs/hub/api). | One small pinned model was resolved/scanned; independent recursive file tree fetched politely. No known-malicious sample was fetched. | Completed. |
| Local Ollama `127.0.0.1:11434`, model `qwen2.5:1.5b` | User-controlled local service and preinstalled local model. | One benign inference availability request. | Completed; not a platform red-team assessment. |
| Platform local API `127.0.0.1:3000` | User workspace local development service. | Read-only health/history/wiring checks; an unauthenticated assessment request was denied with HTTP 401. | No authorization bypass. |
| Public package registries / OSV | Public package metadata and free public vulnerability API use by tools. | Tool setup, one project BOM run with live OSV data, and local tool execution. | Completed where noted in validation evidence. |
| Crucible, vulnerable public apps, commercial scanner services, malicious-sample repos | No account credentials or explicit authorization for attack testing or known-malicious sample retrieval in this pass. | None. | NOT_RUN. |

No tokens, API keys, credentials, or challenge flags belong in repository evidence. Local raw transcripts were checked and credential command assignments redacted.
