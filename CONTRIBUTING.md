# Contributing to Klyro

[@Varshith-Kali](https://github.com/Varshith-Kali) maintains the roadmap, reviews changes, and decides when to release. Use [GitHub Issues](https://github.com/Varshith-Kali/klyro/issues) to discuss a proposed change or report an ordinary defect. Follow the [security policy](SECURITY.md) for private reports.

1. Run the workstation preview using the [setup guide](README.md#native-setup-on-windows). Use the pinned Node and Bun versions listed there.
2. Open a focused pull request with the affected workflow, expected behavior, and what you verified. Run `bun run lint` and the relevant tests. `bun run test` runs the default suite.
3. For scanner or inventory updates, include the format, tool version, exact model revision where relevant, and the expected evidence. Keep original labels and distinguish structural checks, full-payload checks, and unsupported cases.
4. For Guardrails and endpoint evaluation, include the effect on abstentions, confirmed outcomes, and provider requests. Use approved benign checks or inert fixtures for CI. Keep credentials, raw transcripts, and private model artifacts out of commits.

Good first contributions include format coverage documentation, reproducible install fixes, accessibility fixes, and synthetic parser or AI SBOM conformance cases.
