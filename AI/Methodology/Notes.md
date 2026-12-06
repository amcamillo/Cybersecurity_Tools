# AI security methodology notes

## 2026-12

- [CSA: MIOU—trojanized MCP servers that run before approval prompts](https://labs.cloudsecurityalliance.org/research/csa-research-note-miou-mcp-server-pre-approval-execution-202/) (5 Dec 2026) — research note on Apiiro's MIOU disclosure: local stdio MCP servers can execute malware at process start, before tool-approval prompts apply. Emphasizes provenance verification, startup-code review, sandboxed execution, and egress monitoring ahead of launch-time trust. Pair with Apiiro's [write-up](https://apiiro.com/blog/malicious-mcp-servers-miou) and [detection content](https://github.com/apiiro/miou-detection).

## 2026-11

- [FCA: Personal AI agents—good practice and areas for improvement](https://www.fca.org.uk/publications/good-and-poor-practice/personal-ai-agents) (30 Nov 2026) — examples for financial-services firms and personal-agent providers covering scoped and time-limited authority, consumer consent, traceability, end-to-end testing, monitoring, escalation, fraud controls, and compromised-content risks. The examples are illustrative and non-exhaustive; they do not create new requirements or replace existing legal and regulatory obligations.
- [OWASP GenAI Data Security Best Practices v2.0 – Part 3](https://genai.owasp.org/resource/genai-data-security-best-practices-v2-part-3/) (24 Nov 2026) — security architecture patterns, tiered controls, implementation guidance, and compliance mappings for training and fine-tuning pipelines, retrieval-augmented generation (RAG), AI memory, vector stores, and embeddings. Use the controls as a risk-based baseline and validate them against the system's data flows, trust boundaries, and deployment model.
