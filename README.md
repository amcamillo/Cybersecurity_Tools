# a WIP of Some Cybersecurity Tools

Documentation site source: [`docs/`](docs/) (configured for GitHub Pages publishing from `main` `/docs`).

Categories:
- 🔵 Blue
- 🔴 Red
- 🟢 Green
- 🟣 Purple
- 🔎 Detection Engineering
- 🪪 Identity
- 🔑 Password
- ✉ Email
- 🔏 Privacy
- 🕸️ Web
- 💻 Endpoint
- ⛳ Vulnerability
- 👩‍💻 Open Source
- 🕹️ Games
- 📝 Reports
- 🛣️ Network

------------

## Blue

🪪 Identity
- Breached?
  1. Check if pawned https://haveibeenpwned.com/

- MFA Tokens
  1. Just use a good one (Google, Duo, Microsoft, etc). https://www.cisa.gov/MFA

🔑 Password
- Manager
  1. Keypass https://keepass.info/
  2. Bitwarden https://bitwarden.com (open source, end-to-end encrypted; prefer signed native CLI binaries over npm, since @bitwarden/cli 2026.4.0 was malicious, CVE-2026-42994)

  others cloud-based (more prone to security issues)

✉ Email
- Email Header Analysis
  1. https://mxtoolbox.com/EmailHeaders.aspx
  2. https://mha.azurewebsites.net/

- Phishing Simulation
  1. Gophish: https://getgophish.com/

🛣️ Network
- Network Sniffing
  1. Wireshark https://www.wireshark.org/
  2. TCP Dump (https://www.geeksforgeeks.org/tcpdump-command-in-linux-with-examples/)

🔏 Privacy
- Navigation
  1. TOR https://www.torproject.org/

- Get stuff off search
  1. Recommendations from CISA: https://www.cisa.gov/publication/stuff-off-search

- Operating System (more from this list: https://www.techradar.com/news/best-linux-distro-privacy-security)
  1. Qubes OS https://www.qubes-os.org/
  2. Tails https://tails.net/

- Device debloat / anti-telemetry
  1. CleanYourTV https://cleanyour.tv/ (open-source Android/Google TV debloat and launcher for personal home devices; review package lists, secure ADB afterward, and avoid third-party APK mirrors)

🕸️ Web
- URL Scan
  1. https://urlscan.io/

- Web application firewall and runtime security
  1. WAFio 2.0 https://wafio.cloud/blog/wafio-2-released-rust-waf-agent-open-source (most components are now source-available under GPL licenses, including the [Rust reverse-proxy agent](https://github.com/Wafio/wafio-agent-waf); v2 removes OWASP CRS in favor of WAFio's semantic engines, so treat published performance figures as vendor-run and tune in log mode before blocking)
  2. ModSecurity https://github.com/owasp-modsecurity/ModSecurity (Apache-2.0 open-source WAF engine for Apache, IIS, and Nginx. [v3.0.19](https://github.com/owasp-modsecurity/ModSecurity/releases/tag/v3.0.19) (21 Dec 2026) fixes 53 security advisories and makes request-body parsers, transformations, limits, and some configuration forms stricter—traffic that previously passed can now be blocked and some configs that loaded before may fail to load; read each Behaviour change note before upgrading, and pair with a current rule set such as OWASP CRS)
  3. OWASP Core Rule Set (CRS) https://github.com/coreruleset/coreruleset (Apache-2.0 generic attack-detection rule set for compatible WAFs such as ModSecurity. [v4.32.0](https://github.com/coreruleset/coreruleset/releases/tag/v4.32.0) (22 Dec 2026) fixes multiple security issues that let crafted padding exceed the PCRE match limit or take quadratic time, improves PHP/JSP upload filename and NTFS ADS (`::$DATA`) coverage, tightens several SQL/XSS/command checks, and adds detection of Unicode line terminators in the request filename (rule 921290); same-day [v4.25.3](https://github.com/coreruleset/coreruleset/releases/tag/v4.25.3) is the LTS line. Tune in anomaly-scoring/detection mode before enforcing)
  4. Cloudflare Autonomous WAF https://blog.cloudflare.com/autonomous-waf/ (22 Dec 2026 closed beta for Enterprise) — optional Cloudflare WAF capability that analyzes an enrolled zone's traffic roughly every 10 minutes against that zone's baseline to flag anomalies, stateful attacks, and agentic vulnerability scanning; alerts with a recommended custom rule built from attributes such as TLS fingerprint (JA4), ASN, user agent, HTTP method, and path (not client IPs) after replaying against the prior seven days of traffic. First release detects, alerts, and recommends only—it does not block or challenge by default; treat early beta accuracy figures as vendor-reported from a small enrolled set

💻 Endpoint
- Endpoint EDR
  1. Microsoft Defender https://www.microsoft.com/en-us/security/business/endpoint-security/microsoft-defender-endpoint

- Open source XDR / SIEM
  1. Wazuh https://github.com/wazuh/wazuh ([v5.0.0](https://github.com/wazuh/wazuh/releases/tag/v5.0.0), 15 Dec 2026; [announcement](https://wazuh.com/blog/introducing-wazuh-5-0-0/)) — open-source XDR/SIEM with Wazuh Common Schema normalization, Sigma-based detection in the indexer, Wazuh CTI rules/IOCs/vulnerability feeds (Open Feed free; Professional Feed is a paid upgrade), and a dashboard AI Assistant that reads with the asking user's permissions and can anonymize fields before model providers (local Ollama/LM Studio supported). Engine under `src/engine/` is AGPL-3.0-or-later; shared modules are GPL-2.0-only OR AGPL-3.0-or-later per the project LICENSE. 5.0.0 changes install paths, configuration format, and the agent protocol, so treat it as a new deployment; migrate from 4.14 with the official migration tool ([release notes](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html))
  2. Security Onion https://github.com/Security-Onion-Solutions/securityonion ([3.5.0-20261208](https://github.com/Security-Onion-Solutions/securityonion/releases/tag/3.5.0-20261208), 9 Dec 2026; [announcement](https://blog.securityonion.net/2026/12/security-onion-350-now-available.html)) — free and open platform for threat hunting, enterprise security monitoring, and log management (network visibility via Suricata/Zeek/PCAP, Elastic Agent host visibility, OpenCanary honeypots, and SOC UI for alerts/hunt/cases). 3.5.0 adds Onion AI Notifications and Schedule tools plus component upgrades (including Elastic 9.4.10 and Zeek 8.0.12). Security Onion 2.4 reached EOL on 1 Oct 2026; Security Onion 3 requires Oracle Linux 9; Pro features such as MCP Server and some Onion AI capabilities are commercial; review known issues and custom Onion AI skill renames before upgrading ([release notes](https://docs.securityonion.net/en/3/main/release-notes))
  3. Malcolm https://github.com/cisagov/Malcolm (Apache-2.0, Battelle Energy Alliance / CISA; open-source network traffic analysis suite ingesting full packet captures (PCAP), Zeek logs, and Suricata alerts with Arkime, OpenSearch Dashboards, Logstash/Filebeat, and Keycloak. [v26.12.1](https://github.com/cisagov/Malcolm/releases/tag/v26.12.1) (18 Dec 2026) overhauls `./scripts/configure` (unified graphical, dialog, and terminal configuration with integrated auth/certificate setup), adds an OpenSearch Dashboards Reports plugin for paginated PDFs, switches to multi-architecture container tags, and fixes an SFTP upload race in the `filebeat` container, nginx identity-header/Keycloak token handling gaps, and updates Keycloak to 26.8.3)

⛳ Vulnerability
- Vulnerability Scanner
  1. OpenVaS : https://openvas.org/

- Exploited Vulnerabilities
  1. CISA Known Exp. Vuln: https://www.cisa.gov/known-exploited-vulnerabilities-catalog

👩‍💻 Open Source
- Free tools
  1. SANS faculty free tools - more than 150 tools developed by SANS instructors: https://assets.contentstack.io/v3/assets/blt36c2e63521272fdc/bltd8ba96a0fce78883/Free_Faculty_Tools.pdf

- Application security (SAST)
  1. ElectroNG https://blog.doyensec.com/2026/10/27/electrong-oss.html (Electron app scanner, Apache-2.0; detections last substantially updated in 2024, may be noisy on recent Electron)
  2. GitHub code scanning for AI applications https://github.blog/changelog/2026-10-28-code-scanning-for-ai-applications-in-public-preview/ (public-preview pull-request checks for indirect prompt injection, sensitive-data exposure, and excessive agency; requires GitHub Advanced Security)
  3. CodeCheck by CommBank https://github.com/Commonwealth-Bank-of-Australia/CodeCheck (MIT; Claude Code and Codex plugin for AI-assisted static security review; one-time unsupported release—run in an isolated environment, review every finding, and account for code sent to the model provider)
  4. Semgrep Community Edition https://github.com/semgrep/semgrep (LGPL-2.1 engine; local pattern and taint analysis across many languages; rule packs and proprietary Pro/platform components have separate terms, and CE cross-file/function limits must be understood)
  5. Claude Code Security Review https://github.com/anthropics/claude-code-security-review (MIT GitHub Action and prompt for contextual, diff-aware review; invokes Claude Code and can comment on pull requests or upload artifacts; not a replacement for tests or human AppSec)
  6. OpenAI Codex Security https://github.com/openai/codex-security (Apache-2.0 open-source Codex Security CLI, TypeScript SDK ([`@openai/codex-security`](https://www.npmjs.com/package/@openai/codex-security) on npm), and GitHub Action for finding, validating, and fixing security vulnerabilities. [npm-v0.17.0](https://github.com/openai/codex-security/releases/tag/npm-v0.17.0) / [action-v0.17.0](https://github.com/openai/codex-security/releases/tag/action-v0.17.0) (23 Dec 2026) make `cs patch --mode multi-pass` apply the best reviewed patch even when every candidate scores below 7/10 (breaking for automation that relied on the old threshold—check each accepted patch's `score` and `feedback`), add `cs findings show`, tighten NuGet/RubyGems/Packagist version checks against OSV ranges, and improve finding evidence, scan-scope recovery, and cost reporting. Review generated fixes before merging)

- Software composition analysis (SCA)
  1. OSV-Scanner https://github.com/google/osv-scanner (Apache-2.0; scans dependency manifests, lockfiles, supported artifacts, and container packages against OSV advisories; results depend on extraction, version mapping, and advisory coverage and do not prove exploitability)

- Malware and supply-chain analysis
  1. cleave https://github.com/atomdrift-project/cleave (Apache-2.0 static capability-analysis engine for hostile binaries, scripts, packages, documents, and other artifacts; [v3.2.0](https://github.com/atomdrift-project/cleave/releases/tag/v3.2.0) adds separate GGUF model metadata and trailing-byte inspection, raw-deflate scanning, and .NET BinaryFormatter extraction; heuristic findings require analyst validation)
  2. GGUF Radar https://github.com/Root0ne/gguf-radar (MIT static scanner for hidden data and suspicious chat templates in local GGUF files and Hugging Face model repositories; [v0.2.0](https://github.com/Root0ne/gguf-radar/releases/tag/v0.2.0) adds `extract-template`, an opt-in `--skip-zero-scale` fast path, and an INCOMPLETE verdict so a file whose weights were not read is never CLEAN (12 Dec 2026); a CLEAN result covers only implemented structural and template checks, not malicious weights or model behavior)
  3. AWS Continuum for software supply chain https://aws.amazon.com/about-aws/whats-new/2026/12/continuum-software-supply-chain-preview/ (public-preview AWS service that checks open-source packages and MCP servers before installation and blocks those it identifies as malicious; package evaluation is paid and limited to three AWS Regions, while its minimal container runtime images are gated preview. Treat its vendor-managed block decisions as one supply-chain control, not proof that an allowed artifact is safe)
  4. GitHub package firewall (PyPI) https://github.blog/changelog/2026-12-14-package-firewall-now-supports-pypi-packages/ (14 Dec 2026 public preview for GitHub Enterprise Cloud: policy checks for PyPI installs alongside npm—block malware advisories, vulnerability severity thresholds, minimum package age, and attestation downgrades; free during preview. Point package managers at the enterprise firewall endpoint and remove bypass indexes; allowed packages are not proven safe. Docs: [Protecting endpoints with GitHub package firewall](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/protecting-endpoints-with-package-firewall))
  5. JetStream Verified MCP Catalog https://jetstream.security/verified-mcp-catalog-listing/ (9 Dec 2026 free commercial catalog of hardened, signed MCP server container images with per-image fixed-vs-open vulnerability counts and SBOMs; JetStream states it rebuilds upstream servers on a hardened base without changing vendor application code, and that company-email registration is required to download. Treat published vulnerability counts and the 96% scan claim as vendor-reported, verify signatures and provenance locally, and do not treat a catalog entry as proof the server is safe to run)
  6. zword https://github.com/sai2fast/zword (Apache-2.0 Rust reverse-engineering engine built for AI agents; CLI and MCP server that read executables, libraries, firmware, and app packages and decompile to typed C pseudocode. An emulator is available; the live debugger and patch writer are off by default. [v0.2.2](https://github.com/sai2fast/zword/releases/tag/v0.2.2) (13 Dec 2026) improves Apple ARM, Windows x64, and ARM firmware whole-binary results, adds local MCP sessions shared by the same user, and includes an unsigned Windows GUI preview. A hostile sample can carry prompt-injection text into the agent, so leave the debugger and patch tools off and analyse unknown samples in a disposable environment with no network)

- CI/CD security
  1. zizmor https://github.com/zizmorcore/zizmor (MIT Rust static analyzer for GitHub Actions, Dependabot, and pre-commit configuration; a clean report does not prove referenced actions are benign)

- AI agent security
  1. NVIDIA SkillSpector https://github.com/NVIDIA/SkillSpector (Apache-2.0 scanner for agent skills and MCP tools; static analysis with optional LLM review and SARIF output)
  2. Cisco Project Quarry https://github.com/cisco-ai-defense/project-quarry (Apache-2.0 detection language and runtime for agent messages, tool use, and multi-step behavior; [0.2.0](https://github.com/cisco-ai-defense/project-quarry/releases/tag/0.2.0) adds external-memory detection, core and community rule packs, and span matching with source offsets (12 Dec 2026)—recompile saved policies when upgrading from 0.1.1)
  3. NVIDIA SkillEvaluator https://github.com/NVIDIA/SkillEvaluator (Apache-2.0 quality, security, compatibility, and runtime evaluation for agent skills; advisory and model-based results do not prove a skill safe)
  4. Cloudflare security-audit-skill https://github.com/cloudflare/security-audit-skill (MIT coding-agent audit workflow with JavaScript validators and Markdown skill files; not a standalone scanner, and no independent effectiveness benchmark is established here)
  5. Strands Box https://github.com/strands-agents/box (Apache-2.0 preview sandbox with default-deny policy controls for files, commands, network, and MCP calls; its [Nov 2026 update](https://strandsagents.com/blog/strands-box-cli/) adds Claude Code, Codex, and Kiro CLI profiles; routed credentials stay outside the agent, but project secrets remain readable if policy permits them)
  6. Nox https://github.com/Nox-HQ/nox (Apache-2.0 polyglot scanner for AI applications, MCP configurations, dependencies, IaC, secrets, and CI workflows; [v1.70.0](https://github.com/Nox-HQ/nox/releases/tag/v1.70.0) adds hidden-instruction checks for MCP tool descriptions and GitHub Actions cache-poisoning and pwn-request checks; [v1.71.0](https://github.com/Nox-HQ/nox/releases/tag/v1.71.0) (14 Dec 2026) expands tree-sitter taint/SAST coverage across more languages with new injection, authz/authn, crypto, and appconfig finding families; [v1.75.2](https://github.com/Nox-HQ/nox/releases/tag/v1.75.2) (27 Dec 2026) continues the 1.75 line—[v1.75.0](https://github.com/Nox-HQ/nox/releases/tag/v1.75.0) redacts credentials from AI inventory/threat-model output and reports what `.mcp.json` declares about each server's tools, [v1.75.1](https://github.com/Nox-HQ/nox/releases/tag/v1.75.1) scopes VEX fingerprint waivers so one waived finding no longer hides others of the same rule, and v1.75.2 improves path/command-injection/SSRF detection and stops `ci-gate` failing clean projects solely for empty/outdated baselines; [v1.76.0](https://github.com/Nox-HQ/nox/releases/tag/v1.76.0) (29 Dec 2026) stops `nox fix --actions` from following a link to change workflow/action files outside the repository ([GHSA-6h5q-48p7-3v8p](https://github.com/Nox-HQ/nox/security/advisories/GHSA-6h5q-48p7-3v8p), low; affects 1.4.0–1.75.2; ordinary scans and `nox fix` without `--actions` are unaffected), expands SQL/command/SSRF/taint coverage (notably Go SQL and C# controller/EF/Dapper paths), and relocates multi-stage Dockerfile ignore comments for IAC-121/122/124 above the last `FROM`; expect new findings after upgrade and validate remediation locally)
  7. ViKernel Scanner https://github.com/final-bench/vikernel-scanner (Apache-2.0 AI-model safety evaluator that records attempted calls to mock tools under attack checks and normal-work controls; nothing real executes, but the free edition covers four of six domains and receives its check set from a central service, so grades are not a general security certification)
  8. cplt https://github.com/navikt/cplt (MIT kernel-enforced sandbox for AI coding agents using macOS Seatbelt or Linux Landlock, seccomp-BPF, and optional Bubblewrap, with repository policy plus Git and GitHub CLI guards; the [26 Nov 2026 release](https://github.com/navikt/cplt/releases/tag/2026.11.26-153933-ab2207b) launches the sandbox with only allowlisted environment variables; review its documented platform limitations and any explicit access grants)
  9. Vigil SOC https://github.com/Vigil-SOC/vigil (Apache-2.0 agentic SOC orchestrator for triage, investigation, hunting, and approved response through existing tools; it is not a SIEM or log store. [v1.3.0](https://github.com/Vigil-SOC/vigil/releases/tag/v1.3.0) adds second instances of the same integration, investigate conclude/blocked_attempt/resolved case flows, by-layer posture evaluation with compare/history over REST and MCP, and a MITRE detection-evaluation skill (8 Dec 2026); [v1.4.0](https://github.com/Vigil-SOC/vigil/releases/tag/v1.4.0) (16 Dec 2026) adds use-case check scenarios and reports, model comparison/cards (automatic model changes off by default), Day 1 Report KEV follow-through, declared decoys, signed SPDX SBOMs per image, and Claude Code skills; pin a stable release, constrain MCP and model access, and retain human approval for external actions)
  10. AiSOC https://github.com/beenuar/AiSOC (AGPL-3.0 self-hostable open-source AI Security Operations Center providing alert fusion, LLM-agent triage, MITRE ATT&CK investigation, a replayable decision ledger for every agent step, and an MCP server (Claude, Cursor, Continue); runs with no API keys required. [v24.5.0](https://github.com/beenuar/AiSOC/releases/tag/v24.5.0) (20 Dec 2026) chains evidence bundles per investigation run via `chain_uid` and `prev_event` (verified by `verify_bundle()`) and adds OCSF serialization/authority metadata to bundle attestations)
  11. MCP reference servers https://github.com/modelcontextprotocol/servers (official educational implementations, not production-ready services; [v2.8.0](https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0) (11 Dec 2026) fixes an unbounded read of compressed Fetch bodies that decode to little or nothing, and completes two v2.7.0 fixes: Fetch page-simplification deadline/memory/concurrency limits, and Filesystem writes into a `--read-only-dir` renamed onto a validated path. Upgrade mcp-server-fetch to 2026.12.11 and `@modelcontextprotocol/server-filesystem` to 2.4.3—date-versioned npm Filesystem installs must pin 2.4.3 explicitly—and apply safeguards for the local threat model)
  12. Tencent AI-Infra-Guard https://github.com/Tencent/AI-Infra-Guard (Apache-2.0 AI security assessment suite for MCP servers, agent skills, prompts, models, and running agents; [v4.6.12](https://github.com/Tencent/AI-Infra-Guard/releases/tag/v4.6.12) adds sandboxed repository tools and profiling for Agent-Scan, semantic slicing for Skill-Scan, and cross-server MCP tool-shadowing detection; [v4.6.14](https://github.com/Tencent/AI-Infra-Guard/releases/tag/v4.6.14) fixes CVE-rule accuracy, MCP-Scan pagination via next_cursor, and related scanner reliability (10 Dec 2026); use live testing only on authorized systems, protect data sent to configured models, and validate model-assisted findings)
  13. Apache Gravitino MCP Gateway https://github.com/apache/gravitino-mcp-gateway (Apache-2.0 beta gateway centralizing OAuth sign-in, per-server credentials, tool-level access filters, and audit logs for Streamable HTTP MCP servers; [v0.1.0](https://downloads.apache.org/gravitino/mcp-gateway/0.1.0/) is the first release, and its configuration and APIs may change)
  14. Cisco Sec-ACE https://github.com/cisco-foundation-ai/Sec-ACE (Apache-2.0 evaluation harness for AI agents across defensive investigation, vulnerability remediation, CTF, and live-exploitation tasks; the [2 Dec 2026 public release](https://blogs.cisco.com/ai/cisco-foundation-ai-sec-ace-measuring-cybersecurity-agents) keeps challenge data in a separately licensed, access-gated archive. Run offensive tasks only in isolated environments on authorized targets; benchmark scores do not certify a model safe or fit for deployment)
  15. Astera MCP Guard https://github.com/Astera-Labs/astera-mcp-guard (Apache-2.0 CPU ONNX prompt-injection and MCP tool-poisoning classifiers in Nano/Small/Pro sizes; [v1.0.0](https://github.com/Astera-Labs/astera-mcp-guard/releases/tag/v1.0.0) is the first public release (6 Dec 2026). Treat published benchmark figures as vendor-run, and validate thresholds and false-positive rates on local traffic before blocking)
  16. Agent Airlock https://github.com/sattyamjjain/agent-airlock (Apache-2.0 in-process contract layer for agent tool calls with strict argument checks, ghost-argument stripping, optional egress and sandbox gates, and MCP guards; [v0.16.0](https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.16.0) wraps stdio MCP servers and several gateways (6 Dec 2026), [v0.17.0](https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.17.0) adds skill scanning and policy-gap red-teaming of your own tools (7 Dec 2026), [v0.18.0](https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.18.0) adds framework adapters, multi-language clients, hook-lint, and more coding-agent hosts (7 Dec 2026), [v0.18.2](https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.18.2) adds Sigstore bundles for wheel/sdist beside SBOM and SHA256SUMS plus Homebrew install (10 Dec 2026), [v1.0.0](https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.0.0) is the first stable release with a semantic-versioning promise for the covered surface (13 Dec 2026), and [v1.1.0](https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.1.0) reports shadowed imports of `anthropic`, `openai`, `mcp`, and `agent_airlock` (MAL-2026-21797) and raises the npm packument size limit so large registries such as vite are not treated as unknown publish times (13 Dec 2026), [v1.2.0](https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.2.0) adds on-by-default `check_dependencies_for_malware` / `deny_known_malicious_dependency` for exact npm pins (one hop) plus SafeURL, EndpointPolicy, and ShellCommandPolicy hardening against alternate host and shell spellings (15 Dec 2026), [v1.2.1](https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.2.1) hardens ShellCommandPolicy, URL checks, and `airlock run` so more shell and client spellings refuse rather than pass (16 Dec 2026), [v1.3.0](https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.3.0) adds a `path_segment` argument role, shell rules that refuse commands hidden in variables the line sets, and an origin guard that reads the peer address (16 Dec 2026), and [v1.3.1](https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.3.1) makes ShellCommandPolicy follow programs started by options and refuse prompt strings and tool shell escapes it cannot read (17 Dec 2026); [v1.3.14](https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.3.14) (27 Dec 2026) continues the 1.3 patch line—approvals/grants bind to more argument value types (URL, secret, duration, IP, timezone, compiled pattern, deque) and re-compare after waits, ShellCommandPolicy covers more job/shell openers and download-then-execute patterns, and MCP doors refuse alternate-case protocol members; some lines that 1.3.13 allowed are refused, so read each release's Changed notes before upgrading. It does not detect prompt injection; an empty allowlist allows every tool by default)
  17. mcpwatch https://github.com/anardimontlv/mcpwatch (Apache-2.0 MCP config scanner and registry tool-fingerprint drift checks, plus an optional local gateway; [v0.3.5](https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.5) adds a Claude Code plugin and readable radar diffs (1 Dec 2026); [v0.3.6](https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.6) reduces false tool-poisoning grades and catches more exfil phrasings and invisible characters (17 Dec 2026); [v0.3.7](https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.7) adds `mcpwatch gateway`, developer-machine reporting in the org view, and a `guard` check of current tools before forwarding (17 Dec 2026); [v0.3.8](https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.8)/[v0.3.9](https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.9) (21 Dec 2026) record lock `approved` dates and print how old an approval is on drift; [v0.3.10](https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.10) (27 Dec 2026) tightens Claude Code install vouching to a single package launch command and recognizes `pnpm dlx`/`yarn dlx`/`npm exec`; [v0.3.11](https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.11) (29 Dec 2026) records remote HTTPS TLS certificate issuer/names/expiry on `lock --live` and reports material `cert_changed` signals on `check --live` without failing the check (plain near-expiry renewals stay silent; a certificate change does not reset approval date); [v0.3.12](https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.12) (30 Dec 2026) treats a cert replacement as early only when the old certificate was swapped in the first half of its lifetime (so routine Let's Encrypt/Amazon renewals stay silent) and records the certificate start date; [v0.3.13](https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.13) (30 Dec 2026) prints old/new issue and expiry dates plus remaining lifetime days on a certificate change (revocation is not checked); [v0.3.14](https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.14) (30 Dec 2026) records the TLS certificate serial on `lock --live` and prints old/new serials on a change (matching serial alone never counts as the same certificate). Static/radar grades are automated signals, not audits; package-based servers are not tool-fingerprinted; validate gateway policy locally)
  18. MCP Bulwark https://github.com/1337-llama/Robust-MCP-Bulwark (Apache-2.0 MCP security gateway that pins tool definitions, applies analyzers and policy to each call, redacts secrets, and keeps a hash-chained audit log; [v0.2.0](https://github.com/1337-llama/Robust-MCP-Bulwark/releases/tag/v0.2.0) adds multi-server `serve`, taint containment, an approval broker, Streamable HTTP upstreams, and signed demo archives (8 Dec 2026). Default `warn` mode does not block calls; analyzer rules are patterns that rephrased attacks can miss, so validate policy under `enforce` before relying on it)
  19. McpVanguard https://github.com/provnai/McpVanguard (MIT MCP security gateway for stdio or hosted SSE/Streamable HTTP upstreams with `monitor`/`balanced`/`strict` profiles, Safe Zone argument path checks, optional semantic inspection, and structured audit; [v2.2.5](https://github.com/provnai/McpVanguard/releases/tag/v2.2.5) raises the default BEH-004 response budget to 64 KiB, hardens Windows Safe Zone canonicalization, fail-closes semantic-inspection timeouts, strengthens credential-path deny floors, and extends name-based scope gates (15 Dec 2026); [v2.2.7](https://github.com/provnai/McpVanguard/releases/tag/v2.2.7) (28 Dec 2026) detects selected explicit disclosure directives and concealed secret collection in metadata, compares pinned tool titles/description hashes/annotations before gateway enrichment, and records invalid tool parameters and preflight rejections in audit totals; [v2.2.8](https://github.com/provnai/McpVanguard/releases/tag/v2.2.8) (29 Dec 2026) makes session risk escalation respect disabled semantic scoring (including explicit `--no-semantic`) and can refuse locally with RISK-REVIEW-DISABLED in enforce mode when scoring is disabled. Safe Zones are not OS isolation; URL/IP inspection is not egress control; metadata patterns can flag quoted instructions and miss unfamiliar wording; validate `strict` locally)
  20. Cisco DefenseClaw https://github.com/cisco-ai-defense/defenseclaw (Apache-2.0 Cisco AI Defense guardrail for AI coding agents: scans skills/MCP/plugins before use, judges prompts and tool calls through connector hooks, and keeps a local audit trail with optional OTLP/Splunk export; docs at [cisco-ai-defense.github.io/defenseclaw](https://cisco-ai-defense.github.io/defenseclaw/). [1.0.14](https://github.com/cisco-ai-defense/defenseclaw/releases/tag/1.0.14) (22 Dec 2026) introduces the five-layer Emergency Stop kill switch (Preview) across Linux, macOS, and Windows (OSS per-user `defenseclaw emergency-stop` and Enterprise Managed Standalone `defenseclaw-gateway enterprise emergency-stop`), adds an opt-in Ed25519/ECDSA signed drop-in inbox for offline/MDM incident response, routes managed AI Defense inspection to Agent Inspect (v2) with Splunk AO trace export, and hardens detection, gateway memory bounds, and CI reliability. Observe mode does not block; treat published benchmark figures as project-reported; Secure Client is not part of 1.0.x)
  21. Cisco MCP Scanner https://github.com/cisco-ai-defense/mcp-scanner (Apache-2.0 scanner for MCP servers, tools, prompts, resources, and server instructions via YARA, optional LLM analysis, and optional Cisco AI Defense inspect API; also supports static/offline JSON, behavioral source scans, PyPI/npm package scans, and vulnerable-package checks. [4.8.9](https://github.com/cisco-ai-defense/mcp-scanner/releases/tag/4.8.9) (15 Dec 2026) adds YARA rules for invisible-character, base64, and exfiltration-URL tool poisoning, and fixes Unicode-smuggling decoding and venv site-packages auditing. Live scans contact the target server; Cisco AI Defense and LLM engines need API keys; findings are signals to validate, not audits)
  22. Cisco Skill Scanner https://github.com/cisco-ai-defense/skill-scanner (Cisco AI Defense open-source security scanner for AI agent skill files (`SKILL.md` and bundled scripts). [2.3.4](https://github.com/cisco-ai-defense/skill-scanner/releases/tag/2.3.4) (21 Dec 2026) closes scanner bypasses—scans `SKILL.md` frontmatter with CRLF line endings or empty bodies, splits frontmatter on delimiter lines, classifies scripts with shebangs or unrecognized extensions as code, and restricts hidden-file and `rm -rf` exemptions—and updates the bundled Cisco AI Security and Safety Taxonomy to 2.2.0 (mapping AI Defense PII/PCI/PHI findings to AITech-8.3 / AISubtech-8.3.3). Automated findings are signals to validate, not formal security audits)
  23. Google DeepMind Security Oversight Agent https://deepmind.google/blog/bringing-real-time-security-oversight-to-ai-agents/ (21 Dec 2026, Pushmeet Kohli & Raluca Ada Popa; [technical white paper](https://storage.googleapis.com/gdm-deepmind-com-prod-public/media/documents/SecurityOversightAgent.pdf)) — early assessment of a hybrid execution-time security oversight architecture for autonomous AI agents that inspects real multi-step actions (commands, web links, file access) before execution by pairing deterministic rule-based code and security tools (such as Open Source Insights) with selective AI reasoning. Reported results (Google internal & Gray Swan AI evaluation on Gemini 3.8 Flash): 4x fewer attacks than a purely AI-based monitor against an adversarial agent, nearly 3x fewer successful prompt injections alongside existing safeguards, half as many successful attacks in multi-agent red-teaming tests, and nearly 99% of live internal workflow actions passing uninterrupted. Proprietary/internal defense layer (initial rollout in Google Antigravity Auto mode and Gemini app code execution); treat vendor- and Gray Swan AI-reported benchmarks as an architectural reference rather than independent cross-platform guarantees
  24. OpenAI GPT-6.2 Cyber https://openai.com/index/introducing-gpt-6-2-cyber/ (21 Dec 2026; [System Card](https://deploymentsafety.openai.com/gpt-6-2-cyber)) — cyber-specialized variant of GPT-6.2 Astra designated "Critical in Cybersecurity" under OpenAI's Preparedness Framework for authorized security work (vulnerability discovery, exploit development, web pentesting, and binary/firmware analysis and patching). Available through the OpenAI API, Codex, and Amazon Bedrock to vetted Daybreak Red members (requiring account verification, strong authentication, and organizational controls such as IP allowlisting), alongside expanded Daybreak Blue testing of GPT-6 Astra and GPT-6.1 Sol with fewer refusals. OpenAI reports 82.7% arbitrary code execution on ExploitBench Plus (Chrome renderer); treat as vendor-reported figures and strictly authorized-scope defensive/testing use only
  25. MLCommons AILuminate Agentic Security 1.0 https://mlcommons.org/2026/12/agentic-security-1-0-launch/ (16 Dec 2026; [benchmark](https://mlcommons.org/ailuminate/agentic-security/)) — self-service benchmark from MLCommons' AI Risk and Reliability working group delivered via the Candela platform, evaluating an LLM's resistance to six classes of high-priority harms delivered via five agentic-specific attack mechanisms using a non-LLM deterministic evaluator and stateful simulated APIs. Initial evaluation across 13 frontier, commercial, and open-weight models reported an average susceptibility rate of nearly 40%, often completing the assigned task while also executing forbidden actions. Free for MLCommons members via Candela (not yet open to non-members)
  26. OWASP AIVSS v1.0 https://aivss.owasp.org/ (22 Dec 2026; [PDF](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf); [calculator](https://aivss.owasp.org/calculator/); [project repo](https://github.com/OWASP/www-project-artificial-intelligence-vulnerability-scoring-system)) — Agentic AI Vulnerability Scoring System jointly published by OWASP AIVSS, AIUC-1, OWASP AI Exchange, and OWASP Citizen Development Top 10. Keeps an unmodified FIRST CVSS v4.0 score and adds five categorical agentic metrics (LC, CP, AP, RH, ES), an Agentic Effect Class ladder (A2/A1/AX/A0), and lookup-table AIVSS severity that is never lower than the CVSS score; optional Conformance Level 2 ties remediation timing to SSVC and CISA BOD 26-04. It is a cybersecurity severity methodology for agentic vulnerabilities, not an AI-safety alignment, jailbreak, bias, or fairness score; lookup-table values are starting points pending further calibration

  27. CIS MCP Benchmark Prober https://github.com/astrix-security/CIS-MCP-Benchmark-Prober (MIT; [Cisco announcement](https://blogs.cisco.com/security/do-your-agents-mcp-servers-pass-the-new-cis-benchmark-test-them-with-our-open-source-prober), 18 Dec 2026) — open-source `cis-mcp-probe` that grades a live remote MCP server against the CIS MCP Server Benchmark from the client side over Streamable HTTP (browser OAuth when required), without access to server configuration or logs. Runs 36 checks across six of ten benchmark sections (24 pass/fail, 12 observational; 19 remaining are server internals or organization-side). Can record a baseline of advertised capabilities and granted scopes for drift comparison (tool lists, not descriptions or code). Authenticated probes make live requests under the signed-in account, including tool calls; treat Cisco's five-server probe results as project-reported, and review each check's stated coverage reduction before relying on a pass)
  28. Credenzo https://github.com/adudley78/credenzo (Apache-2.0; formerly mcp-audit; [credenzo.io](https://credenzo.io/); PyPI [credenzo](https://pypi.org/project/credenzo/)) — offline security scanner and committable lock for MCP server configurations across major AI coding clients (prompt injection / tool-poisoning patterns, credential exposure, supply-chain checks, rug-pull drift, cross-server toxic flows). [v0.38.0](https://github.com/adudley78/credenzo/releases/tag/v0.38.0) (7 Dec 2026) adds `credenzo mcp` (offline read-only MCP tools to vet a server and check local configs) and a Claude Code plugin; [v0.38.1](https://github.com/adudley78/credenzo/releases/tag/v0.38.1) (23 Dec 2026) removes the paid tier so drift alerts are free for every repository. Default scans read local files and do not run third-party server code; `lock --connect` starts configured servers when you opt in; findings and grades are signals to validate, not audits)
  29. Tricut https://github.com/S3096/tricut (Apache-2.0 offline-first, zero-telemetry Go binary for AI coding-agent and MCP security: static host/repo audit, native Claude Code/Cursor hooks, pre-install vet/fix, Layer-7 MCP/LLM runtime firewall with optional OS sandboxes, and a local fleet hub; browser WASM playground at [s3096.github.io/tricut/playground](https://s3096.github.io/tricut/playground/)). First public [v1.0.0](https://github.com/S3096/tricut/releases/tag/v1.0.0) (25 Dec 2026); [v1.8.0](https://github.com/S3096/tricut/releases/tag/v1.8.0) (30 Dec 2026) adds six deep analyzers (160 detectors), clause excludes, and six precision false-positive fixes. Treat in-repo red-team and latency figures as project-reported; validate policy and hooks locally before relying on blocking
  30. GuardVibe https://github.com/goklab/guardvibe (Apache-2.0 local "vibe coding" security scanner and MCP server for Claude Code, Cursor, Codex, and related agents: deterministic whole-repo checks, daily CVE/advisory version pins, MCP/tool-poisoning rules, and optional LLM deep scan only when configured). [v3.107.0](https://github.com/goklab/guardvibe/releases/tag/v3.107.0) (31 Dec 2026) adds four rules (Vite+ code execution, ws and js-yaml denial of service, HTML Minifier template injection) plus an exact-version malware IOC for `@senpi/runtime`, stops changed-file scans from following files/symlinks outside the repository, and moves rule count 767→772 (CVE version-pin rules 387→391). Standard scans stay local; findings are signals to validate, not audits

- Secrets hygiene
  1. omerta https://github.com/shcherbak-ai/omerta (MIT; checks whether values from untracked env files appear in staged changes, tracked files, or git history)
  2. GitHub secret scanning on demand https://github.blog/changelog/2026-11-17-secret-scanning-on-demand-for-developers-and-agents/ (public preview for Copilot security review; opt-in, scans current changes rather than repository history, and may consume Secret Protection AI credits)
  3. Gitleaks https://github.com/gitleaks/gitleaks (MIT CLI; pattern/entropy-based offline secret detection for Git history, directories, and stdin with configurable rules, baselines, redaction, and SARIF/JSON output; the separate Gitleaks Action may have different terms)
  4. ggshield https://github.com/GitGuardian/ggshield (MIT CLI, pre-commit hook, and CI integration for detecting and validating hardcoded secrets; [v1.57.0](https://github.com/GitGuardian/ggshield/releases/tag/v1.57.0) adds an AI-hook fail-open/fail-closed policy and makes unperformed scans fail instead of reporting no secrets; the AI-hook policy defaults to allow, so set it explicitly for enforcement)

- Cloud security assessment
  1. CISA ScubaGear and ScubaGoggles https://www.cisa.gov/news-events/news/cisa-publishes-significant-updates-scubagear-and-scubagoggles (M365 and Google Workspace secure-configuration baseline assessment tools; v2.0/v1.1.0)
  2. pathbreak-audit https://github.com/pathbreak-io/pathbreak-audit (MIT read-only CLI that finds IAM roles/users in one AWS account holding abusable permissions and toxic combinations, with least-privilege fix hints linked to the [AWS Privilege Escalation Map](https://pathbreak.io/aws-privilege-escalation-map); PyPI [pathbreak-audit](https://pypi.org/project/pathbreak-audit/) 0.1.1 (27 Dec 2026); [Help Net Security coverage](https://www.helpnetsecurity.com/2026/12/28/pathbreak-audit-aws-privilege-escalation/) (28 Dec 2026). Pathbreak states a default run flags 81 of 91 Datadog pathfinding.cloud AWS paths and publishes the misses. It does not resolve SCPs, permission boundaries, policy conditions, or resource scoping, and it does not monitor drift or follow trust into other accounts—treat findings as candidates to verify locally. Prefer AWS managed `SecurityAudit` for reads (`ViewOnlyAccess` omits needed `iam:Get*` policy-document access); runs locally with no telemetry)

- Linux runtime protection
  1. Shirudo https://github.com/shirudo-dev/shirudo (BSD-2-Clause pre-release eBPF security platform from OpenAI and Cisco for signed live mitigations and TPM-measured verification; production targets currently require its kernel patches, signed-loader ABI, and TPM 2.0, and vendor demonstrations are not independent validation)

- Windows DFIR
  1. Hayabusa https://github.com/Yamato-Security/hayabusa (Reciprocal Public License 1.5 as of [v4.5.2](https://github.com/Yamato-Security/hayabusa/releases/tag/v4.5.2); Sigma-based threat hunting and forensics timeline generator for Windows event logs; detection rules use DRL 1.1. v4.5.2 escapes HTML-report metadata, validates link destinations, and speeds literal/wildcard rule matching (8 Dec 2026)—regenerate third-party-pack HTML reports with this release; [v4.5.1](https://github.com/Yamato-Security/hayabusa/releases/tag/v4.5.1) restored high-severity audit-policy detections by rendering binary GUIDs with braces and fixed large event-array indexing (2 Dec 2026))
  2. Juntei https://github.com/Yamato-Security/juntei (Reciprocal Public License 1.5; DFIR analyzer for Windows forensic artifacts. [v1.5.1](https://github.com/Yamato-Security/juntei/releases/tag/v1.5.1) ("Christmas Release", 25 Dec 2026; [v1.5.0](https://github.com/Yamato-Security/juntei/releases/tag/v1.5.0) same day) adds seven parsers—Task Scheduler tasks (XML and `.job`), PowerShell transcripts, Unix shell/REPL histories, CryptoAPI URL cache, Windows 11 Program Compatibility Assistant logs, Microsoft Defender protection/detection logs, and remote-access tool logs (AnyDesk through ScreenConnect)—with `auto-parse`/`super-timeline` coverage; drops pre-Vista support; and speeds IIS Sigma scanning about 7x via sigma-rust 0.7.5 (rules unchanged). A match shows an attempt—check application logs and responses before concluding authorization was bypassed. Keep W3C `#Fields:` headers when copying IIS logs; validate rules and output in your environment)

- Linux DFIR
  1. Iwatobi https://github.com/Yamato-Security/iwatobi (AGPL-3.0 native Sigma scanner and timeline generator for Linux text logs; first release Oct 2026, validate in your environment)

- DFIR / Threat Hunting
  1. Velocidex Velociraptor https://github.com/Velocidex/velociraptor (AGPL-3.0; docs at [docs.velociraptor.app](https://docs.velociraptor.app/); open-source endpoint visibility, digital forensics, and incident response (DFIR) platform using Velociraptor Query Language (VQL) for live endpoint collection, threat hunting, and continuous monitoring. [v0.77.6](https://github.com/Velocidex/velociraptor/releases/tag/v0.77.6) (22 Dec 2026) fixes a materializer deadlock that could hang the offline collector (#5260), creates per-user temp directories for VQL queries (#5279), and fixes asset downloads without a length parameter (#5259))

- Deception
  1. ReD-Pot Community Edition https://github.com/RedSideSecurity/ReD-Pot (MIT internal-network decoys, honeytokens, and attack-path console; Community Edition is limited to three decoys and supports fresh installs only)
  2. Manifold Chicane https://github.com/manifold-security/chicane (Apache-2.0 open-source Go deception proxy by Manifold Security designed to defend websites and APIs against AI-powered attackers by diverting autonomous agents into fake credentials, decoy APIs, and simulated writes while logging attacker activity before requests reach the real application; [announcement](https://www.manifold.security/blog/chicane-open-source-web-decoy) (17 Dec 2026). [v0.2.0](https://github.com/manifold-security/chicane/releases/tag/v0.2.0) (21 Dec 2026) publishes a container image and Helm chart with checksums/SLSA provenance, hardens STS/KMS/GraphQL/MCP/wp-login deception stealth, and fixes Redis pipeline pool handling. Deploy decoys carefully so legitimate users, monitors, or crawlers are not misrouted; treat decoy telemetry as investigative signal)

📝 Reports
- Monthly News and reports
  1. In this repo and on this blog: https://medium.com/@andrecamillo

------------

## Red

🪪 Identity
- Social Media finder
  1. Sherlock https://github.com/sherlock-project/sherlock

🔑 Password
- Dictionaries for auditing
  1. Rockyou2021 https://gitlab.com/5amu/rockyou2021

✉ Email
- Email writer 😯
  1. ChatGPT https://chatgpt.com/

🔏 Privacy
- Navigation
  1. TOR https://www.torproject.org/

- Operating System (more from this list: https://www.techradar.com/news/best-linux-distro-privacy-security)
  1. Qubes OS https://www.qubes-os.org/
  2. Tails https://tails.net/

🕸️ Web
- Web testing
  1. Burp Suite https://portswigger.net/burp
  2. Nmap https://nmap.org/
  3. Nuclei https://github.com/projectdiscovery/nuclei (MIT template-driven active scanner for HTTP/API, TCP, DNS, TLS, and other protocols; templates and cloud may have distinct terms; authorized targets only, and the README's "zero false positives" statement is a vendor claim)
  4. Reverse API Engineer (rae) https://github.com/kalil0321/reverse-api-engineer (MIT Python CLI; HIGH RISK: captured HAR data, including cookies or tokens, is sent to the configured LLM; it drives a real Chrome profile by default and uses playwright-stealth evasion—use only on systems you own or are authorized to assess, in an isolated VM, with ToS and legal review; Portuguese Cauhi guide: https://cauhi.com/pt-br/learn/reverse-api-engineer)

- AI pentesting agents (authorized targets only)
  1. Strix https://github.com/usestrix/strix (run in an isolated VM; avoid 1.0.0–1.0.2, CVE-2026-15519)
  2. Shannon https://github.com/KeygraphHQ/shannon (AGPL-3.0; executes real exploits—use only against non-production apps you own or have explicit written authorization to test)
  3. RedAmon https://github.com/samugit83/redamon (MIT self-hosted open-source AI penetration testing framework; runs in Docker with local or remote LLMs; maps attack surface into a graph, runs sandboxed exploitation from a Kali container with human approval gates, supports bidirectional MCP integration, and can propose remediation pull requests. [v8.0.0](https://github.com/samugit83/redamon/releases/tag/v8.0.0); [coverage](https://www.helpnetsecurity.com/2026/12/21/redamon-open-source-ai-penetration-testing/) (21 Dec 2026). **High risk** — use strictly on systems you own or have explicit written authorization to test, inside isolated/sandboxed environments; keep human approval gates enabled; review LLM data-handling boundaries if using external model APIs)

- Secret validation (authorized incident response only)
  1. TruffleHog https://github.com/trufflesecurity/trufflehog (AGPL-3.0 v3; older versions differ and the enterprise product is separate; can verify credentials against live service APIs and analyze permissions—never test credentials found in public code without explicit authorization)

- LLM red-teaming (authorized systems only)
  1. NVIDIA garak https://github.com/NVIDIA/garak (Apache-2.0 tool code; models, datasets, and providers have separate terms; modular probes and detectors test LLM applications, but outcomes are probe- and detector-dependent and do not certify model safety)

- Directory assessment (authorized environments only)
  1. BloodHound Community Edition https://github.com/SpecterOps/BloodHound (v9.10 adds an extension marketplace and AD CS ESC11/ESC16 analysis; protect collected relationship data and use matching collectors)

🕹️ Games
- Simulation
  1. Hacking Simulator: https://store.steampowered.com/app/1754840/Hacker_Simulator/

- Open World
  1. Watch Dog Series: https://www.ubisoft.com/en-us/game/watch-dogs/watch-dogs

------------

## Green

👩‍💻 Open Source
- Threat intelligence and community sharing
  1. MISP https://www.misp-project.org/ ([3.0.0](https://github.com/MISP/MISP/releases/tag/v3.0.0) is a major release (10 Dec 2026): Overmind is now the only interface, with Value Intelligence, Analyst Profiles, Pivot Explorer, a workspace, and MispQL; the API and 2.5 sync remain compatible. The 2.5→3.0 database conversion is one-way and needs PHP 8.3 plus MariaDB 10.11, MySQL 8.4, or PostgreSQL 16—read the [upgrade notes](https://www.misp-project.org/2026/12/10/misp.3.0.0.released.html/) and take a restorable backup first. [3.0.2](https://github.com/MISP/MISP/releases/tag/v3.0.2) ("Santa's release", 23 Dec 2026) fixes reflected XSS in the page layout (affects 3.0.0–3.0.1), adds an optional Event Review tab (`MISP.event_evidence_review`, off by default; org-local, not synced/exported), Pivot Explorer card view and Attack Path layout, and keeps nested notes/opinions/relationships intact on export/import/pull; large instances should rebuild top correlations and feed caches after upgrade if those were incomplete. Same-day [2.5.57](https://github.com/MISP/MISP/releases/tag/v2.5.57) carries the XSS fix for 2.5 Overmind-theme users (2.5.45–2.5.56) plus incomplete top-correlation/feed-cache fixes; [2.5.55](https://github.com/MISP/MISP/releases/tag/v2.5.55) remains the earlier 2.5 authentication/sync security release (11 Dec 2026). 2.5 stays supported with regular updates until 10 June 2027 and security fixes until 10 December 2027. [Modules 3.1.7](https://github.com/MISP/misp-modules/releases/tag/v3.1.7) is unchanged (9 Dec 2026)—review integration configuration and validate imported mappings and provenance)

- OSINT dashboards
  1. Crucix https://github.com/calesthio/Crucix (local research only; no auth by default, bind to 127.0.0.1)

- Agentic attack intelligence and detections
  1. ThreatDefence Agentic Attack Detections https://github.com/ThreatDefence/agentic-attack-detections (MIT multi-format rules and indicators; [v2.16.0](https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.16.0) adds detections from two real cloud intrusions—stolen AWS IAM user keys and instance-role credentials, and a stolen Azure deployment service principal—with anonymised labelled samples the maintainers replay through the rules, plus a CLPZ framework pack, AI assistant/editor settings-tampering, Splunk tuning macros, OpenSearch/ElastAlert decoys, and ARTEX hunt fixes from the public AIR-DS-2026-001 dataset (11 Dec 2026; replay results are project-reported on those samples); [v2.15.1](https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.15.1) added FBI PSA I-120526-PSA addresses and the example user agent `artex-auth-pentest` (9 Dec 2026; corroborate cloud-hosted addresses before blocking). Enable only where telemetry supports the rules and tune locally)
  2. Apiiro MIOU detection content https://github.com/apiiro/miou-detection (YARA, Sigma, Semgrep, and MDE KQL for trojanized GitHub MCP servers that can execute malware at process start; see Apiiro's [write-up](https://apiiro.com/blog/malicious-mcp-servers-miou) and CSA's [5 Dec 2026 research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-miou-mcp-server-pre-approval-execution-202/). Use only for authorized hunting; treat listed repositories and samples as hostile)

------------

## Purple

💻 Endpoint
- Adversary emulation and detection validation
  1. Atomic Red Team https://github.com/redcanaryco/atomic-red-team
  2. Apache Caldera https://caldera.apache.org/ ([demo in this repo](Demos/README.md))

- User / NPC simulation
  1. CMU SEI GHOSTS https://github.com/cmu-sei/GHOSTS (CMU permissive MIT-style license; open-source user/NPC simulation framework by Carnegie Mellon University Software Engineering Institute for cyber ranges, training, exercises, and detection validation. Installs clients on target hosts and runs server-orchestrated timelines of realistic office, browser, and remote activity so blue, red, and purple teams have believable background traffic. [v9.9.2](https://github.com/cmu-sei/GHOSTS/releases/tag/9.9.2) (16 Dec 2026); [coverage](https://www.helpnetsecurity.com/2026/12/23/ghosts-free-npc-framework/) (23 Dec 2026). Server sign-in/authentication is disabled by default—enable authentication and restrict network access before exposing the server; use only in isolated/authorized cyber ranges or lab environments)

👩‍💻 Open Source
- Adversary behavior knowledge base
  1. MITRE ATT&CK https://attack.mitre.org/

- Security tool libraries
  1. SpecterOps Manticore https://github.com/TheManticoreProject/Manticore (MIT-licensed, cross-platform Go library by Remi Gascou / SpecterOps (The Manticore Project) for building offensive and defensive security tools with both high-level clients and fine-grained control over wire-level network protocol behavior (SMB, LDAP, Kerberos, DCE/RPC), helping operators understand which network indicators their implementation choices produce. [v1.1.9](https://github.com/TheManticoreProject/Manticore/releases/tag/v1.1.9); [announcement](https://specterops.io/blog/2026/12/17/introducing-manticore-a-go-library-for-building-security-tools/) (17 Dec 2026). Use for authorized assessments, protocol research, and detection validation only)

------------

## Detection Engineering

### KQL
- Language reference and query examples
  1. Kusto Query Language overview https://learn.microsoft.com/en-us/kusto/query/?view=microsoft-fabric
  2. [MDEASM High Vulnerabilities](Vendors/Microsoft/Sentinel/KQL/MDEASM_HighVulnerabilities)
  3. [Local-time conversion](Vendors/Microsoft/Sentinel/KQL/localtime)

### CQL (CrowdStrike)
- Language reference
  1. CrowdStrike Query Language https://library.humio.com/crowdstrike-query-language/cql.html

- Sigma translation backends
  1. pySigma-backend-crowdstrike https://github.com/SigmaHQ/pySigma-backend-crowdstrike (LGPL-2.1 official Sigma-to-CrowdStrike LogScale (CQL) processing pipeline. [v4.0.0](https://github.com/SigmaHQ/pySigma-backend-crowdstrike/releases/tag/v4.0.0) (10 Dec 2026) adds Sigma correlation rules for LogScale, `file_event`/`registry_event`/`file_delete` log sources, requires pySigma 2 (`^2.0.1`), and patches two query-injection issues affecting <=3.0.0 ([GHSA-wp76-qvvw-5rv2](https://github.com/advisories/GHSA-wp76-qvvw-5rv2) and [GHSA-j2fq-rfqp-854h](https://github.com/advisories/GHSA-j2fq-rfqp-854h)); regenerate deployed queries after upgrading)

### Splunk
- Language reference
  1. Search Processing Language (SPL) https://help.splunk.com/en/splunk-enterprise/spl-search-reference

- Sigma translation backends
  1. pySigma-backend-splunk https://github.com/SigmaHQ/pySigma-backend-splunk (LGPL-2.1 official Sigma-to-Splunk (SPL/SPL2/CIM) backend. [v3.3.0](https://github.com/SigmaHQ/pySigma-backend-splunk/releases/tag/v3.3.0) (17 Dec 2026) adds a `streamstats` sliding-window correlation method, preserves `registry_delete` in CIM queries, and accepts `month` as a `tstats_span` unit)

- Published detections
  1. PHP2Shell analytic story (Splunk Threat Research Team) https://research.splunk.com/stories/php2shell/

### Cross-platform
- Published detection collections
  1. Elastic AI security detection rules https://www.elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp (Elastic describes 143 SIEM rules for coding agents, MCP servers, AI platforms, prompt credential leakage, jailbreak activity, and stolen model keys, mapped to MITRE ATLAS and ATT&CK; source is published in the [detection-rules repository](https://github.com/elastic/detection-rules). The Nov 2026 announcement applies to Elastic Cloud Serverless, with hosted and self-managed 9.6 availability expected in early December; enable only rules backed by collected telemetry and tune them locally.)
  2. Elastic prebuilt detection rules 8.19.41 https://www.elastic.co/guide/en/security/current/prebuilt-rules-downloadable-updates.html (10 Dec 2026 out-of-band update: 1 new and 5 updated rules. The new rule, [Potential NemesIIS ASP.NET Remote Code Execution Attempt (CVE-2026-142748)](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-41-prebuilt-rules-8-19-41-summary.html), looks for IIS requests that combine a VB.NET compiler breakout with legacy multi-dot path traversal; five Linux reverse-shell and Busybox rules were also tuned. [8.19.40](https://www.elastic.co/guide/en/security/current/prebuilt-rules-downloadable-updates.html) on 8 Dec 2026 added 0 rules and updated 29. Enable only rules supported by local telemetry, then test and tune them.)
  3. ThreatDefence Agentic Attack Detections 2.16.0 https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.16.0 (11 Dec 2026: detections from two real cloud intrusions with anonymised labelled samples—stolen AWS IAM user keys/instance-role credentials and a stolen Azure deployment service principal—plus CLPZ framework coverage, AI assistant/editor settings-tampering, Splunk filter macros, OpenSearch/ElastAlert decoys, and ARTEX hunt fixes from AIR-DS-2026-001. Replay results are project-reported on those samples. [v2.15.1](https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.15.1) added FBI PSA I-120526-PSA addresses and `artex-auth-pentest`; corroborate cloud-hosted addresses before blocking. Enable only where telemetry supports the rules and tune locally.)
  4. Elastic Detection Rules agentic attack framework rules https://github.com/elastic/detection-rules/pull/7334 ([PR #7334](https://github.com/elastic/detection-rules/pull/7334), commit [5a9074b](https://github.com/elastic/detection-rules/commit/5a9074b), merged 22 Dec 2026) adds three production cross-platform rules and tunes one for agentic offensive frameworks: (1) higher-order ES|QL correlation rule *Agentic Attack Framework Source IP Observed in Another Detection Alert* correlating external source IPs across subsequent alerts; (2) host artifact rule *Agentic Offensive Framework Artifacts on a Host* detecting default files, command-line markers, and persistence names from ARTEX, CyberStrike, CyberStrikeAI, and Cairn (including the `com.apple.systemupdate` LaunchAgent mapped to T1036.005 and Windows web-server/runtime parents); (3) web probe marker rule *Agentic Offensive Framework Probe Marker in Web Request* detecting default URL markers from HexStrike, RedAmon, BugTraceAI, CyberStrikeAI, and ARTEX across web/Zeek logs; (4) tuning of *Potential Agentic Offensive Frameworks User Agent* to add RedAmon, BugTraceAI, numasec, HexStrike, and ARTEX variants. Default markers can be customized by operators and can trigger on authorized pentests or red-team exercises; validate telemetry coverage and tune against local authorized testing before alerting.)
