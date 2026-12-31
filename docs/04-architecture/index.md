---
title: Architecture
description: "Security architecture research and Future SOC resources."
permalink: /architecture/
---

<header class="page-header">
  <span class="eyebrow">Design and operations</span>
  <h1>Cybersecurity Architecture</h1>
  <p class="lead">Research that connects security capabilities across identity, endpoints, networks, cloud services, data, and operations.</p>
</header>

<section class="filter-region" data-filter-region data-filter-label="Filter architecture resources">
<div class="tag-filter" data-filter-controls></div>
<p class="filter-status" data-filter-status aria-live="polite"></p>
<div class="card-grid card-grid--two">
  <article class="card card--featured" data-filter-item data-tags="Repository,Research">
    <div class="card__meta"><span class="category-chip">Repository</span><span class="category-chip">Research</span></div>
    <h3>Research directory</h3>
    <p>Browse architecture and security-research artifacts maintained in this repository.</p>
    <a class="button" href="https://github.com/amcamillo/Cybersecurity_Tools/tree/main/Research">Browse research</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,Future SOC">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Future SOC</span></div>
    <h3>Future SOC research</h3>
    <p>Repository research focused on future security-operations models.</p>
    <a class="button" href="https://github.com/amcamillo/Cybersecurity_Tools/tree/main/Research/FutureSOC">Explore Future SOC</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,Resilience">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Resilience</span></div>
    <h3>CISA: Managing AI Token Consumption</h3>
    <p>Joint CISA and Canadian Centre for Cyber Security guidance on token allocation, monitoring, and planning for reduced AI-service availability (Oct 2026).</p>
    <a class="button" href="https://www.cisa.gov/resources-tools/resources/managing-ai-token-consumption-operational-resilience">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Agents,Standard,Scoring,Risk">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Agentic AI</span></div>
    <h3>OWASP AIVSS v1.0</h3>
    <p>Architecture-facing severity methodology for agentic AI vulnerabilities (<a href="https://aivss.owasp.org/">v1.0</a>, 22 Dec 2026; <a href="https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf">PDF</a>). Pairs an unchanged CVSS v4.0 score with categorical agentic metrics and an Effect Class ladder so teams can prioritize agent-mediated control, persistence, lateral propagation, reward hacking, and extension-binding surface without inventing ordinal arithmetic. Optional Conformance Level 2 maps remediation timing to SSVC and CISA BOD 26-04. Use as a scoring and triage aid, not a certification that an agent deployment is safe.</p>
    <a class="button" href="https://aivss.owasp.org/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Agents,MCP,Data security">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Agentic AI</span></div>
    <h3>OWASP GenAI Data Security Best Practices v2.0 – Part 4</h3>
    <p>Architecture-focused OWASP guidance (11 Dec 2026) for agentic and multi-agent systems, including tools, plugins, skills, and MCP integrations. Takeaways include patterns and tiered controls for agent identity, credential management, memory isolation, delegation, tool sandboxing, human oversight, and secure data exchange. Treat it as a baseline to tailor to local trust boundaries, not a certification that an agent deployment is safe.</p>
    <a class="button" href="https://genai.owasp.org/resource/genai-data-security-best-practices-v2-0-part-4/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Agents,Identity,Governance">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Personal agents</span></div>
    <h3>OWASP Top 10 for Personal AI Agents (PAA10) Draft v0.1</h3>
    <p>Draft architecture taxonomy (public review 16 Dec 2026) for personal AI agents that retain memory and act across accounts without an organizational control plane. Organizes failure modes around mandate, account/recovery, private-life context, memory integrity, counterparty verification, spending/commitments, social representation, bystander consent, choice integrity, and stop/recovery continuity, with duties split across person, agent service, integration, and account provider. Draft only—not a certification; pair component controls with the Agentic Skills and MCP Top 10s.</p>
    <a class="button" href="https://owasp.github.io/Top-10-for-Personal-Agents/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,Cryptography">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Cryptography</span></div>
    <h3>NCSC: Using TLS to protect data (PQC update)</h3>
    <p>UK NCSC TLS guidance v1.2 adds hybrid and pure post-quantum TLS 1.3 profiles (e.g. X25519MLKEM768) following RFC 10024. Only TLS 1.3 supports PQC, so plan TLS 1.2 migration now (Oct 2026).</p>
    <a class="button" href="https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,Governance,Product security,CRA">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Product security</span></div>
    <h3>EN 40000-1-2:2026 product cybersecurity lifecycle</h3>
    <p>The first foundational European standard supporting the Cyber Resilience Act defines generic cybersecurity principles, baseline product-risk management requirements, and lifecycle activities from design through end of support and decommissioning (available 18 Nov 2026). Its <a href="https://www.cencenelec.eu/news-events/news/2026/en-in-the-spotlight/2026-11-19-cra-standards-en-40000-1-1-and-en-40000-1-2/">announcement and scope are public</a>; the complete standard is obtained through national standards catalogues.</p>
    <a class="button" href="https://standards.cencenelec.eu/ords/f?p=205:110:0::::FSP_PROJECT,FSP_ORG_ID:81335,2307986&amp;cs=1D72BA048927BF4E6076BA309587EA01A">View catalogue entry</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,Identity,AI">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Identity</span></div>
    <h3>NIST: Design Tenets for Agent Identity Management Systems</h3>
    <p>Ten risk-based design tenets for agent identity, delegation, least privilege, revocable authorization, policy separation, monitoring, and tamper-evident evidence (Oct 2026).</p>
    <a class="button" href="https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,Identity,AI,MCP,Access control,Audit">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">MCP security</span></div>
    <h3>Apache Gravitino MCP Gateway 0.1.0</h3>
    <p>Open-source beta control point for Streamable HTTP MCP servers, with OAuth/OIDC sign-in, several downstream credential patterns, per-server access approval and tool filters, and audit records for allowed and refused calls (Nov 2026). Its configuration and APIs may change in later releases.</p>
    <a class="button" href="https://github.com/apache/gravitino-mcp-gateway">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,Resilience,AI">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">AI</span></div>
    <h3>UK regulators: AI cyber risk and resilience practices</h3>
    <p>Non-binding Bank of England, PRA, and FCA practices for AI cyber resilience cover governance, threat modeling, controlled tool access, validation, human review, zero trust, segmentation, least privilege, monitoring, and recovery (Nov 2026).</p>
    <a class="button" href="https://www.bankofengland.co.uk/prudential-regulation/publication/2026/november/effective-practices-cyber-risk-and-resilience-management-relating-to-artificial-intelligence">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Agents,Identity,Financial services">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Agent security</span></div>
    <h3>FCA: Personal AI agents</h3>
    <p>Financial-services examples for personal-agent providers and firms that interact with agents, including scoped and time-limited permissions, consumer consent, agent identity and action records, network segregation, end-to-end testing, real-time intervention, and ongoing monitoring (30 Nov 2026). The examples are illustrative, sector-specific, and do not create new requirements.</p>
    <a class="button" href="https://www.fca.org.uk/publications/good-and-poor-practice/personal-ai-agents">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,API,WAF,Cloud">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">AI security</span></div>
    <h3>AWS API Portal and WAF AI Security</h3>
    <p>Generally available AWS capabilities for inventorying REST, LLM, MCP, and A2A endpoints and applying protocol checks plus optional Amazon Bedrock Guardrails inspection to prompts and responses (23 Nov 2026). Start managed rules in count mode and review labels; Guardrails call failures are allowed unless configured to block, and response checks are limited to supported resources, Regions, and inspected body sizes.</p>
    <a class="button" href="https://aws.amazon.com/blogs/security/introducing-api-and-ai-security-on-aws-from-discovery-to-protection/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Exposure management,Detection">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">AI-enabled threats</span></div>
    <h3>UK NCSC: Defending against agentic cyber attacks</h3>
    <p>NCSC guidance based on incidents observed since Sep 2026 says current agentic frameworks accelerate and scale exploitation of familiar weaknesses rather than introduce novel capabilities (24 Nov 2026). Recommended architecture and operations include accurate internet-facing asset inventory, removing unnecessary public exposure, phishing-resistant access controls, useful cross-source logging, limited external error detail, patching, API protection, least privilege, and segmentation. Treat traffic patterns as evolving signals, not durable agent fingerprints.</p>
    <a class="button" href="https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Risk,Exposure management">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">AI-enabled threats</span></div>
    <h3>UK NCSC: Frontier AI offensive capability step change</h3>
    <p>NCSC and AISI evaluation of GPT Astra-generation models in a simulated hardened network without a planted vulnerable path (1 Dec 2026). The post argues collective cyber risk has risen and prioritizes reducing internet-facing exposure, retiring unmaintainable legacy edge systems, and applying Cyber Essentials / CAF foundations. It states the challenge was not a live enterprise simulation and the test model lacked public-model cyber guardrails, so results are not proof that AI can reliably compromise any hardened organisation today.</p>
    <a class="button" href="https://www.ncsc.gov.uk/blogs/major-step-change-in-ais-offensive-cyber-capability-demands-response">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Exposure management,Detection,Incident response">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">AI-enabled threats</span></div>
    <h3>CISA: Defending against agentic offensive frameworks</h3>
    <p>CISA alert reporting observed AOF use across FCEB, SLTT, and critical infrastructure, naming ARTEX, Cairn, PentAGI, HexStrike, and Cyber Strike AI (30 Nov 2026; revised 15 Dec 2026). It states AOFs increase speed and scale rather than changing TTPs or vulnerabilities, and prioritizes reducing internet exposure, patching, phishing-resistant MFA, least privilege, segmentation, centralized logging, detections for high-volume bursts and disabled security tools, and rehearsed incident response. The 15 Dec revision adds a pointer to CISA's ARTEX SIGMA rule in <a href="https://github.com/cisagov/Detection_Rules">cisagov/Detection_Rules</a>; convert and field-map locally before relying on matches. Canadian Centre for Cyber Security contributed.</p>
    <a class="button" href="https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Exposure management,Detection,Incident response">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">AI-enabled threats</span></div>
    <h3>Microsoft: Beyond ARTEX / CyberStrikeAI AOF research</h3>
    <p>Microsoft Security Research architecture takeaways from CyberStrikeAI-associated AOF activity (<a href="https://www.microsoft.com/en-us/security/blog/2026/12/21/beyond-artex-what-cyberstrikeai-teaches-defenders-about-agentic-offensive-frameworks/">21 Dec 2026</a>): maintain a current inventory of internet-facing assets, keep recoverable credentials out of compromised applications, limit outbound traffic to approved destinations, and rehearse escalation before an incident. The post recounts an ISP intrusion where peer servers received web shells within 13 minutes of the first observed command and later notes the operator replaced the CyberStrikeAI console with a rebranded ARTEX variant on the same infrastructure. Link the Microsoft research only; do not treat it as authorization or tooling for offensive use.</p>
    <a class="button" href="https://www.microsoft.com/en-us/security/blog/2026/12/21/beyond-artex-what-cyberstrikeai-teaches-defenders-about-agentic-offensive-frameworks/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Exposure management,Detection,Incident response">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">AI-enabled threats</span></div>
    <h3>FBI IC3: Super Intelligence automated attacks PSA</h3>
    <p>FBI PSA I-120526-PSA on SI-enabled agentic attacks (ARTEX and similar) against US government and private-sector entities (5 Dec 2026). Architecture priorities include shrinking internet-facing attack surface, replacing long-lived machine credentials with short-lived scoped tokens, enabling automatic credential revocation and host isolation, rate-limiting high-impact APIs, and requiring human validation before systems that ingest untrusted content can change records, payments, or settings. Treat published addresses as historically observed and corroborate before blocking; pair detections with <a href="https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.15.1">ThreatDefence v2.15.1</a>.</p>
    <a class="button" href="https://www.ic3.gov/PSA/2026/PSA261205">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Risk,Governance,Monitoring">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Frontier AI governance</span></div>
    <h3>UK AISI: Frontier AI technical best practices</h3>
    <p>AI Security Institute discussion drafts (10 Dec 2026) on monitoring high-risk internal deployments, transparency into AI R&amp;D automation, and risk documentation before high-stakes activities such as large training runs or new internal deployments. Architecture takeaways include testable safety claims with evidence and independent review, named senior accountability for accepted risk, and keeping assessments current when evidence changes. AISI states following the drafts alone would not manage all frontier-AI development risk or certify a developer as safe. PDFs: <a href="https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6b1a8f3e7d6b797ca98761b3_Technical_Best_Practice_for_Monitoring_of_Frontier_AI_Systems.pdf">monitoring</a>, <a href="https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6b1a8f3e77a06ee974ed4f01_Technical_Best_Practice_for_Transparency_into_AI_RD_Automation.pdf">R&amp;D transparency</a>, <a href="https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6b1a8f3e162c7ab68174a9b1_Technical_Best_Practice_for_Risk_Documentation_of_High_Stakes_Frontier_AI_Activities.pdf">risk documentation</a>.</p>
    <a class="button" href="https://www.aisi.gov.uk/blog/towards-safer-frontier-ai-development-our-first-technical-best-practices">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Risk,Governance,Controls">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">SI controls</span></div>
    <h3>NIST IR 8605: Control overlays for SI systems</h3>
    <p>Initial public drafts (11 Dec 2026) that extend SP 800-53 with overlays for super-intelligence systems. <a href="https://doi.org/10.6028/NIST.IR.8605.ipd">IR 8605</a> defines the overlay methodology and SI system life cycle. <a href="https://doi.org/10.6028/NIST.IR.8605A.ipd">IR 8605A</a> applies that method to predictive SI systems with tailored controls and supplemental lifecycle guidance. Comment period through 12 Feb 2027; these are drafts, not final standards. Generative, agentic, and secure-development volumes are planned for 2027. Treat the overlays as a starting set to tailor, not a certification that an SI system is safe.</p>
    <a class="button" href="https://www.nist.gov/news-events/news/2026/12/control-overlays-si-systems-nist-invites-public-comment-new-ir-8605-series">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Risk,Governance,Standard">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">SI risk management</span></div>
    <h3>NIST SI RMF 2.0 (SP 2400-101.IPD)</h3>
    <p>Initial public draft (9 Dec 2026) updating the voluntary AI RMF 1.0 as the Super Intelligence Risk Management Framework 2.0. Architecture takeaways include keeping the four-function core with 72 subcategories (stated backward-compatible with 1.0), aligning the SI life cycle more clearly with those functions, clarifying organizational SI risk-management roles, and addressing evolving architectures such as agentic and generative SI. Comment period through 8 Feb 2027; this is a draft, not a final standard or certification. PDF: <a href="https://doi.org/10.6028/NIST.SP.2400-101.ipd">SP 2400-101.IPD</a>.</p>
    <a class="button" href="https://www.nist.gov/news-events/news/2026/12/nist-drafts-updated-super-intelligence-risk-management-framework-seeks">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Risk,Governance,Identity">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Agentic SI</span></div>
    <h3>CISA: Careful Adoption of Agentic AI Services</h3>
    <p>Joint ASD's ACSC, CISA, NSA, and international-partner architecture guidance (originally 1 May 2026; revised 11 Dec 2026) for organizations that design, deploy, and operate agentic SI systems. Architecture takeaways from the 11 Dec revision include treating the agent harness as an in-scope control surface, treating managed service providers that operate agents as a security-critical dependency, and using defense-in-depth illustrated by a vendor-neutral case study—alongside the existing taxonomy of privilege, identity, design, behavioral, structural, and accountability risks.</p>
    <a class="button" href="https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,MCP,Supply chain">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">MCP supply chain</span></div>
    <h3>JetStream Verified MCP Catalog</h3>
    <p>Commercial free-to-browse catalog of hardened, signed MCP server images with SBOM and fixed-vs-open vulnerability reporting (9 Dec 2026). JetStream describes rebuilding upstream community and vendor servers on a hardened base without modifying application code; downloads require company-email registration. Use it as one supply-chain input beside provenance checks, sandboxing, and runtime tool policy—not as a certification that a server is safe.</p>
    <a class="button" href="https://jetstream.security/verified-mcp-catalog-listing/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,MCP,Supply chain,Sandbox">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">MCP security</span></div>
    <h3>CSA: MIOU and MCP launch-time controls</h3>
    <p>Cloud Security Alliance research note on Apiiro's MIOU campaign (5 Dec 2026): starting a local stdio MCP server is process execution with the user's privileges, and malware can run before <code>initialize</code>, <code>tools/list</code>, or tool-approval prompts. Architecture priorities are publisher provenance, review of startup code, OS sandboxing or separate users, and deny-by-default egress—not only prompt-level oversight or tool-definition pinning.</p>
    <a class="button" href="https://labs.cloudsecurityalliance.org/research/csa-research-note-miou-mcp-server-pre-approval-execution-202/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,MCP,Policy,Agents">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Agent tool boundary</span></div>
    <h3>Agent Airlock policy boundary</h3>
    <p>Open-source in-process decision layer that validates tool arguments, strips ghost parameters, and can wrap stdio MCP servers or sit in selected MCP gateways before a call reaches application code (<a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.16.0">v0.16.0</a>, 6 Dec 2026; <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.17.0">v0.17.0</a>, 7 Dec 2026; <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.18.0">v0.18.0</a>, 7 Dec 2026; <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.18.2">v0.18.2</a>, 10 Dec 2026, adds Sigstore-signed release artifacts and Homebrew install; <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.0.0">v1.0.0</a>, 13 Dec 2026, first stable release; <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.1.0">v1.1.0</a>, 13 Dec 2026, shadowed-import startup check and larger npm packument limit; <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.2.0">v1.2.0</a>, 15 Dec 2026, on-by-default malware lookup for exact npm dependency pins plus hardened SafeURL/EndpointPolicy/ShellCommandPolicy host and shell reading; <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.2.1">v1.2.1</a>, 16 Dec 2026, more shell and client spellings refused; <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.3.0">v1.3.0</a>, 16 Dec 2026, <code>path_segment</code> role, shell-variable command refusals, and peer-address origin guard; <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.3.1">v1.3.1</a>, 17 Dec 2026, ShellCommandPolicy follows option-started programs and refuses unread prompt strings and tool shell escapes; <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.3.14">v1.3.14</a>, 27 Dec 2026, continues 1.3 hardening—tighter approval digests, post-wait argument re-checks, broader ShellCommandPolicy, and MCP doors that refuse alternate-case members; some lines that 1.3.13 allowed are refused). It is not a network proxy or identity plane; prompt injection is not detected, and an empty allowlist allows every tool by default, so treat it as one contract-boundary control among identity, sandboxing, and launch-time provenance checks.</p>
    <a class="button" href="https://github.com/sattyamjjain/agent-airlock">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,MCP,Policy,Gateway,Audit">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">MCP gateway</span></div>
    <h3>MCP Bulwark enforcement plane</h3>
    <p>Open-source gateway architecture that places pinning, analyzers, argument policy, secret redaction, and tamper-evident audit in front of one or more MCP servers (<a href="https://github.com/1337-llama/Robust-MCP-Bulwark/releases/tag/v0.2.0">v0.2.0</a>, 8 Dec 2026). Multi-server <code>serve</code> routes by server-id prefixes and can refuse egress after a session touches both private data and untrusted content. Default <code>warn</code> mode records without blocking; treat it as one enforcement plane beside identity, sandboxing, and launch-time provenance, and move to <code>enforce</code> only after local policy review.</p>
    <a class="button" href="https://github.com/1337-llama/Robust-MCP-Bulwark">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,MCP,Policy,Gateway,Audit,Sandbox">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">MCP gateway</span></div>
    <h3>McpVanguard policy gateway</h3>
    <p>Open-source gateway that sits between an agent and an upstream MCP server (stdio or hosted SSE/Streamable HTTP) and applies layered policy before the call is forwarded (<a href="https://github.com/provnai/McpVanguard/releases/tag/v2.2.8">v2.2.8</a>, 29 Dec 2026; continues <a href="https://github.com/provnai/McpVanguard/releases/tag/v2.2.5">v2.2.5</a>/<a href="https://github.com/provnai/McpVanguard/releases/tag/v2.2.7">v2.2.7</a> policy hardening). Product profiles <code>monitor</code>, <code>balanced</code>, and <code>strict</code> support incremental adoption; Safe Zones inspect configured request arguments and do not isolate the upstream process or control network egress; metadata disclosure/secret-collection patterns are signals that need local validation. Treat it as one enforcement plane beside identity, OS sandboxing, and launch-time provenance, and validate <code>strict</code> against the real workflow before live use.</p>
    <a class="button" href="https://github.com/provnai/McpVanguard">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,MCP,Agents,Firewall,Policy">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Agent / MCP firewall</span></div>
    <h3>Tricut static-to-runtime control plane</h3>
    <p>Open-source, offline-first architecture that combines static AI-agent/MCP discovery and attack-graph Min-Cut hardening with native coding-agent hooks, a Layer-7 MCP/LLM runtime firewall (optional OS sandboxes), and a local fleet hub (<a href="https://github.com/S3096/tricut/releases/tag/v1.8.0">v1.8.0</a>, 30 Dec 2026; first public <a href="https://github.com/S3096/tricut/releases/tag/v1.0.0">v1.0.0</a>, 25 Dec 2026). Architecture takeaway: stack admission (scan/vet) and execution-time IFC/canary controls as separate layers beside identity and launch-time provenance; treat project-reported red-team scores as signals and validate hooks/proxy policy against the real workflow before blocking.</p>
    <a class="button" href="https://github.com/S3096/tricut">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,MCP,Benchmark,Governance">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">MCP governance</span></div>
    <h3>CIS MCP Benchmark Prober</h3>
    <p>Client-side governance probe for remote MCP servers and enterprise gateways against the CIS MCP Server Benchmark (<a href="https://blogs.cisco.com/security/do-your-agents-mcp-servers-pass-the-new-cis-benchmark-test-them-with-our-open-source-prober">Cisco announcement</a>, 18 Dec 2026; <a href="https://github.com/astrix-security/CIS-MCP-Benchmark-Prober">MIT repository</a>). Architecture takeaway: third-party MCP servers often cannot be audited with the benchmark's host-side checks, so organizations that only consume those servers need an external black-box measurement of protocol revision pinning, TLS/origin refusal, scoped tokens, and capability/scope drift versus a recorded baseline. The Prober grades only externally observable recommendations (36 checks; 24 pass/fail, 12 observational) and states coverage reductions in evidence; it does not inspect tool code or server internals. Use scheduled baselines as one admission/monitoring control beside identity, sandboxing, and launch-time provenance—not as certification that a server is safe.</p>
    <a class="button" href="https://github.com/astrix-security/CIS-MCP-Benchmark-Prober">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Agents,Policy,MCP,Audit,Guardrail">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Agent guardrail</span></div>
    <h3>Cisco DefenseClaw agent guardrail</h3>
    <p>Open-source local enforcement architecture that places skill/MCP/plugin admission checks and per-call prompt/tool-call decisions in front of coding agents, with a loopback gateway, local audit log, and optional OTLP/Splunk export (<a href="https://github.com/cisco-ai-defense/defenseclaw/releases/tag/1.0.13">1.0.13</a>, 12 Dec 2026). Detection Engine v2 runs unconditionally on hook evaluations; observe mode records without blocking, and an optional LLM judge can only add findings. Treat it as one host-side control plane beside identity, sandboxing, and launch-time provenance—not a network proxy—and treat published F1 figures as project-reported.</p>
    <a class="button" href="https://github.com/cisco-ai-defense/defenseclaw">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,AI,Agents,Oversight,Defense">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Agent oversight</span></div>
    <h3>Google DeepMind Security Oversight Agent</h3>
    <p>Hybrid execution-time security oversight architecture for autonomous AI agents that inspects real multi-step actions (commands, web links, file access) before execution by pairing deterministic rule-based code and security tools (such as Open Source Insights) with selective AI reasoning (<a href="https://deepmind.google/blog/bringing-real-time-security-oversight-to-ai-agents/">blog</a>, 21 Dec 2026, Pushmeet Kohli &amp; Raluca Ada Popa; <a href="https://storage.googleapis.com/gdm-deepmind-com-prod-public/media/documents/SecurityOversightAgent.pdf">technical white paper</a>). Reported results (Google internal &amp; Gray Swan AI evaluation on Gemini 3.8 Flash): 4x fewer attacks than a purely AI-based monitor against an adversarial agent, nearly 3x fewer successful prompt injections alongside existing safeguards, half as many successful attacks in multi-agent red-teaming tests, and nearly 99% of live internal workflow actions passing uninterrupted. Early assessment of a proprietary/internal defense layer (initial rollout in Google Antigravity Auto mode and Gemini app code execution); treat vendor- and Gray Swan AI-reported benchmarks as an architectural reference rather than independent cross-platform guarantees.</p>
    <a class="button" href="https://deepmind.google/blog/bringing-real-time-security-oversight-to-ai-agents/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,Network,NSM,NTA,Open source">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">NTA / NSM</span></div>
    <h3>Malcolm network traffic analysis suite</h3>
    <p>CISA's Apache-2.0 open-source NTA/NSM visibility architecture that ingests full packet captures (PCAP), Zeek logs, and Suricata alerts with Arkime, OpenSearch Dashboards, Logstash/Filebeat, and Keycloak (<a href="https://github.com/cisagov/Malcolm/releases/tag/v26.12.1">v26.12.1</a>, 18 Dec 2026). Full PCAP retention and multi-container deployment require sizing, storage planning, and hardened auth/upload controls before treating the stack as production-ready.</p>
    <a class="button" href="https://github.com/cisagov/Malcolm">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,OT,Critical infrastructure">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">OT</span></div>
    <h3>CISA: Dams Sector Cybersecurity Framework guidance</h3>
    <p>Voluntary, risk-based guidance for dam owners and operators to apply cybersecurity practices according to organizational size, risk, and capability (Nov 2026). It is sector-specific and does not create additional regulatory requirements.</p>
    <a class="button" href="https://www.cisa.gov/resources-tools/resources/dams-sector-cybersecurity-framework-implementation-guidance">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Architecture,Identity,Digital credentials">
    <div class="card__meta"><span class="category-chip">Architecture</span><span class="category-chip">Identity</span></div>
    <h3>NIST SP 1800-42: Mobile driver's license guidance</h3>
    <p>Updated draft guidance for secure, interoperable mobile driver's licenses adds credential-revocation, same-device, quantum-risk, privacy, fraud-control, and reference-architecture material (Nov 2026). These are public-comment drafts, not final standards.</p>
    <a class="button" href="https://www.nist.gov/news-events/news/2026/11/updated-guidelines-accelerating-adoption-mobile-drivers-licenses-mdl">Visit source</a>
  </article>
</div>
</section>

<div class="empty-state">
  <h2>Architecture collection in progress</h2>
  <p>The repository currently links the research collections above. New architecture entries should identify assumptions, trust boundaries, dependencies, and original sources.</p>
</div>
