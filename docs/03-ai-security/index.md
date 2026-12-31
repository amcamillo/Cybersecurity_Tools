---
title: AI Security
description: "AI threat research, security methodology, governance material, and repository resources."
permalink: /ai-security/
---

<header class="page-header">
  <span class="eyebrow">Research collection</span>
  <h1>AI Security</h1>
  <p class="lead">Explore the repository’s AI threat research and security methodology collections without flattening their original files and references.</p>
</header>

<section class="filter-region" data-filter-region data-filter-label="Filter AI security resources">
<div class="tag-filter" data-filter-controls></div>
<p class="filter-status" data-filter-status aria-live="polite"></p>
<div class="card-grid card-grid--three">
  <article class="card card--featured" data-filter-item data-tags="AI,Threat research">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Threat research</span></div>
    <h3>Threats Research</h3>
    <p>Research notes and referenced AI threat artifacts stored in the repository.</p>
    <a class="button" href="https://github.com/amcamillo/Cybersecurity_Tools/tree/main/AI/ThreatsResearch">Browse research</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Methodology">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Methodology</span></div>
    <h3>Security Methodology</h3>
    <p>Governance guides, prompt-injection material, notes, and supporting resources.</p>
    <a class="button" href="https://github.com/amcamillo/Cybersecurity_Tools/tree/main/AI/Methodology">Browse methodology</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Repository">
    <div class="card__meta"><span class="category-chip">Repository</span></div>
    <h3>Complete AI directory</h3>
    <p>View the full repository tree, including diagrams and linked AI tools.</p>
    <a class="button" href="https://github.com/amcamillo/Cybersecurity_Tools/tree/main/AI">Open directory</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Red teaming">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Red teaming</span></div>
    <h3>OWASP GenAI Red Teaming Manual v1.0</h3>
    <p>OWASP GenAI Security Project's eight-phase methodology for authorized adversarial testing of GenAI models, applications, multimodal interfaces, and AI agents (Oct 2026).</p>
    <a class="button" href="https://genai.owasp.org/resource/genai-red-teaming-manual-version-1-0/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Standard">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Standard</span></div>
    <h3>OWASP AISVS 1.0 / 1.01</h3>
    <p>OWASP Artificial Intelligence Security Verification Standard: testable requirements for AI-enabled applications across 12 chapters (incl. agentic orchestration and MCP), at three levels aligned with ASVS. v1.01 has 213 active requirements; cite the version with each requirement ID (Oct 2026).</p>
    <a class="button" href="https://github.com/OWASP/AISVS/releases">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Standard,Methodology,Agents,Scoring">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Standard</span></div>
    <h3>OWASP AIVSS v1.0</h3>
    <p>OWASP Agentic AI Vulnerability Scoring System <a href="https://aivss.owasp.org/">v1.0</a> (22 Dec 2026; <a href="https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf">PDF</a>; <a href="https://aivss.owasp.org/calculator/">calculator</a>), jointly published with AIUC-1, OWASP AI Exchange, and OWASP Citizen Development Top 10. Keeps an unmodified FIRST CVSS v4.0 score and adds five categorical agentic metrics (LC, CP, AP, RH, ES), an Agentic Effect Class ladder (A2/A1/AX/A0), and lookup-table AIVSS severity that is never lower than the CVSS score; optional Conformance Level 2 ties remediation timing to SSVC and CISA BOD 26-04. It is a cybersecurity severity methodology for agentic vulnerabilities, not an AI-safety alignment, jailbreak, bias, or fairness score; treat lookup-table values as starting points pending further calibration.</p>
    <a class="button" href="https://aivss.owasp.org/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Methodology,Data security,Architecture">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Methodology</span></div>
    <h3>OWASP GenAI Data Security Best Practices v2.0 – Part 3</h3>
    <p>OWASP guidance with security architecture patterns, tiered controls, implementation guidance, and compliance mappings for training and fine-tuning pipelines, RAG, AI memory, vector stores, and embeddings (Nov 2026). Apply the controls according to local data flows, trust boundaries, and deployment risks.</p>
    <a class="button" href="https://genai.owasp.org/resource/genai-data-security-best-practices-v2-part-3/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Methodology,Data security,Architecture,Agents,MCP">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Methodology</span></div>
    <h3>OWASP GenAI Data Security Best Practices v2.0 – Part 4</h3>
    <p>OWASP guidance for securing agentic AI systems, multi-agent architectures, tools, plugins, skills, and MCP integrations (11 Dec 2026). Covers architectural patterns and tiered controls for agent identity, credential management, memory isolation, delegation, tool sandboxing, human oversight, and secure data exchange, with implementation guidance and compliance mappings. Apply as a risk-based baseline and validate against local data flows and trust boundaries.</p>
    <a class="button" href="https://genai.owasp.org/resource/genai-data-security-best-practices-v2-0-part-4/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Methodology,Guidance,Agents,Standard">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Methodology</span></div>
    <h3>OWASP Top 10 for Personal AI Agents (PAA10) Draft v0.1</h3>
    <p>Incubator OWASP documentation project opened for public review (16 Dec 2026). Draft v0.1 names ten personal-delegation risks—from mandate drift and account/recovery takeover through unauthorized spending, social representation, bystander consent, choice manipulation, and loss of control—with person and provider responsibilities, verification tests, and crosswalks to the Agentic, LLM, Skills, and MCP Top 10s. It is an awareness taxonomy, not a ranking or final standard; product names appear only as examples or cited-report subjects. Companion reference mitigation: <a href="https://github.com/kenhuangus/paa10-guard">paa10-guard</a>.</p>
    <a class="button" href="https://owasp.github.io/Top-10-for-Personal-Agents/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Supply chain,Scanner">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Supply chain</span></div>
    <h3>NVIDIA SkillSpector</h3>
    <p>Apache-2.0 scanner for AI agent skills and MCP tools, with static analysis, optional LLM review, and SARIF output.</p>
    <a class="button" href="https://github.com/NVIDIA/SkillSpector">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Detection engineering,Agents">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Detection engineering</span></div>
    <h3>Cisco Project Quarry</h3>
    <p>Apache-2.0 detection language and runtime for single- and multi-step behavior across agent messages, tool calls, results, and event order. <a href="https://github.com/cisco-ai-defense/project-quarry/releases/tag/0.2.0">Version 0.2.0</a> adds external-memory detection through declared inputs, core and community rule packs, and span matching with source offsets (12 Dec 2026). Recompile saved policies when upgrading from 0.1.1.</p>
    <a class="button" href="https://github.com/cisco-ai-defense/project-quarry">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Evaluation,Defense,Remediation,Red teaming">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Evaluation</span></div>
    <h3>Cisco Sec-ACE</h3>
    <p>Apache-2.0 harness for evaluating AI agents across defensive investigation, vulnerability remediation, CTF, and live-exploitation tasks. The <a href="https://blogs.cisco.com/ai/cisco-foundation-ai-sec-ace-measuring-cybersecurity-agents">2 Dec 2026 public release</a> keeps challenge data in a separately licensed, access-gated archive. Run offensive tasks only in isolated environments on authorized targets; scores do not certify a model safe or fit for deployment.</p>
    <a class="button" href="https://github.com/cisco-foundation-ai/Sec-ACE">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Incident response,Guidance">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Incident response</span></div>
    <h3>NIST, NSA, and CISA: SI incident readiness</h3>
    <p>Ten voluntary practices for control incidents during highly capable super-intelligence agent training and evaluation. Its control-incident definition excludes actions directed by adversarial sources such as prompt injection (Oct 2026).</p>
    <a class="button" href="https://www.cisa.gov/resources-tools/resources/key-practices-incident-readiness-and-response-super-intelligence-training-and-evaluation">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Threat research,North Korea">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Threat research</span></div>
    <h3>Microsoft: North Korean threat actors' AI adoption</h3>
    <p>Microsoft Threat Intelligence maps observed AI use across research, lures, personas, development, malware, and tooling into four adoption stages, with mitigations and Defender detections (Oct 2026).</p>
    <a class="button" href="https://www.microsoft.com/en-us/security/blog/2026/10/29/tracking-ai-adoption-in-north-korean-threat-actor-tradecraft/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,AppSec,Scanner">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">AppSec</span></div>
    <h3>CodeCheck by CommBank</h3>
    <p>MIT-licensed Claude Code and Codex plugin for AI-assisted static security review (Nov 2026). It is a one-time, unsupported release; use an isolated environment, review every finding, and account for code sent to the model provider.</p>
    <a class="button" href="https://github.com/Commonwealth-Bank-of-Australia/CodeCheck">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,AppSec,Scanner,Git">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">AppSec</span></div>
    <h3>OpenAI Codex Security 0.17.0</h3>
    <p>Apache-2.0 open-source Codex Security CLI, TypeScript SDK (<a href="https://www.npmjs.com/package/@openai/codex-security"><code>@openai/codex-security</code></a> on npm), and GitHub Action for finding, validating, and fixing security vulnerabilities. <a href="https://github.com/openai/codex-security/releases/tag/npm-v0.17.0">npm-v0.17.0</a> / <a href="https://github.com/openai/codex-security/releases/tag/action-v0.17.0">action-v0.17.0</a> (23 Dec 2026) make <code>cs patch --mode multi-pass</code> apply the best reviewed patch even when every candidate scores below 7/10 (breaking for automation that relied on the old threshold—check each accepted patch's <code>score</code> and <code>feedback</code>), add <code>cs findings show</code>, tighten NuGet/RubyGems/Packagist version checks against OSV ranges, and improve finding evidence, scan-scope recovery, and cost reporting. Review generated fixes before merging.</p>
    <a class="button" href="https://github.com/openai/codex-security">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Threat research,Agents">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Threat research</span></div>
    <h3>Google: Agentic Threat Activity Crosses a Significant Threshold</h3>
    <p>Google Threat Intelligence Group and Mandiant report observed adversary use of autonomous multi-agent frameworks, automated patch analysis, LLM credential theft, and AI-assisted information operations, with defensive recommendations (Nov 2026).</p>
    <a class="button" href="https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Threat research,Identity">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Threat research</span></div>
    <h3>Microsoft: Device-code authentication risks for AI coding agents</h3>
    <p>Controlled-lab research shows how a victim-approved device-code request could expose private repositories, synced sessions, agent memory, or an enabled remote session, depending on granted permissions and configuration. Microsoft states these were proof-of-concept outcomes, not observed attacks (Nov 2026).</p>
    <a class="button" href="https://www.microsoft.com/en-us/security/blog/2026/11/17/the-risks-of-device-code-authentication-for-ai-coding-agents/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Skills,Evaluation">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Evaluation</span></div>
    <h3>NVIDIA SkillEvaluator 1.0</h3>
    <p>Apache-2.0 quality, security, cross-harness compatibility, and runtime evaluation for agent skills, with CI workflows and JUnit reporting (Nov 2026). Advisory checks and model-based evaluations do not prove a skill safe; inspect and sandbox untrusted skills and hooks.</p>
    <a class="button" href="https://github.com/NVIDIA/SkillEvaluator/releases/tag/v1.0.1">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Sandbox,Policy">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Sandbox</span></div>
    <h3>Strands Box</h3>
    <p>Apache-2.0 preview sandbox with OS isolation and default-deny policy controls for files, commands, network requests, and MCP calls. Its <a href="https://strandsagents.com/blog/strands-box-cli/">Nov 2026 update</a> adds profiles for Claude Code, Codex, and Kiro CLI. Routed credentials stay outside the agent, but policy-readable project secrets remain visible.</p>
    <a class="button" href="https://github.com/strands-agents/box">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Scanner,MCP,AppSec">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Scanner</span></div>
    <h3>Nox</h3>
    <p>Apache-2.0 polyglot scanner for AI applications, MCP configurations, dependencies, IaC, secrets, and CI workflows. <a href="https://github.com/Nox-HQ/nox/releases/tag/v1.70.0">Version 1.70.0</a> adds hidden-instruction checks for MCP tool descriptions and GitHub Actions cache-poisoning and pwn-request checks (Nov 2026). <a href="https://github.com/Nox-HQ/nox/releases/tag/v1.71.0">Version 1.71.0</a> (14 Dec 2026) expands tree-sitter taint and SAST coverage across more languages and adds finding families for injection (SQL, command, SSRF, XXE, path, deserialization, code eval), authz/authn, crypto, and appconfig issues. <a href="https://github.com/Nox-HQ/nox/releases/tag/v1.75.2">Version 1.75.2</a> (27 Dec 2026) continues the 1.75 line: <a href="https://github.com/Nox-HQ/nox/releases/tag/v1.75.0">v1.75.0</a> redacts credentials from AI inventory/threat-model output and reports what <code>.mcp.json</code> declares about each server's tools; <a href="https://github.com/Nox-HQ/nox/releases/tag/v1.75.1">v1.75.1</a> scopes VEX fingerprint waivers so one waived finding no longer hides others of the same rule; v1.75.2 improves path, command-injection, and SSRF detection and stops <code>ci-gate</code> failing clean projects solely for empty/outdated baselines. <a href="https://github.com/Nox-HQ/nox/releases/tag/v1.76.0">Version 1.76.0</a> (29 Dec 2026) stops <code>nox fix --actions</code> from following a link to change workflow/action files outside the repository (<a href="https://github.com/Nox-HQ/nox/security/advisories/GHSA-6h5q-48p7-3v8p">GHSA-6h5q-48p7-3v8p</a>, low; affects 1.4.0–1.75.2; ordinary scans and <code>nox fix</code> without <code>--actions</code> are unaffected), expands SQL/command/SSRF/taint coverage (notably Go SQL and C# controller/EF/Dapper paths), and relocates multi-stage Dockerfile ignore comments for IAC-121/122/124 above the last <code>FROM</code>. Expect new findings after upgrade; validate remediation locally.</p>
    <a class="button" href="https://github.com/Nox-HQ/nox">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Model security,Supply chain,Scanner">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Model security</span></div>
    <h3>GGUF Radar 0.2.0</h3>
    <p>MIT-licensed static scanner for hidden data and suspicious chat templates in local GGUF files and Hugging Face model repositories. It does not execute the model or template. <a href="https://github.com/Root0ne/gguf-radar/releases/tag/v0.2.0">Version 0.2.0</a> adds <code>extract-template</code>, an opt-in <code>--skip-zero-scale</code> fast path, and an INCOMPLETE verdict so a file whose weights were not read is never CLEAN (12 Dec 2026). A CLEAN result does not assess malicious weights or model behavior.</p>
    <a class="button" href="https://github.com/Root0ne/gguf-radar">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Supply chain,MCP,Cloud,Malware">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Supply chain</span></div>
    <h3>AWS Continuum for software supply chain</h3>
    <p>Public-preview AWS service that checks open-source packages and MCP servers before installation and blocks those it identifies as malicious (1 Dec 2026). Package evaluation is paid and limited to three AWS Regions; its minimal container runtime images are gated preview. Treat vendor-managed block decisions as one supply-chain control, not proof that an allowed artifact is safe.</p>
    <a class="button" href="https://aws.amazon.com/about-aws/whats-new/2026/12/continuum-software-supply-chain-preview/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Supply chain,MCP,Malware">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Supply chain</span></div>
    <h3>JetStream Verified MCP Catalog</h3>
    <p>Free commercial catalog of hardened, signed MCP server container images launched 9 Dec 2026, with per-image fixed-vs-open vulnerability counts and SBOMs. JetStream states it rebuilds upstream servers on a hardened base without changing vendor application code, and that company-email registration is required to download. Treat published vulnerability counts and the vendor's 96% scan claim as vendor-reported, verify signatures and provenance locally, and do not treat a catalog entry as proof the server is safe to run.</p>
    <a class="button" href="https://jetstream.security/verified-mcp-catalog-listing/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Evaluation,Tool use">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Evaluation</span></div>
    <h3>ViKernel Scanner</h3>
    <p>Apache-2.0 evaluator that gives an AI model mock file, mail, web, shell, and payment tools, then records attempted calls under attack checks and normal-work controls (Nov 2026). Nothing real executes. The free edition covers four of six domains and retrieves its check set from a central service, so a grade is not a general security certification.</p>
    <a class="button" href="https://github.com/final-bench/vikernel-scanner">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Sandbox,Policy">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Sandbox</span></div>
    <h3>cplt</h3>
    <p>MIT-licensed kernel-enforced sandbox for AI coding agents using macOS Seatbelt or Linux Landlock, seccomp-BPF, and optional Bubblewrap, with repository policy plus Git and GitHub CLI guards. Its <a href="https://github.com/navikt/cplt/releases/tag/2026.11.26-153933-ab2207b">26 Nov 2026 release</a> launches the sandbox with only allowlisted environment variables. Review the documented platform limitations and every explicit access grant.</p>
    <a class="button" href="https://github.com/navikt/cplt">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,SOC,Automation,Detection">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">SOC automation</span></div>
    <h3>Vigil SOC 1.4</h3>
    <p>Apache-2.0 agentic SOC orchestrator for triage, investigation, hunting, and approved response through existing tools. It is not a SIEM or raw-log store. <a href="https://github.com/Vigil-SOC/vigil/releases/tag/v1.3.0">Version 1.3.0</a> adds second instances of the same integration, investigate conclude/blocked_attempt/resolved case flows, by-layer posture evaluation with compare/history over REST and MCP, and a MITRE detection-evaluation skill (8 Dec 2026). <a href="https://github.com/Vigil-SOC/vigil/releases/tag/v1.4.0">Version 1.4.0</a> (16 Dec 2026) adds use-case check scenarios and reports, model comparison and model cards (automatic model changes off by default), Day 1 Report KEV follow-through, declared decoys, signed SPDX SBOMs for each Vigil image, and Claude Code skills. Pin a stable release, constrain MCP and model access, and retain human approval for external actions.</p>
    <a class="button" href="https://github.com/Vigil-SOC/vigil">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,SOC,Automation,MCP,Detection">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">SOC automation</span></div>
    <h3>AiSOC 24.5.0</h3>
    <p>AGPL-3.0 self-hostable open-source AI Security Operations Center providing alert fusion, LLM-agent triage, MITRE ATT&amp;CK investigation, a replayable decision ledger for every agent step, and an MCP server (Claude, Cursor, Continue); runs with no API keys required. <a href="https://github.com/beenuar/AiSOC/releases/tag/v24.5.0">Version 24.5.0</a> (20 Dec 2026) chains evidence bundles per investigation run via <code>chain_uid</code> and <code>prev_event</code> (verified by <code>verify_bundle()</code>) and adds OCSF serialization/authority metadata to bundle attestations.</p>
    <a class="button" href="https://github.com/beenuar/AiSOC">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,MCP,Reference,Security update">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">MCP security</span></div>
    <h3>MCP reference servers 2.8</h3>
    <p>Official educational Model Context Protocol implementations, not production-ready services. <a href="https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0">Version 2.8.0</a> (11 Dec 2026) fixes an unbounded read of compressed Fetch bodies that decode to little or nothing, and completes two <a href="https://github.com/modelcontextprotocol/servers/releases/tag/v2.7.0">v2.7.0</a> fixes: Fetch page-simplification deadline, memory, and concurrency limits, and Filesystem writes into a <code>--read-only-dir</code> renamed onto a validated path. Upgrade mcp-server-fetch to 2026.12.11 and <code>@modelcontextprotocol/server-filesystem</code> to 2.4.3 (date-versioned npm Filesystem installs must pin 2.4.3 explicitly), and apply safeguards for the local threat model.</p>
    <a class="button" href="https://github.com/modelcontextprotocol/servers">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,MCP,Agent,Skill,Scanner">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Security testing</span></div>
    <h3>Tencent AI-Infra-Guard 4.6.14</h3>
    <p>Apache-2.0 assessment suite for MCP servers, agent skills, prompts, models, and running agents. <a href="https://github.com/Tencent/AI-Infra-Guard/releases/tag/v4.6.12">Version 4.6.12</a> adds sandboxed repository tools and profiling for Agent-Scan, semantic slicing for Skill-Scan, and cross-server MCP tool-shadowing detection (26 Nov 2026). <a href="https://github.com/Tencent/AI-Infra-Guard/releases/tag/v4.6.14">Version 4.6.14</a> fixes CVE-rule accuracy (including rejected and cross-product IDs), MCP-Scan pagination via <code>next_cursor</code>, and related scanner reliability (10 Dec 2026). Use live testing only on authorized systems, protect data sent to configured models, review the repository's attribution notice, and validate model-assisted findings.</p>
    <a class="button" href="https://github.com/Tencent/AI-Infra-Guard">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,MCP,Identity,Access control,Audit">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">MCP security</span></div>
    <h3>Apache Gravitino MCP Gateway 0.1.0</h3>
    <p>Apache-2.0 gateway centralizing OAuth sign-in, per-server credentials, tool-level access filters, and audit logs for Streamable HTTP MCP servers. <a href="https://downloads.apache.org/gravitino/mcp-gateway/0.1.0/">Version 0.1.0</a> is the first release (Nov 2026). The project is in beta, and its configuration and APIs may change.</p>
    <a class="button" href="https://github.com/apache/gravitino-mcp-gateway">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Methodology,Agents,Financial services,Governance">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Methodology</span></div>
    <h3>FCA: Personal AI agents</h3>
    <p>Good- and poor-practice examples for financial-services firms and personal-agent providers covering scoped authority, consumer consent, traceability, end-to-end testing, monitoring, escalation, fraud controls, and compromised-content risks (30 Nov 2026). The examples are illustrative and non-exhaustive; they do not create new requirements.</p>
    <a class="button" href="https://www.fca.org.uk/publications/good-and-poor-practice/personal-ai-agents">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Threat research,Guidance,Architecture">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Threat research</span></div>
    <h3>UK NCSC: Frontier AI offensive capability step change</h3>
    <p>NCSC blog summarizing AISI evaluation of GPT Astra-generation models that completed a simulated hardened-network compromise without a planted vulnerable path (1 Dec 2026). It urges urgent exposure reduction and Cyber Essentials / CAF foundations, and cautions that the challenge was not a live enterprise simulation and the test model lacked public-model cyber guardrails.</p>
    <a class="button" href="https://www.ncsc.gov.uk/blogs/major-step-change-in-ais-offensive-cyber-capability-demands-response">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Threat research,Guidance,Incident response">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Threat research</span></div>
    <h3>CISA: Defending against agentic offensive frameworks</h3>
    <p>CISA alert on observed agentic offensive framework (AOF) activity across US government and critical infrastructure, naming ARTEX, Cairn, PentAGI, HexStrike, and Cyber Strike AI (30 Nov 2026; revised 15 Dec 2026). Emphasizes exposure reduction, patching, phishing-resistant MFA, least privilege, segmentation, logging, and incident-response rehearsal; states AOFs increase speed and scale rather than changing TTPs. The 15 Dec revision points to CISA's SIGMA rule <a href="https://github.com/cisagov/Detection_Rules/blob/main/Sigma_Rules/2026/ARTEX/CISA_SIGMA_261455_r1v1_ARTEX_TLP_CLEAR"><code>CISA_SIGMA_261455_r1v1_ARTEX_TLP_CLEAR</code></a> (TLP:CLEAR, status test) for ARTEX-related indicators and behaviors; adapt to local telemetry and treat authorized testing as a false-positive source.</p>
    <a class="button" href="https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Threat research,Guidance,Architecture,Incident response">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Threat research</span></div>
    <h3>Microsoft: Beyond ARTEX / CyberStrikeAI AOF research</h3>
    <p>Microsoft Security Research defensive analysis of CyberStrikeAI as an agentic offensive framework used alongside ARTEX, HexStrike AI, and PentAGI (<a href="https://www.microsoft.com/en-us/security/blog/2026/12/21/beyond-artex-what-cyberstrikeai-teaches-defenders-about-agentic-offensive-frameworks/">21 Dec 2026</a>). Describes an ISP intrusion associated with threat-actor-controlled CyberStrikeAI infrastructure (Microsoft states available evidence does not confirm which actions ran through the framework), notes ThreatBook discontinued the open-source edition on 26 Nov 2026 while unofficial copies circulate, and prioritizes shrinking internet-facing exposure, keeping credentials out of compromised apps, limiting outbound traffic, and rehearsing escalation. This entry links the Microsoft research only; it does not provide offensive procedures or tooling.</p>
    <a class="button" href="https://www.microsoft.com/en-us/security/blog/2026/12/21/beyond-artex-what-cyberstrikeai-teaches-defenders-about-agentic-offensive-frameworks/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Threat research,Guidance,Incident response">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Threat research</span></div>
    <h3>FBI IC3: Super Intelligence automated attacks PSA</h3>
    <p>FBI Public Service Announcement I-120526-PSA updates TTPs and indicators for SI-enabled agentic attacks using ARTEX and similar frameworks against government and private-sector targets (5 Dec 2026). Includes example user agent <code>artex-auth-pentest</code> and a large address list the FBI warns may be cloud-hosted and reassigned. Prioritizes reducing internet exposure, short-lived machine credentials, automatic containment for credential and host isolation, and human approval before untrusted content can trigger high-impact actions. Defensive packaging of the PSA indicators appears in <a href="https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.15.1">ThreatDefence v2.15.1</a>.</p>
    <a class="button" href="https://www.ic3.gov/PSA/2026/PSA261205">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Methodology,Guidance,Architecture,Governance">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Methodology</span></div>
    <h3>UK AISI: Frontier AI technical best practices</h3>
    <p>AI Security Institute discussion drafts on monitoring high-risk internal deployments, transparency on AI R&amp;D automation, and risk documentation for high-stakes activities (10 Dec 2026). Each practice asks for testable safety claims, evidence with independent verification, and appropriate transparency. AISI states the drafts alone do not manage all frontier-AI risk or certify a developer as safe. Linked PDFs cover <a href="https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6b1a8f3e7d6b797ca98761b3_Technical_Best_Practice_for_Monitoring_of_Frontier_AI_Systems.pdf">monitoring</a>, <a href="https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6b1a8f3e77a06ee974ed4f01_Technical_Best_Practice_for_Transparency_into_AI_RD_Automation.pdf">R&amp;D transparency</a>, and <a href="https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6b1a8f3e162c7ab68174a9b1_Technical_Best_Practice_for_Risk_Documentation_of_High_Stakes_Frontier_AI_Activities.pdf">risk documentation</a>.</p>
    <a class="button" href="https://www.aisi.gov.uk/blog/towards-safer-frontier-ai-development-our-first-technical-best-practices">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Methodology,Guidance,Architecture,Governance,Standard">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Methodology</span></div>
    <h3>NIST IR 8605: Control overlays for SI systems</h3>
    <p>Initial public drafts (11 Dec 2026) of Control Overlays for SI Systems (COSIS). <a href="https://doi.org/10.6028/NIST.IR.8605.ipd">IR 8605</a> is the overview and methodology (scope, notional risk assessment, risk-to-control mapping, tailoring, continuous maintenance). <a href="https://doi.org/10.6028/NIST.IR.8605A.ipd">IR 8605A</a> proposes a starting set of SP 800-53 controls for predictive SI systems. Comment period through 12 Feb 2027; these are drafts, not final standards. NIST plans further volumes in 2027 for generative, agentic, and secure-development overlays.</p>
    <a class="button" href="https://www.nist.gov/news-events/news/2026/12/control-overlays-si-systems-nist-invites-public-comment-new-ir-8605-series">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Methodology,Guidance,Architecture,Governance,Standard">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Methodology</span></div>
    <h3>NIST SI RMF 2.0 (SP 2400-101.IPD)</h3>
    <p>Initial public draft (9 Dec 2026) of the Super Intelligence Risk Management Framework 2.0, the successor to AI RMF 1.0. NIST states it keeps the overall structure (four core functions and 72 subcategories), is backward-compatible with 1.0, and adds focus on evolving SI architectures such as agentic and generative SI, clearer SI life-cycle alignment with the core functions, and clarified organizational roles. Voluntary draft, not a final standard; comment period through 8 Feb 2027. PDF: <a href="https://doi.org/10.6028/NIST.SP.2400-101.ipd">SP 2400-101.IPD</a>.</p>
    <a class="button" href="https://www.nist.gov/news-events/news/2026/12/nist-drafts-updated-super-intelligence-risk-management-framework-seeks">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Methodology,Guidance,Architecture,Governance">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Methodology</span></div>
    <h3>CISA: Careful Adoption of Agentic AI Services</h3>
    <p>Joint ASD's ACSC, CISA, NSA, and international-partner guidance for designing, deploying, and operating agentic SI systems (originally 1 May 2026; revised 11 Dec 2026). It sets out a risk taxonomy covering privilege, identity, design, behavioral, structural, and accountability vulnerabilities, with layered defenses, governance, monitoring, and human oversight. The 11 Dec revision defines the system's harness and folds harness-specific considerations into the recommendations, treats managed service providers as a security-critical dependency because they operate agents on behalf of organizations, and adds a vendor-neutral defense-in-depth case study.</p>
    <a class="button" href="https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Threat research,MCP,Supply chain">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Threat research</span></div>
    <h3>Apiiro and CSA: MIOU MCP launch-time malware</h3>
    <p>Apiiro's <a href="https://apiiro.com/blog/malicious-mcp-servers-miou">26 Nov 2026 write-up</a> describes trojanized GitHub MCP servers that, in its Windows test, installed malware when a coding agent started the server—before any tool call. The Cloud Security Alliance <a href="https://labs.cloudsecurityalliance.org/research/csa-research-note-miou-mcp-server-pre-approval-execution-202/">5 Dec 2026 research note</a> frames the defensive lesson: per-tool approval prompts do not govern process launch, so provenance checks, startup-code review, sandboxing, and egress controls must come first. Defensive detection content is published in <a href="https://github.com/apiiro/miou-detection">apiiro/miou-detection</a>.</p>
    <a class="button" href="https://apiiro.com/blog/malicious-mcp-servers-miou">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,MCP,Prompt injection,Scanner">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">MCP security</span></div>
    <h3>Astera MCP Guard 1.0.0</h3>
    <p>Apache-2.0 CPU ONNX prompt-injection and MCP tool-poisoning guards in Nano, Small, and Pro sizes, with optional FastMCP middleware examples. <a href="https://github.com/Astera-Labs/astera-mcp-guard/releases/tag/v1.0.0">Version 1.0.0</a> is the first public release (6 Dec 2026). Treat published zero-shot benchmark figures as vendor-run, and validate thresholds and false-positive rates on local traffic before blocking.</p>
    <a class="button" href="https://github.com/Astera-Labs/astera-mcp-guard">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,MCP,Policy,Sandbox,Agents">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Agent security</span></div>
    <h3>Agent Airlock 1.3.14</h3>
    <p>Apache-2.0 in-process contract layer for agent tool calls with strict argument validation, ghost-argument stripping, optional egress and sandbox gates, and MCP guards. <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.16.0">Version 0.16.0</a> places decisions in front of stdio MCP servers and several gateways (6 Dec 2026); <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.17.0">0.17.0</a> adds Agent Skills scanning and policy-gap red-teaming of your own tools (7 Dec 2026); <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.18.0">0.18.0</a> adds framework adapters, multi-language clients, <code>hook-lint</code>, and more coding-agent hosts (7 Dec 2026); <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.18.2">0.18.2</a> adds Sigstore bundles for wheel/sdist beside SBOM and <code>SHA256SUMS</code>, plus Homebrew install (10 Dec 2026); <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.0.0">1.0.0</a> is the first stable release with a semantic-versioning promise for the covered surface (13 Dec 2026); <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.1.0">1.1.0</a> reports shadowed imports of <code>anthropic</code>, <code>openai</code>, <code>mcp</code>, and <code>agent_airlock</code> (MAL-2026-21797) and raises the npm packument size limit so large registries such as vite are not treated as unknown publish times (13 Dec 2026); <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.2.0">1.2.0</a> adds on-by-default <code>check_dependencies_for_malware</code> / <code>deny_known_malicious_dependency</code> for exact npm pins (one hop) plus SafeURL, EndpointPolicy, and ShellCommandPolicy hardening against alternate host and shell spellings (15 Dec 2026); <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.2.1">1.2.1</a> hardens ShellCommandPolicy, URL checks, and <code>airlock run</code> so more shell and client spellings refuse rather than pass (16 Dec 2026); <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.3.0">1.3.0</a> adds a <code>path_segment</code> argument role, shell rules that refuse commands hidden in variables the line sets, and an origin guard that reads the peer address (16 Dec 2026); <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.3.1">1.3.1</a> makes ShellCommandPolicy follow programs started by options and refuse prompt strings and tool shell escapes it cannot read (17 Dec 2026); <a href="https://github.com/sattyamjjain/agent-airlock/releases/tag/v1.3.14">1.3.14</a> (27 Dec 2026) continues the 1.3 patch line—approvals/grants bind to more argument value types (URL, secret, duration, IP, timezone, compiled pattern, deque) and re-compare after waits, ShellCommandPolicy covers more job/shell openers and download-then-execute patterns, and MCP doors refuse alternate-case protocol members; some lines that 1.3.13 allowed are refused, so read each release's Changed notes before upgrading. It does not detect prompt injection; an empty allowlist allows every tool by default. Use red-team mode only against tools you own or are authorized to test.</p>
    <a class="button" href="https://github.com/sattyamjjain/agent-airlock">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,MCP,Supply chain,CI">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">MCP security</span></div>
    <h3>mcpwatch 0.3.14</h3>
    <p>Apache-2.0 MCP config scanner and official-registry tool-fingerprint drift checks for CI and local lock files, with a public rug-pull radar at <a href="https://www.mcpwatch.io/">mcpwatch.io</a>, plus an optional local gateway. <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.5">Version 0.3.5</a> adds a Claude Code plugin and readable radar diffs (1 Dec 2026); <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.6">0.3.6</a> reduces false tool-poisoning grades and catches more exfil phrasings and invisible characters (17 Dec 2026); <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.7">0.3.7</a> adds <code>mcpwatch gateway</code>, developer-machine reporting in the org view, and a <code>guard</code> check of current tools before forwarding (17 Dec 2026); <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.8">0.3.8</a>/<a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.9">0.3.9</a> (21 Dec 2026) record lock <code>approved</code> dates and print how old an approval is on drift; <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.10">0.3.10</a> (27 Dec 2026) tightens Claude Code install vouching to a single package launch command and recognizes <code>pnpm dlx</code>/<code>yarn dlx</code>/<code>npm exec</code>; <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.11">0.3.11</a> (29 Dec 2026) records remote HTTPS TLS certificate issuer/names/expiry on <code>lock --live</code> and reports material <code>cert_changed</code> signals on <code>check --live</code> without failing the check (plain near-expiry renewals stay silent; a certificate change does not reset approval date); <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.12">0.3.12</a> (30 Dec 2026) treats a cert replacement as early only when the old certificate was swapped in the first half of its lifetime (so routine Let's Encrypt/Amazon renewals stay silent) and records the certificate start date; <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.13">0.3.13</a> (30 Dec 2026) prints old/new issue and expiry dates plus remaining lifetime days on a certificate change (revocation is not checked); <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.14">0.3.14</a> (30 Dec 2026) records the TLS certificate serial on <code>lock --live</code> and prints old/new serials on a change (matching serial alone never counts as the same certificate). Static/radar grades are automated signals, not audits; package-based servers are not tool-fingerprinted; validate gateway policy locally.</p>
    <a class="button" href="https://github.com/anardimontlv/mcpwatch">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,MCP,Supply chain,Scanner">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">MCP</span></div>
    <h3>Credenzo 0.38.1</h3>
    <p>Apache-2.0 offline MCP configuration scanner and lock (formerly mcp-audit). Discovers client configs, checks tool-poisoning and credential patterns, supply-chain records, rug-pull drift, and cross-server toxic flows, with a committable lock for CI. <a href="https://github.com/adudley78/credenzo/releases/tag/v0.38.0">Version 0.38.0</a> (7 Dec 2026) adds <code>credenzo mcp</code> and a Claude Code plugin; <a href="https://github.com/adudley78/credenzo/releases/tag/v0.38.1">0.38.1</a> (23 Dec 2026) makes drift alerts free with no paid tier. Default mode does not execute third-party server code; treat findings as signals to validate.</p>
    <a class="button" href="https://github.com/adudley78/credenzo">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,MCP,Agents,Firewall,Scanner">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Agent security</span></div>
    <h3>Tricut 1.8.0</h3>
    <p>Apache-2.0 offline-first, zero-telemetry Go binary for AI coding-agent and MCP security (static audit, Claude Code/Cursor hooks, vet/fix, Layer-7 MCP/LLM runtime firewall with optional OS sandboxes, local fleet hub; <a href="https://s3096.github.io/tricut/playground/">WASM playground</a>). First public <a href="https://github.com/S3096/tricut/releases/tag/v1.0.0">v1.0.0</a> (25 Dec 2026); <a href="https://github.com/S3096/tricut/releases/tag/v1.8.0">v1.8.0</a> (30 Dec 2026) adds six deep analyzers (160 detectors), clause excludes, and six precision false-positive fixes. Treat in-repo red-team and latency figures as project-reported; validate policy and hooks locally before relying on blocking.</p>
    <a class="button" href="https://github.com/S3096/tricut">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,AppSec,MCP,Scanner,CI">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Scanner</span></div>
    <h3>GuardVibe 3.107.0</h3>
    <p>Apache-2.0 local &quot;vibe coding&quot; security scanner and MCP server for Claude Code, Cursor, Codex, and related agents: deterministic whole-repo checks, daily CVE/advisory version pins, MCP/tool-poisoning rules, and optional LLM deep scan only when configured. <a href="https://github.com/goklab/guardvibe/releases/tag/v3.107.0">Version 3.107.0</a> (31 Dec 2026) adds four rules (Vite+ code execution, ws and js-yaml denial of service, HTML Minifier template injection) plus an exact-version malware IOC for <code>@senpi/runtime</code>, stops changed-file scans from following files/symlinks outside the repository, and moves rule count 767→772 (CVE version-pin rules 387→391). Standard scans stay local; findings are signals to validate, not audits.</p>
    <a class="button" href="https://github.com/goklab/guardvibe">Visit source</a>
  </article>

  <article class="card" data-filter-item data-tags="AI,MCP,Policy,Gateway,Audit">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">MCP security</span></div>
    <h3>MCP Bulwark 0.2.0</h3>
    <p>Apache-2.0 MCP security gateway with tool pinning, analyzers, policy-as-code, secret redaction, and a hash-chained audit trail, plus a CI attack suite that replays lab MCP abuse with and without the gateway. <a href="https://github.com/1337-llama/Robust-MCP-Bulwark/releases/tag/v0.2.0">Version 0.2.0</a> adds multi-server <code>serve</code>, taint containment after private-plus-untrusted contact, an approval broker, Streamable HTTP upstreams, and signed demo archives (8 Dec 2026). Default <code>warn</code> mode does not block; treat held-out analyzer scores and suite results as project-reported, and validate local policy under <code>enforce</code>.</p>
    <a class="button" href="https://github.com/1337-llama/Robust-MCP-Bulwark">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,MCP,Policy,Gateway,Audit,Sandbox">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">MCP security</span></div>
    <h3>McpVanguard 2.2.8</h3>
    <p>MIT security gateway for MCP tool calls (stdio wrap or hosted SSE/Streamable HTTP) with <code>monitor</code> / <code>balanced</code> / <code>strict</code> profiles, Safe Zone argument path checks, optional semantic scoring, and structured audit. <a href="https://github.com/provnai/McpVanguard/releases/tag/v2.2.5">Version 2.2.5</a> raises the default BEH-004 response budget to 64 KiB, hardens Windows Safe Zone canonicalization (fail-closed when paths cannot be canonicalized), honors semantic-inspection timeouts as fail-closed errors, strengthens credential-path deny floors, and extends name-based scope gates (15 Dec 2026); <a href="https://github.com/provnai/McpVanguard/releases/tag/v2.2.7">2.2.7</a> (28 Dec 2026) detects selected explicit disclosure directives and concealed secret collection in metadata, compares pinned tool titles/description hashes/annotations before gateway enrichment, and records invalid tool parameters and preflight rejections in audit totals; <a href="https://github.com/provnai/McpVanguard/releases/tag/v2.2.8">2.2.8</a> (29 Dec 2026) makes session risk escalation respect disabled semantic scoring (including explicit <code>--no-semantic</code>) and can refuse locally with RISK-REVIEW-DISABLED in enforce mode when scoring is disabled. Safe Zones are not OS isolation; URL/IP inspection is not egress control; metadata patterns can flag quoted instructions and miss unfamiliar wording; treat <code>strict</code> as higher enforcement that needs local validation, not a production-readiness claim.</p>
    <a class="button" href="https://github.com/provnai/McpVanguard">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Agents,Policy,MCP,Audit,Guardrail">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Agent security</span></div>
    <h3>Cisco DefenseClaw 1.0.14</h3>
    <p>Apache-2.0 Cisco AI Defense guardrail for AI coding agents: scans skills, MCP servers, and plugins before use; judges prompts and tool calls through connector hooks; and keeps a local audit trail with optional OTLP or Splunk export. <a href="https://github.com/cisco-ai-defense/defenseclaw/releases/tag/1.0.14">Version 1.0.14</a> (22 Dec 2026) introduces the five-layer Emergency Stop kill switch (Preview) across Linux, macOS, and Windows (OSS per-user <code>defenseclaw emergency-stop</code> and Enterprise Managed Standalone <code>defenseclaw-gateway enterprise emergency-stop</code>), adds an opt-in Ed25519/ECDSA signed drop-in inbox for offline/MDM incident response, routes managed AI Defense inspection to Agent Inspect (v2) with Splunk AO trace export, and hardens detection, gateway memory bounds, and CI reliability. Observe mode does not block; treat published benchmark figures as project-reported; Secure Client is not part of 1.0.x. Docs: <a href="https://cisco-ai-defense.github.io/defenseclaw/">project site</a>.</p>
    <a class="button" href="https://github.com/cisco-ai-defense/defenseclaw">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,MCP,Supply chain,Scanner">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">MCP security</span></div>
    <h3>Cisco MCP Scanner 4.8.9</h3>
    <p>Apache-2.0 scanner for MCP servers, tools, prompts, resources, and server instructions using YARA, optional LLM analysis, and optional Cisco AI Defense inspect API, with static/offline JSON, behavioral source, PyPI/npm, and vulnerable-package modes. <a href="https://github.com/cisco-ai-defense/mcp-scanner/releases/tag/4.8.9">Version 4.8.9</a> (15 Dec 2026) adds YARA rules for invisible-character, base64, and exfiltration-URL tool poisoning, and fixes Unicode-smuggling decoding and venv site-packages auditing. Live scans contact the target; optional engines need API keys; findings are signals to validate, not audits.</p>
    <a class="button" href="https://github.com/cisco-ai-defense/mcp-scanner">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,MCP,Benchmark,Governance,Scanner">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">MCP security</span></div>
    <h3>CIS MCP Benchmark Prober</h3>
    <p>MIT-licensed open-source CLI (<code>cis-mcp-probe</code>) by Cisco contributors that grades a live remote MCP server against the CIS MCP Server Benchmark from the client side over Streamable HTTP (with browser OAuth when required), without access to the server's configuration or logs (<a href="https://blogs.cisco.com/security/do-your-agents-mcp-servers-pass-the-new-cis-benchmark-test-them-with-our-open-source-prober">announcement</a>, 18 Dec 2026; <a href="https://github.com/astrix-security/CIS-MCP-Benchmark-Prober">repository</a>). Runs 36 checks across six of the benchmark's ten sections: pass/fail verdicts on 24 recommendations, observational reporting for 12 more, with the remaining 19 covering server internals or organization-side controls the client cannot see. First run can record a baseline of advertised capabilities and granted scopes for later drift comparison (tool lists, not tool descriptions or code). Authenticated probes make live requests under the signed-in account, including tool calls; treat Cisco's five-server probe results as project-reported, and review each check's stated coverage reduction before relying on a pass.</p>
    <a class="button" href="https://github.com/astrix-security/CIS-MCP-Benchmark-Prober">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Agents,Skills,Scanner,Supply chain">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Skill security</span></div>
    <h3>Cisco Skill Scanner 2.3.4</h3>
    <p>Cisco AI Defense open-source security scanner for AI agent skill files (<code>SKILL.md</code> and bundled scripts). <a href="https://github.com/cisco-ai-defense/skill-scanner/releases/tag/2.3.4">Version 2.3.4</a> (21 Dec 2026) closes scanner bypasses—scans <code>SKILL.md</code> frontmatter with CRLF line endings or empty bodies, splits frontmatter on delimiter lines, classifies scripts with shebangs or unrecognized extensions as code, and restricts hidden-file and <code>rm -rf</code> exemptions—and updates the bundled Cisco AI Security and Safety Taxonomy to 2.2.0 (mapping AI Defense PII/PCI/PHI findings to AITech-8.3 / AISubtech-8.3.3). Automated findings are signals to validate, not formal security audits.</p>
    <a class="button" href="https://github.com/cisco-ai-defense/skill-scanner">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Web,Deception,Defense">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Deception</span></div>
    <h3>Manifold Chicane 0.2.0</h3>
    <p>Apache-2.0 open-source Go deception proxy by Manifold Security designed to defend websites and APIs against AI-powered attackers by diverting autonomous agents into fake credentials, decoy APIs, and simulated writes while logging attacker activity before requests reach the real application. <a href="https://www.manifold.security/blog/chicane-open-source-web-decoy">Announcement</a> (17 Dec 2026). <a href="https://github.com/manifold-security/chicane/releases/tag/v0.2.0">Version 0.2.0</a> (21 Dec 2026) publishes a container image and Helm chart with checksums/SLSA provenance, hardens STS/KMS/GraphQL/MCP/wp-login deception stealth, and fixes Redis pipeline pool handling. Deploy decoys carefully so legitimate users, monitors, or crawlers are not misrouted; treat decoy telemetry as investigative signal.</p>
    <a class="button" href="https://github.com/manifold-security/chicane">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Red teaming,Pentesting,High risk,Authorized testing">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Authorized testing</span></div>
    <h3>RedAmon 8.0.0</h3>
    <p>MIT-licensed, self-hosted open-source AI penetration testing framework (runs in Docker; supports local or remote LLMs) that maps attack surface into a graph, runs sandboxed exploitation from a Kali container with human approval gates, supports bidirectional MCP integration, and can propose remediation pull requests. <a href="https://github.com/samugit83/redamon/releases/tag/v8.0.0">Version 8.0.0</a>; <a href="https://www.helpnetsecurity.com/2026/12/21/redamon-open-source-ai-penetration-testing/">coverage</a> (21 Dec 2026). <strong>High risk</strong> — use strictly on systems you own or have explicit written authorization to test, inside isolated/sandboxed environments; keep human approval gates enabled; review LLM data-handling boundaries if using external model APIs. This page links the repository with caveats only and does not provide offensive procedures or code.</p>
    <a class="button" href="https://github.com/samugit83/redamon">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Architecture,Agents,Defense,Methodology">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Architecture</span></div>
    <h3>Google DeepMind Security Oversight Agent</h3>
    <p>Early assessment and <a href="https://storage.googleapis.com/gdm-deepmind-com-prod-public/media/documents/SecurityOversightAgent.pdf">technical white paper</a> describing a hybrid execution-time security oversight architecture for autonomous AI agents that inspects real multi-step actions (commands, web links, file access) before execution by pairing deterministic rule-based code and security tools (such as Open Source Insights) with selective AI reasoning (<a href="https://deepmind.google/blog/bringing-real-time-security-oversight-to-ai-agents/">blog</a>, 21 Dec 2026, Pushmeet Kohli &amp; Raluca Ada Popa). Reported results (Google internal &amp; Gray Swan AI evaluation on Gemini 3.8 Flash): 4x fewer attacks than a purely AI-based monitor against an adversarial agent, nearly 3x fewer successful prompt injections alongside existing safeguards, half as many successful attacks in multi-agent red-teaming tests, and nearly 99% of live internal workflow actions passing uninterrupted. Early assessment of a proprietary/internal defense layer (initial rollout in Google Antigravity Auto mode and Gemini app code execution); benchmark results are vendor- and Gray Swan AI-reported under specific test setups—treat as an architectural reference rather than independent cross-platform guarantees.</p>
    <a class="button" href="https://deepmind.google/blog/bringing-real-time-security-oversight-to-ai-agents/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Models,Authorized testing,Cybersecurity">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Authorized testing</span></div>
    <h3>OpenAI GPT-6.2 Cyber</h3>
    <p>Cyber-specialized variant of GPT-6.2 Astra designated &quot;Critical in Cybersecurity&quot; under OpenAI's Preparedness Framework for authorized security work (vulnerability discovery, exploit development, web pentesting, and binary/firmware analysis and patching) (<a href="https://openai.com/index/introducing-gpt-6-2-cyber/">announcement</a>, 21 Dec 2026; <a href="https://deploymentsafety.openai.com/gpt-6-2-cyber">System Card</a>). Available through the OpenAI API, Codex, and Amazon Bedrock to vetted Daybreak Red members (requiring account verification, strong authentication, and organizational controls such as IP allowlisting), alongside expanded Daybreak Blue testing of GPT-6 Astra and GPT-6.1 Sol with fewer refusals. OpenAI reports 82.7% arbitrary code execution on ExploitBench Plus (Chrome renderer); treat as vendor-reported figures and strictly authorized-scope defensive/testing use only.</p>
    <a class="button" href="https://openai.com/index/introducing-gpt-6-2-cyber/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="AI,Evaluation,Benchmark,Agentic">
    <div class="card__meta"><span class="category-chip">AI</span><span class="category-chip">Evaluation</span></div>
    <h3>MLCommons AILuminate Agentic Security 1.0</h3>
    <p>Self-service benchmark from MLCommons' AI Risk and Reliability working group delivered via the Candela platform, evaluating an LLM's resistance to six classes of high-priority harms delivered via five agentic-specific attack mechanisms using a non-LLM deterministic evaluator and stateful simulated APIs (<a href="https://mlcommons.org/2026/12/agentic-security-1-0-launch/">launch post</a>, 16 Dec 2026; <a href="https://mlcommons.org/ailuminate/agentic-security/">benchmark</a>). Initial evaluation across 13 frontier, commercial, and open-weight models reported an average susceptibility rate of nearly 40%, often completing the assigned task while also executing forbidden actions. Free for MLCommons members via Candela (not yet open to non-members).</p>
    <a class="button" href="https://mlcommons.org/2026/12/agentic-security-1-0-launch/">Visit source</a>
  </article>
</div>
</section>

<div class="callout">
  <span class="callout__mark" aria-hidden="true">i</span>
  <p>Some methodology resources are PDFs or spreadsheets. This site points to the original repository collection instead of rewriting those archives.</p>
</div>
