---
title: Community Tools
description: "Community-maintained knowledge, intelligence, and validation projects."
permalink: /community-tools/
---

<header class="page-header">
  <span class="eyebrow">Open projects</span>
  <h1>Community Tools</h1>
  <p class="lead">Community-maintained projects can provide open formats, shared knowledge, and reproducible security validation.</p>
</header>

<section class="filter-region" data-filter-region data-filter-label="Filter community tools">
<div class="tag-filter" data-filter-controls></div>
<p class="filter-status" data-filter-status aria-live="polite"></p>
<div class="card-grid card-grid--two">
  <article class="card card--featured" data-filter-item data-tags="Green,Intelligence">
    <div class="card__meta"><span class="team-chip team-chip--green">Green</span><span class="category-chip">Intelligence</span></div>
    <h3>MISP</h3>
    <p>Threat-intelligence sharing and workflows. <a href="https://github.com/MISP/MISP/releases/tag/v3.0.0">Version 3.0.0</a> (10 Dec 2026) makes Overmind the only interface and adds Value Intelligence, Analyst Profiles, Pivot Explorer, a workspace, and MispQL; API and 2.5 sync stay compatible, but the database conversion is one-way. <a href="https://github.com/MISP/MISP/releases/tag/v3.0.2">Version 3.0.2</a> (23 Dec 2026) fixes reflected XSS in the page layout, adds an optional Event Review tab and Pivot Explorer card/Attack Path views, and repairs nested analyst-data export/import/pull plus incomplete top-correlation/feed caches on large instances; same-day <a href="https://github.com/MISP/MISP/releases/tag/v2.5.57">2.5.57</a> carries the XSS fix for 2.5 Overmind-theme users. <a href="https://github.com/MISP/MISP/releases/tag/v2.5.55">Version 2.5.55</a> (11 Dec 2026) remains the earlier 2.5 authentication/sync security release plus a <code>purl</code> attribute type; 2.5 remains supported with regular updates until 10 June 2027 and security fixes until 10 December 2027. <a href="https://github.com/MISP/misp-modules/releases/tag/v3.1.7">Modules 3.1.7</a> is unchanged (9 Dec 2026).</p>
    <a class="button" href="https://github.com/MISP/MISP/releases/tag/v3.0.2">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Blue,Web,WAF,Detection">
    <div class="card__meta"><span class="team-chip team-chip--blue">Blue</span><span class="category-chip">WAF rules</span></div>
    <h3>OWASP Core Rule Set v4.32.0</h3>
    <p>Community Apache-2.0 generic attack-detection rules for ModSecurity and compatible WAFs. <a href="https://github.com/coreruleset/coreruleset/releases/tag/v4.32.0">Version 4.32.0</a> (22 Dec 2026) hardens several rule families against PCRE match-limit exhaustion and quadratic scans, improves PHP/JSP upload and NTFS ADS filename coverage, and adds Unicode line-terminator detection in the request filename (921290). Same-day <a href="https://github.com/coreruleset/coreruleset/releases/tag/v4.25.3">v4.25.3</a> is the LTS update. Validate scoring thresholds locally before blocking.</p>
    <a class="button" href="https://github.com/coreruleset/coreruleset/releases/tag/v4.32.0">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Green,Knowledge base">
    <div class="card__meta"><span class="team-chip team-chip--green">Green</span><span class="category-chip">Knowledge base</span></div>
    <h3>MITRE ATT&amp;CK</h3>
    <p>Community-informed knowledge of adversary tactics and techniques.</p>
    <a class="button" href="https://attack.mitre.org/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Purple,Validation">
    <div class="card__meta"><span class="team-chip team-chip--purple">Purple</span><span class="category-chip">Validation</span></div>
    <h3>Atomic Red Team</h3>
    <p>Portable tests for controlled, explicitly authorized validation.</p>
    <a class="button" href="https://github.com/redcanaryco/atomic-red-team">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Purple,Emulation">
    <div class="card__meta"><span class="team-chip team-chip--purple">Purple</span><span class="category-chip">Emulation</span></div>
    <h3>MITRE Caldera</h3>
    <p>Automated adversary emulation for isolated or approved environments.</p>
    <a class="button" href="https://caldera.mitre.org/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Green,Intelligence,Detection">
    <div class="card__meta"><span class="team-chip team-chip--green">Green</span><span class="category-chip">Detection</span></div>
    <h3>ThreatDefence Agentic Attack Detections</h3>
    <p>Open multi-format rules and indicators for agentic attack frameworks. <a href="https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.16.0">Version 2.16.0</a> adds detections from two real cloud intrusions with anonymised labelled samples, a CLPZ pack, AI assistant/editor settings-tampering, Splunk tuning macros, OpenSearch/ElastAlert decoys, and ARTEX hunt fixes from AIR-DS-2026-001 (11 Dec 2026; replay results are project-reported on those samples). <a href="https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.15.1">Version 2.15.1</a> added FBI PSA I-120526-PSA addresses and the example user agent <code>artex-auth-pentest</code> (9 Dec 2026; corroborate cloud-hosted addresses before blocking). Enable only where telemetry supports the rules and tune locally.</p>
    <a class="button" href="https://github.com/ThreatDefence/agentic-attack-detections">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Green,Intelligence,Detection,MCP,Supply chain">
    <div class="card__meta"><span class="team-chip team-chip--green">Green</span><span class="category-chip">Detection</span></div>
    <h3>Apiiro MIOU detection content</h3>
    <p>Public YARA, Sigma, Semgrep, and Microsoft Defender for Endpoint KQL content for the MIOU trojanized MCP-server operation and related Windows payload indicators, with the vendor write-up and a CSA research note on launch-time controls. Use only for authorized hunting and detection engineering; treat listed repositories and samples as hostile.</p>
    <a class="button" href="https://github.com/apiiro/miou-detection">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Green,MCP,Supply chain,CI">
    <div class="card__meta"><span class="team-chip team-chip--green">Green</span><span class="category-chip">MCP monitoring</span></div>
    <h3>mcpwatch</h3>
    <p>Community Apache-2.0 project that grades official MCP registry servers daily, fingerprints reachable remote tools, and provides a local lock/check workflow for config drift. <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.5">Version 0.3.5</a> adds a Claude Code plugin and readable radar diffs (1 Dec 2026); <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.6">0.3.6</a> reduces false tool-poisoning grades (17 Dec 2026); <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.7">0.3.7</a> adds a local <code>mcpwatch gateway</code>, developer-machine reporting in the org view, and a pre-forward <code>guard</code> check (17 Dec 2026); <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.8">0.3.8</a>/<a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.9">0.3.9</a> (21 Dec 2026) record lock <code>approved</code> dates and print approval age on drift; <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.10">0.3.10</a> (27 Dec 2026) tightens Claude Code install vouching to a single package launch command; <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.11">0.3.11</a> (29 Dec 2026) records remote HTTPS TLS certificate issuer/names/expiry and reports material <code>cert_changed</code> signals without failing the check; <a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.12">0.3.12</a>–<a href="https://github.com/anardimontlv/mcpwatch/releases/tag/v0.3.14">0.3.14</a> (30 Dec 2026) refine early-renewal detection (first-half-of-lifetime), print old/new issue/expiry/remaining days on change, and record/print TLS certificate serials (matching serial alone never counts as the same certificate; revocation is not checked). Grades are automated signals, not audits.</p>
    <a class="button" href="https://github.com/anardimontlv/mcpwatch">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Blue,MCP,Supply chain,Scanner">
    <div class="card__meta"><span class="team-chip team-chip--blue">Blue</span><span class="category-chip">MCP monitoring</span></div>
    <h3>Credenzo</h3>
    <p>Community Apache-2.0 MCP configuration scanner and lock (formerly mcp-audit; <a href="https://github.com/adudley78/credenzo">repository</a>). <a href="https://github.com/adudley78/credenzo/releases/tag/v0.38.0">Version 0.38.0</a> (7 Dec 2026) adds an offline <code>credenzo mcp</code> server and Claude Code plugin; <a href="https://github.com/adudley78/credenzo/releases/tag/v0.38.1">0.38.1</a> (23 Dec 2026) removes the paid tier so drift alerts are free for every repository. Complements registry-oriented tools such as mcpwatch; default scans stay local and file-based.</p>
    <a class="button" href="https://github.com/adudley78/credenzo">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Blue,AI,MCP,Agents,Firewall">
    <div class="card__meta"><span class="team-chip team-chip--blue">Blue</span><span class="category-chip">AI security</span></div>
    <h3>Tricut</h3>
    <p>Community Apache-2.0 offline-first Go security auditor and runtime MCP/LLM firewall for AI coding agents (<a href="https://github.com/S3096/tricut">repository</a>; <a href="https://s3096.github.io/tricut/playground/">WASM playground</a>). First public <a href="https://github.com/S3096/tricut/releases/tag/v1.0.0">v1.0.0</a> (25 Dec 2026); <a href="https://github.com/S3096/tricut/releases/tag/v1.8.0">v1.8.0</a> (30 Dec 2026) reaches 160 detectors with clause excludes and precision false-positive fixes. Treat project-reported red-team scores as signals and validate hooks/proxy policy locally.</p>
    <a class="button" href="https://github.com/S3096/tricut">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Blue,AI,AppSec,MCP,Scanner">
    <div class="card__meta"><span class="team-chip team-chip--blue">Blue</span><span class="category-chip">AI security</span></div>
    <h3>GuardVibe</h3>
    <p>Community Apache-2.0 local scanner and MCP server aimed at AI-assisted (&quot;vibe&quot;) coding workflows (<a href="https://github.com/goklab/guardvibe">repository</a>). <a href="https://github.com/goklab/guardvibe/releases/tag/v3.107.0">Version 3.107.0</a> (31 Dec 2026) adds four dependency/template rules plus an <code>@senpi/runtime</code> malware IOC, hardens changed-file scans against out-of-repo symlink follow, and reports 772 rules / 391 CVE version pins. Standard scans stay local; findings are signals to validate.</p>
    <a class="button" href="https://github.com/goklab/guardvibe">Visit source</a>
  </article>

  <article class="card" data-filter-item data-tags="Purple,Library,Protocols,Validation">
    <div class="card__meta"><span class="team-chip team-chip--purple">Purple</span><span class="category-chip">Library</span></div>
    <h3>SpecterOps Manticore</h3>
    <p>MIT-licensed, cross-platform Go library developed by Remi Gascou / SpecterOps (The Manticore Project) for building offensive and defensive security tools with both high-level clients and fine-grained control over wire-level network protocol behavior (SMB, LDAP, Kerberos, DCE/RPC), helping operators understand which network indicators their implementation choices produce. <a href="https://github.com/TheManticoreProject/Manticore/releases/tag/v1.1.9">Version 1.1.9</a>; <a href="https://specterops.io/blog/2026/12/17/introducing-manticore-a-go-library-for-building-security-tools/">announcement</a> (17 Dec 2026). Use for authorized assessments, protocol research, and detection validation only.</p>
    <a class="button" href="https://github.com/TheManticoreProject/Manticore">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Purple,Simulation,Validation">
    <div class="card__meta"><span class="team-chip team-chip--purple">Purple</span><span class="category-chip">Simulation</span></div>
    <h3>CMU SEI GHOSTS</h3>
    <p>CMU permissive MIT-style license (Copyright 2017-2026 Carnegie Mellon University; third-party software carries separate terms). Open-source user/NPC simulation framework by Carnegie Mellon University Software Engineering Institute for cyber ranges, training, exercises, and detection validation. Installs clients on target hosts and runs server-orchestrated timelines of realistic office, browser, and remote activity so blue, red, and purple teams have believable background traffic. <a href="https://github.com/cmu-sei/GHOSTS/releases/tag/9.9.2">Version 9.9.2</a> (16 Dec 2026); <a href="https://www.helpnetsecurity.com/2026/12/23/ghosts-free-npc-framework/">coverage</a> (23 Dec 2026). Server sign-in/authentication is disabled by default—enable authentication and restrict network access before exposing the server; use only in isolated/authorized cyber ranges or lab environments.</p>
    <a class="button" href="https://github.com/cmu-sei/GHOSTS">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Blue,Vulnerability,Web,Host,Scanner">
    <div class="card__meta"><span class="team-chip team-chip--blue">Blue</span><span class="category-chip">Vulnerability</span></div>
    <h3>AttackScout Agent</h3>
    <p>Community MIT read-only host-side website security CLI (separate from the commercial AttackScout service; <a href="https://github.com/AttackScout/attackscout-agent">repository</a>; PyPI <a href="https://pypi.org/project/attackscout/">attackscout</a>). <a href="https://github.com/AttackScout/attackscout-agent/releases/tag/v0.3.3">Version 0.3.3</a> (31 Dec 2026) fixes false &quot;not affected&quot;/<code>pass</code> when inputs could not be read, hardens the CVE database path against world-writable temp directories, and stops named-pipe hangs and out-of-project symlink includes. Upgrade earlier releases and re-check important findings after <code>attackscout-agent db update</code>.</p>
    <a class="button" href="https://github.com/AttackScout/attackscout-agent">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Blue,Cloud,AWS,Identity,IAM">
    <div class="card__meta"><span class="team-chip team-chip--blue">Blue</span><span class="category-chip">Cloud</span></div>
    <h3>pathbreak-audit</h3>
    <p>Community MIT-licensed read-only AWS IAM privilege-escalation scanner for a single account: flags direct abusable permissions and toxic combinations with least-privilege fix hints linked to the maintainers' <a href="https://pathbreak.io/aws-privilege-escalation-map">AWS Privilege Escalation Map</a> (<a href="https://github.com/pathbreak-io/pathbreak-audit">repository</a>; PyPI <a href="https://pypi.org/project/pathbreak-audit/">0.1.1</a>, 27 Dec 2026; <a href="https://www.helpnetsecurity.com/2026/12/28/pathbreak-audit-aws-privilege-escalation/">Help Net Security</a>, 28 Dec 2026). Pathbreak states a default run flags 81 of 91 Datadog pathfinding.cloud paths and publishes misses. Findings are candidates only—it does not evaluate SCPs, permission boundaries, conditions, resource scoping, multi-account trust, or drift.</p>
    <a class="button" href="https://github.com/pathbreak-io/pathbreak-audit">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Blue,DFIR,Threat Hunting,Endpoint">
    <div class="card__meta"><span class="team-chip team-chip--blue">Blue</span><span class="category-chip">DFIR</span></div>
    <h3>Velocidex Velociraptor</h3>
    <p>AGPL-3.0 open-source endpoint visibility, digital forensics, and incident response (DFIR) platform using Velociraptor Query Language (VQL) for live endpoint collection, threat hunting, and continuous monitoring (docs at <a href="https://docs.velociraptor.app/">docs.velociraptor.app</a>). <a href="https://github.com/Velocidex/velociraptor/releases/tag/v0.77.6">Version 0.77.6</a> (22 Dec 2026) fixes a materializer deadlock that could hang the offline collector (#5260), creates per-user temp directories for VQL queries (#5279), and fixes asset downloads without a length parameter (#5259).</p>
    <a class="button" href="https://github.com/Velocidex/velociraptor">Visit source</a>
  </article>
</div>
</section>

<div class="callout">
  <span class="callout__mark" aria-hidden="true">i</span>
  <p>Review maintainers, release history, license, documentation, security policy, and operational impact before adoption. Use testing tools only within an approved scope.</p>
</div>
