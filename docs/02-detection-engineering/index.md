---
title: Detection Engineering
description: "Query references and repository examples for KQL, CQL, and Splunk."
permalink: /detection-engineering/
---

<header class="page-header">
  <span class="eyebrow">Query library</span>
  <h1>Detection Engineering</h1>
  <p class="lead">Turn threat hypotheses into versioned, testable analytics. Start with a behavior, identify telemetry, test expected results, and document the operational response.</p>
</header>

<section class="filter-region" data-filter-region data-filter-label="Filter detection query formats">
<div class="tag-filter" data-filter-controls></div>
<p class="filter-status" data-filter-status aria-live="polite"></p>
<div class="card-grid card-grid--three">
  <article class="card card--featured" data-filter-item data-tags="Microsoft,Queries,KQL">
    <div class="card__meta"><span class="category-chip">Microsoft</span><span class="category-chip">Queries</span></div>
    <h3>Kusto Query Language</h3>
    <p>Microsoft language reference plus Sentinel query examples stored in this repository.</p>
    <a class="button" href="{{ '/detection-engineering/kql/' | relative_url }}">Explore KQL</a>
  </article>
  <article class="card" data-filter-item data-tags="CrowdStrike,Queries,CQL">
    <div class="card__meta"><span class="category-chip">CrowdStrike</span><span class="category-chip">Queries</span></div>
    <h3>CrowdStrike Query Language</h3>
    <p>LogScale syntax reference with practical validation considerations.</p>
    <a class="button" href="{{ '/detection-engineering/cql/' | relative_url }}">Explore CQL</a>
  </article>
  <article class="card" data-filter-item data-tags="Splunk,Queries,SPL">
    <div class="card__meta"><span class="category-chip">Splunk</span><span class="category-chip">Queries</span></div>
    <h3>Search Processing Language</h3>
    <p>Splunk search reference and guidance for production-ready analytics.</p>
    <a class="button" href="{{ '/detection-engineering/splunk/' | relative_url }}">Explore SPL</a>
  </article>
  <article class="card" data-filter-item data-tags="Cross-platform,Detections,SIEM,XDR,Sigma">
    <div class="card__meta"><span class="category-chip">Cross-platform</span><span class="category-chip">Detections</span></div>
    <h3>Wazuh 5.0.0 normalization and Sigma detection</h3>
    <p>Wazuh <a href="https://github.com/wazuh/wazuh/releases/tag/v5.0.0">5.0.0</a> (15 Dec 2026) normalizes events to the Wazuh Common Schema, enriches them with Wazuh CTI IOC matches, then evaluates Sigma-based rules in the indexer to produce findings. CTI also ships rulesets and vulnerability records; the Open Feed is free without registration, while the Professional Feed is a paid upgrade that delivers content as released. Enable and tune only rules supported by local telemetry; treat CTI IOC matches as inputs to detection, not automatic proof of compromise (<a href="https://wazuh.com/blog/introducing-wazuh-5-0-0/">announcement</a>; <a href="https://documentation.wazuh.com/current/release-notes/release-5-0-0.html">release notes</a>).</p>
    <a class="button" href="https://github.com/wazuh/wazuh/releases/tag/v5.0.0">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Cross-platform,Detections,SIEM,Network,Suricata,Zeek">
    <div class="card__meta"><span class="category-chip">Cross-platform</span><span class="category-chip">Detections</span></div>
    <h3>Security Onion 3.5.0 detection and Onion AI tooling</h3>
    <p>Security Onion <a href="https://github.com/Security-Onion-Solutions/securityonion/releases/tag/3.5.0-20261208">3.5.0-20261208</a> (9 Dec 2026) is a free and open monitoring platform that feeds Suricata, Zeek, Elastic Agent, and related telemetry into Elasticsearch with SOC UI for alerts, hunt, and cases. This release adds Onion AI Notifications and Schedule tools and upgrades detection/visibility components including Elastic 9.4.10 and Zeek 8.0.12. Enable and tune only detections supported by local sensors; Pro MCP Server and some Onion AI features are commercial; review known issues before upgrade (<a href="https://blog.securityonion.net/2026/12/security-onion-350-now-available.html">announcement</a>; <a href="https://docs.securityonion.net/en/3/main/release-notes">release notes</a>).</p>
    <a class="button" href="https://github.com/Security-Onion-Solutions/securityonion/releases/tag/3.5.0-20261208">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Cross-platform,Detections,AI security,MITRE ATLAS">
    <div class="card__meta"><span class="category-chip">Cross-platform</span><span class="category-chip">Detections</span></div>
    <h3>Elastic AI security detection rules</h3>
    <p>Elastic's Nov 2026 collection covers coding agents, MCP servers, AI platforms, prompt credential leakage, jailbreak activity, and stolen model keys with 143 SIEM rules mapped to MITRE ATLAS and ATT&amp;CK. Source is published in the <a href="https://github.com/elastic/detection-rules">detection-rules repository</a>. The announcement applies to Elastic Cloud Serverless; hosted and self-managed 9.6 availability was expected in early December. Enable only rules supported by local telemetry, then test and tune them.</p>
    <a class="button" href="https://www.elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Cross-platform,Detections,AI security,Cloud,Endpoint">
    <div class="card__meta"><span class="category-chip">Cross-platform</span><span class="category-chip">Detections</span></div>
    <h3>Elastic prebuilt detection rules 8.19.41</h3>
    <p>Out-of-band Elastic Security prebuilt-rule package dated 10 Dec 2026 adds 1 rule and updates 5. The new rule, Potential NemesIIS ASP.NET Remote Code Execution Attempt (CVE-2026-142748), looks for IIS requests that combine a VB.NET compiler breakout with legacy multi-dot path traversal; five Linux reverse-shell and Busybox rules were also tuned. See the <a href="https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-41-prebuilt-rules-8-19-41-summary.html">8.19.41 summary</a>. Version 8.19.40 (8 Dec 2026) added 0 rules and updated 29. Enable only rules supported by local telemetry, then test and tune them.</p>
    <a class="button" href="https://www.elastic.co/guide/en/security/current/prebuilt-rules-downloadable-updates.html">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Splunk,Detections,ESCU,ARTEX,Linux,Web">
    <div class="card__meta"><span class="category-chip">Splunk</span><span class="category-chip">Detections</span></div>
    <h3>Splunk Security Content 6.13.0</h3>
    <p>Apache-2.0 ESCU pack <a href="https://github.com/splunk/security_content/releases/tag/v6.13.0">v6.13.0</a> (17 Dec 2026) adds ARTEX / Agentic Offensive Frameworks detections and analytic story coverage, Linux Auditd detections (audit config/rule removal, PAM changes, host enumeration, cross-process tracing, memfd/eBPF), and web/firewall detections including IIS2Bleed/NemesIIS and Cisco Secure Firewall malformed HTTP chunk (CVE-2026-131524), plus RemotePanel RAT and NFS2ROOT coverage. Validate source types, CIM data models, and lookups before enabling as scheduled correlation searches.</p>
    <a class="button" href="https://github.com/splunk/security_content/releases/tag/v6.13.0">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Cross-platform,Detections,AI security,Sigma,ARTEX">
    <div class="card__meta"><span class="category-chip">Cross-platform</span><span class="category-chip">Detections</span></div>
    <h3>CISA SIGMA: ARTEX framework IOCs and TTPs</h3>
    <p>CISA Detection Rules entry <a href="https://github.com/cisagov/Detection_Rules/blob/main/Sigma_Rules/2026/ARTEX/CISA_SIGMA_261455_r1v1_ARTEX_TLP_CLEAR"><code>CISA_SIGMA_261455_r1v1_ARTEX_TLP_CLEAR</code></a> (incident 261455.r1.v1, TLP:CLEAR, status test) detects ARTEX-related hashes, domains, host/runtime artifacts, and behavioral keywords. CISA linked the rule from its AOF alert revision on 15 Dec 2026 and notes it may update the resource as more information becomes available. Convert with a local Sigma toolchain, map fields to your SIEM/EDR, and expect false positives from authorized testing, research consoles, and historical infrastructure.</p>
    <a class="button" href="https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Cross-platform,Detections,Sigma,Web,Linux,Windows,php2shell">
    <div class="card__meta"><span class="category-chip">Cross-platform</span><span class="category-chip">Detections</span></div>
    <h3>SigmaHQ: php2shell and webshell RCE rules</h3>
    <p>SigmaHQ/sigma <a href="https://github.com/SigmaHQ/sigma/pull/6506">PR #6506</a> (merged 19 Dec 2026; <a href="https://github.com/SigmaHQ/sigma/commit/d0fff952172d12515c112bb79c853868ad58e695">d0fff952</a>) adds an emerging-threat Sigma rule targeting PHP memory corruption artifacts observed in php2shell (CVE-2026-109618/9) PoC execution, and broadens five existing Linux and Windows webshell detection rules to expand web-server parent coverage so they detect process spawns from either a deployed web shell or direct RCE on a public-facing application. Tune web-server child-process rules against legitimate CGI/admin/maintenance workloads in your environment before alerting.</p>
    <a class="button" href="https://github.com/SigmaHQ/sigma/pull/6506">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Cross-platform,Detections,AI security,Elastic,ARTEX,ES|QL">
    <div class="card__meta"><span class="category-chip">Cross-platform</span><span class="category-chip">Detections</span></div>
    <h3>Elastic Detection Rules: agentic attack framework rules</h3>
    <p>Elastic <a href="https://github.com/elastic/detection-rules/pull/7334">detection-rules PR #7334</a> (commit <a href="https://github.com/elastic/detection-rules/commit/5a9074b">5a9074b</a>, merged 22 Dec 2026) adds three production cross-platform rules and tunes one for agentic offensive frameworks: (1) a higher-order ES|QL correlation rule (Agentic Attack Framework Source IP Observed in Another Detection Alert) correlating external source IPs across subsequent alerts; (2) a host artifact rule (Agentic Offensive Framework Artifacts on a Host) detecting default files, command-line markers, and persistence names from ARTEX, CyberStrike, CyberStrikeAI, and Cairn (including the <code>com.apple.systemupdate</code> LaunchAgent mapped to T1036.005 and Windows web-server/runtime parents); (3) a web probe marker rule (Agentic Offensive Framework Probe Marker in Web Request) detecting default URL markers from HexStrike, RedAmon, BugTraceAI, CyberStrikeAI, and ARTEX across web/Zeek logs; (4) tuning of Potential Agentic Offensive Frameworks User Agent to add RedAmon, BugTraceAI, numasec, HexStrike, and ARTEX variants. Default markers can be customized by operators and can trigger on authorized pentests or red-team exercises; validate telemetry coverage and tune against local authorized testing before alerting.</p>
    <a class="button" href="https://github.com/elastic/detection-rules/pull/7334">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Cross-platform,Detections,AI security,MCP,KQL,Splunk">
    <div class="card__meta"><span class="category-chip">Cross-platform</span><span class="category-chip">Detections</span></div>
    <h3>ThreatDefence Agentic Attack Detections 2.16.0</h3>
    <p>Community multi-format collection updated 11 Dec 2026 with detections from two real cloud intrusions (stolen AWS IAM user keys and instance-role credentials; a stolen Azure deployment service principal) and anonymised labelled samples the maintainers replay through the rules; a CLPZ framework pack; AI assistant/editor settings-tampering; Splunk filter macros on every search; OpenSearch/ElastAlert decoys; and ARTEX hunt fixes from the public AIR-DS-2026-001 dataset. Replay results are project-reported on those samples. <a href="https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.15.1">Version 2.15.1</a> added FBI PSA I-120526-PSA addresses and the example user agent <code>artex-auth-pentest</code> (corroborate cloud-hosted addresses before blocking). Enable only where telemetry supports the rules and tune locally.</p>
    <a class="button" href="https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.16.0">Visit source</a>
  </article>
</div>
</section>

<div class="callout">
  <span class="callout__mark" aria-hidden="true">i</span>
  <p>Use <a href="https://attack.mitre.org/">MITRE ATT&amp;CK</a> as a vocabulary for behaviors and coverage, not as a substitute for testing against local data.</p>
</div>
