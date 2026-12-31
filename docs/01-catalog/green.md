---
title: Green
description: "Threat intelligence, research, and knowledge-sharing resources."
permalink: /catalog/green/
---

<header class="page-header">
  <span class="eyebrow">Catalog · Green</span>
  <h1>Intelligence and research</h1>
  <p class="lead">Threat-intelligence, knowledge-sharing, and research resources already linked by this repository.</p>
</header>

<section class="filter-region" data-filter-region data-filter-label="Filter Green catalog resources">
<div class="tag-filter" data-filter-controls></div>
<p class="filter-status" data-filter-status aria-live="polite"></p>
<div class="card-grid card-grid--two">
  <article class="card card--featured" data-filter-item data-tags="Green,Intelligence">
    <div class="card__meta"><span class="team-chip team-chip--green">Green</span><span class="category-chip">Intelligence</span></div>
    <h3>MISP</h3>
    <p>Open-source threat-intelligence sharing platform. <a href="https://github.com/MISP/MISP/releases/tag/v3.0.0">Version 3.0.0</a> (10 Dec 2026) makes Overmind the only interface and adds Value Intelligence, Analyst Profiles, Pivot Explorer, a workspace, and MispQL; the API and 2.5 sync stay compatible. The 2.5→3.0 database conversion is one-way—read the <a href="https://www.misp-project.org/2026/12/10/misp.3.0.0.released.html/">upgrade notes</a>, take a restorable backup, and plan for PHP 8.3 plus MariaDB 10.11, MySQL 8.4, or PostgreSQL 16. <a href="https://github.com/MISP/MISP/releases/tag/v3.0.2">Version 3.0.2</a> ("Santa's release", 23 Dec 2026) fixes reflected XSS in the page layout (affects 3.0.0–3.0.1), adds an optional Event Review tab (<code>MISP.event_evidence_review</code>, off by default; org-local, not synced/exported), Pivot Explorer card view and Attack Path layout, and keeps nested notes/opinions/relationships intact on export/import/pull; rebuild top correlations and feed caches on large instances if those were incomplete. Same-day <a href="https://github.com/MISP/MISP/releases/tag/v2.5.57">2.5.57</a> carries the XSS fix for 2.5 Overmind-theme users (2.5.45–2.5.56). <a href="https://github.com/MISP/MISP/releases/tag/v2.5.55">Version 2.5.55</a> (11 Dec 2026) remains the earlier 2.5 authentication/sync security release plus a <code>purl</code> attribute type; 2.5 remains supported with regular updates until 10 June 2027 and security fixes until 10 December 2027. <a href="https://github.com/MISP/misp-modules/releases/tag/v3.1.7">Modules 3.1.7</a> is unchanged (9 Dec 2026). Review integration configuration and validate imported artifact mappings and provenance.</p>
    <a class="button" href="https://github.com/MISP/MISP/releases/tag/v3.0.2">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Green,Knowledge base">
    <div class="card__meta"><span class="team-chip team-chip--green">Green</span><span class="category-chip">Knowledge base</span></div>
    <h3>MITRE ATT&amp;CK</h3>
    <p>A shared knowledge base for adversary behavior.</p>
    <a class="button" href="https://attack.mitre.org/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Green,Prioritization">
    <div class="card__meta"><span class="team-chip team-chip--green">Green</span><span class="category-chip">Prioritization</span></div>
    <h3>CISA Known Exploited Vulnerabilities</h3>
    <p>Evidence-based input for vulnerability prioritization.</p>
    <a class="button" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Green,Repository">
    <div class="card__meta"><span class="team-chip team-chip--green">Green</span><span class="category-chip">Repository</span></div>
    <h3>Security research collection</h3>
    <p>Research artifacts maintained in the repository, including Future SOC material.</p>
    <a class="button" href="https://github.com/amcamillo/Cybersecurity_Tools/tree/main/Research">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Green,OSINT">
    <div class="card__meta"><span class="team-chip team-chip--green">Green</span><span class="category-chip">OSINT</span></div>
    <h3>Crucix</h3>
    <p>Self-hosted OSINT dashboard (AGPL-3.0) that sweeps about 27 public feeds such as GDELT, OpenSky, NASA FIRMS, and sanctions lists into a local view. No auth by default and it binds to all interfaces: keep it on 127.0.0.1, keep API keys out of git, and respect each source's terms.</p>
    <a class="button" href="https://github.com/calesthio/Crucix">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Green,Intelligence,Detection">
    <div class="card__meta"><span class="team-chip team-chip--green">Green</span><span class="category-chip">Detection</span></div>
    <h3>ThreatDefence Agentic Attack Detections</h3>
    <p>MIT-licensed rules and sourced indicators for agentic attack frameworks in formats including KQL, Sigma, Suricata, Zeek, YARA, STIX, Splunk, Elastic, and WAF rules. <a href="https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.16.0">Version 2.16.0</a> adds detections from two real cloud intrusions (stolen AWS IAM user keys and instance-role credentials; a stolen Azure deployment service principal) with anonymised labelled samples the maintainers replay through the rules, plus a CLPZ pack, AI assistant/editor settings-tampering, Splunk tuning macros, OpenSearch/ElastAlert decoys, and ARTEX hunt fixes from AIR-DS-2026-001 (11 Dec 2026; replay results are project-reported on those samples). <a href="https://github.com/ThreatDefence/agentic-attack-detections/releases/tag/v2.15.1">Version 2.15.1</a> added FBI PSA I-120526-PSA addresses and the example user agent <code>artex-auth-pentest</code> (9 Dec 2026; corroborate cloud-hosted addresses before blocking). Enable only where telemetry supports the rules and tune locally.</p>
    <a class="button" href="https://github.com/ThreatDefence/agentic-attack-detections">Visit source</a>
  </article>
</div>
</section>

<div class="callout">
  <span class="callout__mark" aria-hidden="true">i</span>
  <p><strong>Handle intelligence deliberately.</strong> Validate provenance, confidence, restrictions, and expiration before operational use.</p>
</div>
