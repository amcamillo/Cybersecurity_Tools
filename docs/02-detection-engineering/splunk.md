---
title: Splunk SPL
description: "Splunk Search Processing Language reference and validation guidance."
permalink: /detection-engineering/splunk/
---

<header class="page-header">
  <span class="eyebrow">Detection Engineering · SPL</span>
  <h1>Splunk Search Processing Language</h1>
  <p class="lead">Use the linked search reference, then test searches against documented source types and normalized fields.</p>
</header>

<section class="filter-region" data-filter-region data-filter-label="Filter Splunk resources">
<div class="tag-filter" data-filter-controls></div>
<p class="filter-status" data-filter-status aria-live="polite"></p>
<div class="card-grid card-grid--two">
  <article class="card card--featured" data-filter-item data-tags="SPL,Reference,Splunk">
    <div class="card__meta"><span class="category-chip">Reference</span><span class="category-chip">Splunk</span></div>
    <h3>Splunk Search Reference</h3>
    <p>Search Processing Language documentation linked by this repository.</p>
    <a class="button" href="https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="SPL,Sigma,Splunk,Backend,CIM">
    <div class="card__meta"><span class="category-chip">Sigma</span><span class="category-chip">Splunk</span></div>
    <h3>pySigma-backend-splunk 3.3.0</h3>
    <p>LGPL-2.1 official Sigma-to-Splunk (SPL/SPL2/CIM) backend from SigmaHQ. <a href="https://github.com/SigmaHQ/pySigma-backend-splunk/releases/tag/v3.3.0">Version 3.3.0</a> (17 Dec 2026) adds a <code>streamstats</code> sliding-window correlation method, preserves <code>registry_delete</code> in CIM queries, and accepts <code>month</code> as a <code>tstats_span</code> unit.</p>
    <a class="button" href="https://github.com/SigmaHQ/pySigma-backend-splunk">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="SPL,Detections,Splunk">
    <div class="card__meta"><span class="category-chip">Detections</span><span class="category-chip">Splunk</span></div>
    <h3>PHP2Shell analytic story</h3>
    <p>Splunk Threat Research Team's published detections (web and endpoint) for PHP2Shell exploitation and post-exploitation activity. Splunk notes any single web result does not confirm exploitation; tune for approved large uploads (Oct 2026).</p>
    <a class="button" href="https://research.splunk.com/stories/php2shell/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="SPL,Detections,Splunk,ESCU,ARTEX">
    <div class="card__meta"><span class="category-chip">Detections</span><span class="category-chip">Splunk</span></div>
    <h3>Splunk Security Content 6.13.0</h3>
    <p>Apache-2.0 ESCU content pack from <a href="https://github.com/splunk/security_content">splunk/security_content</a>. <a href="https://github.com/splunk/security_content/releases/tag/v6.13.0">Version 6.13.0</a> (17 Dec 2026) adds 13 ARTEX detections across Windows process, PowerShell, and web telemetry plus an Agentic Offensive Frameworks analytic story and two supporting lookups; RemotePanel RAT Windows detections and analytic story; IIS2Bleed/NemesIIS web/IIS worker detections and NFS2ROOT Linux kernel-log coverage; Cisco Secure Firewall malformed HTTP chunk detection (CVE-2026-131524); 7 Linux Auditd detections (audit config/rule removal, PAM changes, host enumeration, cross-process tracing, memfd/eBPF); and AWS CloudTrail/Security Lake plus Microsoft 365 add-on 6.1.2 field-extraction fixes. Validate source types, CIM data models, and lookups before enabling as scheduled correlation searches.</p>
    <a class="button" href="https://github.com/splunk/security_content/releases/tag/v6.13.0">Visit source</a>
  </article>
</div>
</section>

<div class="callout">
  <span class="callout__mark" aria-hidden="true">i</span>
  <p>Check time bounds, cardinality, acceleration assumptions, and false-positive handling before converting a search into a scheduled alert or correlation search.</p>
</div>
