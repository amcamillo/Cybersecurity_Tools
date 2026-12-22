---
title: CQL
description: "CrowdStrike LogScale query-language reference and validation guidance."
permalink: /detection-engineering/cql/
---

<header class="page-header">
  <span class="eyebrow">Detection Engineering · CQL</span>
  <h1>CrowdStrike Query Language</h1>
  <p class="lead">Start with the linked LogScale syntax reference, then validate every query against the destination data model.</p>
</header>

<section class="filter-region" data-filter-region data-filter-label="Filter CQL resources">
<div class="tag-filter" data-filter-controls></div>
<p class="filter-status" data-filter-status aria-live="polite"></p>
<div class="card-grid card-grid--two">
  <article class="card card--featured" data-filter-item data-tags="CQL,Reference,CrowdStrike">
    <div class="card__meta"><span class="category-chip">Reference</span><span class="category-chip">CrowdStrike</span></div>
    <h3>LogScale query-language syntax</h3>
    <p>CrowdStrike LogScale syntax documentation linked by this repository.</p>
    <a class="button" href="https://library.humio.com/data-analysis/syntax.html">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="CQL,Sigma,CrowdStrike,LogScale,Backend">
    <div class="card__meta"><span class="category-chip">Sigma</span><span class="category-chip">CrowdStrike</span></div>
    <h3>pySigma-backend-crowdstrike 4.0.0</h3>
    <p>LGPL-2.1 official Sigma-to-CrowdStrike LogScale (CQL) processing pipeline from SigmaHQ. <a href="https://github.com/SigmaHQ/pySigma-backend-crowdstrike/releases/tag/v4.0.0">Version 4.0.0</a> (10 Dec 2026) adds Sigma correlation rules for LogScale, <code>file_event</code>/<code>registry_event</code>/<code>file_delete</code> log sources, requires pySigma 2 (<code>^2.0.1</code>), and patches two query-injection issues affecting &lt;=3.0.0 (<a href="https://github.com/advisories/GHSA-wp76-qvvw-5rv2">GHSA-wp76-qvvw-5rv2</a> and <a href="https://github.com/advisories/GHSA-j2fq-rfqp-854h">GHSA-j2fq-rfqp-854h</a>). Regenerate deployed queries after upgrading.</p>
    <a class="button" href="https://github.com/SigmaHQ/pySigma-backend-crowdstrike">Visit source</a>
  </article>
</div>
</section>

<div class="callout">
  <span class="callout__mark" aria-hidden="true">i</span>
  <p>Verify event sources, parsers, field names, and query cost against the target LogScale or Falcon environment before enabling alerts.</p>
</div>
