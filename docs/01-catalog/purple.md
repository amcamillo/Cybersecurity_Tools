---
title: Purple
description: "Controlled adversary emulation connected to defensive validation."
permalink: /catalog/purple/
---

<header class="page-header">
  <span class="eyebrow">Catalog · Purple</span>
  <h1>Validation and collaboration</h1>
  <p class="lead">Connect controlled adversary emulation to observable defensive outcomes and testable detections.</p>
</header>

<section class="filter-region" data-filter-region data-filter-label="Filter Purple catalog resources">
<div class="tag-filter" data-filter-controls></div>
<p class="filter-status" data-filter-status aria-live="polite"></p>
<div class="card-grid card-grid--two">
  <article class="card card--featured" data-filter-item data-tags="Purple,Knowledge base">
    <div class="card__meta"><span class="team-chip team-chip--purple">Purple</span><span class="category-chip">Knowledge base</span></div>
    <h3>MITRE ATT&amp;CK</h3>
    <p>Map hypotheses, behaviors, and coverage using a shared vocabulary.</p>
    <a class="button" href="https://attack.mitre.org/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Purple,Validation">
    <div class="card__meta"><span class="team-chip team-chip--purple">Purple</span><span class="category-chip">Validation</span></div>
    <h3>Atomic Red Team</h3>
    <p>Compare expected telemetry with collected evidence using reviewed, authorized tests.</p>
    <a class="button" href="https://github.com/redcanaryco/atomic-red-team">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Purple,Emulation">
    <div class="card__meta"><span class="team-chip team-chip--purple">Purple</span><span class="category-chip">Emulation</span></div>
    <h3>MITRE Caldera</h3>
    <p>Controlled emulation for a lab or explicitly approved environment.</p>
    <a class="button" href="https://caldera.mitre.org/">Visit source</a>
  </article>
  <article class="card" data-filter-item data-tags="Purple,Detections">
    <div class="card__meta"><span class="team-chip team-chip--purple">Purple</span><span class="category-chip">Detections</span></div>
    <h3>Detection engineering</h3>
    <p>Turn observed behavior into testable queries and detections.</p>
    <a class="button" href="{{ '/detection-engineering/' | relative_url }}">Explore detections</a>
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
</div>
</section>

<div class="callout callout--warning">
  <span class="callout__mark" aria-hidden="true">!</span>
  <p><strong>Plan before testing.</strong> Define authorization, scope, safety controls, expected telemetry, rollback, and success criteria.</p>
</div>
