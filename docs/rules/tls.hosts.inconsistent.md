---
layout: doc
title: "TLS Configured Differently Across the Application's Hosts"
permalink: /rules/tls.hosts.inconsistent/
section: reference
rule: tls.hosts.inconsistent
description: "The application's own hosts (its API, asset, or login hosts, found by crawling and checked with --tls-hosts all) don't share the target's TLS configuration: some offer protocol versions, cipher suites, or groups the target doesn't, or lack ones it has."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.hosts.inconsistent</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/16.html">CWE-16</a></p>

## What it means

The application's own hosts (its API, asset, or login hosts, found by crawling and checked with --tls-hosts all) don't share the target's TLS configuration: some offer protocol versions, cipher suites, or groups the target doesn't, or lack ones it has. A host set up apart is usually one that missed a hardening change, and an attacker needs only the weakest host the application depends on. Each host's own findings give the specifics.

## How to fix it

Apply one TLS configuration to every host the application uses, ideally from a shared template or load balancer policy.

## How yawast finds it

The [`tls.hosts`](/checks/#tls.hosts) check (TLS consistency across the application's hosts): With --tls-hosts all, compares the protocol versions, cipher suites, and groups of the application's first-party hosts with the target's, and reports the hosts that differ. It runs at the passive level.

## References

- [CWE-16](https://cwe.mitre.org/data/definitions/16.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
