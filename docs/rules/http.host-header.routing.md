---
layout: doc
title: "Routing-Based SSRF (Host Header)"
permalink: /rules/http.host-header.routing/
section: reference
rule: http.host-header.routing
description: "A front end (load balancer, reverse proxy, CDN) sends each request to the host its Host header names: with another host there, the target's address answered with that host's content (IANA's example domain, or the cloud's metadata index), or, out of band, connected to the host named (a lookup alone is firm)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.host-header.routing</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/918.html">CWE-918</a></p>

## What it means

A front end (load balancer, reverse proxy, CDN) sends each request to the host its Host header names: with another host there, the target's address answered with that host's content (IANA's example domain, or the cloud's metadata index), or, out of band, connected to the host named (a lookup alone is firm). Anyone can then reach hosts behind the front end that aren't meant to be public, internal applications and admin interfaces among them, by naming them in the Host header.

## How to fix it

Have the front end route only to a fixed list of backends by host name, and answer any other Host with an error, never by resolving and forwarding to it.

## How yawast finds it

The [`http.host-routing`](/checks/#http.host-routing) check (Routing-based SSRF (Host header)): Requests the target with another host in the Host header, and reports the front end fetching that host: an outside page, a cloud metadata index, or (with --oob) an out-of-band host. It runs at the safe level.

## References

- [PortSwigger - Routing-based SSRF](https://portswigger.net/web-security/host-header/exploiting#routing-based-ssrf)
- [PortSwigger - Cracking the lens (James Kettle)](https://portswigger.net/research/cracking-the-lens-targeting-https-hidden-attack-surface)
- [CWE-918](https://cwe.mitre.org/data/definitions/918.html)

## Related findings

- [Cloud Metadata Reachable Through the Site](/rules/inject.ssrf.cloud-metadata/) (`inject.ssrf.cloud-metadata`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
