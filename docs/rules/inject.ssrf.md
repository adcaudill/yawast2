---
layout: doc
title: "Server-Side Request Forgery (Blind, Out of Band)"
permalink: /rules/inject.ssrf/
section: reference
rule: inject.ssrf
description: "An input that holds a URL or a host makes the server fetch it, or look it up: given an out-of-band host, the server looked it up, and, when confirmed, connected to it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.ssrf</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/918.html">CWE-918</a></p>

## What it means

An input that holds a URL or a host makes the server fetch it, or look it up: given an out-of-band host, the server looked it up, and, when confirmed, connected to it. Anyone can then make the server send requests on their behalf, to internal services, cloud metadata endpoints (credentials), or other sites, past the firewall that keeps them out. A lookup alone (firm) may be a validator resolving names it never fetches, or egress blocked after the lookup.

## How to fix it

Fetch only URLs on an allowlist of hosts, compared after parsing and resolving the URL (and the address it resolves to: no private, loopback, link-local, or metadata ranges), with redirects checked the same way; better, don't take URLs from users at all. Block the server's egress to anything it doesn't need.

## How yawast finds it

The [`inject.ssrf`](/checks/#inject.ssrf) check (Blind server-side request forgery (out of band)): Gives inputs that hold a URL or a host an out-of-band host, and reports the server looking it up or fetching it (needs --oob). It runs at the safe level.

## References

- [OWASP - Server-Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [CWE-918](https://cwe.mitre.org/data/definitions/918.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
