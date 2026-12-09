---
layout: doc
title: "Edge Side Include (ESI) Injection"
permalink: /rules/inject.esi/
section: reference
rule: inject.esi
description: "A request parameter reaches a response that a cache or CDN in front of the application parses for edge side include tags (Varnish, Squid, Fastly, Akamai, and others): tags in the input are processed."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.esi</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/97.html">CWE-97</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/918.html">CWE-918</a></p>

## What it means

A request parameter reaches a response that a cache or CDN in front of the application parses for edge side include tags (Varnish, Squid, Fastly, Akamai, and others): tags in the input are processed. An esi:include fetches any URL the cache can reach (server-side request forgery) and inserts it into the page, and on some platforms ESI variables expose cookies, including HttpOnly ones. yawast confirmed it with esi:remove around a marker: the markers on either side were joined.

## How to fix it

Encode output for HTML so `&lt;esi:` can't come from input, and enable ESI processing only for the responses that need it (Varnish's do_esi), not for pages that hold user input.

## How yawast finds it

The [`inject.ssi`](/checks/#inject.ssi) check (Server-side and edge side include injection): Appends SSI set and echo directives, an unknown SSI directive, and an ESI remove block to each parameter: the markers they join, or SSI's error text, show a server (Apache httpd, nginx) or cache (Varnish, CDNs) processing the input. Nothing is executed or included. It runs at the safe level.

## References

- [GoSecure - Beyond XSS, Edge Side Include Injection](https://www.gosecure.net/blog/2018/04/03/beyond-xss-edge-side-include-injection/)
- [CWE-97](https://cwe.mitre.org/data/definitions/97.html)
- [CWE-918](https://cwe.mitre.org/data/definitions/918.html)

## Related findings

- [Server-Side Include (SSI) Injection](/rules/inject.ssi/) (`inject.ssi`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
