---
layout: doc
title: "Open Proxy"
permalink: /rules/http.open-proxy/
section: reference
rule: http.open-proxy
description: "The server forwards requests for other hosts: given a request for an absolute URL (GET http://example.com/), as a client sends a proxy, or a CONNECT tunnel to another host, it fetched that host's page (IANA's example domain, which its own page and an unreachable host's lack); or, out of band, connected to the host asked for (a lookup alone is firm)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.open-proxy</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/441.html">CWE-441</a></p>

## What it means

The server forwards requests for other hosts: given a request for an absolute URL (GET http://example.com/), as a client sends a proxy, or a CONNECT tunnel to another host, it fetched that host's page (IANA's example domain, which its own page and an unreachable host's lack); or, out of band, connected to the host asked for (a lookup alone is firm). Anyone can use it to reach the hosts it can, internal ones and the cloud's metadata among them, and to send traffic to other sites from the server's address.

## How to fix it

Turn off forward proxying (Apache's ProxyRequests, Squid's or nginx's configuration for it) on servers that aren't meant to be proxies, and restrict a proxy that is to authenticated clients and to the hosts and ports they need; a reverse proxy must route only to its configured backends, whatever URL or host the request names.

## How yawast finds it

The [`http.open-proxy`](/checks/#http.open-proxy) check (Open proxy): Sends requests for other hosts (absolute URLs, and CONNECT) and reports the server fetching an outside page, a cloud metadata index, or (with --oob) an out-of-band host for them. It runs at the safe level.

## References

- [OWASP - Server-Side Request Forgery](https://owasp.org/www-community/attacks/Server_Side_Request_Forgery)
- [Apache - mod_proxy (forward proxies and ProxyRequests)](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html#forwardreverse)
- [CWE-441](https://cwe.mitre.org/data/definitions/441.html)

## Related findings

- [Cloud Metadata Reachable Through the Site](/rules/inject.ssrf.cloud-metadata/) (`inject.ssrf.cloud-metadata`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
