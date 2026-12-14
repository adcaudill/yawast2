---
layout: doc
title: "Server-Side Request Forgery"
permalink: /rules/inject.ssrf/
section: reference
rule: inject.ssrf
description: "An input that holds a URL or a host makes the server fetch it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.ssrf</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/918.html">CWE-918</a></p>

## What it means

An input that holds a URL or a host makes the server fetch it. The evidence says how that showed: the response held what only a fetch could (another of the target's pages, fetched directly or through the loopback address, past a filter if it says so; a local file through a file: URL), or an HTTP client's error connecting to a closed local port; or, out of band, the server looked up a host the scan watches, and, when certain, connected to it. Anyone can then make the server send requests on their behalf, to internal services, cloud metadata endpoints (credentials), or other sites, past the firewall that keeps them out. An out-of-band lookup alone (firm) may be a validator resolving names it never fetches, or egress blocked after the lookup.

## How to fix it

Fetch only URLs on an allowlist of hosts, compared after parsing and resolving the URL (and the address it resolves to: no private, loopback, link-local, or metadata ranges), with redirects checked the same way; better, don't take URLs from users at all. Block the server's egress to anything it doesn't need.

## How yawast finds it

The [`inject.ssrf`](/checks/#inject.ssrf) check (Server-side request forgery): Gives inputs that hold a URL or a host the target's own pages (directly and through the loopback address, with filter bypasses), file: URLs, the clouds' metadata indexes, and a closed local port, reporting what only a fetch could show; with --oob, an out-of-band host, in inputs and in the headers servers fetch or look up (Referer, the forwarding headers, X-Wap-Profile), reported when the server looks it up or fetches it. It runs at the safe level.

## References

- [OWASP - Server-Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [CWE-918](https://cwe.mitre.org/data/definitions/918.html)

## Related findings

- [Cloud Metadata Reachable Through the Site](/rules/inject.ssrf.cloud-metadata/) (`inject.ssrf.cloud-metadata`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
