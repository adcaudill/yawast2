---
layout: doc
title: "Host Header Reflected in Links or Redirects"
permalink: /rules/http.host-header.reflected/
section: reference
rule: http.host-header.reflected
description: "The site builds absolute URLs from the request's Host or X-Forwarded-Host header: a forged host name came back in a link or a redirect."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.host-header.reflected</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/644.html">CWE-644</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/20.html">CWE-20</a></p>

## What it means

The site builds absolute URLs from the request's Host or X-Forwarded-Host header: a forged host name came back in a link or a redirect. If password reset or invitation mail is built the same way, an attacker who requests a reset for a victim gets the link, with its token, pointed at their own host; behind a cache that does not key on the header, the forged links are served to everyone. The evidence names the header and counts the pages.

## How to fix it

Build absolute URLs from a configured canonical host name, not from request headers; accept X-Forwarded-Host only from your own proxies, and have the server reject requests for unknown hosts.

## How yawast finds it

The [`http.host-header`](/checks/#http.host-header) check (Host header injection): Requests pages with a forged Host and X-Forwarded-Host, and reports a header whose value the site writes into links or redirects. It runs at the safe level.

## References

- [PortSwigger - HTTP Host header attacks](https://portswigger.net/web-security/host-header)
- [CWE-644](https://cwe.mitre.org/data/definitions/644.html)
- [CWE-20](https://cwe.mitre.org/data/definitions/20.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
