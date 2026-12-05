---
layout: doc
title: "Internal IP Disclosed to Requests Without Host"
permalink: /rules/http.internal-ip.no-host/
section: reference
rule: http.internal-ip.no-host
description: "An HTTP/1.0 request without a Host header made the server disclose a private IP address, typically in a redirect (Location) or Content-Location header built from the server's own address."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.internal-ip.no-host</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

An HTTP/1.0 request without a Host header made the server disclose a private IP address, typically in a redirect (Location) or Content-Location header built from the server's own address. This reveals internal network addressing behind load balancers or proxies.

## How to fix it

Configure the server to use a fixed public host name for generated URLs (for example, IIS alternateHostName or UseHostName settings), or reject requests without a Host header.

## How yawast finds it

The [`http.no-host`](/checks/#http.no-host) check (Internal IP via requests without Host): Sends HTTP/1.0 requests without a Host header and looks for private IP addresses in redirects, Content-Location, other headers, and the body. It runs at the safe level.

## References

- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
