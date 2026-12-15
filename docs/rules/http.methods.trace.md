---
layout: doc
title: "HTTP TRACE Enabled"
permalink: /rules/http.methods.trace/
section: reference
rule: http.methods.trace
description: "The server echoes TRACE requests, including headers."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.methods.trace</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/693.html">CWE-693</a></p>

## What it means

The server echoes TRACE requests, including headers. Combined with other flaws this has been used to read HttpOnly cookies (cross-site tracing) or headers added by proxies.

## How to fix it

Disable TRACE (e.g. Apache TraceEnable Off).

## How yawast finds it

The [`http.methods`](/checks/#http.methods) check (HTTP methods): Detects TRACE echoing (confirmed with a marker header), WebDAV PROPFIND, and risky methods advertised by OPTIONS. It runs at the safe level.

## References

- [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

## Related findings

- [Arbitrary HTTP Methods Accepted](/rules/http.methods.arbitrary/) (`http.methods.arbitrary`)
- [Risky HTTP Methods Advertised](/rules/http.methods.risky-allowed/) (`http.methods.risky-allowed`)
- [WebDAV Enabled](/rules/http.methods.webdav/) (`http.methods.webdav`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
