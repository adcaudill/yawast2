---
layout: doc
title: "WebDAV Enabled"
permalink: /rules/http.methods.webdav/
section: reference
rule: http.methods.webdav
description: "The server answers PROPFIND with a WebDAV multi-status response, exposing directory listings and, if writable, a file upload surface."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.methods.webdav</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

The server answers PROPFIND with a WebDAV multi-status response, exposing directory listings and, if writable, a file upload surface.

## How to fix it

Disable WebDAV unless required, and require authentication for it.

## How yawast finds it

The [`http.methods`](/checks/#http.methods) check (HTTP methods): Detects TRACE echoing (confirmed with a marker header), WebDAV PROPFIND, and risky methods advertised by OPTIONS. It runs at the safe level.

## References

- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [Arbitrary HTTP Methods Accepted](/rules/http.methods.arbitrary/) (`http.methods.arbitrary`)
- [Risky HTTP Methods Advertised](/rules/http.methods.risky-allowed/) (`http.methods.risky-allowed`)
- [HTTP TRACE Enabled](/rules/http.methods.trace/) (`http.methods.trace`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
