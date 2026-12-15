---
layout: doc
title: "Risky HTTP Methods Advertised"
permalink: /rules/http.methods.risky-allowed/
section: reference
rule: http.methods.risky-allowed
description: "The OPTIONS response advertises methods such as PUT, DELETE, or WebDAV methods."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.methods.risky-allowed</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/650.html">CWE-650</a></p>

## What it means

The OPTIONS response advertises methods such as PUT, DELETE, or WebDAV methods. Advertised is not necessarily permitted, but it indicates functionality worth reviewing.

## How to fix it

Disable methods the application does not use.

## How yawast finds it

The [`http.methods`](/checks/#http.methods) check (HTTP methods): Detects TRACE echoing (confirmed with a marker header), WebDAV PROPFIND, and risky methods advertised by OPTIONS. It runs at the safe level.

## References

- [CWE-650](https://cwe.mitre.org/data/definitions/650.html)

## Related findings

- [Arbitrary HTTP Methods Accepted](/rules/http.methods.arbitrary/) (`http.methods.arbitrary`)
- [HTTP TRACE Enabled](/rules/http.methods.trace/) (`http.methods.trace`)
- [WebDAV Enabled](/rules/http.methods.webdav/) (`http.methods.webdav`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
