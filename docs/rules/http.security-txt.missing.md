---
layout: doc
title: "No security.txt"
permalink: /rules/http.security-txt.missing/
section: reference
rule: http.security-txt.missing
description: "The site has no security.txt file (RFC 9116) at /.well-known/security.txt."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.security-txt.missing</code> <span class="badge sev-info">info</span></p>

## What it means

The site has no security.txt file (RFC 9116) at /.well-known/security.txt. The file tells security researchers whom to contact about a vulnerability; without it, reports may go to the wrong place, or nowhere.

## How to fix it

Publish /.well-known/security.txt with at least a Contact (an email address or form URL) and an Expires date, as text/plain.

## How yawast finds it

The [`http.security-txt`](/checks/#http.security-txt) check (security.txt): Checks for a security.txt file (RFC 9116) with Contact and an Expires date in the future. It runs at the passive level.

## References

- [RFC 9116 - A File Format to Aid in Security Vulnerability Disclosure](https://www.rfc-editor.org/rfc/rfc9116)

## Related findings

- [security.txt Expired](/rules/http.security-txt.expired/) (`http.security-txt.expired`)
- [security.txt Incomplete](/rules/http.security-txt.invalid/) (`http.security-txt.invalid`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
