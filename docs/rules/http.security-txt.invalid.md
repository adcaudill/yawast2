---
layout: doc
title: "security.txt Incomplete"
permalink: /rules/http.security-txt.invalid/
section: reference
rule: http.security-txt.invalid
description: "The site's security.txt lacks a field RFC 9116 requires (Contact, or Expires), or its Expires is not a valid date."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.security-txt.invalid</code> <span class="badge sev-info">info</span></p>

## What it means

The site's security.txt lacks a field RFC 9116 requires (Contact, or Expires), or its Expires is not a valid date. The evidence names the problem.

## How to fix it

Add the missing field; Expires takes an RFC 3339 date and time, such as 2027-12-31T23:59:59Z.

## How yawast finds it

The [`http.security-txt`](/checks/#http.security-txt) check (security.txt): Checks for a security.txt file (RFC 9116) with Contact and an Expires date in the future. It runs at the passive level.

## References

- [RFC 9116 - A File Format to Aid in Security Vulnerability Disclosure](https://www.rfc-editor.org/rfc/rfc9116)

## Related findings

- [security.txt Expired](/rules/http.security-txt.expired/) (`http.security-txt.expired`)
- [No security.txt](/rules/http.security-txt.missing/) (`http.security-txt.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
