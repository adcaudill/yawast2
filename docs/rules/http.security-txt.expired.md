---
layout: doc
title: "security.txt Expired"
permalink: /rules/http.security-txt.expired/
section: reference
rule: http.security-txt.expired
description: "The site's security.txt has an Expires date in the past, so its contact information may be out of date, and researchers are told to treat it as stale."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.security-txt.expired</code> <span class="badge sev-low">low</span></p>

## What it means

The site's security.txt has an Expires date in the past, so its contact information may be out of date, and researchers are told to treat it as stale.

## How to fix it

Review the contact information and set Expires to a date within the next year.

## How yawast finds it

The [`http.security-txt`](/checks/#http.security-txt) check (security.txt): Checks for a security.txt file (RFC 9116) with Contact and an Expires date in the future. It runs at the passive level.

## References

- [RFC 9116 - A File Format to Aid in Security Vulnerability Disclosure](https://www.rfc-editor.org/rfc/rfc9116)

## Related findings

- [security.txt Incomplete](/rules/http.security-txt.invalid/) (`http.security-txt.invalid`)
- [No security.txt](/rules/http.security-txt.missing/) (`http.security-txt.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
