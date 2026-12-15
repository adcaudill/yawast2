---
layout: doc
title: "Leaving the Site Without a Warning"
permalink: /rules/http.redirect.no-exit-warning/
section: reference
rule: http.redirect.no-exit-warning
description: "A link on the site leads to another site through the site itself (its query carries the other site's address: /out?url=...), and following it sends the browser there at once, by a redirect, a meta refresh, or a script, without a page saying where it leads."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.redirect.no-exit-warning</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/601.html">CWE-601</a></p>

## What it means

A link on the site leads to another site through the site itself (its query carries the other site's address: /out?url=...), and following it sends the browser there at once, by a redirect, a meta refresh, or a script, without a page saying where it leads. A user can't tell they are leaving, and such a redirector is a ready tool for phishing links that start on the site. OWASP ASVS asks that the application show a notice when redirecting to a URL outside its control, with an option to cancel (V3.7.3).

## How to fix it

Show an interstitial page naming the destination, with links to continue and to go back; send only to destinations the site allows.

## How yawast finds it

The [`http.redirect-exit-warning`](/checks/#http.redirect-exit-warning) check (Leaving the site without a warning): Opens the site's own links that lead to another site through it (/out?url=...), once each, and reports one that sends the browser there at once, without a page saying where it leads. It runs at the safe level.

## References

- [OWASP ASVS 5.0 - V3.7.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
- [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
