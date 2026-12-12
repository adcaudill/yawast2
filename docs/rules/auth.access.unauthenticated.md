---
layout: doc
title: "Signed-In Page Served Without the Session"
permalink: /rules/auth.access.unauthenticated/
section: reference
rule: auth.access.unauthenticated
description: "A page the scan reached signed in is served the same to a visitor with no session at all."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.access.unauthenticated</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/862.html">CWE-862</a></p>

## What it means

A page the scan reached signed in is served the same to a visitor with no session at all. The evidence says why it's meant to be private: the pages beside it turn a visitor without the session away (an access check forgotten on this route), or it shows the signed-in account. Anyone can read it, or call it, without an account.

## How to fix it

Check the session (and what the account may do) on every request, in one place every route goes through (a middleware, a base controller, a route group), rather than route by route; deny by default.

## How yawast finds it

The [`auth.anonymous-access`](/checks/#auth.anonymous-access) check (Signed-in pages served without the session): In a signed-in scan, fetches the pages the crawl reached again without any credentials, and reports those served the same, where pages beside them refuse a visitor without the session or the page shows the scan's account. It runs at the safe level.

## References

- [OWASP Top 10 - Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP - Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)
- [CWE-862](https://cwe.mitre.org/data/definitions/862.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
