---
layout: doc
title: "JSONP Endpoint"
permalink: /rules/http.jsonp.callback/
section: reference
rule: http.jsonp.callback
description: "An endpoint on the site wraps its answer in a function named by the request (JSONP), limited to a function's name."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jsonp.callback</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/693.html">CWE-693</a></p>

## What it means

An endpoint on the site wraps its answer in a function named by the request (JSONP), limited to a function's name. Any page, anywhere, can load it as a script: the answer reaches other sites (with the visitor's cookies, if it depends on them), and the callback can call the site's own functions in pages that trust its scripts (same-origin method execution).

## How to fix it

Replace JSONP with JSON and CORS, or fix the callback's name on the server.

## How yawast finds it

The [`http.jsonp`](/checks/#http.jsonp) check (JSONP endpoints): Finds endpoints that wrap their answer in a function the request names (from callback URLs in the pages and scripts, and the site's JSON endpoints), and reports those that write back any script, which a Content-Security-Policy trusting 'self' trusts too. It runs at the safe level.

## References

- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

## Related findings

- [JSONP Endpoint Runs Any Script](/rules/http.jsonp.arbitrary/) (`http.jsonp.arbitrary`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
