---
layout: doc
title: "JSONP Endpoint Runs Any Script"
permalink: /rules/http.jsonp.arbitrary/
section: reference
rule: http.jsonp.arbitrary
description: "An endpoint on the site wraps its answer in a function named by the request (JSONP) and writes that name back as sent, whatever it holds: the request decides the script the answer is."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jsonp.arbitrary</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/79.html">CWE-79</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/693.html">CWE-693</a></p>

## What it means

An endpoint on the site wraps its answer in a function named by the request (JSONP) and writes that name back as sent, whatever it holds: the request decides the script the answer is. Any page, anywhere, can load it as a script; and a Content-Security-Policy that trusts the site's own scripts ('self') trusts it too, so markup injected into the site can run any code through it, defeating the policy.

## How to fix it

Replace JSONP with JSON and CORS. Where it must stay, allow only a function name as the callback (letters, digits, underscores, and dots, matched in full), and serve it as application/javascript with X-Content-Type-Options: nosniff; better, fix the callback's name on the server.

## How yawast finds it

The [`http.jsonp`](/checks/#http.jsonp) check (JSONP endpoints): Finds endpoints that wrap their answer in a function the request names (from callback URLs in the pages and scripts, and the site's JSON endpoints), and reports those that write back any script, which a Content-Security-Policy trusting 'self' trusts too. It runs at the safe level.

## References

- [CSP Is Dead, Long Live CSP! (Weichselbaum et al., CCS 2016)](https://research.google/pubs/csp-is-dead-long-live-csp-on-the-insecurity-of-whitelists-and-the-future-of-content-security-policy/)
- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

## Related findings

- [JSONP Endpoint](/rules/http.jsonp.callback/) (`http.jsonp.callback`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
