---
layout: doc
title: "Site Not Served Over HTTPS"
permalink: /rules/http.https.missing/
section: reference
rule: http.https.missing
description: "The site is served only over plain HTTP: requests to https:// on the same host fail."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.https.missing</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

The site is served only over plain HTTP: requests to https:// on the same host fail. Everything exchanged with the site, including passwords and session cookies, can be read and changed by anyone on the network path.

## How to fix it

Serve the site over HTTPS (certificates from Let's Encrypt and other ACME CAs are free and renew automatically), redirect plain HTTP to it, and send Strict-Transport-Security.

## How yawast finds it

The [`http.https`](/checks/#http.https) check (HTTPS use): Checks that the site is served over HTTPS, and that plain HTTP requests are redirected to it. It runs at the passive level.

## References

- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [Plain HTTP Not Redirected to HTTPS](/rules/http.https.no-redirect/) (`http.https.no-redirect`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
