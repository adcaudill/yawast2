---
layout: doc
title: "Plain HTTP Not Redirected to HTTPS"
permalink: /rules/http.https.no-redirect/
section: reference
rule: http.https.no-redirect
description: "The site is served over HTTPS, but a plain HTTP request gets the content instead of a redirect to HTTPS."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.https.no-redirect</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

The site is served over HTTPS, but a plain HTTP request gets the content instead of a redirect to HTTPS. Users who type the address or follow an http:// link use the unencrypted site, where anyone on the network path can read and change it, and HSTS cannot protect a first visit. The evidence records any redirects followed on plain HTTP.

## How to fix it

Answer every plain HTTP request with a permanent redirect (301 or 308) to the same URL over HTTPS, and send Strict-Transport-Security on the HTTPS responses.

## How yawast finds it

The [`http.https`](/checks/#http.https) check (HTTPS use): Checks that the site is served over HTTPS, and that plain HTTP requests are redirected to it. It runs at the passive level.

## References

- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [Site Not Served Over HTTPS](/rules/http.https.missing/) (`http.https.missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
