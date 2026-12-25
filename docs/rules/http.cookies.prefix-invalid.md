---
layout: doc
title: "Cookie Prefix Requirements Not Met"
permalink: /rules/http.cookies.prefix-invalid/
section: reference
rule: http.cookies.prefix-invalid
description: "A cookie's name starts with __Secure- or __Host-, but it breaks the prefix's rules: it lacks Secure, was set over HTTP, or (for __Host-) has a Domain attribute or a Path other than /."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cookies.prefix-invalid</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1275.html">CWE-1275</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/614.html">CWE-614</a></p>

## What it means

A cookie's name starts with __Secure- or __Host-, but it breaks the prefix's rules: it lacks Secure, was set over HTTP, or (for __Host-) has a Domain attribute or a Path other than /. Browsers reject such cookies, so the protection the prefix was meant to give (and often the cookie itself) is missing. The evidence lists the problems.

## How to fix it

Set __Secure- cookies with Secure over HTTPS; set __Host- cookies with Secure, Path=/, and no Domain.

## How yawast finds it

The [`http.cookies`](/checks/#http.cookies) check (Cookie attributes): Checks cookies for missing Secure, HttpOnly, and SameSite attributes, SameSite=None, attributes browsers reject or ignore, F5 BIG-IP and Citrix NetScaler cookies that encode internal addresses, cookies set twice in one response, passwords kept in cookies, and session cookies without a __Host- or __Secure- prefix. It runs at the passive level.

The [`http.cookies.later`](/checks/#http.cookies.later) check (Cookie attributes (answers to forms)): Checks the cookies set during the scan that no crawled page sets, such as those in the answer to a form, for the same missing attributes as http.cookies. Sends nothing. It runs at the passive level.

## References

- [MDN - Cookie prefixes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#cookie_prefixes)
- [CWE-1275](https://cwe.mitre.org/data/definitions/1275.html)
- [CWE-614](https://cwe.mitre.org/data/definitions/614.html)

## Related findings

- [Internal Address in F5 BIG-IP Cookie](/rules/http.cookies.bigip.ip-disclosure/) (`http.cookies.bigip.ip-disclosure`)
- [Session Cookie Shared With Subdomains](/rules/http.cookies.domain-broad/) (`http.cookies.domain-broad`)
- [Cookie Set Twice in One Response](/rules/http.cookies.duplicate/) (`http.cookies.duplicate`)
- [Cookie Encrypted in ECB Mode](/rules/http.cookies.ecb/) (`http.cookies.ecb`)
- [Cookie Missing HttpOnly Flag](/rules/http.cookies.httponly.missing/) (`http.cookies.httponly.missing`)
- [Internal Address in Citrix NetScaler Cookie](/rules/http.cookies.netscaler.ip-disclosure/) (`http.cookies.netscaler.ip-disclosure`)
- [Password Stored in a Cookie](/rules/http.cookies.password/) (`http.cookies.password`)
- [Session Cookie Without __Host- or __Secure- Prefix](/rules/http.cookies.prefix-missing/) (`http.cookies.prefix-missing`)
- [Cookies Without __Host- or __Secure- Prefix](/rules/http.cookies.prefix-missing-other/) (`http.cookies.prefix-missing-other`)
- [Cookie Missing SameSite Attribute](/rules/http.cookies.samesite.missing/) (`http.cookies.samesite.missing`)
- [Cookie with SameSite=None](/rules/http.cookies.samesite.none/) (`http.cookies.samesite.none`)
- [SameSite=None Cookie Without Secure](/rules/http.cookies.samesite.none-insecure/) (`http.cookies.samesite.none-insecure`)
- [Cookie Missing Secure Flag](/rules/http.cookies.secure.missing/) (`http.cookies.secure.missing`)
- [Secure Cookie Set Over HTTP](/rules/http.cookies.secure.over-http/) (`http.cookies.secure.over-http`)
- [Session Cookie Lasting Over a Month](/rules/http.cookies.session-long-lived/) (`http.cookies.session-long-lived`)
- [Cookie Too Large for Browsers](/rules/http.cookies.too-large/) (`http.cookies.too-large`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
