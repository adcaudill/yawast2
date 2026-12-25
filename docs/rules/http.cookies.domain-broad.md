---
layout: doc
title: "Session Cookie Shared With Subdomains"
permalink: /rules/http.cookies.domain-broad/
section: reference
rule: http.cookies.domain-broad
description: "A session or credential cookie is set with a Domain attribute, so browsers send it to every subdomain of that domain too."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cookies.domain-broad</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1275.html">CWE-1275</a></p>

## What it means

A session or credential cookie is set with a Domain attribute, so browsers send it to every subdomain of that domain too. Any subdomain that is compromised, taken over, or simply less trusted (a marketing site, a user-content host) receives the session, and can set cookies that override it.

## How to fix it

Leave Domain off session cookies (a host-only cookie), ideally with the __Host- prefix.

## How yawast finds it

The [`http.cookies`](/checks/#http.cookies) check (Cookie attributes): Checks cookies for missing Secure, HttpOnly, and SameSite attributes, SameSite=None, attributes browsers reject or ignore, F5 BIG-IP and Citrix NetScaler cookies that encode internal addresses, cookies set twice in one response, passwords kept in cookies, and session cookies without a __Host- or __Secure- prefix. It runs at the passive level.

The [`http.cookies.later`](/checks/#http.cookies.later) check (Cookie attributes (answers to forms)): Checks the cookies set during the scan that no crawled page sets, such as those in the answer to a form, for the same missing attributes as http.cookies. Sends nothing. It runs at the passive level.

## References

- [CWE-1275](https://cwe.mitre.org/data/definitions/1275.html)

## Related findings

- [Internal Address in F5 BIG-IP Cookie](/rules/http.cookies.bigip.ip-disclosure/) (`http.cookies.bigip.ip-disclosure`)
- [Cookie Set Twice in One Response](/rules/http.cookies.duplicate/) (`http.cookies.duplicate`)
- [Cookie Encrypted in ECB Mode](/rules/http.cookies.ecb/) (`http.cookies.ecb`)
- [Cookie Missing HttpOnly Flag](/rules/http.cookies.httponly.missing/) (`http.cookies.httponly.missing`)
- [Internal Address in Citrix NetScaler Cookie](/rules/http.cookies.netscaler.ip-disclosure/) (`http.cookies.netscaler.ip-disclosure`)
- [Password Stored in a Cookie](/rules/http.cookies.password/) (`http.cookies.password`)
- [Cookie Prefix Requirements Not Met](/rules/http.cookies.prefix-invalid/) (`http.cookies.prefix-invalid`)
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
