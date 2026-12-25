---
layout: doc
title: "Cookie Too Large for Browsers"
permalink: /rules/http.cookies.too-large/
section: reference
rule: http.cookies.too-large
description: "The site sets a cookie whose name and value together are over 4,096 bytes."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cookies.too-large</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/400.html">CWE-400</a></p>

## What it means

The site sets a cookie whose name and value together are over 4,096 bytes. Browsers keep only cookies within that size (RFC 6265bis) and silently drop larger ones, so the cookie is never sent back: a session or token kept in it is lost, and users can be signed out or kept from using the site without any error (OWASP ASVS V3.3.5).

## How to fix it

Keep cookies small: store the data on the server and put only an identifier in the cookie, or split it across cookies and keep each under 4,096 bytes with its name.

## How yawast finds it

The [`http.cookies`](/checks/#http.cookies) check (Cookie attributes): Checks cookies for missing Secure, HttpOnly, and SameSite attributes, SameSite=None, attributes browsers reject or ignore, F5 BIG-IP and Citrix NetScaler cookies that encode internal addresses, cookies set twice in one response, passwords kept in cookies, and session cookies without a __Host- or __Secure- prefix. It runs at the passive level.

The [`http.cookies.later`](/checks/#http.cookies.later) check (Cookie attributes (answers to forms)): Checks the cookies set during the scan that no crawled page sets, such as those in the answer to a form, for the same missing attributes as http.cookies. Sends nothing. It runs at the passive level.

## References

- [OWASP ASVS 5.0 - V3.3.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
- [RFC 6265bis - Limits](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis#name-limits)
- [CWE-400](https://cwe.mitre.org/data/definitions/400.html)

## Related findings

- [Internal Address in F5 BIG-IP Cookie](/rules/http.cookies.bigip.ip-disclosure/) (`http.cookies.bigip.ip-disclosure`)
- [Session Cookie Shared With Subdomains](/rules/http.cookies.domain-broad/) (`http.cookies.domain-broad`)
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

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
