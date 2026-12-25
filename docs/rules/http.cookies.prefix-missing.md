---
layout: doc
title: "Session Cookie Without __Host- or __Secure- Prefix"
permalink: /rules/http.cookies.prefix-missing/
section: reference
rule: http.cookies.prefix-missing
description: "A session cookie is set over HTTPS, with Secure, but its name has no __Host- or __Secure- prefix."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cookies.prefix-missing</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/565.html">CWE-565</a></p>

## What it means

A session cookie is set over HTTPS, with Secure, but its name has no __Host- or __Secure- prefix. The prefixes make browsers enforce what the name promises: a __Secure- cookie can only be set by an HTTPS page, with Secure, so a plain-HTTP page or a network attacker can't plant or overwrite it; a __Host- cookie must also be for this host alone and the whole site, so a subdomain (a forgotten or taken-over one included) can't set it either, which defeats session fixation through cookie tossing. OWASP ASVS asks for __Secure- at level 1 (V3.3.1) and __Host- at level 2 (V3.3.3), unless the cookie is meant to be shared with other hosts. The finding suggests the prefix the cookie can take as it is set.

## How to fix it

Rename the session cookie to __Host-&lt;name&gt;, and set it with Secure, Path=/, and no Domain attribute; if it must be shared with subdomains, use __Secure-&lt;name&gt; with Secure.

## How yawast finds it

The [`http.cookies`](/checks/#http.cookies) check (Cookie attributes): Checks cookies for missing Secure, HttpOnly, and SameSite attributes, SameSite=None, attributes browsers reject or ignore, F5 BIG-IP and Citrix NetScaler cookies that encode internal addresses, cookies set twice in one response, passwords kept in cookies, and session cookies without a __Host- or __Secure- prefix. It runs at the passive level.

The [`http.cookies.later`](/checks/#http.cookies.later) check (Cookie attributes (answers to forms)): Checks the cookies set during the scan that no crawled page sets, such as those in the answer to a form, for the same missing attributes as http.cookies. Sends nothing. It runs at the passive level.

## References

- [OWASP ASVS 5.0 - V3.3 Cookie Setup](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
- [MDN - Cookie prefixes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cookies#cookie_prefixes)
- [CWE-565](https://cwe.mitre.org/data/definitions/565.html)

## Related findings

- [Internal Address in F5 BIG-IP Cookie](/rules/http.cookies.bigip.ip-disclosure/) (`http.cookies.bigip.ip-disclosure`)
- [Session Cookie Shared With Subdomains](/rules/http.cookies.domain-broad/) (`http.cookies.domain-broad`)
- [Cookie Set Twice in One Response](/rules/http.cookies.duplicate/) (`http.cookies.duplicate`)
- [Cookie Encrypted in ECB Mode](/rules/http.cookies.ecb/) (`http.cookies.ecb`)
- [Cookie Missing HttpOnly Flag](/rules/http.cookies.httponly.missing/) (`http.cookies.httponly.missing`)
- [Internal Address in Citrix NetScaler Cookie](/rules/http.cookies.netscaler.ip-disclosure/) (`http.cookies.netscaler.ip-disclosure`)
- [Password Stored in a Cookie](/rules/http.cookies.password/) (`http.cookies.password`)
- [Cookie Prefix Requirements Not Met](/rules/http.cookies.prefix-invalid/) (`http.cookies.prefix-invalid`)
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
