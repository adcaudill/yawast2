---
layout: doc
title: "Cookie Missing HttpOnly Flag"
permalink: /rules/http.cookies.httponly.missing/
section: reference
rule: http.cookies.httponly.missing
description: "A cookie lacks the HttpOnly flag, so it can be read by JavaScript."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cookies.httponly.missing</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1004.html">CWE-1004</a></p>

## What it means

A cookie lacks the HttpOnly flag, so it can be read by JavaScript. If the cookie carries session state, an XSS flaw could be used to steal it.

## Impact

Scripts can read the cookie, so any cross-site scripting flaw can steal it; for a session cookie, that means taking over the user's session from anywhere.

## How it works

The `HttpOnly` attribute hides a cookie from JavaScript (`document.cookie`)
while browsers still send it with requests. Session and authentication
cookies almost never need to be read by scripts.

## How to fix it

Set `HttpOnly` on every cookie scripts don't need to read:

```text
Set-Cookie: session=…; Path=/; Secure; HttpOnly; SameSite=Lax
```

In frameworks: `SESSION_COOKIE_HTTPONLY = True` (Django, the default),
`cookie: { httpOnly: true }` (express-session), `HttpOnly = true` in
ASP.NET's cookie options.

## How yawast finds it

The [`http.cookies`](/checks/#http.cookies) check (Cookie attributes): Checks cookies for missing Secure, HttpOnly, and SameSite attributes, SameSite=None, attributes browsers reject or ignore, F5 BIG-IP and Citrix NetScaler cookies that encode internal addresses, cookies set twice in one response, passwords kept in cookies, and session cookies without a __Host- or __Secure- prefix. It runs at the passive level.

The [`http.cookies.later`](/checks/#http.cookies.later) check (Cookie attributes (answers to forms)): Checks the cookies set during the scan that no crawled page sets, such as those in the answer to a form, for the same missing attributes as http.cookies. Sends nothing. It runs at the passive level.

## References

- [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html)

## Related findings

- [Internal Address in F5 BIG-IP Cookie](/rules/http.cookies.bigip.ip-disclosure/) (`http.cookies.bigip.ip-disclosure`)
- [Session Cookie Shared With Subdomains](/rules/http.cookies.domain-broad/) (`http.cookies.domain-broad`)
- [Cookie Set Twice in One Response](/rules/http.cookies.duplicate/) (`http.cookies.duplicate`)
- [Cookie Encrypted in ECB Mode](/rules/http.cookies.ecb/) (`http.cookies.ecb`)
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
