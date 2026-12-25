---
layout: doc
title: "Cookie Missing SameSite Attribute"
permalink: /rules/http.cookies.samesite.missing/
section: reference
rule: http.cookies.samesite.missing
description: "A cookie does not specify a SameSite attribute, leaving cross-site request behavior to browser defaults."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cookies.samesite.missing</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1275.html">CWE-1275</a></p>

## What it means

A cookie does not specify a SameSite attribute, leaving cross-site request behavior to browser defaults.

## Impact

Without SameSite, browsers that don't default to Lax send the cookie with requests that other sites trigger, which is what cross-site request forgery needs: another site can submit forms to yours as a signed-in user.

## How it works

`SameSite` controls whether a cookie is sent with cross-site requests.
`Lax` (sent on top-level navigation, not on cross-site form posts or
subrequests) suits most session cookies; `Strict` sends it only from your own
site.

## How to fix it

```text
Set-Cookie: session=…; Path=/; Secure; HttpOnly; SameSite=Lax
```

Use `SameSite=None; Secure` only for cookies that must work in cross-site
contexts (embedded widgets, some single sign-on flows), and protect those
endpoints with CSRF tokens.

## How yawast finds it

The [`http.cookies`](/checks/#http.cookies) check (Cookie attributes): Checks cookies for missing Secure, HttpOnly, and SameSite attributes, SameSite=None, attributes browsers reject or ignore, F5 BIG-IP and Citrix NetScaler cookies that encode internal addresses, cookies set twice in one response, passwords kept in cookies, and session cookies without a __Host- or __Secure- prefix. It runs at the passive level.

The [`http.cookies.later`](/checks/#http.cookies.later) check (Cookie attributes (answers to forms)): Checks the cookies set during the scan that no crawled page sets, such as those in the answer to a form, for the same missing attributes as http.cookies. Sends nothing. It runs at the passive level.

## References

- [CWE-1275](https://cwe.mitre.org/data/definitions/1275.html)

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
- [Cookie with SameSite=None](/rules/http.cookies.samesite.none/) (`http.cookies.samesite.none`)
- [SameSite=None Cookie Without Secure](/rules/http.cookies.samesite.none-insecure/) (`http.cookies.samesite.none-insecure`)
- [Cookie Missing Secure Flag](/rules/http.cookies.secure.missing/) (`http.cookies.secure.missing`)
- [Secure Cookie Set Over HTTP](/rules/http.cookies.secure.over-http/) (`http.cookies.secure.over-http`)
- [Session Cookie Lasting Over a Month](/rules/http.cookies.session-long-lived/) (`http.cookies.session-long-lived`)
- [Cookie Too Large for Browsers](/rules/http.cookies.too-large/) (`http.cookies.too-large`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
