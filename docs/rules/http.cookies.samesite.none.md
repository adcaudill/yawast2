---
layout: doc
title: "Cookie with SameSite=None"
permalink: /rules/http.cookies.samesite.none/
section: reference
rule: http.cookies.samesite.none
description: "A cookie is explicitly sent on cross-site requests (SameSite=None), which removes the browser's default CSRF mitigation for it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cookies.samesite.none</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1275.html">CWE-1275</a></p>

## What it means

A cookie is explicitly sent on cross-site requests (SameSite=None), which removes the browser's default CSRF mitigation for it.

## How to fix it

Use SameSite=Lax or Strict unless the cookie must be sent cross-site.

## How yawast finds it

The [`http.cookies`](/checks/#http.cookies) check (Cookie attributes): Checks cookies for missing Secure, HttpOnly, and SameSite attributes, SameSite=None, attributes browsers reject or ignore, F5 BIG-IP and Citrix NetScaler cookies that encode internal addresses, cookies set twice in one response, and passwords kept in cookies. It runs at the passive level.

## References

- [CWE-1275](https://cwe.mitre.org/data/definitions/1275.html)

## Related findings

- [Internal Address in F5 BIG-IP Cookie](/rules/http.cookies.bigip.ip-disclosure/) (`http.cookies.bigip.ip-disclosure`)
- [Session Cookie Shared With Subdomains](/rules/http.cookies.domain-broad/) (`http.cookies.domain-broad`)
- [Cookie Set Twice in One Response](/rules/http.cookies.duplicate/) (`http.cookies.duplicate`)
- [Cookie Missing HttpOnly Flag](/rules/http.cookies.httponly.missing/) (`http.cookies.httponly.missing`)
- [Internal Address in Citrix NetScaler Cookie](/rules/http.cookies.netscaler.ip-disclosure/) (`http.cookies.netscaler.ip-disclosure`)
- [Password Stored in a Cookie](/rules/http.cookies.password/) (`http.cookies.password`)
- [Cookie Prefix Requirements Not Met](/rules/http.cookies.prefix-invalid/) (`http.cookies.prefix-invalid`)
- [Cookie Missing SameSite Attribute](/rules/http.cookies.samesite.missing/) (`http.cookies.samesite.missing`)
- [SameSite=None Cookie Without Secure](/rules/http.cookies.samesite.none-insecure/) (`http.cookies.samesite.none-insecure`)
- [Cookie Missing Secure Flag](/rules/http.cookies.secure.missing/) (`http.cookies.secure.missing`)
- [Secure Cookie Set Over HTTP](/rules/http.cookies.secure.over-http/) (`http.cookies.secure.over-http`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
