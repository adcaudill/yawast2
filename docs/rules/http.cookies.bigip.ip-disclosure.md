---
layout: doc
title: "Internal Address in F5 BIG-IP Cookie"
permalink: /rules/http.cookies.bigip.ip-disclosure/
section: reference
rule: http.cookies.bigip.ip-disclosure
description: "An unencrypted F5 BIG-IP persistence cookie encodes the address and port of the backend server, disclosing internal network details."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.cookies.bigip.ip-disclosure</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

An unencrypted F5 BIG-IP persistence cookie encodes the address and port of the backend server, disclosing internal network details.

## How to fix it

Enable cookie encryption in the BIG-IP persistence profile.

## How yawast finds it

The [`http.cookies`](/checks/#http.cookies) check (Cookie attributes): Checks cookies for missing Secure, HttpOnly, and SameSite attributes, SameSite=None, attributes browsers reject or ignore, F5 BIG-IP and Citrix NetScaler cookies that encode internal addresses, cookies set twice in one response, and passwords kept in cookies. It runs at the passive level.

## References

- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [Session Cookie Shared With Subdomains](/rules/http.cookies.domain-broad/) (`http.cookies.domain-broad`)
- [Cookie Set Twice in One Response](/rules/http.cookies.duplicate/) (`http.cookies.duplicate`)
- [Cookie Missing HttpOnly Flag](/rules/http.cookies.httponly.missing/) (`http.cookies.httponly.missing`)
- [Internal Address in Citrix NetScaler Cookie](/rules/http.cookies.netscaler.ip-disclosure/) (`http.cookies.netscaler.ip-disclosure`)
- [Password Stored in a Cookie](/rules/http.cookies.password/) (`http.cookies.password`)
- [Cookie Prefix Requirements Not Met](/rules/http.cookies.prefix-invalid/) (`http.cookies.prefix-invalid`)
- [Cookie Missing SameSite Attribute](/rules/http.cookies.samesite.missing/) (`http.cookies.samesite.missing`)
- [Cookie with SameSite=None](/rules/http.cookies.samesite.none/) (`http.cookies.samesite.none`)
- [SameSite=None Cookie Without Secure](/rules/http.cookies.samesite.none-insecure/) (`http.cookies.samesite.none-insecure`)
- [Cookie Missing Secure Flag](/rules/http.cookies.secure.missing/) (`http.cookies.secure.missing`)
- [Secure Cookie Set Over HTTP](/rules/http.cookies.secure.over-http/) (`http.cookies.secure.over-http`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
