---
layout: doc
title: "Secret Fields in an API Response"
permalink: /rules/http.content.secret-field/
section: reference
rule: http.content.secret-field
description: "A JSON response carries fields no client should get: a password hash or salt, a one-time password or MFA secret, recovery codes, or a private or client secret (the field names are given; their values are masked in the evidence)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.content.secret-field</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/213.html">CWE-213</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/359.html">CWE-359</a></p>

## What it means

A JSON response carries fields no client should get: a password hash or salt, a one-time password or MFA secret, recovery codes, or a private or client secret (the field names are given; their values are masked in the evidence). An API that returns whole records, rather than the fields its client shows, sends these to anyone who can call it: hashes to crack offline, and MFA secrets that make the second factor worthless. OWASP ASVS asks that only the needed fields be returned (V15.3.1, V14.2.6).

## How to fix it

Return only the fields the client needs (response models or serializers with an allow-list of fields), never the stored record; exclude credential and secret fields from every serialization.

## How yawast finds it

The [`http.content`](/checks/#http.content) check (Page content): Finds HTTPS pages that load resources or submit forms over HTTP, cross-origin scripts without Subresource Integrity, private IP addresses in responses, pages whose referrer policy sends their full URL, query string included, to other sites, payment card numbers in pages, and password fields that show what's typed, and Flash, Silverlight, Java applets, or ActiveX controls in pages. It runs at the passive level.

## References

- [OWASP API Security Top 10 - Broken Object Property Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)
- [OWASP ASVS 5.0 - V15.3.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)
- [CWE-213](https://cwe.mitre.org/data/definitions/213.html)
- [CWE-359](https://cwe.mitre.org/data/definitions/359.html)

## Related findings

- [Payment Card Numbers in a Page](/rules/http.content.card-number/) (`http.content.card-number`)
- [Server Default Page](/rules/http.content.default-page/) (`http.content.default-page`)
- [Form Submits Over HTTP](/rules/http.content.insecure-form/) (`http.content.insecure-form`)
- [Links to the Site Over Plain HTTP](/rules/http.content.insecure-link/) (`http.content.insecure-link`)
- [Internal IP Address Disclosed](/rules/http.content.internal-ip/) (`http.content.internal-ip`)
- [Mixed Content](/rules/http.content.mixed-content/) (`http.content.mixed-content`)
- [Obsolete Browser Plug-in Content](/rules/http.content.obsolete-plugin/) (`http.content.obsolete-plugin`)
- [Password Field Shows the Password](/rules/http.content.password-shown/) (`http.content.password-shown`)
- [Full URL Sent to Other Sites](/rules/http.content.referer-leak/) (`http.content.referer-leak`)
- [Cross-Origin Script Without Subresource Integrity](/rules/http.content.sri-missing/) (`http.content.sri-missing`)
- [State-Changing Form Sent With GET](/rules/http.csrf.get-state-change/) (`http.csrf.get-state-change`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
