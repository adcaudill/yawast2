---
layout: doc
title: "Password Field Shows the Password"
permalink: /rules/http.content.password-shown/
section: reference
rule: http.content.password-shown
description: "A form field that takes a password is a text input, not type=\"password\", so what's typed is shown on screen, to anyone nearby or watching a screen share or recording, and the browser may keep it in its autofill history, which other people at the computer can see."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.content.password-shown</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/549.html">CWE-549</a></p>

## What it means

A form field that takes a password is a text input, not type="password", so what's typed is shown on screen, to anyone nearby or watching a screen share or recording, and the browser may keep it in its autofill history, which other people at the computer can see. Password managers also may not recognize the field. The field is recognized by its autocomplete value (current-password, new-password) or its name. Tentative when the page uses CSS to mask text instead.

## How to fix it

Use &lt;input type="password"&gt; for password fields, with autocomplete="current-password" or "new-password". A button that shows the password on request is fine: start masked, and switch the type only when the user asks.

## How yawast finds it

The [`http.content`](/checks/#http.content) check (Page content): Finds HTTPS pages that load resources or submit forms over HTTP, cross-origin scripts without Subresource Integrity, private IP addresses in responses, pages whose referrer policy sends their full URL, query string included, to other sites, payment card numbers in pages, and password fields that show what's typed, and Flash, Silverlight, Java applets, or ActiveX controls in pages. It runs at the passive level.

## References

- [OWASP ASVS 5.0 - V6.2.6](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [CWE-549 Missing Password Field Masking](https://cwe.mitre.org/data/definitions/549.html)
- [CWE-549](https://cwe.mitre.org/data/definitions/549.html)

## Related findings

- [Payment Card Numbers in a Page](/rules/http.content.card-number/) (`http.content.card-number`)
- [Server Default Page](/rules/http.content.default-page/) (`http.content.default-page`)
- [Form Submits Over HTTP](/rules/http.content.insecure-form/) (`http.content.insecure-form`)
- [Links to the Site Over Plain HTTP](/rules/http.content.insecure-link/) (`http.content.insecure-link`)
- [Internal IP Address Disclosed](/rules/http.content.internal-ip/) (`http.content.internal-ip`)
- [Mixed Content](/rules/http.content.mixed-content/) (`http.content.mixed-content`)
- [Obsolete Browser Plug-in Content](/rules/http.content.obsolete-plugin/) (`http.content.obsolete-plugin`)
- [Full URL Sent to Other Sites](/rules/http.content.referer-leak/) (`http.content.referer-leak`)
- [Secret Fields in an API Response](/rules/http.content.secret-field/) (`http.content.secret-field`)
- [Cross-Origin Script Without Subresource Integrity](/rules/http.content.sri-missing/) (`http.content.sri-missing`)
- [State-Changing Form Sent With GET](/rules/http.csrf.get-state-change/) (`http.csrf.get-state-change`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
