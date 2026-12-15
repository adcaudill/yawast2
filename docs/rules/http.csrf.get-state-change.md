---
layout: doc
title: "State-Changing Form Sent With GET"
permalink: /rules/http.csrf.get-state-change/
section: reference
rule: http.csrf.get-state-change
description: "A form that looks like it changes something (it deletes, transfers, updates, or approves, by its action, fields, or buttons) is sent with GET."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.csrf.get-state-change</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/352.html">CWE-352</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/650.html">CWE-650</a></p>

## What it means

A form that looks like it changes something (it deletes, transfers, updates, or approves, by its action, fields, or buttons) is sent with GET. Its request is then a link: any page can make the visitor's browser send it, with their cookies (an image, a link, a prefetch), and SameSite=Lax cookies don't stop a top-level GET; it also lands in browser history, logs, and Referer headers. Tentative: judged by the form's words. OWASP ASVS asks that sensitive functions use POST, PUT, PATCH, or DELETE (V3.5.3).

## How to fix it

Send state-changing forms with POST (and a CSRF token), and refuse GET for those actions on the server.

## How yawast finds it

The [`http.content`](/checks/#http.content) check (Page content): Finds HTTPS pages that load resources or submit forms over HTTP, cross-origin scripts without Subresource Integrity, private IP addresses in responses, pages whose referrer policy sends their full URL, query string included, to other sites, payment card numbers in pages, and password fields that show what's typed, and Flash, Silverlight, Java applets, or ActiveX controls in pages. It runs at the passive level.

## References

- [OWASP ASVS 5.0 - V3.5.3](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
- [CWE-352](https://cwe.mitre.org/data/definitions/352.html)
- [CWE-650](https://cwe.mitre.org/data/definitions/650.html)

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
- [Secret Fields in an API Response](/rules/http.content.secret-field/) (`http.content.secret-field`)
- [Cross-Origin Script Without Subresource Integrity](/rules/http.content.sri-missing/) (`http.content.sri-missing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
