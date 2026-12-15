---
layout: doc
title: "Full URL Sent to Other Sites"
permalink: /rules/http.content.referer-leak/
section: reference
rule: http.content.referer-leak
description: "A page whose URL has a query string loads resources from, or links to, other sites under a referrer policy (unsafe-url, or no-referrer-when-downgrade) that sends them its full URL in the Referer header."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.content.referer-leak</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/598.html">CWE-598</a></p>

## What it means

A page whose URL has a query string loads resources from, or links to, other sites under a referrer policy (unsafe-url, or no-referrer-when-downgrade) that sends them its full URL in the Referer header. Anything in the query string, such as a password-reset or session token, a search, or personal data, goes to those sites and into their logs and analytics. Browsers' default policy sends other sites only the origin; this page opts out of it.

## How to fix it

Use Referrer-Policy: strict-origin-when-cross-origin (or no-referrer for pages with tokens in the URL), and keep secrets out of URLs: send them in the request body, or exchange them for a session at once and redirect to a clean URL.

## How yawast finds it

The [`http.content`](/checks/#http.content) check (Page content): Finds HTTPS pages that load resources or submit forms over HTTP, cross-origin scripts without Subresource Integrity, private IP addresses in responses, pages whose referrer policy sends their full URL, query string included, to other sites, payment card numbers in pages, and password fields that show what's typed, and Flash, Silverlight, Java applets, or ActiveX controls in pages. It runs at the passive level.

## References

- [MDN - Referrer-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)
- [CWE-598](https://cwe.mitre.org/data/definitions/598.html)

## Related findings

- [Payment Card Numbers in a Page](/rules/http.content.card-number/) (`http.content.card-number`)
- [Server Default Page](/rules/http.content.default-page/) (`http.content.default-page`)
- [Form Submits Over HTTP](/rules/http.content.insecure-form/) (`http.content.insecure-form`)
- [Links to the Site Over Plain HTTP](/rules/http.content.insecure-link/) (`http.content.insecure-link`)
- [Internal IP Address Disclosed](/rules/http.content.internal-ip/) (`http.content.internal-ip`)
- [Mixed Content](/rules/http.content.mixed-content/) (`http.content.mixed-content`)
- [Obsolete Browser Plug-in Content](/rules/http.content.obsolete-plugin/) (`http.content.obsolete-plugin`)
- [Password Field Shows the Password](/rules/http.content.password-shown/) (`http.content.password-shown`)
- [Secret Fields in an API Response](/rules/http.content.secret-field/) (`http.content.secret-field`)
- [Cross-Origin Script Without Subresource Integrity](/rules/http.content.sri-missing/) (`http.content.sri-missing`)
- [State-Changing Form Sent With GET](/rules/http.csrf.get-state-change/) (`http.csrf.get-state-change`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
