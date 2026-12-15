---
layout: doc
title: "Payment Card Numbers in a Page"
permalink: /rules/http.content.card-number/
section: reference
rule: http.content.card-number
description: "A page holds what look like payment card numbers: 15 or 16 digits, plain or in the usual groups, that pass the Luhn check and start the way a real card of that length does (American Express, Visa, Mastercard, Discover, JCB, UnionPay)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.content.card-number</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/359.html">CWE-359</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/312.html">CWE-312</a></p>

## What it means

A page holds what look like payment card numbers: 15 or 16 digits, plain or in the usual groups, that pass the Luhn check and start the way a real card of that length does (American Express, Visa, Mastercard, Discover, JCB, UnionPay). Payment providers' published test numbers, and placeholders of a few repeated digits, are left out. A page anyone can reach that shows full card numbers exposes them to everyone, and puts the site in scope for PCI DSS, which allows at most the first six and last four digits to be shown. An order or account number can pass these tests by chance, so check the page. The evidence names the issuers and shows each number masked to its last four digits; the full numbers are never kept.

## How to fix it

Don't show full card numbers: mask them to the last four digits (PCI DSS requirement 3.4), keep them only where a payment provider tokenizes them, and never in pages, logs, or responses a client doesn't need.

## How yawast finds it

The [`http.content`](/checks/#http.content) check (Page content): Finds HTTPS pages that load resources or submit forms over HTTP, cross-origin scripts without Subresource Integrity, private IP addresses in responses, pages whose referrer policy sends their full URL, query string included, to other sites, payment card numbers in pages, and password fields that show what's typed, and Flash, Silverlight, Java applets, or ActiveX controls in pages. It runs at the passive level.

## References

- [PCI Security Standards Council - PCI DSS](https://www.pcisecuritystandards.org/document_library/)
- [CWE-359 - Exposure of Private Personal Information](https://cwe.mitre.org/data/definitions/359.html)
- [CWE-359](https://cwe.mitre.org/data/definitions/359.html)
- [CWE-312](https://cwe.mitre.org/data/definitions/312.html)

## Related findings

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
- [State-Changing Form Sent With GET](/rules/http.csrf.get-state-change/) (`http.csrf.get-state-change`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
