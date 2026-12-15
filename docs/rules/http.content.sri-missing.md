---
layout: doc
title: "Cross-Origin Script Without Subresource Integrity"
permalink: /rules/http.content.sri-missing/
section: reference
rule: http.content.sri-missing
description: "A script is loaded from another origin without an integrity hash, so a compromise of that origin (such as a CDN) runs attacker code in this site."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.content.sri-missing</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/353.html">CWE-353</a></p>

## What it means

A script is loaded from another origin without an integrity hash, so a compromise of that origin (such as a CDN) runs attacker code in this site.

## How to fix it

Add integrity and crossorigin attributes, or self-host the script.

## How yawast finds it

The [`http.content`](/checks/#http.content) check (Page content): Finds HTTPS pages that load resources or submit forms over HTTP, cross-origin scripts without Subresource Integrity, private IP addresses in responses, pages whose referrer policy sends their full URL, query string included, to other sites, payment card numbers in pages, and password fields that show what's typed, and Flash, Silverlight, Java applets, or ActiveX controls in pages. It runs at the passive level.

## References

- [MDN - Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity)
- [CWE-353](https://cwe.mitre.org/data/definitions/353.html)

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
- [State-Changing Form Sent With GET](/rules/http.csrf.get-state-change/) (`http.csrf.get-state-change`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
