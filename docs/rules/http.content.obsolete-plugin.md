---
layout: doc
title: "Obsolete Browser Plug-in Content"
permalink: /rules/http.content.obsolete-plugin/
section: reference
rule: http.content.obsolete-plugin
description: "A page embeds content for a browser plug-in that is no longer supported: Adobe Flash (end of life since December 2020), Microsoft Silverlight (October 2021), a Java applet, or an ActiveX control."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.content.obsolete-plugin</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1104.html">CWE-1104</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/477.html">CWE-477</a></p>

## What it means

A page embeds content for a browser plug-in that is no longer supported: Adobe Flash (end of life since December 2020), Microsoft Silverlight (October 2021), a Java applet, or an ActiveX control. Current browsers don't run any of them, so the content is broken for most visitors; anyone who keeps an old browser or the plug-in to see it is exposed to its unpatched vulnerabilities, which were among the most exploited on the web. OWASP ASVS (V3.7.1) requires only supported, secure client-side technologies.

## How to fix it

Replace the content with standard HTML, CSS, and JavaScript (video and audio elements, canvas, WebAssembly), or remove it, and stop telling visitors to install or enable the plug-in.

## How yawast finds it

The [`http.content`](/checks/#http.content) check (Page content): Finds HTTPS pages that load resources or submit forms over HTTP, cross-origin scripts without Subresource Integrity, private IP addresses in responses, pages whose referrer policy sends their full URL, query string included, to other sites, payment card numbers in pages, and password fields that show what's typed, and Flash, Silverlight, Java applets, or ActiveX controls in pages. It runs at the passive level.

## References

- [OWASP ASVS 5.0 - V3.7.1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
- [Adobe - Flash Player end of life](https://www.adobe.com/products/flashplayer/end-of-life-alternative.html)
- [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html)
- [CWE-477](https://cwe.mitre.org/data/definitions/477.html)

## Related findings

- [Payment Card Numbers in a Page](/rules/http.content.card-number/) (`http.content.card-number`)
- [Server Default Page](/rules/http.content.default-page/) (`http.content.default-page`)
- [Form Submits Over HTTP](/rules/http.content.insecure-form/) (`http.content.insecure-form`)
- [Links to the Site Over Plain HTTP](/rules/http.content.insecure-link/) (`http.content.insecure-link`)
- [Internal IP Address Disclosed](/rules/http.content.internal-ip/) (`http.content.internal-ip`)
- [Mixed Content](/rules/http.content.mixed-content/) (`http.content.mixed-content`)
- [Password Field Shows the Password](/rules/http.content.password-shown/) (`http.content.password-shown`)
- [Full URL Sent to Other Sites](/rules/http.content.referer-leak/) (`http.content.referer-leak`)
- [Secret Fields in an API Response](/rules/http.content.secret-field/) (`http.content.secret-field`)
- [Cross-Origin Script Without Subresource Integrity](/rules/http.content.sri-missing/) (`http.content.sri-missing`)
- [State-Changing Form Sent With GET](/rules/http.csrf.get-state-change/) (`http.csrf.get-state-change`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
